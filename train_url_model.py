"""Train and evaluate AuthGuard's offline URL threat Random Forest."""

import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, average_precision_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold

from url_threat import FEATURE_NAMES, MODEL_PATH, extract_url_features, hostname_group


PROJECT_DIR = Path(__file__).resolve().parent
DATASET_CITATION = 'Prasad, A. & Chandra, S. (2024), PhiUSIIL Phishing URL (Website), UCI Machine Learning Repository, dataset 967, DOI 10.1016/j.cose.2023.103545.'
RANDOM_STATE = 42


def load_rows(dataset_path):
    counts = Counter()
    by_url = defaultdict(set)
    valid = []
    with dataset_path.open(encoding='utf-8-sig', newline='') as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or not {'URL', 'label'}.issubset(reader.fieldnames):
            raise ValueError('Dataset CSV must have URL and label columns.')
        for row in reader:
            counts['rows_read'] += 1
            raw_url = (row.get('URL') or '').strip()
            raw_label = (row.get('label') or '').strip()
            if not raw_url or not raw_label:
                counts['missing_url_or_label'] += 1
                continue
            try:
                # UCI labels: 0 = phishing, 1 = legitimate.
                label = {'0': 1, '1': 0}[raw_label]
                features = extract_url_features(raw_url)
                group = hostname_group(raw_url)
            except (KeyError, ValueError, TypeError):
                counts['invalid_url_or_label'] += 1
                continue
            by_url[raw_url].add(label)
            valid.append((raw_url, label, features, group))

    conflict_urls = {url for url, labels in by_url.items() if len(labels) > 1}
    kept = []
    seen = set()
    for row in valid:
        url, label, _, _ = row
        if url in conflict_urls:
            continue
        if url in seen:
            continue
        seen.add(url)
        kept.append(row)
    counts['duplicate_url_rows_removed'] = len(valid) - len(seen) - sum(
        sum(1 for row in valid if row[0] == url) for url in conflict_urls
    )
    counts['conflicting_urls_removed'] = len(conflict_urls)
    counts['usable_rows'] = len(kept)
    return kept, dict(counts)


def _choose_threshold(y_true, scores):
    # F2 gives recall greater weight than precision for missed phishing URLs.
    best = (float('-inf'), 0.0, 0.5)
    for threshold in np.unique(np.concatenate(([0.0], scores, [1.0]))):
        predicted = scores >= threshold
        precision = precision_score(y_true, predicted, zero_division=0)
        recall = recall_score(y_true, predicted, zero_division=0)
        denominator = 4 * precision + recall
        f2 = 0.0 if denominator == 0 else 5 * precision * recall / denominator
        candidate = (f2, precision, float(threshold))
        if candidate > best:
            best = candidate
    return best[2], {'validation_f2': best[0], 'validation_precision': best[1]}


def train(dataset_path, estimators=120):
    rows, cleaning = load_rows(dataset_path)
    if len(rows) < 100 or len({row[1] for row in rows}) != 2:
        raise ValueError('Dataset has too few valid rows or is missing a class.')
    urls = [row[0] for row in rows]
    y = np.asarray([row[1] for row in rows], dtype=np.uint8)
    groups = np.asarray([row[3] for row in rows])
    x = np.asarray([[row[2][name] for name in FEATURE_NAMES] for row in rows], dtype=np.float32)

    outer = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    trainval_idx, test_idx = next(outer.split(x, y, groups))
    inner = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE + 1)
    train_rel, validation_rel = next(inner.split(
        x[trainval_idx], y[trainval_idx], groups[trainval_idx]
    ))
    train_idx = trainval_idx[train_rel]
    validation_idx = trainval_idx[validation_rel]

    model = RandomForestClassifier(
        n_estimators=estimators,
        max_depth=20,
        min_samples_leaf=2,
        max_features='sqrt',
        class_weight='balanced_subsample',
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(x[train_idx], y[train_idx])
    phishing_idx = list(model.classes_).index(1)
    validation_scores = model.predict_proba(x[validation_idx])[:, phishing_idx]
    threshold, validation_stats = _choose_threshold(y[validation_idx], validation_scores)

    test_scores = model.predict_proba(x[test_idx])[:, phishing_idx]
    test_pred = (test_scores >= threshold).astype(np.uint8)
    labels = [0, 1]
    evaluation = {
        'dataset': {
            'name': 'PhiUSIIL Phishing URL (Website)',
            'source': 'UCI Machine Learning Repository, dataset 967',
            'citation': DATASET_CITATION,
            'license': 'CC BY 4.0',
            'donated_date': '2024-03-03',
            'raw_sha256': hashlib.sha256(dataset_path.read_bytes()).hexdigest(),
            'cleaning_counts': cleaning,
            'class_distribution': {
                'legitimate': int(np.sum(y == 0)),
                'phishing': int(np.sum(y == 1)),
            },
        },
        'split': {
            'method': 'Two-stage StratifiedGroupKFold; approximate registrable domain groups (last two hostname labels)',
            'random_state': RANDOM_STATE,
            'train_rows': int(len(train_idx)),
            'validation_rows': int(len(validation_idx)),
            'test_rows': int(len(test_idx)),
            'test_domains_disjoint_from_train_and_validation': bool(
                set(groups[test_idx]).isdisjoint(set(groups[train_idx]) | set(groups[validation_idx]))
            ),
        },
        'model': {
            'algorithm': 'RandomForestClassifier',
            'n_estimators': estimators,
            'max_depth': 20,
            'min_samples_leaf': 2,
            'class_weight': 'balanced_subsample',
            'feature_count': len(FEATURE_NAMES),
        },
        'decision_threshold': {
            'phishing_vote_share': threshold,
            'selection': 'maximize validation F2; recall weighted more than precision',
            **validation_stats,
        },
        'test_metrics': {
            'accuracy': accuracy_score(y[test_idx], test_pred),
            'precision_phishing': precision_score(y[test_idx], test_pred, zero_division=0),
            'recall_phishing': recall_score(y[test_idx], test_pred, zero_division=0),
            'f1_phishing': f1_score(y[test_idx], test_pred, zero_division=0),
            'roc_auc': roc_auc_score(y[test_idx], test_scores),
            'pr_auc_average_precision': average_precision_score(y[test_idx], test_scores),
            'confusion_matrix_labels_0_legitimate_1_phishing': confusion_matrix(y[test_idx], test_pred, labels=labels).tolist(),
            'classification_report': classification_report(
                y[test_idx], test_pred, labels=labels, target_names=['legitimate', 'phishing'],
                output_dict=True, zero_division=0,
            ),
            'test_class_distribution': {
                'legitimate': int(np.sum(y[test_idx] == 0)),
                'phishing': int(np.sum(y[test_idx] == 1)),
            },
        },
        'probability_note': 'Random-forest vote shares are uncalibrated model scores, not probabilities or confidence.',
        'limitations': [
            'Dataset labels and collection practices can be biased; URL-only features cannot see page content or live reputation.',
            'Collection snapshots age as phishing tactics and domains change.',
            'Domain grouping approximates registrable domains with the last two hostname labels; public-suffix edge cases remain.',
        ],
    }
    importances = sorted(zip(FEATURE_NAMES, model.feature_importances_), key=lambda pair: pair[1], reverse=True)
    top_features = [{'name': name, 'importance': round(float(score), 5)} for name, score in importances[:8]]
    artifact = {
        'model': model,
        'feature_names': list(FEATURE_NAMES),
        'threshold': threshold,
        'top_features': top_features,
        'dataset': evaluation['dataset']['name'],
        'random_state': RANDOM_STATE,
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, MODEL_PATH, compress=3)
    evaluation_path = MODEL_PATH.with_name('url_threat_evaluation.json')
    evaluation_path.write_text(json.dumps(evaluation, indent=2, ensure_ascii=False), encoding='utf-8')
    return evaluation, top_features, evaluation_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', nargs='?', type=Path, default=PROJECT_DIR / 'data/raw/phiusiil.csv')
    parser.add_argument('--estimators', type=int, default=120)
    args = parser.parse_args()
    if not args.dataset.is_file():
        parser.error(f'Dataset not found: {args.dataset}')
    evaluation, top_features, report_path = train(args.dataset, estimators=args.estimators)
    print(json.dumps(evaluation, indent=2, ensure_ascii=False))
    print('Top global model features:')
    print(json.dumps(top_features, indent=2))
    print(f'Model: {MODEL_PATH}')
    print(f'Evaluation: {report_path}')


if __name__ == '__main__':
    main()
