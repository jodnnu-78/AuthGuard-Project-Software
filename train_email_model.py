"""Train AuthGuard's optional TF-IDF email-subject classifier."""

import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

PROJECT_DIR = Path(__file__).resolve().parent
MODEL_PATH = PROJECT_DIR / 'artifacts' / 'email_subject_model.joblib'


def train(dataset_path):
    frame = pd.read_parquet(dataset_path)
    required = {'label_str', 'email_subject'}
    missing = required - set(frame.columns)
    if missing:
        raise ValueError('Dataset is missing columns: ' + ', '.join(sorted(missing)))
    if '_keep_row' in frame.columns:
        frame = frame[frame['_keep_row'].fillna(False)]
    frame = frame[['label_str', 'email_subject']].dropna()
    frame['label_str'] = frame['label_str'].astype(str).str.strip().str.lower()
    frame['email_subject'] = frame['email_subject'].astype(str).str.strip()
    frame = frame[frame['label_str'].isin(('phishing', 'legitimate')) & frame['email_subject'].ne('')]
    counts = frame['label_str'].value_counts()
    if len(counts) != 2 or counts.min() < 5:
        raise ValueError('At least five non-empty subjects per class are required.')

    texts, labels = frame['email_subject'].tolist(), frame['label_str'].tolist()
    train_x, test_x, train_y, test_y = train_test_split(
        texts, labels, test_size=0.20, random_state=42, stratify=labels,
    )
    pipeline = Pipeline([
        ('tfidf', TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=100_000, sublinear_tf=True)),
        ('classifier', LogisticRegression(max_iter=1_000, class_weight='balanced', random_state=42)),
    ])
    pipeline.fit(train_x, train_y)
    print('Held-out report (random stratified 80/20 split; subject text only):')
    print(classification_report(test_y, pipeline.predict(test_x), labels=['legitimate', 'phishing'], zero_division=0))

    pipeline.fit(texts, labels)
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = MODEL_PATH.with_suffix('.joblib.tmp')
    joblib.dump(pipeline, temporary)
    temporary.replace(MODEL_PATH)
    print(f'Saved model and vectorizer: {MODEL_PATH}')
    print(f'Training rows: {len(frame)}; class counts: {counts.to_dict()}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', type=Path, help='Path to email_clean_metadata.parquet')
    train(parser.parse_args().dataset)
