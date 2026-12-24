"""Offline URL lexical features and optional local threat-model inference."""

import ipaddress
import math
import re
from pathlib import Path
from urllib.parse import urlsplit


MODEL_PATH = Path(__file__).resolve().parent / 'artifacts' / 'url_threat_model.joblib'
MAX_URL_LENGTH = 2048
SUSPICIOUS_TERMS = (
    'account', 'bank', 'confirm', 'free', 'invoice', 'login', 'password',
    'secure', 'signin', 'update', 'verify', 'wallet',
)
SHORTENERS = {
    'bit.ly', 'cutt.ly', 'is.gd', 'lnkd.in', 'rebrand.ly', 'tiny.cc',
    'tinyurl.com', 't.co', 'shorturl.at',
}
_MULTI_LABEL_PUBLIC_SUFFIXES = {
    'ac.uk', 'co.in', 'co.jp', 'co.nz', 'co.uk', 'com.au', 'com.br',
    'com.cn', 'com.mx', 'com.sg', 'com.tr', 'com.tw', 'gov.uk', 'net.au',
    'org.au', 'org.uk',
}

FEATURE_NAMES = (
    'url_length', 'hostname_length', 'dot_count', 'subdomain_count',
    'hyphen_count', 'special_character_count', 'digit_count', 'slash_count',
    'path_component_count', 'longest_path_component_length', 'query_length',
    'query_parameter_count', 'is_ip_address', 'uses_https', 'uses_http',
    'has_at_symbol', 'percent_escape_count', 'has_punycode',
    'suspicious_term_count', 'is_known_shortener', 'hostname_digit_count',
    'hostname_label_max_length', 'hostname_entropy', 'has_non_ascii_hostname',
    'has_port', 'fragment_length',
)

_MODEL = None
_MODEL_LOADED = False


def _parse_url(raw_url):
    if not isinstance(raw_url, str):
        raise ValueError('URL must be text.')
    raw = raw_url.strip()
    if not raw or len(raw) > MAX_URL_LENGTH:
        raise ValueError('URL is empty or exceeds 2,048 characters.')
    if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', raw) and not raw.lower().startswith(('http://', 'https://')):
        raise ValueError('Only HTTP and HTTPS URLs can be assessed.')
    candidate = raw if '://' in raw else 'https://' + raw
    try:
        parsed = urlsplit(candidate)
        hostname = (parsed.hostname or '').rstrip('.').lower()
        _ = parsed.port
        if parsed.scheme.lower() not in ('http', 'https') or not hostname:
            raise ValueError
        if any(ord(char) < 32 for char in raw):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError('URL format is invalid.') from None
    return raw, parsed, hostname


def extract_url_features(raw_url):
    """Return a stable numeric feature mapping; never performs network access."""
    raw, parsed, host = _parse_url(raw_url)
    labels = [part for part in host.split('.') if part]
    suffix_labels = 3 if len(labels) > 2 and '.'.join(labels[-2:]) in _MULTI_LABEL_PUBLIC_SUFFIXES else 2
    path_parts = [part for part in parsed.path.split('/') if part]
    try:
        is_ip = int(ipaddress.ip_address(host) is not None)
    except ValueError:
        is_ip = 0
    host_counts = {char: host.count(char) for char in set(host)}
    host_length = max(1, len(host))
    entropy = -sum((count / host_length) * math.log2(count / host_length) for count in host_counts.values())
    lowered = raw.lower()
    terms = set(re.findall(r'[a-z0-9]+', lowered))
    return {
        'url_length': len(raw),
        'hostname_length': len(host),
        'dot_count': raw.count('.'),
        'subdomain_count': max(0, len(labels) - suffix_labels),
        'hyphen_count': raw.count('-'),
        'special_character_count': sum(not char.isalnum() for char in raw),
        'digit_count': sum(char.isdigit() for char in raw),
        'slash_count': raw.count('/'),
        'path_component_count': len(path_parts),
        'longest_path_component_length': max((len(part) for part in path_parts), default=0),
        'query_length': len(parsed.query),
        'query_parameter_count': parsed.query.count('&') + (1 if parsed.query else 0),
        'is_ip_address': is_ip,
        'uses_https': int(parsed.scheme.lower() == 'https'),
        'uses_http': int(parsed.scheme.lower() == 'http'),
        'has_at_symbol': int('@' in parsed.netloc),
        'percent_escape_count': len(re.findall(r'%[0-9a-fA-F]{2}', raw)),
        'has_punycode': int(any(label.startswith('xn--') for label in labels)),
        'suspicious_term_count': sum(term in terms for term in SUSPICIOUS_TERMS),
        'is_known_shortener': int(host in SHORTENERS),
        'hostname_digit_count': sum(char.isdigit() for char in host),
        'hostname_label_max_length': max((len(part) for part in labels), default=0),
        'hostname_entropy': entropy,
        'has_non_ascii_hostname': int(any(ord(char) > 127 for char in host)),
        'has_port': int(parsed.port is not None),
        'fragment_length': len(parsed.fragment),
    }


def hostname_group(raw_url):
    """Approximate registrable domain grouping for held-out evaluation."""
    _, _, host = _parse_url(raw_url)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        labels = host.split('.')
        if len(labels) > 2 and '.'.join(labels[-2:]) in _MULTI_LABEL_PUBLIC_SUFFIXES:
            return '.'.join(labels[-3:])
        return '.'.join(labels[-2:]) if len(labels) > 1 else host


def url_specific_indicators(raw_url):
    """Describe observable URL traits, without implying any one proves malice."""
    features = extract_url_features(raw_url)
    indicators = []
    checks = (
        (features['is_ip_address'], 'The destination is an IP address rather than a hostname.'),
        (features['uses_http'], 'The link uses HTTP rather than encrypted HTTPS.'),
        (features['has_at_symbol'], 'The address contains @ user-information syntax.'),
        (features['has_punycode'], 'The hostname contains a punycode label.'),
        (features['is_known_shortener'], 'The hostname is a known URL-shortening service.'),
        (features['percent_escape_count'], 'The URL contains percent-encoded characters.'),
        (features['suspicious_term_count'], 'The URL contains common account, login, or verification wording.'),
        (features['subdomain_count'] >= 3, 'The hostname has several subdomain levels.'),
        (features['url_length'] > 120, 'The URL is longer than 120 characters.'),
        (features['hostname_digit_count'] >= 5, 'The hostname contains several digits.'),
    )
    indicators.extend(text for found, text in checks if found)
    if not indicators:
        indicators.append('No listed lexical traits were detected; this does not prove the URL is safe.')
    return indicators


def _load_model():
    global _MODEL, _MODEL_LOADED
    if _MODEL_LOADED:
        return _MODEL
    _MODEL_LOADED = True
    if not MODEL_PATH.is_file():
        return None
    try:
        import joblib
        artifact = joblib.load(MODEL_PATH)
        if artifact.get('feature_names') != list(FEATURE_NAMES):
            return None
        model = artifact.get('model')
        if not hasattr(model, 'predict_proba') or not hasattr(model, 'classes_'):
            return None
        _MODEL = artifact
    except Exception:
        _MODEL = None
    return _MODEL


def analyze_url_ml(raw_url):
    """Return a local model assessment, or an explicit unavailable result."""
    artifact = _load_model()
    if artifact is None:
        return {'available': False, 'message': 'AI model unavailable; traditional heuristic analysis only.'}
    try:
        features = extract_url_features(raw_url)
        row = [[features[name] for name in FEATURE_NAMES]]
        model = artifact['model']
        classes = list(model.classes_)
        phishing_column = classes.index(1)
        vote_share = float(model.predict_proba(row)[0][phishing_column])
        phishing = vote_share >= float(artifact['threshold'])
        return {
            'available': True,
            'prediction': 'Phishing / malicious' if phishing else 'Legitimate / benign',
            'class': 'phishing' if phishing else 'legitimate',
            'score': round(vote_share * 100, 1),
            'threshold': round(float(artifact['threshold']) * 100, 1),
            'score_label': 'Uncalibrated phishing vote share (not a probability)',
            'indicators': url_specific_indicators(raw_url),
            'global_features': artifact.get('top_features', []),
            'explanation': 'Prediction uses URL text and its structural features only. The score is an uncalibrated random-forest vote share; it is not a probability or a guarantee.',
        }
    except Exception:
        return {
            'available': False,
            'message': 'AI model could not assess this URL format; traditional heuristic analysis only.',
        }


def compare_url_assessments(heuristic, ml_result):
    if not ml_result.get('available'):
        return {'status': 'unavailable', 'message': ml_result['message']}
    heuristic_alert = heuristic['risk'] != 'Likely Safe'
    ml_alert = ml_result['class'] == 'phishing'
    if heuristic_alert == ml_alert:
        message = 'The heuristic and ML assessments agree on whether this URL raises a risk concern. Neither result can guarantee safety.'
        status = 'agree'
    else:
        message = 'The heuristic and ML assessments disagree. Treat the link cautiously and verify the exact domain through a trusted channel.'
        status = 'disagree'
    return {'status': status, 'message': message}
