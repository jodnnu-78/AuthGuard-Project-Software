"""Local explainable email analysis with an optional trusted ML artifact."""

from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from functools import lru_cache
from html import unescape
from pathlib import Path
import re
from urllib.parse import urlsplit

from .security import analyze_url

MAX_BODY_CHARS = 8_000
MAX_HEADERS_CHARS = 3_000
MAX_ADDRESS_CHARS = 320
MODEL_PATH = Path(__file__).resolve().parent / 'artifacts' / 'email_subject_model.joblib'
URL_PATTERN = re.compile(r'''(?i)(?:https?://|www\.)[^\s<>"'\]\[(){}]+''')
HREF_PATTERN = re.compile(r'''(?is)href\s*=\s*["']([^"']+)["']''')
ANCHOR_PATTERN = re.compile(r'''(?is)<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a\s*>''')
DISPLAY_HOST_PATTERN = re.compile(r'(?i)(?:https?://)?(?:www\.)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)')
EMAIL_PATTERN = re.compile(r'^[^\s@<>]+@[^\s@<>]+$')
RAW_HEADER_PATTERN = re.compile(r'(?im)^(?:From|Reply-To|Subject|Date|Received|MIME-Version):')
URGENCY_TERMS = (
    'urgent', 'immediately', 'within 24 hours', 'act now', 'final warning',
    'account will be closed', 'suspended today', 'expires today', 'unusual activity',
)
CREDENTIAL_TERMS = (
    'password', 'verify your account', 'confirm your identity', 'sign in to restore',
    'login credentials', 'social security number', 'bank details', 'credit card number',
    'one-time code', 'security code',
)
RISKY_EXTENSIONS = ('.exe', '.scr', '.js', '.vbs', '.bat', '.cmd', '.iso', '.lnk', '.html', '.htm', '.docm', '.xlsm')
KNOWN_BRANDS = {
    'amazon': ('amazon.com',), 'apple': ('apple.com',), 'google': ('google.com',),
    'microsoft': ('microsoft.com', 'microsoftonline.com'),
    'paypal': ('paypal.com',), 'facebook': ('facebook.com',),
}


def _clean(value, max_chars):
    value = str(value or '')[:max_chars]
    return ''.join(char for char in value if char in '\n\r\t' or ord(char) >= 32).strip()


def _decode_part(part):
    try:
        value = part.get_content()
    except (LookupError, UnicodeError, TypeError):
        return ''
    return value if isinstance(value, str) else ''


def _message_body(message):
    parts = message.walk() if message.is_multipart() else (message,)
    plain, html = [], []
    for part in parts:
        if part.is_multipart() or part.get_content_disposition() == 'attachment':
            continue
        content_type = part.get_content_type()
        if content_type == 'text/plain':
            plain.append(_decode_part(part))
        elif content_type == 'text/html':
            html.append(_decode_part(part))
    return '\n'.join(plain or html)


def normalize_email_fields(sender='', reply_to='', subject='', body='', headers=''):
    """Clean form input and safely parse pasted RFC 5322 text without opening files."""
    sender = _clean(sender, MAX_ADDRESS_CHARS)
    reply_to = _clean(reply_to, MAX_ADDRESS_CHARS)
    subject = _clean(subject, 500)
    body = _clean(body, MAX_BODY_CHARS)
    headers = _clean(headers, MAX_HEADERS_CHARS)
    attachment_names = []
    parsed = None
    if RAW_HEADER_PATTERN.search(body) and re.search(r'\r?\n\s*\r?\n', body):
        try:
            parsed = BytesParser(policy=policy.default).parsebytes(body.encode('utf-8', errors='replace'))
        except (ValueError, TypeError):
            parsed = None
    if parsed:
        sender = sender or str(parsed.get('From', ''))
        reply_to = reply_to or str(parsed.get('Reply-To', ''))
        subject = subject or str(parsed.get('Subject', ''))
        body = _message_body(parsed)[:MAX_BODY_CHARS] or body
        if not headers:
            headers = '\n'.join(f'{key}: {value}' for key, value in parsed.items())[:MAX_HEADERS_CHARS]
        for part in parsed.walk():
            if part.get_content_disposition() == 'attachment' and part.get_filename():
                attachment_names.append(_clean(part.get_filename(), 200))
    if headers:
        try:
            parsed_headers = Parser(policy=policy.default).parsestr(headers, headersonly=True)
            sender = sender or str(parsed_headers.get('From', ''))
            reply_to = reply_to or str(parsed_headers.get('Reply-To', ''))
            subject = subject or str(parsed_headers.get('Subject', ''))
        except (ValueError, TypeError):
            pass
    if not body and not subject:
        raise ValueError('Enter a subject or email body, or paste a complete email message.')
    for label, value in (('Sender', sender), ('Reply-To', reply_to)):
        if value and not EMAIL_PATTERN.fullmatch(parseaddr(value)[1]):
            raise ValueError(f'{label} must contain a valid email address.')
    return {
        'sender': sender, 'reply_to': reply_to, 'subject': subject,
        'body': body, 'headers': headers, 'attachment_names': attachment_names[:10],
    }


def _urls(text):
    values = HREF_PATTERN.findall(text) + URL_PATTERN.findall(text)
    urls, seen = [], set()
    for value in values:
        value = unescape(value.strip()).rstrip('.,;:!?')
        if value.lower().startswith(('javascript:', 'data:', 'mailto:')):
            continue
        if value not in seen:
            seen.add(value)
            urls.append(value[:2048])
        if len(urls) == 20:
            break
    return urls


@lru_cache(maxsize=1)
def _load_model():
    """Load only the fixed artifact created by train_email_model.py."""
    if not MODEL_PATH.is_file():
        return None, 'No trained subject model installed; explainable local indicators are active.'
    try:
        import joblib
        return joblib.load(MODEL_PATH), 'Trained subject model loaded.'
    except Exception:
        return None, 'Subject model unavailable; explainable local indicators are active.'


def _model_signal(subject):
    model, status = _load_model()
    if model is None or not subject.strip():
        return None, status
    try:
        probabilities = model.predict_proba([subject])[0]
        classes = list(model.classes_)
        confidence = round(float(probabilities[classes.index('phishing')]) * 100)
        return confidence, status
    except Exception:
        return None, 'Subject model could not analyze this message; explainable local indicators are active.'


def analyze_email(fields):
    """Score supplied email clues locally; submitted links and attachments are never opened."""
    sender, reply_to = fields['sender'], fields['reply_to']
    subject, body, headers = fields['subject'], fields['body'], fields['headers']
    text = f'{subject}\n{body}'
    lowered = text.casefold()
    indicators = []
    score = 0

    def add(code, title, explanation, points):
        nonlocal score
        score += points
        indicators.append({'code': code, 'title': title, 'explanation': explanation, 'points': points})

    from_address = parseaddr(sender)[1].lower()
    reply_address = parseaddr(reply_to)[1].lower()
    if from_address and reply_address and from_address.rsplit('@', 1)[-1] != reply_address.rsplit('@', 1)[-1]:
        add('reply_mismatch', 'Sender and Reply-To domains differ',
            'Replies would go to a different domain than the visible sender. This can be legitimate, but deserves checking.', 18)
    display_name = parseaddr(sender)[0].casefold()
    sender_domain = from_address.rsplit('@', 1)[-1] if '@' in from_address else ''
    for brand, domains in KNOWN_BRANDS.items():
        if brand in display_name and not any(sender_domain == domain or sender_domain.endswith('.' + domain) for domain in domains):
            add('brand_mismatch', 'Brand name and sender domain do not match',
                f'The display name mentions {brand.title()}, but the supplied domain is not a common {brand.title()} domain. The address was not authenticated.', 22)
            break
    if any(term in lowered for term in URGENCY_TERMS):
        add('urgency', 'Urgent or threatening language',
            'The subject or body pressures the reader to act quickly or threatens an account consequence.', 14)
    if any(term in lowered for term in CREDENTIAL_TERMS):
        add('sensitive_request', 'Sensitive information request',
            'The message asks for credentials, an authentication code, payment data, or identity details.', 30)
    attachment_names = fields.get('attachment_names', [])
    risky_attachment = any(ext in lowered for ext in RISKY_EXTENSIONS) and re.search(r'attach|file|document|open the', lowered)
    risky_attachment = risky_attachment or any(name.lower().endswith(RISKY_EXTENSIONS) for name in attachment_names)
    if risky_attachment:
        add('attachment', 'Potentially risky attachment mentioned',
            'The message mentions a risky executable, script, macro-enabled, shortcut, or HTML attachment. No attachment was opened.', 14)

    failed_auth = [name.upper() for name in ('spf', 'dkim', 'dmarc') if re.search(r'\b' + name + r'\s*=\s*fail\b', headers, re.I)]
    if failed_auth:
        add('supplied_auth_failure', 'Supplied authentication header reports a failure',
            'User-supplied header text reports failure for ' + ', '.join(failed_auth) + '. Headers can be forged and were not independently verified.', 18)

    links = []
    for value in _urls(text + '\n' + headers):
        result = analyze_url(value)
        links.append({'url': value, 'host': result.get('host', ''), 'risk': result['risk'], 'score': result['score'], 'findings': result['findings']})
    if links:
        points = min(30, round(max(item['score'] for item in links) * 0.30))
        if points:
            add('url_risk', 'Suspicious URL structure',
                'An extracted link has structural warning signs from AuthGuard’s local URL checker. Links were not visited.', points)
        if len(links) >= 4:
            add('multiple_urls', 'Multiple links included', 'Several links make destinations harder to inspect; verify each domain independently.', 8)

    mismatched_anchor = False
    for target, visible in ANCHOR_PATTERN.findall(body):
        target_host = urlsplit(unescape(target) if '://' in target else 'https://' + unescape(target)).hostname
        visible = re.sub(r'<[^>]*>', ' ', unescape(visible))
        display_hosts = DISPLAY_HOST_PATTERN.findall(visible)
        if target_host and any(host.casefold().rstrip('.') != target_host.casefold().rstrip('.') for host in display_hosts):
            mismatched_anchor = True
            break
    if mismatched_anchor:
        add('link_text_mismatch', 'Visible link text differs from its destination',
            'An HTML link displays a domain that does not match the destination. The link was not opened.', 22)

    model_confidence, model_status = _model_signal(subject)
    if model_confidence is not None and model_confidence >= 75:
        add('model_signal', 'Subject classifier flagged phishing-like wording',
            'The optional trained subject classifier produced a high raw phishing-class score. It is uncalibrated, not a probability.', 25)

    score = min(100, score)
    if score >= 65:
        classification, risk_class = 'Phishing', 'danger'
    elif score >= 25:
        classification, risk_class = 'Suspicious', 'suspicious'
    else:
        classification, risk_class = 'Likely Legitimate', 'safe'
    recommendations = []
    codes = {item['code'] for item in indicators}
    if {'reply_mismatch', 'brand_mismatch'} & codes:
        recommendations.append('Verify the sender through a known contact method; do not reply to verify the message.')
    if {'sensitive_request', 'urgency'} & codes:
        recommendations.append('Do not provide passwords, verification codes, payment details, or identity information through this message.')
    if links:
        recommendations.append('Do not follow links from the email. Open the service using a trusted bookmark or typed address.')
    if 'attachment' in codes:
        recommendations.append('Do not open the mentioned attachment unless you independently verify it with the sender.')
    if not recommendations:
        recommendations.append('No configured warning signs were found. Verify unexpected requests independently; this result cannot prove the message safe.')
    recommendations.append('Supplied sender and headers were not authenticated; SPF, DKIM, and DMARC were not independently checked.')
    return {
        'classification': classification, 'risk_score': score,
        'risk_class': risk_class,
        'indicators': indicators, 'links': links, 'recommendations': recommendations,
        'model_confidence': model_confidence, 'model_status': model_status,
        'score_explanation': 'Risk score adds fixed points for detected indicators and URL risk, capped at 100. 0–24 is Likely Legitimate, 25–64 Suspicious, and 65–100 Phishing. It is a triage heuristic, not a probability.',
        'uncertainty': 'This analysis uses only the supplied email data. It cannot authenticate the sender, guarantee a message safe, or replace mail-gateway checks.',
    }
