import ipaddress
import re
from urllib.parse import urlsplit

COMMON_PASSWORDS = {'password', 'password123', 'qwerty', '123456', 'letmein', 'welcome', 'admin'}
PASSWORD_MAX_SCORE = 6


def password_strength(password):
    """Score password traits on a 0-6 scale; never retain the supplied secret."""
    password = password or ''
    issues = []
    score = 0
    if len(password) >= 12:
        score += 2
    else:
        issues.append('Use at least 12 characters (up to 2 points).')
    for pattern, advice in (
        (r'[a-z]', 'Add lowercase letters.'),
        (r'[A-Z]', 'Add uppercase letters.'),
        (r'\d', 'Add numbers.'),
        (r'[^A-Za-z0-9]', 'Add symbols.'),
    ):
        if re.search(pattern, password):
            score += 1
        else:
            issues.append(advice)
    lower = password.lower()
    common = lower in COMMON_PASSWORDS or any(
        part in lower for part in ('password', 'qwerty', 'admin123', 'letmein', 'welcome')
    )
    predictable = bool(re.search(r'(.)\1{2,}|1234|abcd|qwer|asdf|9876', lower))
    if common:
        issues.append('Avoid common passwords and predictable words.')
        score -= 3
    if predictable:
        issues.append('Avoid repeated characters, keyboard patterns, and sequences.')
        score -= 1
    score = max(0, min(PASSWORD_MAX_SCORE, score))
    level = 'Strong' if score == PASSWORD_MAX_SCORE and len(password) >= 12 and not common and not predictable else (
        'Medium' if score >= 3 else 'Weak'
    )
    recommendations = []
    if len(password) < 12:
        recommendations.append('Use a longer passphrase that is easy for you to remember.')
    if common or predictable:
        recommendations.append('Choose an original phrase and avoid familiar sequences.')
    if not recommendations:
        recommendations.append('Use a unique password and store it in a password manager.')
    return {
        'score': score,
        'max_score': PASSWORD_MAX_SCORE,
        'level': level,
        'issues': issues,
        'recommendations': recommendations,
    }


def analyze_url(raw):
    """Assess URL structure locally. This function never fetches or opens a URL."""
    raw = (raw or '').strip()
    if not raw:
        return _invalid('Enter a URL to assess.')
    if len(raw) > 2048:
        return {
            'score': 80, 'risk': 'High Risk',
            'findings': ['URL is unusually long (over 2,048 characters).'],
            'recommendations': ['Do not open it; verify the address through a trusted channel.'],
            'host': '',
        }
    explicit_scheme = re.match(r'^([A-Za-z][A-Za-z0-9+.-]*):', raw)
    if explicit_scheme and not raw.lower().startswith(('http://', 'https://')):
        return _invalid('This URL scheme is unsupported. Only HTTP and HTTPS addresses can be assessed.')
    candidate = raw if '://' in raw else 'https://' + raw
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or '').rstrip('.').lower()
        if parsed.scheme.lower() not in ('http', 'https') or not host:
            raise ValueError('missing scheme or hostname')
        _ = parsed.port
        if any(ord(char) < 32 for char in raw):
            raise ValueError('control character')
    except (ValueError, TypeError):
        return _invalid('URL format is invalid or the scheme, hostname, or port is unsupported.')

    score = 0
    findings = []
    if parsed.scheme.lower() == 'http':
        score += 15
        findings.append('The URL uses HTTP, so the connection is not encrypted.')
    if '@' in parsed.netloc:
        score += 25
        findings.append('An @ symbol or user information can disguise the destination host.')
    try:
        ipaddress.ip_address(host)
        score += 30
        findings.append('The host is a raw IP address instead of a recognizable domain name.')
    except ValueError:
        pass
    if len(raw) > 120:
        score += 30
        findings.append('The URL is unusually long and harder to inspect.')
    labels = host.split('.')
    if host.count('-') >= 3 or len(labels) > 5:
        score += 12
        findings.append('The hostname has many hyphens or subdomain levels.')
    if host.startswith('xn--') or '.xn--' in host:
        score += 30
        findings.append('The hostname uses punycode; international characters can resemble other domains.')
    if any(ord(char) > 127 for char in host):
        score += 30
        findings.append('The hostname contains international characters that may be visually confusing.')
    encoded = re.findall(r'%[0-9a-fA-F]{2}', raw)
    if encoded:
        score += min(15, 5 + len(encoded) * 2)
        findings.append('Percent-encoded characters make parts of the address harder to inspect.')
    if re.search(r'[\\\s]', raw):
        score += 12
        findings.append('The address contains whitespace or backslash characters unusual in a URL.')
    if re.search(r'%(?:00|0[ad]|5c)', raw, re.I):
        score += 12
        findings.append('Encoded control or separator characters can conceal how the address is parsed.')
    if len(labels) > 1 and len(labels[-2]) <= 2 and len(labels[-1]) <= 3 and host.count('.') >= 4:
        score += 8
        findings.append('The hostname has an unusual multi-part suffix and several subdomains.')
    suspicious = ('login', 'verify', 'account', 'secure', 'update', 'password', 'banking', 'wallet', 'urgent', 'signin', 'confirm')
    if any(word in (host + parsed.path + parsed.query).lower() for word in suspicious):
        score += 12
        findings.append('The address contains credential or urgency wording often used in lures.')
    if not findings:
        findings.append('No configured high-risk structural indicators were detected.')
    score = min(100, score)
    return {
        'score': score,
        'risk': 'Likely Safe' if score < 30 else ('Suspicious' if score < 70 else 'High Risk'),
        'findings': findings,
        'recommendations': [
            'Verify the exact domain through a trusted source before entering information.',
            'HTTPS encrypts a connection but does not prove the site is legitimate.',
            'This local heuristic cannot guarantee that a URL is harmless.',
        ],
        'host': host,
    }


def _invalid(message):
    return {
        'score': 70, 'risk': 'High Risk', 'findings': [message],
        'recommendations': ['Check the copied address. Only HTTP and HTTPS links with a hostname can be assessed.'],
        'host': '',
    }

