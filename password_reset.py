"""SMTP delivery helpers for single-use AuthGuard password resets."""

import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import urlsplit


def valid_reset_base_url(base_url, production=False):
    if not isinstance(base_url, str) or not base_url:
        return False
    try:
        parsed = urlsplit(base_url)
        _ = parsed.port
        return bool(
            parsed.scheme in (('https',) if production else ('http', 'https'))
            and parsed.hostname
            and not any(char.isspace() for char in base_url)
            and not parsed.username
            and not parsed.password
            and parsed.path in ('', '/')
            and not parsed.query
            and not parsed.fragment
        )
    except ValueError:
        return False


def mail_is_configured(config):
    username = config.get('SMTP_USERNAME', '').strip()
    password = config.get('SMTP_PASSWORD', '')
    if bool(username) != bool(password):
        return False
    production = config.get('APP_ENV') == 'production'
    return bool(
        config.get('SMTP_HOST')
        and config.get('SMTP_PORT')
        and config.get('MAIL_DEFAULT_SENDER')
        and valid_reset_base_url(config.get('RESET_BASE_URL'), production)
        and (not production or config.get('SMTP_USE_TLS'))
    )


def send_password_reset_email(config, recipient, token, ttl_minutes=30):
    """Send a token in the URL fragment so HTTP request/access logs never receive it."""
    if not mail_is_configured(config):
        raise RuntimeError('Password reset mail is not configured.')
    link = config['RESET_BASE_URL'].rstrip('/') + '/reset-password#' + token
    message = EmailMessage()
    message['Subject'] = 'Reset your AuthGuard password'
    message['From'] = config['MAIL_DEFAULT_SENDER']
    message['To'] = recipient
    message.set_content(
        'A password reset was requested for your AuthGuard account.\n\n'
        f'Use this link within {ttl_minutes} minutes to choose a new password:\n'
        f'{link}\n\n'
        'If you did not request this change, you can ignore this message. '
        'Your existing password will remain unchanged.'
    )
    with smtplib.SMTP(config['SMTP_HOST'], int(config['SMTP_PORT']), timeout=10) as client:
        client.ehlo()
        if config.get('SMTP_USE_TLS'):
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
        if config.get('SMTP_USERNAME'):
            client.login(config['SMTP_USERNAME'], config['SMTP_PASSWORD'])
        client.send_message(message)


def send_recovery_verification_email(config, recipient, token, ttl_hours=24):
    """Send a recovery-address confirmation link using the configured SMTP service."""
    if not mail_is_configured(config):
        raise RuntimeError('Password reset mail is not configured.')
    link = config['RESET_BASE_URL'].rstrip('/') + '/verify-recovery-email#' + token
    message = EmailMessage()
    message['Subject'] = 'Verify your AuthGuard recovery email'
    message['From'] = config['MAIL_DEFAULT_SENDER']
    message['To'] = recipient
    message.set_content(
        'A recovery email address was added to your AuthGuard account.\n\n'
        f'Confirm this address within {ttl_hours} hours:\n{link}\n\n'
        'If you did not request this change, ignore this message. The address will not be added.'
    )
    with smtplib.SMTP(config['SMTP_HOST'], int(config['SMTP_PORT']), timeout=10) as client:
        client.ehlo()
        if config.get('SMTP_USE_TLS'):
            client.starttls(context=ssl.create_default_context())
            client.ehlo()
        if config.get('SMTP_USERNAME'):
            client.login(config['SMTP_USERNAME'], config['SMTP_PASSWORD'])
        client.send_message(message)
