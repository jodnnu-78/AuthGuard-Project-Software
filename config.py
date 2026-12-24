import os
import secrets
from dotenv import load_dotenv

load_dotenv()
APP_ENV = os.getenv('APP_ENV', 'development').strip().lower()
SECRET_KEY = os.getenv('SECRET_KEY')
if APP_ENV == 'production' and not SECRET_KEY:
    raise RuntimeError('SECRET_KEY must be configured in production.')

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATABASE = 'sqlite:///' + PROJECT_DIR.replace('\\', '/') + '/authguard.db'

class Config:
    APP_ENV = APP_ENV
    SECRET_KEY = SECRET_KEY or secrets.token_hex(32)
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL') or DEFAULT_DATABASE
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    SESSION_COOKIE_NAME = 'authguard_session'
    SESSION_COOKIE_SECURE = APP_ENV == 'production' or os.getenv('COOKIE_SECURE', 'false').lower() == 'true'
    PERMANENT_SESSION_LIFETIME = 2700
    MAX_CONTENT_LENGTH = 16384
    RATELIMIT_STORAGE_URI = os.getenv('RATELIMIT_STORAGE_URI', 'memory://')
    APP_TIMEZONE = os.getenv('APP_TIMEZONE', 'Africa/Cairo')
    SMTP_HOST = os.getenv('SMTP_HOST', '').strip()
    SMTP_PORT = int(os.getenv('SMTP_PORT', '587'))
    SMTP_USERNAME = os.getenv('SMTP_USERNAME', '').strip()
    SMTP_PASSWORD = os.getenv('SMTP_PASSWORD', '')
    SMTP_USE_TLS = os.getenv('SMTP_USE_TLS', 'true').strip().lower() in ('1', 'true', 'yes', 'on')
    MAIL_DEFAULT_SENDER = os.getenv('MAIL_DEFAULT_SENDER', '').strip()
    RESET_BASE_URL = os.getenv('RESET_BASE_URL', '' if APP_ENV == 'production' else 'http://localhost:5000').strip()
    PASSWORD_RESET_TOKEN_TTL_SECONDS = 30 * 60
    RECOVERY_EMAIL_VERIFICATION_TTL_SECONDS = 24 * 60 * 60
    AI_PROVIDER = os.getenv('AI_PROVIDER', '').strip().lower()
    OPENAI_API_KEY = os.getenv('OPENAI_API_KEY', '').strip()
    OPENAI_MODEL = os.getenv('OPENAI_MODEL', '').strip()
    OLLAMA_BASE_URL = os.getenv('OLLAMA_BASE_URL', 'http://127.0.0.1:11434/v1').strip()
    OLLAMA_MODEL = os.getenv('OLLAMA_MODEL', 'qwen3:4b').strip()
    OLLAMA_THINK = os.getenv('OLLAMA_THINK', 'false').strip().lower() in ('1', 'true', 'yes', 'on')
    OLLAMA_TIMEOUT_SECONDS = os.getenv('OLLAMA_TIMEOUT_SECONDS', '180').strip()
