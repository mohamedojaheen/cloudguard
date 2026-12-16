"""
CloudGuard Django settings.
Production-ready configuration — reads secrets from environment variables.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# ─────────────────────────────────────────────────────────────────────────────
# Security
# ─────────────────────────────────────────────────────────────────────────────

# Never hardcode this. Set the environment variable before running:
#   export DJANGO_SECRET_KEY="your-random-secret-key"
SECRET_KEY = os.environ.get(
    'DJANGO_SECRET_KEY',
    'django-insecure-CHANGE-ME-before-EC2-deployment'
)

# Set to False on EC2. Keep True only on local dev.
DEBUG = os.environ.get('DJANGO_DEBUG', 'True') == 'True'

# Add your EC2 public IP or domain here before deployment.
# Example: ALLOWED_HOSTS = ['REDACTED', 'cloudguard.yourdomain.com']
ALLOWED_HOSTS_ENV = os.environ.get('DJANGO_ALLOWED_HOSTS', '')
ALLOWED_HOSTS = ALLOWED_HOSTS_ENV.split(',') if ALLOWED_HOSTS_ENV else ['localhost', '127.0.0.1']

# ─────────────────────────────────────────────────────────────────────────────
# Application
# ─────────────────────────────────────────────────────────────────────────────

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'alerts',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'cloudguard.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'cloudguard.wsgi.application'

# ─────────────────────────────────────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────────────────────────────────────

# LOCAL DEVELOPMENT: uses SQLite (no setup needed)
# EC2 PRODUCTION:    set USE_POSTGRES=True and set the DB_* env vars below
#
# On EC2, set these environment variables (or use Secrets Manager):
#   export USE_POSTGRES=True
#   export DB_NAME=cloudguard
#   export DB_USER=cloudguard_user
#   export DB_PASSWORD=<from Secrets Manager>
#   export DB_HOST=<your-rds-endpoint>.rds.amazonaws.com
#   export DB_PORT=5432

USE_POSTGRES = os.environ.get('USE_POSTGRES', 'False') == 'True'

if USE_POSTGRES:
    DATABASES = {
        'default': {
            'ENGINE':   'django.db.backends.postgresql',
            'NAME':     os.environ.get('DB_NAME',     'cloudguard'),
            'USER':     os.environ.get('DB_USER',     'cloudguard_user'),
            'PASSWORD': os.environ.get('DB_PASSWORD', ''),
            'HOST':     os.environ.get('DB_HOST',     'localhost'),
            'PORT':     os.environ.get('DB_PORT',     '5432'),
            'OPTIONS':  {'sslmode': 'require'},  # RDS requires SSL
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME':   BASE_DIR / 'db.sqlite3',
        }
    }

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────

LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'standard': {
            'format': '[%(asctime)s] %(levelname)s %(name)s: %(message)s',
            'datefmt': '%Y-%m-%d %H:%M:%S',
        },
    },
    'handlers': {
        'console': {
            'class':     'logging.StreamHandler',
            'formatter': 'standard',
        },
    },
    'loggers': {
        'cloudguard': {
            'handlers':  ['console'],
            'level':     'INFO',
            'propagate': False,
        },
        'django': {
            'handlers':  ['console'],
            'level':     'WARNING',
        },
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# Auth, i18n, static
# ─────────────────────────────────────────────────────────────────────────────

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE     = 'UTC'
USE_I18N      = True
USE_TZ        = True

STATIC_URL  = 'static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'  # needed for collectstatic on EC2

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# ─────────────────────────────────────────────────────────────────────────────
# Email & Caching Configuration
# ─────────────────────────────────────────────────────────────────────────────

# Local memory cache is perfect for cooldown timers
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        'LOCATION': 'cloudguard-alert-cache',
    }
}

# Remove or comment out this line:
# # Critical alerts are emailed. Credentials come from the environment only; without them
# messages are printed to the console instead of being sent.
EMAIL_HOST          = os.environ.get('EMAIL_HOST', 'smtp.gmail.com')
EMAIL_PORT          = int(os.environ.get('EMAIL_PORT', '587'))
EMAIL_USE_TLS       = True
EMAIL_HOST_USER     = os.environ.get('EMAIL_HOST_USER', '')
EMAIL_HOST_PASSWORD = os.environ.get('EMAIL_HOST_PASSWORD', '')
EMAIL_BACKEND       = ('django.core.mail.backends.smtp.EmailBackend' if EMAIL_HOST_PASSWORD
                       else 'django.core.mail.backends.console.EmailBackend')
DEFAULT_FROM_EMAIL  = EMAIL_HOST_USER or 'cloudguard@example.com'
ALERT_EMAIL_TO      = os.environ.get('ALERT_EMAIL_TO', 'analyst@example.com')

# Set this to require an X-API-Key header on the ingestion endpoints.
INGEST_API_KEY      = os.environ.get('CLOUDGUARD_API_KEY', '')
