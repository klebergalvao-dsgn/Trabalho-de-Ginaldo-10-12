"""Configuração do Agência 360 (backend).

Tudo que é sensível ou dependente de ambiente vem de variáveis de ambiente (ver .env.example).
Padrões são os seguros: DEBUG desligado, cookies seguros, HTTPS obrigatório fora do DEBUG.
"""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from config import env

BASE_DIR = Path(__file__).resolve().parent.parent
# DJANGO_ENV_FILE vazio desliga a leitura do .env (usado nos testes e em ambientes com variáveis reais).
_env_file = env.string("DJANGO_ENV_FILE", str(BASE_DIR / ".env"))
if _env_file:
    env.load_dotenv(Path(_env_file))

# --- Núcleo -----------------------------------------------------------------
SECRET_KEY = env.required("DJANGO_SECRET_KEY", min_length=50)
DEBUG = env.boolean("DJANGO_DEBUG", False)
ALLOWED_HOSTS = env.str_list("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1" if DEBUG else "")

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "rest_framework",
    "apps.accounts",
    "apps.agency",
    "apps.audit",
]

# Sem sessões, cookies, admin ou arquivos estáticos: a API só fala JSON com Bearer token.
# (O CsrfViewMiddleware fica como camada extra; sem cookies de sessão, CSRF não se aplica às views do DRF.)
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.common.middleware.JsonExceptionMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"
ASGI_APPLICATION = "config.asgi.application"
TEMPLATES: list[dict] = []
APPEND_SLASH = False

# --- Banco de dados ---------------------------------------------------------
SQLITE_PATH = Path(env.string("SQLITE_PATH", str(BASE_DIR / "data" / "agencia360.sqlite3")))
# O SQLite não cria diretórios: garante a pasta do banco, legível só pelo dono do processo.
SQLITE_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": SQLITE_PATH,
        "OPTIONS": {
            # IMMEDIATE: toda transação de escrita pega o lock no BEGIN. Serializa escritas
            # concorrentes e evita leituras obsoletas seguidas de escrita (condições de corrida).
            "transaction_mode": "IMMEDIATE",
            "timeout": 20,
            "init_command": "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
        },
        "TEST": {"NAME": env.string("SQLITE_TEST_PATH", str(BASE_DIR / "data" / "test.sqlite3"))},
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Usuários e senhas ------------------------------------------------------
AUTH_USER_MODEL = "accounts.User"
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
        "OPTIONS": {"user_attributes": ("email", "full_name")},
    },
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
    {"NAME": "apps.accounts.validators.PaddedCommonPasswordValidator"},
    {"NAME": "apps.accounts.validators.MaximumLengthValidator", "OPTIONS": {"max_length": 128}},
]

# --- Tokens -----------------------------------------------------------------
AUTH_TOKENS = {
    # Chave própria para assinar JWT: vazar o SECRET_KEY não basta para forjar tokens, e vice-versa.
    "SIGNING_KEY": env.required("JWT_SIGNING_KEY", min_length=50),
    "ALGORITHM": "HS256",
    "ISSUER": env.string("JWT_ISSUER", "agencia360"),
    "AUDIENCE": env.string("JWT_AUDIENCE", "agencia360-api"),
    "ACCESS_TTL": timedelta(seconds=env.integer("ACCESS_TOKEN_TTL_SECONDS", 300)),
    "REFRESH_TTL": timedelta(seconds=env.integer("REFRESH_TOKEN_TTL_SECONDS", 86400)),
    "SESSION_MAX_AGE": timedelta(seconds=env.integer("SESSION_MAX_AGE_SECONDS", 7 * 86400)),
    "INVITATION_TTL": timedelta(seconds=env.integer("INVITATION_TTL_SECONDS", 7 * 86400)),
    "PASSWORD_RESET_TTL": timedelta(seconds=env.integer("PASSWORD_RESET_TTL_SECONDS", 1800)),
    "PASSWORD_RESET_MAX_PER_HOUR": env.integer("PASSWORD_RESET_MAX_PER_HOUR", 3),
    "MAX_ACTIVE_SESSIONS": env.integer("MAX_ACTIVE_SESSIONS", 10),
}
# Chave do HMAC que encadeia os registros de auditoria (ver apps/audit/models.py).
AUDIT_HMAC_KEY = env.required("AUDIT_HMAC_KEY", min_length=50)
if len({SECRET_KEY, AUTH_TOKENS["SIGNING_KEY"], AUDIT_HMAC_KEY}) != 3:
    raise env.ImproperlyConfiguredEnv("DJANGO_SECRET_KEY, JWT_SIGNING_KEY e AUDIT_HMAC_KEY precisam ser diferentes.")

# --- API --------------------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["apps.accounts.authentication.JWTAuthentication"],
    # Negação por padrão: toda view exige usuário autenticado e membro ativo, salvo exceção explícita.
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
        "apps.agency.permissions.IsAgencyMember",
    ],
    "DEFAULT_PARSER_CLASSES": ["apps.common.parsers.SafeJSONParser"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
    "DEFAULT_THROTTLE_CLASSES": [
        "apps.common.throttling.AnonThrottle",
        "apps.common.throttling.UserThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": env.string("THROTTLE_ANON", "60/min"),
        "user": env.string("THROTTLE_USER", "300/min"),
        "login_ip": env.string("THROTTLE_LOGIN_IP", "10/min"),
        "login_email": env.string("THROTTLE_LOGIN_EMAIL", "5/min"),
        "refresh": env.string("THROTTLE_REFRESH", "30/min"),
        "password_reset_ip": env.string("THROTTLE_PASSWORD_RESET_IP", "5/hour"),
        "password_reset_email": env.string("THROTTLE_PASSWORD_RESET_EMAIL", "3/hour"),
        "password_reset_confirm": env.string("THROTTLE_PASSWORD_RESET_CONFIRM", "10/hour"),
        "invitation_accept": env.string("THROTTLE_INVITATION_ACCEPT", "10/hour"),
    },
    "NUM_PROXIES": env.integer("TRUSTED_PROXY_COUNT", 0),
    "EXCEPTION_HANDLER": "apps.common.exceptions.api_exception_handler",
    "UNAUTHENTICATED_USER": None,
    "DEFAULT_PAGINATION_CLASS": "apps.common.pagination.Pagination",
    "PAGE_SIZE": 20,
}

# Falha de CSRF (só possível fora das views da API) também responde em JSON.
CSRF_FAILURE_VIEW = "apps.common.views.csrf_failure"

CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "agencia360"}}

# Corpo máximo das requisições (JSON pequeno). Bloqueia payloads abusivos antes do parser.
DATA_UPLOAD_MAX_MEMORY_SIZE = 32 * 1024
DATA_UPLOAD_MAX_NUMBER_FIELDS = 100

# --- Cabeçalhos e transporte ------------------------------------------------
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "no-referrer"
SECURE_CROSS_ORIGIN_OPENER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
if not DEBUG:
    SECURE_SSL_REDIRECT = env.boolean("SECURE_SSL_REDIRECT", True)
    SECURE_HSTS_SECONDS = env.integer("SECURE_HSTS_SECONDS", 31536000)
    SECURE_HSTS_INCLUDE_SUBDOMAINS = True
    SECURE_HSTS_PRELOAD = env.boolean("SECURE_HSTS_PRELOAD", False)
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    if env.boolean("TRUST_X_FORWARDED_PROTO", False):
        SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# --- E-mail -----------------------------------------------------------------
EMAIL_BACKEND_PATH = env.string(
    "EMAIL_BACKEND",
    "django.core.mail.backends.console.EmailBackend" if DEBUG else "django.core.mail.backends.smtp.EmailBackend",
)
_mailer: dict = {"BACKEND": EMAIL_BACKEND_PATH}
if EMAIL_BACKEND_PATH.endswith("smtp.EmailBackend"):
    _mailer["OPTIONS"] = {
        "host": env.string("EMAIL_HOST", "localhost"),
        "port": env.integer("EMAIL_PORT", 587),
        "username": env.string("EMAIL_HOST_USER", ""),
        "password": env.string("EMAIL_HOST_PASSWORD", ""),
        "use_tls": env.boolean("EMAIL_USE_TLS", True),
        "timeout": 10,
    }
MAILERS = {"default": _mailer}
DEFAULT_FROM_EMAIL = env.string("DEFAULT_FROM_EMAIL", "nao-responda@agencia360.local")
# E-mails e a emissão de código de redefinição rodam fora do ciclo da requisição:
# o tempo de resposta não revela se um e-mail está cadastrado (ver apps/common/background.py).
BACKGROUND_JOBS_ASYNC = env.boolean("BACKGROUND_JOBS_ASYNC", True)

# --- Localização ------------------------------------------------------------
LANGUAGE_CODE = "pt-br"
TIME_ZONE = env.string("TIME_ZONE", "America/Fortaleza")
USE_I18N = True
USE_TZ = True

# --- Logs (sem senhas, tokens ou cabeçalhos de autorização) -----------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {"redact": {"()": "apps.common.logging.RedactSensitiveFilter"}},
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain", "filters": ["redact"]}},
    "root": {"handlers": ["console"], "level": env.string("LOG_LEVEL", "INFO")},
    # Os loggers do Django são assumidos aqui: os handlers padrão dele (console em DEBUG, e-mail aos
    # admins, log de acesso do runserver) não passariam pelo filtro de mascaramento.
    "loggers": {
        "django": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "django.server": {"handlers": ["console"], "level": "INFO", "propagate": False},
        "django.db.backends": {"level": "WARNING"},
    },
}
