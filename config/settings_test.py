"""Configuração dos testes: a de produção, com chaves aleatórias por execução.

Define o ambiente ANTES de importar config.settings (sobrescrevendo qualquer .env local),
para que os testes rodem sempre com DEBUG desligado e de forma reprodutível.
"""

import os
import secrets
from pathlib import Path

for _name in ("DJANGO_SECRET_KEY", "JWT_SIGNING_KEY", "AUDIT_HMAC_KEY"):
    os.environ[_name] = secrets.token_urlsafe(64)
os.environ.update(
    {
        "DJANGO_DEBUG": "false",
        "SECURE_SSL_REDIRECT": "false",
        "DJANGO_ALLOWED_HOSTS": "testserver,localhost,127.0.0.1",
        "EMAIL_BACKEND": "django.core.mail.backends.locmem.EmailBackend",
        "BACKGROUND_JOBS_ASYNC": "false",
        "DJANGO_ENV_FILE": "",
    }
)
_test_db = Path(
    os.environ.setdefault("SQLITE_TEST_PATH", str(Path(__file__).resolve().parent.parent / "data" / "test.sqlite3"))
)
_test_db.parent.mkdir(parents=True, exist_ok=True)

from config.settings import *  # noqa: E402,F403

# O servidor HTTP de testes do Django (live_server) exige STATIC_URL definido, mesmo sem estáticos.
STATIC_URL = "/static/"
