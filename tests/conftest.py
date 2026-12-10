from __future__ import annotations

import re
import secrets
from dataclasses import dataclass

import pytest
from django.core import mail
from django.core.cache import cache
from django.db import connection
from rest_framework.test import APIClient

from apps.accounts.models import User
from apps.agency import services as agency_services


def strong_password() -> str:
    return secrets.token_urlsafe(18) + "Aa1!"


@dataclass
class Person:
    user: User
    password: str
    access: str
    refresh: str

    @property
    def email(self) -> str:
        return self.user.email


@pytest.fixture(autouse=True)
def _clean_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def api() -> APIClient:
    return APIClient()


@pytest.fixture
def committed(django_capture_on_commit_callbacks):
    """Executa uma chamada e, em seguida, os callbacks de on_commit (ex.: envio de e-mail).

    Os testes rodam dentro de uma transação que nunca é confirmada; sem isso nenhum e-mail sairia.
    """

    def run(fn, *args, **kwargs):
        with django_capture_on_commit_callbacks(execute=True):
            return fn(*args, **kwargs)

    return run


def client_for(person: Person) -> APIClient:
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {person.access}")
    return c


def login(email: str, password: str) -> dict:
    """Login pelo serviço (sem passar pelo limite de requisições, que tem testes próprios)."""
    from apps.accounts import services

    return services.login(email, password).as_response()


@pytest.fixture
def owner(db) -> Person:
    password = strong_password()
    user = agency_services.bootstrap(
        agency_name="Agência Criativa", owner_email="dona@agencia.test", owner_name="Ana Souza", owner_password=password
    )
    tokens = login(user.email, password)
    return Person(user, password, tokens["access_token"], tokens["refresh_token"])


TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{43}\b")


def token_from_last_email(to: str) -> str:
    message = [m for m in mail.outbox if to in m.to][-1]
    return TOKEN_RE.findall(message.body)[-1]


@pytest.fixture
def make_member(owner):
    """Cria membros pelo fluxo real: convite do proprietário + aceite com o código recebido por e-mail."""
    counter = iter(range(1000))

    def _make(role: str, email: str | None = None) -> Person:
        email = email or f"pessoa{next(counter)}-{role}@agencia.test"
        created = agency_services.create_invitation(owner.user, email, role)
        password = strong_password()
        agency_services.accept_invitation(created.token, f"Pessoa {role}", password)
        tokens = login(email, password)
        return Person(User.objects.get(email=email), password, tokens["access_token"], tokens["refresh_token"])

    return _make


# --- Testes transacionais (threads e servidor HTTP real) ----------------------
# O Django limpa o banco com DELETE ao fim de cada teste transacional; os triggers de proteção
# (auditoria e proprietário) bloqueariam essa limpeza. Só nesses testes, e só na desmontagem,
# os triggers são retirados e recriados no início do teste seguinte. O pytest-django roda os
# testes transacionais depois de todos os demais.
_TRIGGERS: list[tuple[str, str]] = []


@pytest.fixture
def tx_db(transactional_db):
    with connection.cursor() as cursor:
        if not _TRIGGERS:
            cursor.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name")
            _TRIGGERS.extend(cursor.fetchall())
        existing = {
            row[0] for row in cursor.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall()
        }
        for name, sql in _TRIGGERS:
            if name not in existing:
                cursor.execute(sql)
    yield
    with connection.cursor() as cursor:
        for name, _ in _TRIGGERS:
            cursor.execute(f'DROP TRIGGER IF EXISTS "{name}"')
