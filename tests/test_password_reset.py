"""Recuperação e redefinição de senha."""

from __future__ import annotations

import logging
from datetime import timedelta

import pytest
from django.core import mail
from django.utils import timezone

from apps.accounts.models import PasswordResetToken
from apps.audit.models import AuditLog
from apps.common.crypto import hash_token
from tests.conftest import client_for, strong_password, token_from_last_email

REQUEST = "/api/v1/auth/password-reset"
CONFIRM = "/api/v1/auth/password-reset/confirm"
LOGIN = "/api/v1/auth/login"


@pytest.fixture
def ask(api, committed):
    def _ask(email):
        return committed(api.post, REQUEST, {"email": email}, format="json")

    return _ask


def test_known_and_unknown_emails_get_identical_answers(ask, api, owner):
    known = ask(owner.email)
    unknown = ask("ninguem@agencia.test")
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(mail.outbox) == 1
    assert mail.outbox[0].to == [owner.email]


def test_only_the_hash_is_stored(ask, api, owner):
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    stored = PasswordResetToken.objects.get(user=owner.user)
    assert stored.token_hash == hash_token(raw)
    assert raw not in stored.token_hash


def test_full_flow_revokes_sessions_and_changes_password(ask, api, owner):
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    new = strong_password()
    r = api.post(CONFIRM, {"token": raw, "new_password": new}, format="json")
    assert r.status_code == 204
    assert client_for(owner).get("/api/v1/auth/me").status_code == 401  # sessão antiga morreu
    assert api.post(LOGIN, {"email": owner.email, "password": owner.password}, format="json").status_code == 401
    assert api.post(LOGIN, {"email": owner.email, "password": new}, format="json").status_code == 200
    assert AuditLog.objects.filter(action="auth.password_reset_completed").exists()


def test_code_is_single_use(ask, api, owner):
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    assert api.post(CONFIRM, {"token": raw, "new_password": strong_password()}, format="json").status_code == 204
    again = api.post(CONFIRM, {"token": raw, "new_password": strong_password()}, format="json")
    assert again.status_code == 400
    assert "token" in again.json()["error"]["fields"]


def test_new_request_invalidates_previous_code(ask, api, owner):
    ask(owner.email)
    first = token_from_last_email(owner.email)
    ask(owner.email)
    second = token_from_last_email(owner.email)
    assert first != second
    assert api.post(CONFIRM, {"token": first, "new_password": strong_password()}, format="json").status_code == 400
    assert api.post(CONFIRM, {"token": second, "new_password": strong_password()}, format="json").status_code == 204


def test_expired_code_is_rejected(ask, api, owner):
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    now = timezone.now()
    PasswordResetToken.objects.update(created_at=now - timedelta(hours=1), expires_at=now - timedelta(seconds=1))
    assert api.post(CONFIRM, {"token": raw, "new_password": strong_password()}, format="json").status_code == 400


def test_weak_password_does_not_burn_the_code(ask, api, owner):
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    for weak in ["12345678901234", "senha", "password12345", "dona@agencia.test"]:
        r = api.post(CONFIRM, {"token": raw, "new_password": weak}, format="json")
        assert r.status_code == 400
        assert "new_password" in r.json()["error"]["fields"]
    assert api.post(CONFIRM, {"token": raw, "new_password": strong_password()}, format="json").status_code == 204


def test_random_and_malformed_codes(api, owner):
    assert api.post(CONFIRM, {"token": "A" * 43, "new_password": strong_password()}, format="json").status_code == 400
    assert (
        api.post(CONFIRM, {"token": "' OR 1=1 --", "new_password": strong_password()}, format="json").status_code == 400
    )
    assert api.post(CONFIRM, {"token": "A" * 43}, format="json").status_code == 400


def test_unexpected_fields_are_rejected(api, owner):
    r = api.post(REQUEST, {"email": owner.email, "user_id": str(owner.user.pk)}, format="json")
    assert r.status_code == 400
    assert len(mail.outbox) == 0


def test_issue_limit_per_hour_is_silent(ask, api, owner, settings):
    settings.REST_FRAMEWORK = {
        **settings.REST_FRAMEWORK,
        "DEFAULT_THROTTLE_RATES": {
            **settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"],
            "password_reset_ip": "100/hour",
            "password_reset_email": "100/hour",
        },
    }
    answers = {ask(owner.email).status_code for _ in range(6)}
    assert answers == {202}
    assert len(mail.outbox) == 3  # PASSWORD_RESET_MAX_PER_HOUR


def test_endpoint_is_rate_limited(ask, api, owner):
    codes = [ask(f"x{i}@agencia.test").status_code for i in range(7)]
    assert codes[:5] == [202] * 5
    assert codes[5] == 429


def test_removed_member_gets_no_email(ask, api, owner, make_member):
    seller = make_member("seller")
    client_for(owner).delete(f"/api/v1/members/{seller.user.pk}")
    mail.outbox.clear()
    assert ask(seller.email).status_code == 202
    assert mail.outbox == []


def test_code_never_reaches_logs_or_audit(ask, api, owner, caplog):
    caplog.set_level(logging.DEBUG)
    ask(owner.email)
    raw = token_from_last_email(owner.email)
    api.post(CONFIRM, {"token": raw, "new_password": strong_password()}, format="json")
    assert raw not in caplog.text
    assert all(raw not in str(e.metadata) for e in AuditLog.objects.all())


def test_request_path_does_no_database_work_for_known_emails(api, owner, monkeypatch, settings):
    """Regressão do achado de enumeração por tempo: a emissão roda fora da requisição."""
    scheduled = []
    settings.BACKGROUND_JOBS_ASYNC = True
    monkeypatch.setattr("apps.accounts.views.run_in_background", lambda fn, *args: scheduled.append((fn, args)))
    for email in (owner.email, "ninguem@agencia.test"):
        assert api.post(REQUEST, {"email": email}, format="json").status_code == 202
    assert not PasswordResetToken.objects.exists()
    assert [args for _, args in scheduled] == [(owner.email,), ("ninguem@agencia.test",)]
