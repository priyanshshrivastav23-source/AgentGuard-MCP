import pytest

from agentguard.database import init_db
from agentguard.models import Role
from agentguard.security import (
    get_server_identity,
    hash_password,
    is_admin_locked,
    is_allowed,
    set_admin_password,
    verify_admin_password,
    verify_password,
)


def test_server_identity_from_env(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_ACTOR", raising=False)
    monkeypatch.delenv("AGENTGUARD_ROLE", raising=False)
    assert get_server_identity() == ("agent-1", None)
    assert is_allowed(None, "get_customer") is False

    monkeypatch.setenv("AGENTGUARD_ACTOR", "bot-alpha")
    monkeypatch.setenv("AGENTGUARD_ROLE", "manager")
    assert get_server_identity() == ("bot-alpha", Role.MANAGER)

    monkeypatch.setenv("AGENTGUARD_ROLE", "superuser")
    assert get_server_identity() == ("bot-alpha", None)


def test_rbac_permissions():
    assert is_allowed(Role.VIEWER, "get_customer") is True
    assert is_allowed(Role.VIEWER, "update_customer") is False
    assert is_allowed(Role.VIEWER, "request_delete_customer") is False

    assert is_allowed(Role.MANAGER, "get_customer") is True
    assert is_allowed(Role.MANAGER, "update_customer") is True
    assert is_allowed(Role.MANAGER, "request_delete_customer") is True
    assert is_allowed(Role.MANAGER, "approve_delete") is False

    assert is_allowed(Role.ADMIN, "approve_delete") is True
    assert is_allowed(Role.ADMIN, "reject_delete") is True


def test_salted_scrypt_and_lockout(tmp_path):
    h1 = hash_password("secret-pass")
    h2 = hash_password("secret-pass")
    assert h1.startswith("scrypt$")
    assert h1 != h2
    assert verify_password("secret-pass", h1) is True
    assert verify_password("wrong-pass", h1) is False
    assert verify_password("secret-pass", "malformed") is False

    db_path = tmp_path / "test.db"
    init_db(db_path)
    set_admin_password("admin1", "hunter2", db_path)
    assert verify_admin_password("admin1", "hunter2", db_path) is True
    assert verify_admin_password("unknown", "hunter2", db_path) is False

    for _ in range(5):
        assert verify_admin_password("admin1", "wrong", db_path) is False

    assert is_admin_locked("admin1", db_path) is True
    # Even the correct password must be rejected while locked.
    assert verify_admin_password("admin1", "hunter2", db_path) is False
