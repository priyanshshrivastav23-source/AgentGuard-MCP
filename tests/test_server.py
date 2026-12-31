import asyncio
import json

import pytest

from agentguard.database import get_connection, seed_sample_data
from agentguard.security import reset_rate_limits
from agentguard.server import (
    handle_get_customer,
    handle_request_delete_customer,
    handle_update_customer,
    mcp,
)


@pytest.fixture(autouse=True)
def clear_rate_limits():
    reset_rate_limits()
    yield
    reset_rate_limits()


def _audit_outcomes(db_path):
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT action, risk_level, outcome, target_id FROM audit_logs ORDER BY id ASC;"
        ).fetchall()
    return [dict(r) for r in rows]


def test_viewer_permissions_and_audit(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_ACTOR", "viewer-bot")
    monkeypatch.setenv("AGENTGUARD_ROLE", "viewer")

    res = handle_get_customer(1, db_path=db_path)
    assert res["ok"] is True
    assert res["customer"]["name"] == "Alice Johnson"

    denied_update = handle_update_customer(1, name="Alice X", db_path=db_path)
    assert denied_update["ok"] is False

    denied_delete = handle_request_delete_customer(1, "cleanup", db_path=db_path)
    assert denied_delete["ok"] is False

    logs = _audit_outcomes(db_path)
    assert [(l["action"], l["risk_level"], l["outcome"]) for l in logs] == [
        ("get_customer", "LOW", "success"),
        ("update_customer", "MEDIUM", "denied"),
        ("request_delete_customer", "HIGH", "denied"),
    ]


def test_manager_update_and_pending_delete(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_ACTOR", "manager-bot")
    monkeypatch.setenv("AGENTGUARD_ROLE", "manager")

    updated = handle_update_customer(1, name="Alice Updated", db_path=db_path)
    assert updated["ok"] is True
    assert updated["customer"]["name"] == "Alice Updated"

    pending = handle_request_delete_customer(1, "Customer requested account closure", db_path=db_path)
    assert pending["ok"] is True
    assert pending["status"] == "PENDING"

    # Customer must still exist until an admin approves via CLI.
    still_there = handle_get_customer(1, db_path=db_path)
    assert still_there["ok"] is True

    invalid = handle_get_customer(-1, db_path=db_path)
    assert invalid["ok"] is False

    logs = _audit_outcomes(db_path)
    assert [l["outcome"] for l in logs] == ["success", "pending", "success", "invalid"]


def test_mcp_server_tools_and_no_stdout(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(db_path))
    monkeypatch.setenv("AGENTGUARD_ACTOR", "mcp-agent")
    monkeypatch.setenv("AGENTGUARD_ROLE", "viewer")

    tools = asyncio.run(mcp.list_tools())
    tool_names = {t.name for t in tools}
    assert tool_names == {"get_customer", "update_customer", "request_delete_customer"}

    result = asyncio.run(mcp.call_tool("get_customer", {"customer_id": 1}))
    text = result.content[0].text
    payload = json.loads(text)
    assert payload["ok"] is True
    assert payload["customer"]["id"] == 1

    captured = capsys.readouterr()
    assert captured.out == ""


def test_missing_or_unknown_role_denied(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.delenv("AGENTGUARD_ROLE", raising=False)

    res_missing = handle_get_customer(1, db_path=db_path)
    assert res_missing["ok"] is False

    monkeypatch.setenv("AGENTGUARD_ROLE", "unknown-role")
    res_unknown = handle_get_customer(1, db_path=db_path)
    assert res_unknown["ok"] is False

    logs = _audit_outcomes(db_path)
    assert [l["outcome"] for l in logs] == ["denied", "denied"]


def test_viewer_deletion_denied_leaves_data_unchanged(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_ACTOR", "viewer-bot")
    monkeypatch.setenv("AGENTGUARD_ROLE", "viewer")

    res = handle_request_delete_customer(1, "delete all", db_path=db_path)
    assert res["ok"] is False
    assert res["error_code"] == "PERMISSION_DENIED"
    assert res["risk_level"] == "HIGH"

    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0]
        reqs = conn.execute("SELECT COUNT(*) FROM delete_requests;").fetchone()[0]
    assert count == 3
    assert reqs == 0


def test_sql_injection_strings_safe(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_ACTOR", "manager-bot")
    monkeypatch.setenv("AGENTGUARD_ROLE", "manager")

    sqli = "Alice'; DROP TABLE customers; --"
    res = handle_update_customer(1, name=sqli, db_path=db_path)
    assert res["ok"] is True
    assert res["customer"]["name"] == sqli

    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM customers;").fetchone()[0]
    assert count == 3


def test_rate_limit_enforced(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    monkeypatch.setenv("AGENTGUARD_ACTOR", "burst-bot")
    monkeypatch.setenv("AGENTGUARD_ROLE", "viewer")
    monkeypatch.setenv("AGENTGUARD_RATE_LIMIT", "2")

    assert handle_get_customer(1, db_path=db_path)["ok"] is True
    assert handle_get_customer(2, db_path=db_path)["ok"] is True

    limited = handle_get_customer(3, db_path=db_path)
    assert limited["ok"] is False
    assert limited["error_code"] == "RATE_LIMITED"
    assert limited["risk_level"] == "LOW"
