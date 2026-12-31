from datetime import datetime, timedelta, timezone

import pytest

from agentguard.database import get_connection, seed_sample_data
from agentguard.models import RequestStatus
from agentguard.security import set_admin_password
from agentguard.server import handle_request_delete_customer
from approve import list_requests, review_delete_request


def _setup_pending_request(tmp_path, monkeypatch, requester="manager-bot"):
    db_path = tmp_path / "test.db"
    seed_sample_data(db_path)
    set_admin_password("admin-alice", "correct-horse-battery", db_path)
    set_admin_password("manager-bot", "manager-pass", db_path)

    monkeypatch.setenv("AGENTGUARD_ACTOR", requester)
    monkeypatch.setenv("AGENTGUARD_ROLE", "manager")
    res = handle_request_delete_customer(1, "Duplicate account", db_path=db_path)
    assert res["ok"] is True
    return db_path, res["request_id"]


def test_approve_requires_valid_password(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)

    with pytest.raises(PermissionError):
        review_delete_request(req_id, RequestStatus.APPROVED, "admin-alice", "wrong", db_path)

    assert len(list_requests(db_path=db_path)) == 1


def test_self_approval_blocked(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch, requester="manager-bot")

    with pytest.raises(PermissionError, match="own request"):
        review_delete_request(req_id, RequestStatus.APPROVED, "manager-bot", "manager-pass", db_path)

    assert len(list_requests(db_path=db_path)) == 1


def test_approve_deletes_customer_and_cannot_repeat(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)

    result = review_delete_request(
        req_id, RequestStatus.APPROVED, "admin-alice", "correct-horse-battery", db_path
    )
    assert result["status"] == "APPROVED"

    with get_connection(db_path) as conn:
        customer = conn.execute("SELECT * FROM customers WHERE id = 1;").fetchone()
        req = conn.execute("SELECT * FROM delete_requests WHERE id = ?;", (req_id,)).fetchone()
        outcomes = [
            r["outcome"]
            for r in conn.execute("SELECT outcome FROM audit_logs ORDER BY id ASC;").fetchall()
        ]

    assert customer is None
    assert req["status"] == "APPROVED"
    assert req["reviewed_by"] == "admin-alice"
    assert outcomes == ["pending", "approved"]

    with pytest.raises(ValueError, match="already been approved"):
        review_delete_request(
            req_id, RequestStatus.REJECTED, "admin-alice", "correct-horse-battery", db_path
        )


def test_reject_keeps_customer(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)

    result = review_delete_request(
        req_id, RequestStatus.REJECTED, "admin-alice", "correct-horse-battery", db_path
    )
    assert result["status"] == "REJECTED"

    with get_connection(db_path) as conn:
        customer = conn.execute("SELECT * FROM customers WHERE id = 1;").fetchone()
        req = conn.execute("SELECT * FROM delete_requests WHERE id = ?;", (req_id,)).fetchone()

    assert customer is not None
    assert req["status"] == "REJECTED"

    with pytest.raises(ValueError, match="already been rejected"):
        review_delete_request(
            req_id, RequestStatus.APPROVED, "admin-alice", "correct-horse-battery", db_path
        )


def test_approval_rolls_back_if_customer_missing(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)

    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM customers WHERE id = 1;")

    with pytest.raises(ValueError, match="no longer exists"):
        review_delete_request(
            req_id, RequestStatus.APPROVED, "admin-alice", "correct-horse-battery", db_path
        )

    with get_connection(db_path) as conn:
        req = conn.execute("SELECT status FROM delete_requests WHERE id = ?;", (req_id,)).fetchone()
    assert req["status"] == "PENDING"


def test_expired_request_rejected_and_customer_kept(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)
    expired_time = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
    with get_connection(db_path) as conn:
        conn.execute("UPDATE delete_requests SET created_at = ? WHERE id = ?;", (expired_time, req_id))

    with pytest.raises(ValueError, match="expired"):
        review_delete_request(
            req_id, RequestStatus.APPROVED, "admin-alice", "correct-horse-battery", db_path
        )

    with get_connection(db_path) as conn:
        customer = conn.execute("SELECT id FROM customers WHERE id = 1;").fetchone()
        req = conn.execute("SELECT status, reviewed_by FROM delete_requests WHERE id = ?;", (req_id,)).fetchone()

    assert customer is not None
    assert req["status"] == "REJECTED"
    assert req["reviewed_by"] == "system:expired"


def test_lockout_blocks_approval_cli(tmp_path, monkeypatch):
    db_path, req_id = _setup_pending_request(tmp_path, monkeypatch)

    for _ in range(5):
        with pytest.raises(PermissionError):
            review_delete_request(req_id, RequestStatus.APPROVED, "admin-alice", "wrong", db_path)

    with pytest.raises(PermissionError, match="locked"):
        review_delete_request(
            req_id, RequestStatus.APPROVED, "admin-alice", "correct-horse-battery", db_path
        )
