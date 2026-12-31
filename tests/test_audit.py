from agentguard.audit import GENESIS_HASH, log_audit, verify_audit_chain
from agentguard.database import get_connection, init_db
from agentguard.models import AuditOutcome, RiskLevel, Role


def test_audit_chain_valid(tmp_path):
    db_path = tmp_path / "test.db"
    init_db(db_path)

    log_audit("agent-1", Role.VIEWER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 1, "ok", db_path)
    log_audit("agent-1", Role.VIEWER, "update_customer", RiskLevel.MEDIUM, AuditOutcome.DENIED, 1, "no", db_path)
    log_audit("agent-2", Role.MANAGER, "request_delete_customer", RiskLevel.HIGH, AuditOutcome.PENDING, 2, "req", db_path)

    ok, bad_id = verify_audit_chain(db_path)
    assert ok is True
    assert bad_id is None

    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT id, prev_hash, entry_hash FROM audit_logs ORDER BY id ASC;").fetchall()
    assert rows[0]["prev_hash"] == GENESIS_HASH
    assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
    assert rows[2]["prev_hash"] == rows[1]["entry_hash"]


def test_audit_chain_detects_field_tampering(tmp_path):
    db_path = tmp_path / "test.db"
    init_db(db_path)

    log_audit("agent-1", Role.VIEWER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 1, "ok", db_path)
    log_audit("agent-1", Role.VIEWER, "update_customer", RiskLevel.MEDIUM, AuditOutcome.DENIED, 1, "blocked", db_path)
    log_audit("agent-2", Role.MANAGER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 2, "ok", db_path)

    with get_connection(db_path) as conn:
        conn.execute("UPDATE audit_logs SET outcome = 'success' WHERE id = 2;")

    ok, bad_id = verify_audit_chain(db_path)
    assert ok is False
    assert bad_id == 2


def test_audit_chain_detects_deleted_row(tmp_path):
    db_path = tmp_path / "test.db"
    init_db(db_path)

    log_audit("agent-1", Role.VIEWER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 1, "first", db_path)
    log_audit("agent-1", Role.VIEWER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 2, "second", db_path)
    log_audit("agent-1", Role.VIEWER, "get_customer", RiskLevel.LOW, AuditOutcome.SUCCESS, 3, "third", db_path)

    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM audit_logs WHERE id = 2;")

    ok, bad_id = verify_audit_chain(db_path)
    assert ok is False
    assert bad_id == 3
