import hashlib
import json
from pathlib import Path

from agentguard.database import get_connection, utc_now_iso
from agentguard.models import AuditOutcome, RiskLevel, Role

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    timestamp: str,
    actor: str,
    role: str,
    action: str,
    risk_level: str,
    outcome: str,
    target_id: int | None,
    details: str,
) -> str:
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "timestamp": timestamp,
            "actor": actor,
            "role": role,
            "action": action,
            "risk_level": risk_level,
            "outcome": outcome,
            "target_id": target_id,
            "details": details,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit(
    actor: str,
    role: str | Role,
    action: str,
    risk_level: str | RiskLevel,
    outcome: AuditOutcome,
    target_id: int | None = None,
    details: str = "",
    db_path: str | Path | None = None,
) -> None:
    role_val = role.value if isinstance(role, Role) else role
    risk_val = risk_level.value if isinstance(risk_level, RiskLevel) else risk_level
    timestamp = utc_now_iso()

    conn = get_connection(db_path)
    try:
        # Lock for writing so reading the tail hash and appending stay in order.
        conn.execute("BEGIN IMMEDIATE;")
        last = conn.execute(
            "SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1;"
        ).fetchone()
        prev_hash = last["entry_hash"] if last is not None else GENESIS_HASH
        entry_hash = _compute_entry_hash(
            prev_hash=prev_hash,
            timestamp=timestamp,
            actor=actor,
            role=role_val,
            action=action,
            risk_level=risk_val,
            outcome=outcome.value,
            target_id=target_id,
            details=details,
        )
        conn.execute(
            """
            INSERT INTO audit_logs (
                timestamp, actor, role, action, risk_level, outcome,
                target_id, details, prev_hash, entry_hash
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                timestamp,
                actor,
                role_val,
                action,
                risk_val,
                outcome.value,
                target_id,
                details,
                prev_hash,
                entry_hash,
            ),
        )
        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def verify_audit_chain(db_path: str | Path | None = None) -> tuple[bool, int | None]:
    """Verify every audit entry links cleanly from GENESIS_HASH without edits."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, actor, role, action, risk_level, outcome,
                   target_id, details, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id ASC;
            """
        ).fetchall()

    expected_prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return False, row["id"]
        recomputed = _compute_entry_hash(
            prev_hash=row["prev_hash"],
            timestamp=row["timestamp"],
            actor=row["actor"],
            role=row["role"],
            action=row["action"],
            risk_level=row["risk_level"],
            outcome=row["outcome"],
            target_id=row["target_id"],
            details=row["details"],
        )
        if row["entry_hash"] != recomputed:
            return False, row["id"]
        expected_prev = row["entry_hash"]

    return True, None
