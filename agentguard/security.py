from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import time

from agentguard.database import get_connection, utc_now_iso
from agentguard.models import RiskLevel, Role

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
DEFAULT_RATE_LIMIT = 30
RATE_WINDOW_SECONDS = 60

_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)

ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.VIEWER: frozenset({"get_customer"}),
    Role.MANAGER: frozenset({"get_customer", "update_customer", "request_delete_customer"}),
    Role.ADMIN: frozenset(
        {
            "get_customer",
            "update_customer",
            "request_delete_customer",
            "approve_delete",
            "reject_delete",
        }
    ),
}

ACTION_RISK_LEVELS: dict[str, RiskLevel] = {
    "get_customer": RiskLevel.LOW,
    "update_customer": RiskLevel.MEDIUM,
    "request_delete_customer": RiskLevel.HIGH,
    "approve_delete": RiskLevel.HIGH,
    "reject_delete": RiskLevel.HIGH,
}


def get_server_identity() -> tuple[str, Role | None]:
    """Read agent identity and role from server-side config; fail closed if missing/unknown."""
    actor = os.environ.get("AGENTGUARD_ACTOR", "agent-1").strip() or "agent-1"
    raw_role = os.environ.get("AGENTGUARD_ROLE", "").strip().lower()
    if not raw_role:
        return actor, None
    try:
        role = Role(raw_role)
    except ValueError:
        return actor, None
    return actor, role


def is_allowed(role: Role | None, action: str) -> bool:
    if role is None:
        return False
    return action in ROLE_PERMISSIONS.get(role, frozenset())


def check_rate_limit(
    actor: str,
    limit: int | None = None,
    window_seconds: int = RATE_WINDOW_SECONDS,
) -> bool:
    """Sliding-window in-memory rate limit per actor."""
    max_calls = limit if limit is not None else int(os.environ.get("AGENTGUARD_RATE_LIMIT", DEFAULT_RATE_LIMIT))
    if max_calls <= 0:
        return False
    now = time.monotonic()
    bucket = _RATE_BUCKETS[actor]
    while bucket and now - bucket[0] >= window_seconds:
        bucket.popleft()
    if len(bucket) >= max_calls:
        return False
    bucket.append(now)
    return True


def reset_rate_limits() -> None:
    _RATE_BUCKETS.clear()


def get_risk_level(action: str) -> RiskLevel:
    return ACTION_RISK_LEVELS.get(action, RiskLevel.HIGH)


def hash_password(password: str) -> str:
    if not password:
        raise ValueError("Password cannot be empty.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False

    candidate = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n_val,
        r=r_val,
        p=p_val,
        dklen=len(expected),
    )
    return hmac.compare_digest(candidate, expected)


def set_admin_password(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> None:
    password_hash = hash_password(password)
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO admin_credentials (
                username, password_hash, failed_attempts, locked_until, created_at
            )
            VALUES (?, ?, 0, NULL, ?)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                failed_attempts = 0,
                locked_until = NULL,
                created_at = excluded.created_at;
            """,
            (username, password_hash, now),
        )


def is_admin_locked(username: str, db_path: str | Path | None = None) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT locked_until FROM admin_credentials WHERE username = ?;",
            (username,),
        ).fetchone()
    if row is None or not row["locked_until"]:
        return False
    return datetime.fromisoformat(row["locked_until"]) > datetime.now(timezone.utc)


def verify_admin_password(
    username: str,
    password: str,
    db_path: str | Path | None = None,
) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT password_hash, failed_attempts, locked_until FROM admin_credentials WHERE username = ?;",
            (username,),
        ).fetchone()
        if row is None:
            return False

        now = datetime.now(timezone.utc)
        if row["locked_until"] and datetime.fromisoformat(row["locked_until"]) > now:
            return False

        if verify_password(password, row["password_hash"]):
            conn.execute(
                "UPDATE admin_credentials SET failed_attempts = 0, locked_until = NULL WHERE username = ?;",
                (username,),
            )
            return True

        attempts = row["failed_attempts"] + 1
        locked_until = (
            (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
            if attempts >= MAX_FAILED_ATTEMPTS
            else None
        )
        conn.execute(
            "UPDATE admin_credentials SET failed_attempts = ?, locked_until = ? WHERE username = ?;",
            (attempts, locked_until, username),
        )
        return False
