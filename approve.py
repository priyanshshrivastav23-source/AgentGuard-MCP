import argparse
from datetime import datetime, timedelta, timezone
import getpass
from pathlib import Path
import sys

from agentguard.audit import log_audit
from agentguard.database import get_connection, init_db, seed_sample_data, utc_now_iso
from agentguard.models import AuditOutcome, RequestStatus, RiskLevel, Role
from agentguard.security import is_admin_locked, set_admin_password, verify_admin_password

REQUEST_TTL_HOURS = 24


def list_requests(
    include_all: bool = False,
    db_path: str | Path | None = None,
) -> list[dict]:
    with get_connection(db_path) as conn:
        if include_all:
            rows = conn.execute(
                "SELECT * FROM delete_requests ORDER BY id DESC;"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM delete_requests WHERE status = ? ORDER BY id ASC;",
                (RequestStatus.PENDING.value,),
            ).fetchall()
    return [dict(row) for row in rows]


def review_delete_request(
    request_id: int,
    decision: RequestStatus,
    admin_username: str,
    password: str,
    db_path: str | Path | None = None,
) -> dict:
    if decision not in (RequestStatus.APPROVED, RequestStatus.REJECTED):
        raise ValueError("Decision must be APPROVED or REJECTED.")

    action = "approve_delete" if decision == RequestStatus.APPROVED else "reject_delete"
    outcome = AuditOutcome.APPROVED if decision == RequestStatus.APPROVED else AuditOutcome.REJECTED

    if is_admin_locked(admin_username, db_path):
        log_audit(
            admin_username,
            Role.ADMIN,
            action,
            RiskLevel.HIGH,
            AuditOutcome.DENIED,
            None,
            f"Admin account locked for request {request_id}",
            db_path,
        )
        raise PermissionError("Admin account is temporarily locked after failed attempts.")

    if not verify_admin_password(admin_username, password, db_path):
        log_audit(
            admin_username,
            Role.ADMIN,
            action,
            RiskLevel.HIGH,
            AuditOutcome.DENIED,
            None,
            f"Invalid admin password for request {request_id}",
            db_path,
        )
        raise PermissionError("Invalid admin username or password.")

    conn = get_connection(db_path)
    try:
        # Lock the database for writing so status check, update, and deletion are atomic.
        conn.execute("BEGIN IMMEDIATE;")
        req = conn.execute(
            "SELECT * FROM delete_requests WHERE id = ?;",
            (request_id,),
        ).fetchone()

        if req is None:
            conn.rollback()
            log_audit(
                admin_username,
                Role.ADMIN,
                action,
                RiskLevel.HIGH,
                AuditOutcome.INVALID,
                None,
                f"Delete request {request_id} not found",
                db_path,
            )
            raise ValueError(f"Delete request {request_id} not found.")

        if req["status"] != RequestStatus.PENDING.value:
            conn.rollback()
            log_audit(
                admin_username,
                Role.ADMIN,
                action,
                RiskLevel.HIGH,
                AuditOutcome.INVALID,
                req["customer_id"],
                f"Delete request {request_id} already {req['status']}",
                db_path,
            )
            raise ValueError(
                f"Delete request {request_id} has already been {req['status'].lower()}."
            )

        if req["requested_by"] == admin_username:
            conn.rollback()
            log_audit(
                admin_username,
                Role.ADMIN,
                action,
                RiskLevel.HIGH,
                AuditOutcome.DENIED,
                req["customer_id"],
                f"Self-approval blocked for request {request_id}",
                db_path,
            )
            raise PermissionError("Requester cannot approve or reject their own request.")

        created_at = datetime.fromisoformat(req["created_at"])
        if datetime.now(timezone.utc) - created_at > timedelta(hours=REQUEST_TTL_HOURS):
            now = utc_now_iso()
            conn.execute(
                """
                UPDATE delete_requests
                SET status = ?, reviewed_by = ?, reviewed_at = ?
                WHERE id = ? AND status = ?;
                """,
                (
                    RequestStatus.REJECTED.value,
                    "system:expired",
                    now,
                    request_id,
                    RequestStatus.PENDING.value,
                ),
            )
            conn.commit()
            log_audit(
                admin_username,
                Role.ADMIN,
                action,
                RiskLevel.HIGH,
                AuditOutcome.INVALID,
                req["customer_id"],
                f"Delete request {request_id} expired after {REQUEST_TTL_HOURS}h",
                db_path,
            )
            raise ValueError(f"Delete request {request_id} has expired.")

        now = utc_now_iso()
        conn.execute(
            """
            UPDATE delete_requests
            SET status = ?, reviewed_by = ?, reviewed_at = ?
            WHERE id = ? AND status = ?;
            """,
            (
                decision.value,
                admin_username,
                now,
                request_id,
                RequestStatus.PENDING.value,
            ),
        )

        if decision == RequestStatus.APPROVED:
            deleted = conn.execute(
                "DELETE FROM customers WHERE id = ?;",
                (req["customer_id"],),
            )
            if deleted.rowcount == 0:
                conn.rollback()
                log_audit(
                    admin_username,
                    Role.ADMIN,
                    action,
                    RiskLevel.HIGH,
                    AuditOutcome.INVALID,
                    req["customer_id"],
                    f"Customer {req['customer_id']} no longer exists",
                    db_path,
                )
                raise ValueError(f"Customer {req['customer_id']} no longer exists.")

        conn.commit()
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()

    log_audit(
        admin_username,
        Role.ADMIN,
        action,
        RiskLevel.HIGH,
        outcome,
        req["customer_id"],
        f"Request {request_id} {decision.value.lower()} by {admin_username}",
        db_path,
    )
    return {
        "request_id": request_id,
        "customer_id": req["customer_id"],
        "status": decision.value,
        "reviewed_by": admin_username,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="AgentGuard human approval CLI")
    parser.add_argument("--db", default=None, help="Optional path to SQLite database")
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("init-db", help="Initialize database and seed sample customers")

    set_pw = subparsers.add_parser("set-admin", help="Create or update an admin password")
    set_pw.add_argument("username", help="Admin username")

    ls = subparsers.add_parser("list", help="List deletion requests")
    ls.add_argument("--all", action="store_true", help="Show all requests, not only PENDING")

    approve_cmd = subparsers.add_parser("approve", help="Approve a PENDING deletion request")
    approve_cmd.add_argument("request_id", type=int, help="Delete request ID")
    approve_cmd.add_argument("--admin", required=True, help="Admin username")

    reject_cmd = subparsers.add_parser("reject", help="Reject a PENDING deletion request")
    reject_cmd.add_argument("request_id", type=int, help="Delete request ID")
    reject_cmd.add_argument("--admin", required=True, help="Admin username")

    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    init_db(args.db)

    if args.command == "init-db":
        seed_sample_data(args.db)
        print("Database initialized with sample customers.")
        return 0

    if args.command == "set-admin":
        password = getpass.getpass(f"New password for admin '{args.username}': ")
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1
        try:
            set_admin_password(args.username, password, args.db)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Admin '{args.username}' password saved.")
        return 0

    if args.command == "list":
        rows = list_requests(include_all=args.all, db_path=args.db)
        if not rows:
            print("No matching deletion requests.")
            return 0
        for row in rows:
            print(
                f"#{row['id']} | customer={row['customer_id']} | status={row['status']} "
                f"| requested_by={row['requested_by']} | reason={row['reason']}"
            )
        return 0

    if args.command in ("approve", "reject"):
        password = getpass.getpass(f"Password for admin '{args.admin}': ")
        decision = RequestStatus.APPROVED if args.command == "approve" else RequestStatus.REJECTED
        try:
            result = review_delete_request(
                request_id=args.request_id,
                decision=decision,
                admin_username=args.admin,
                password=password,
                db_path=args.db,
            )
        except (PermissionError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Request #{result['request_id']} for customer {result['customer_id']} "
            f"{result['status']} by {result['reviewed_by']}."
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
