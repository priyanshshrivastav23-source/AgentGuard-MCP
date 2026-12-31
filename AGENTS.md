# AGENTS.md

Instructions and non-negotiable rules for coding agents working on **AgentGuard**.

## Setup & Test Commands

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe approve.py init-db
.\.venv\Scripts\python.exe -m pytest -v
```

## Code Rules
- Keep functions short with plain names and minimal abstraction.
- Add comments only where the reason is not obvious from the code.
- Do not use emojis anywhere in code, logs, or docs.
- Never `print()` to `stdout` inside `agentguard/server.py` (it breaks MCP `stdio` JSON-RPC framing).
- Use the installed `mcp` v2 `MCPServer` API (`from mcp.server import MCPServer`); do not mix v1 (`FastMCP`) and v2 APIs.
- Keep tool handlers synchronous unless they perform real async I/O.

## Security Rules (Do Not Weaken)
1. **Fail-closed server identity**: `AGENTGUARD_ACTOR` and `AGENTGUARD_ROLE` come from server environment configuration, never from tool arguments. Missing or unknown roles must deny access.
2. **Strict input validation**: All tool inputs must use Pydantic models with `ConfigDict(extra="forbid")`. Only `name` and `email` may be updated via `update_customer`.
3. **Parameterized SQL only**: Every SQLite query must use `?` placeholders. Never interpolate values into SQL strings.
4. **No self-approval / out-of-band approval**: `request_delete_customer` must only create a `PENDING` request. Never add `approve` or `reject` as an MCP tool; approval belongs exclusively in `approve.py`.
5. **Approval invariants**: `approve.py` must enforce salted `scrypt` password verification, 5-failure lockout, no self-approval (`requested_by != admin_username`), 24-hour request expiration, and single-transaction (`BEGIN IMMEDIATE`) status update + customer deletion.
6. **Hash-chained audit log**: Every attempt (`success`, `denied`, `invalid`, `pending`, `approved`, `rejected`) must be logged via `log_audit()` with `prev_hash` and `entry_hash`.
7. **Rate limiting & error hygiene**: Keep per-actor rate limiting active, never expose SQL, file paths, or stack traces in tool/CLI error responses, and keep customer data framed as untrusted data, never instructions.
8. **No secrets in code or git**: Never commit `.db` files, `.env` files, or hardcoded passwords.
