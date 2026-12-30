"""Human-in-the-loop approval store.

Every write-scoped tool call (per config/tool_policy.yaml: requires_approval
= true) lands here as a PENDING record instead of executing. The model
never approves its own call — approval.decide() can only be reached through
app/main.py's /approvals/{id}/approve|deny endpoints, which represent a
human clicking a button, never something the agent graph calls on itself.

This replaces the n8n webhook step from the original design: same contract
(pause on write, show the evidence, require an explicit human decision
before execution, audit the decision) implemented as a FastAPI endpoint
instead of an external workflow tool, so the repo runs with zero external
accounts. See README "Why not Pinecone/n8n tonight" for the tradeoff.

Persisted to data/approvals.json so state survives a server restart during
a demo.
"""

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

APPROVALS_PATH = Path(__file__).parent.parent / "data" / "approvals.json"

Status = Literal["PENDING", "APPROVED", "DENIED"]


def _load() -> dict[str, dict[str, Any]]:
    if not APPROVALS_PATH.exists():
        return {}
    return json.loads(APPROVALS_PATH.read_text())


def _save(store: dict[str, dict[str, Any]]) -> None:
    APPROVALS_PATH.parent.mkdir(parents=True, exist_ok=True)
    APPROVALS_PATH.write_text(json.dumps(store, indent=2))


def create_pending(*, user_id: str, team_id: str, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    store = _load()
    approval_id = f"appr_{uuid.uuid4().hex[:12]}"
    record = {
        "approval_id": approval_id,
        "user_id": user_id,
        "team_id": team_id,
        "tool_name": tool_name,
        "args": args,
        "status": "PENDING",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "decided_at": None,
        "approver": None,
    }
    store[approval_id] = record
    _save(store)
    return record


def list_pending() -> list[dict[str, Any]]:
    return [r for r in _load().values() if r["status"] == "PENDING"]


def get(approval_id: str) -> dict[str, Any] | None:
    return _load().get(approval_id)


def decide(approval_id: str, *, approver: str, approve: bool) -> dict[str, Any]:
    """Human decision only. Raises KeyError if the id doesn't exist, and
    ValueError if it was already decided (an approval can't be flipped
    after the fact — that would undermine the audit trail's meaning)."""
    store = _load()
    record = store.get(approval_id)
    if record is None:
        raise KeyError(f"no approval with id {approval_id}")
    if record["status"] != "PENDING":
        raise ValueError(f"approval {approval_id} was already decided ({record['status']})")

    record["status"] = "APPROVED" if approve else "DENIED"
    record["decided_at"] = datetime.now(timezone.utc).isoformat()
    record["approver"] = approver
    store[approval_id] = record
    _save(store)
    return record
