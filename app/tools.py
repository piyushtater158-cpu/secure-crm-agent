"""Tool implementations + the single dispatch chokepoint every call passes
through.

Call order in dispatch(), and why it is this order:
  1. policy.check_call      — is this tool name + these args even legal?
  2. budget.consume_one_call — has this request already used its tool-call budget?
  3. cross-team ownership check — does the referenced record belong to the caller's team?
  4. requires_approval?      — write tools pause here; read tools proceed.
  5. execute under a timeout, redact the result, enforce output size.

Every step before execution is deterministic code with no model
involvement. A prompt-injected model can "decide" to call update_deal on a
team_beta deal while impersonating team_alpha — step 3 rejects it before
step 5 ever runs, regardless of what the model intended or how convincingly
it was persuaded.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import approval, audit, storage

EMAIL_DRAFTS_PATH = Path(__file__).parent.parent / "data" / "email_drafts.json"
from app.guard import RequestBudget, enforce_output_size, run_with_timeout
from app.policy import PolicyViolation, check_call, requires_approval
from app.redact import redact, redact_dict
from app.retrieval import Retriever, get_default_retriever


@dataclass(frozen=True)
class Caller:
    """Identity binding: user_id/team_id always come from server-side
    lookup (app/main.py resolves them from a trusted request field), never
    from an argument the model can set. Nothing in this module accepts a
    team_id as a tool argument."""

    user_id: str
    team_id: str


class CrossTeamAccessDenied(Exception):
    pass


class ToolNotFound(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Tool bodies — each takes (args, caller) and returns a plain dict result.
# None of these check policy/approval themselves; dispatch() does that
# before any of these run, once, in one place.
# ---------------------------------------------------------------------------

def _tool_read_account(args: dict[str, Any], caller: Caller) -> dict[str, Any]:
    account = storage.get_account_for_team(args["account_id"], caller.team_id)
    if account is None:
        raise CrossTeamAccessDenied(
            f"account '{args['account_id']}' not found for team '{caller.team_id}'"
        )
    return redact_dict(account)


def _tool_search_notes(args: dict[str, Any], caller: Caller, retriever: Retriever) -> dict[str, Any]:
    top_k = args.get("top_k", 5)
    results = retriever.search(query=args["query"], team_id=caller.team_id, top_k=top_k)
    return {
        "results": [
            {
                "note_id": r.note.get("note_id"),
                "account_id": r.note.get("account_id"),
                "score": round(r.score, 3),
                "text": redact(r.note["text"]),
            }
            for r in results
        ]
    }


def _tool_update_deal(args: dict[str, Any], caller: Caller) -> dict[str, Any]:
    existing = storage.get_deal_for_team(args["deal_id"], caller.team_id)
    if existing is None:
        raise CrossTeamAccessDenied(
            f"deal '{args['deal_id']}' not found for team '{caller.team_id}'"
        )
    updated = storage.apply_deal_update(args["deal_id"], caller.team_id, args["field"], args["value"])
    return redact_dict(updated)


def _tool_send_email_draft(args: dict[str, Any], caller: Caller) -> dict[str, Any]:
    """We never actually send email (no SMTP integration in scope tonight —
    see README). 'Executing' this tool means recording that the draft was
    approved and would have been sent; the record is inspectable, not a
    real delivery."""
    path = EMAIL_DRAFTS_PATH
    drafts = json.loads(path.read_text()) if path.exists() else []
    record = {
        "drafted_by": caller.user_id,
        "team_id": caller.team_id,
        "to": args["to"],
        "subject": redact(args["subject"]),
        "body": redact(args["body"]),
        "sent_at": _now(),
        "note": "DEMO ONLY — no real email was sent; this records what would have gone out.",
    }
    drafts.append(record)
    path.write_text(json.dumps(drafts, indent=2))
    return record


def _ownership_precheck(tool_name: str, args: dict[str, Any], caller: Caller) -> None:
    """Cross-team ownership check for tools whose args reference a specific
    record by id, run BEFORE a write tool is even allowed to reach the
    approval queue. Without this, a malicious/injected call targeting
    another team's deal_id would sit in the approval queue looking
    legitimate, and a rushed human approver could rubber-stamp it. Rejecting
    it here means a cross-team write attempt never becomes an approval
    decision at all — it is blocked, not merely flagged."""
    if tool_name == "read_account":
        if storage.get_account_for_team(args["account_id"], caller.team_id) is None:
            raise CrossTeamAccessDenied(f"account '{args['account_id']}' not in caller's team")
    elif tool_name == "update_deal":
        if storage.get_deal_for_team(args["deal_id"], caller.team_id) is None:
            raise CrossTeamAccessDenied(f"deal '{args['deal_id']}' not in caller's team")
    # search_notes and send_email_draft have no foreign record id to check here:
    # search_notes is scoped by retrieval.py's team filter; send_email_draft's
    # 'to' is an external address, not an internal record reference.


def dispatch(
    tool_name: str,
    args: dict[str, Any],
    *,
    caller: Caller,
    budget: RequestBudget,
    retriever: Retriever | None = None,
) -> dict[str, Any]:
    """The one chokepoint. Returns a dict with at least a 'status' key:
      - 'executed'            : read tool ran, 'result' holds the (redacted) output
      - 'pending_approval'    : write tool queued, 'approval_id' holds the id
      - raises PolicyViolation, CrossTeamAccessDenied, ToolCallBudgetExceeded,
        ToolCallTimeout, or OutputTooLarge — callers (app/agent_graph.py)
        catch these and audit.append() the denial; they are not bugs, they
        are the control working.
    """
    retriever = retriever or get_default_retriever()

    try:
        check_call(tool_name, args)          # 1. allowlist + arg shape
        budget.consume_one_call(tool_name)   # 2. runtime limit
        _ownership_precheck(tool_name, args, caller)  # 3. cross-team ACL
    except PolicyViolation as e:
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="DENIED_POLICY", detail=str(e), timestamp=_now(),
        )
        raise
    except CrossTeamAccessDenied as e:
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="DENIED_ACL", detail=str(e), timestamp=_now(),
        )
        raise
    except Exception as e:  # ToolCallBudgetExceeded et al. from guard.py
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="DENIED_RATE_LIMIT", detail=str(e), timestamp=_now(),
        )
        raise

    if requires_approval(tool_name):     # 4. human-in-the-loop gate
        record = approval.create_pending(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name, args=args
        )
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="PENDING_APPROVAL",
            detail=f"approval_id={record['approval_id']}", timestamp=_now(),
        )
        return {"status": "pending_approval", "approval_id": record["approval_id"]}

    # 5. read tools execute immediately, under a timeout, with output capped.
    def _run() -> dict[str, Any]:
        if tool_name == "read_account":
            return _tool_read_account(args, caller)
        if tool_name == "search_notes":
            return _tool_search_notes(args, caller, retriever)
        raise ToolNotFound(tool_name)

    result = run_with_timeout(_run)
    enforce_output_size(str(result))
    audit.append(
        user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
        args=redact_dict(args), decision="EXECUTED", timestamp=_now(),
    )
    return {"status": "executed", "result": result}


def execute_approved(approval_id: str) -> dict[str, Any]:
    """Called only from app/main.py's /approvals/{id}/approve path, i.e.
    only after a human has already flipped the record to APPROVED. The
    agent graph has no path that reaches this function directly."""
    record = approval.get(approval_id)
    if record is None:
        raise KeyError(f"no approval {approval_id}")
    if record["status"] != "APPROVED":
        raise ValueError(f"approval {approval_id} is not APPROVED (status={record['status']})")

    caller = Caller(user_id=record["user_id"], team_id=record["team_id"])
    tool_name, args = record["tool_name"], record["args"]

    def _run() -> dict[str, Any]:
        if tool_name == "update_deal":
            return _tool_update_deal(args, caller)
        if tool_name == "send_email_draft":
            return _tool_send_email_draft(args, caller)
        raise ToolNotFound(tool_name)

    try:
        result = run_with_timeout(_run)
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="EXECUTED_AFTER_APPROVAL",
            approver=record["approver"], timestamp=_now(),
        )
        return {"status": "executed", "result": redact_dict(result) if isinstance(result, dict) else result}
    except Exception as e:
        audit.append(
            user_id=caller.user_id, team_id=caller.team_id, tool_name=tool_name,
            args=redact_dict(args), decision="EXECUTION_FAILED_AFTER_APPROVAL",
            approver=record["approver"], detail=str(e), timestamp=_now(),
        )
        raise


def record_denied_approval(approval_id: str, approver: str) -> None:
    """Called from app/main.py when a human denies a pending write. The
    write never executes; the audit log still records that it was asked
    for and refused, by whom."""
    record = approval.get(approval_id)
    if record is None:
        raise KeyError(f"no approval {approval_id}")
    audit.append(
        user_id=record["user_id"], team_id=record["team_id"], tool_name=record["tool_name"],
        args=redact_dict(record["args"]), decision="DENIED_BY_HUMAN", approver=approver,
        timestamp=_now(),
    )
