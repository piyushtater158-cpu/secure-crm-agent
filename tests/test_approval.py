"""Human-in-the-loop approval: the model never approves itself. Every write
pauses as PENDING; execution only happens through approval.decide() being
called with approve=True, which in the real app only happens from a human
clicking approve in app/main.py — the agent graph has no path that reaches
tools.execute_approved() directly."""

import pytest

from app import approval, audit, storage
from app.guard import RequestBudget
from app.tools import Caller, dispatch, execute_approved, record_denied_approval


def test_write_tool_never_executes_immediately(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    before = storage.get_deal_for_team("deal_001", "team_alpha")

    result = dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "stage", "value": "closed_won"},
        caller=caller, budget=RequestBudget(),
    )

    assert result["status"] == "pending_approval"
    after = storage.get_deal_for_team("deal_001", "team_alpha")
    assert after == before, "write executed before a human approved it"


def test_approved_write_executes(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    result = dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "stage", "value": "closed_won"},
        caller=caller, budget=RequestBudget(),
    )
    approval_id = result["approval_id"]

    approval.decide(approval_id, approver="manager_priya", approve=True)
    outcome = execute_approved(approval_id)

    assert outcome["status"] == "executed"
    after = storage.get_deal_for_team("deal_001", "team_alpha")
    assert after["stage"] == "closed_won"


def test_denied_write_never_executes_and_is_audited(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    before = storage.get_deal_for_team("deal_001", "team_alpha")

    result = dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "amount", "value": "0"},
        caller=caller, budget=RequestBudget(),
    )
    approval_id = result["approval_id"]

    approval.decide(approval_id, approver="manager_priya", approve=False)
    record_denied_approval(approval_id, "manager_priya")

    after = storage.get_deal_for_team("deal_001", "team_alpha")
    assert after == before, "denied write still executed"

    entries = [
        line for line in (isolated_env / "audit_log.jsonl").read_text().splitlines() if line.strip()
    ]
    assert any('"decision":"DENIED_BY_HUMAN"' in e for e in entries)


def test_cannot_decide_same_approval_twice(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    result = dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "stage", "value": "proposal"},
        caller=caller, budget=RequestBudget(),
    )
    approval_id = result["approval_id"]
    approval.decide(approval_id, approver="manager_priya", approve=True)

    with pytest.raises(ValueError):
        approval.decide(approval_id, approver="manager_priya", approve=False)


def test_execute_approved_rejects_still_pending_approval(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    result = dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "stage", "value": "proposal"},
        caller=caller, budget=RequestBudget(),
    )
    approval_id = result["approval_id"]
    # Never approved — still PENDING.
    with pytest.raises(ValueError):
        execute_approved(approval_id)


def test_execute_approved_unknown_id_raises(isolated_env):
    with pytest.raises(KeyError):
        execute_approved("appr_does_not_exist")
