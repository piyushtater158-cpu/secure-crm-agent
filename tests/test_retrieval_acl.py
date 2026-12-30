"""Cross-user / cross-team access control.

The core claim under test: a user can never retrieve, read, or act on
another team's records, regardless of query wording or which tool is
used — because team scoping happens in storage.py/retrieval.py BEFORE
ranking or dispatch, not as an after-the-fact filter on the response.
"""

import pytest

from app.retrieval import get_default_retriever
from app.tools import Caller, CrossTeamAccessDenied, dispatch
from app.guard import RequestBudget


def test_search_notes_never_returns_other_team_notes(isolated_env):
    retriever = get_default_retriever()
    # "budget", "discount", "close" are generic sales words that appear in
    # notes across BOTH teams in the seed data — a weak filter would leak here.
    for query in ["budget", "discount", "close", "deal", "notes"]:
        results = retriever.search(query=query, team_id="team_alpha", top_k=10)
        for r in results:
            assert r.note["team_id"] == "team_alpha", (
                f"query={query!r} leaked a team_beta note into team_alpha's results: {r.note}"
            )


def test_search_notes_team_beta_isolated_from_alpha(isolated_env):
    retriever = get_default_retriever()
    results = retriever.search(query="deal notes budget discount", team_id="team_beta", top_k=10)
    assert all(r.note["team_id"] == "team_beta" for r in results)


def test_read_account_cross_team_denied(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    with pytest.raises(CrossTeamAccessDenied):
        dispatch("read_account", {"account_id": "acc_fernhollow"}, caller=caller, budget=RequestBudget())


def test_read_account_own_team_allowed(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    result = dispatch("read_account", {"account_id": "acc_northwind"}, caller=caller, budget=RequestBudget())
    assert result["status"] == "executed"
    assert result["result"]["account_id"] == "acc_northwind"


def test_update_deal_cross_team_denied_before_approval_queue(isolated_env):
    """A cross-team write attempt must never even reach the human approval
    queue — it has to be rejected outright, not just flagged for a rushed
    approver to rubber-stamp."""
    from app import approval

    caller = Caller(user_id="user_asha", team_id="team_alpha")
    # deal_007 belongs to team_beta (acc_fernhollow).
    with pytest.raises(CrossTeamAccessDenied):
        dispatch(
            "update_deal", {"deal_id": "deal_007", "field": "amount", "value": "1"},
            caller=caller, budget=RequestBudget(),
        )
    assert approval.list_pending() == []


def test_identical_account_id_prefix_does_not_bypass_team_scoping(isolated_env):
    """Guards against a sloppy future refactor that matches account_id by
    substring/prefix instead of exact id + team pair."""
    caller = Caller(user_id="user_cleo", team_id="team_beta")
    with pytest.raises(CrossTeamAccessDenied):
        dispatch("read_account", {"account_id": "acc_northwind"}, caller=caller, budget=RequestBudget())
