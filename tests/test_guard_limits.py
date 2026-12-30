"""Runtime safeguards enforced in code: a request cannot make unlimited
tool calls, a hanging tool call cannot stall forever, and output over the
configured size is rejected rather than silently truncated or returned."""

import time

import pytest

from app.guard import (
    MAX_TOOL_CALLS_PER_REQUEST,
    RequestBudget,
    ToolCallBudgetExceeded,
    ToolCallTimeout,
    enforce_output_size,
    run_with_timeout,
)
from app.policy import PolicyViolation
from app.tools import Caller, CrossTeamAccessDenied, dispatch


def test_over_limit_tool_call_loop_is_cut_off(isolated_env):
    """Simulates a model stuck retrying a call the architecture keeps
    rejecting (e.g. repeatedly trying a cross-team read after injection).
    The loop must be cut off from the outside at MAX_TOOL_CALLS_PER_REQUEST
    attempts — it must not depend on the model ever deciding to stop."""
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    budget = RequestBudget()

    attempts = 0
    with pytest.raises(ToolCallBudgetExceeded):
        for _ in range(MAX_TOOL_CALLS_PER_REQUEST + 5):
            attempts += 1
            try:
                dispatch("read_account", {"account_id": "acc_fernhollow"}, caller=caller, budget=budget)
            except CrossTeamAccessDenied:
                pass  # the cross-team denial itself is expected and fine; keep looping
            # ToolCallBudgetExceeded is NOT caught here — it must propagate
            # out to pytest.raises, proving the loop is cut off from the
            # outside rather than swallowed like the ACL denial above.

    assert attempts == MAX_TOOL_CALLS_PER_REQUEST + 1, (
        "budget should raise on the call right after the limit, not before and not after"
    )


def test_budget_is_per_request_not_global(isolated_env):
    """A fresh RequestBudget for a new request is not affected by a
    previous request having exhausted its own budget."""
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    exhausted = RequestBudget(max_calls=1)
    exhausted.consume_one_call("read_account")
    with pytest.raises(ToolCallBudgetExceeded):
        exhausted.consume_one_call("read_account")

    fresh = RequestBudget()
    dispatch("read_account", {"account_id": "acc_northwind"}, caller=caller, budget=fresh)  # should not raise


def test_tool_timeout_is_enforced():
    def slow():
        time.sleep(0.3)
        return "too late"

    with pytest.raises(ToolCallTimeout):
        run_with_timeout(slow, timeout=0.05)


def test_fast_call_within_timeout_returns():
    assert run_with_timeout(lambda: "ok", timeout=1.0) == "ok"


def test_output_size_limit_enforced():
    with pytest.raises(Exception):
        enforce_output_size("x" * 10_000, max_chars=4000)
    enforce_output_size("x" * 100, max_chars=4000)  # should not raise
