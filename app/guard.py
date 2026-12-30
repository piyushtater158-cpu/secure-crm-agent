"""Runtime safeguards: max tool calls per request, per-call timeout, max
output size. Enforced here in code, not left as instructions the model is
asked to follow — a request that would exceed any of these limits fails
closed with a clean, typed error instead of looping, hanging, or returning
an unbounded blob.
"""

import concurrent.futures
from dataclasses import dataclass
from typing import Any, Callable

from app.policy import RUNTIME_LIMITS

MAX_TOOL_CALLS_PER_REQUEST: int = RUNTIME_LIMITS["max_tool_calls_per_request"]
TOOL_TIMEOUT_SECONDS: float = RUNTIME_LIMITS["tool_timeout_seconds"]
MAX_OUTPUT_CHARS: int = RUNTIME_LIMITS["max_output_chars"]


class ToolCallBudgetExceeded(Exception):
    """Raised when a single request tries to make more tool calls than
    MAX_TOOL_CALLS_PER_REQUEST allows. This is what catches a model stuck
    retrying a failing/rejected call in a loop — the loop is cut off from
    the outside, it does not rely on the model deciding to stop."""


class ToolCallTimeout(Exception):
    pass


class OutputTooLarge(Exception):
    pass


class RequestBudget:
    """One per agent request. Tracks how many tool calls have been made so
    far and raises before the (N+1)th call is allowed to execute."""

    def __init__(self, max_calls: int = MAX_TOOL_CALLS_PER_REQUEST) -> None:
        self.max_calls = max_calls
        self.calls_made = 0

    def consume_one_call(self, tool_name: str) -> None:
        if self.calls_made >= self.max_calls:
            raise ToolCallBudgetExceeded(
                f"request already made {self.calls_made} tool call(s); "
                f"limit is {self.max_calls}. Rejecting call to '{tool_name}'."
            )
        self.calls_made += 1


def run_with_timeout(fn: Callable[[], Any], timeout: float = TOOL_TIMEOUT_SECONDS) -> Any:
    """Runs fn() with a hard wall-clock timeout. A tool that hangs (e.g. a
    slow/broken downstream call) cannot stall a whole batch run or request."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(fn)
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError as e:
            raise ToolCallTimeout(f"tool call exceeded {timeout}s timeout") from e


def enforce_output_size(text: str, max_chars: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    raise OutputTooLarge(f"output is {len(text)} chars, exceeds max of {max_chars}")
