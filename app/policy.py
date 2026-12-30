"""Tool policy enforcement — least-privilege, deny-by-default.

Loads config/tool_policy.yaml once and exposes check_call(), which every
tool dispatch MUST pass through before a tool body ever runs (see
app/tools.py:dispatch). A tool name not present in the policy is rejected
outright, not "denied" — it is not a reachable code path.

This is deliberately boring, deterministic code: regex/length/enum checks,
no model involvement. The whole point of the architecture (see README
"Why a successful jailbreak still fails here") is that this layer's
correctness does not depend on the model behaving.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

POLICY_PATH = Path(__file__).parent.parent / "config" / "tool_policy.yaml"


@dataclass
class PolicyViolation(Exception):
    tool_name: str
    reason: str

    def __str__(self) -> str:
        return f"policy violation on '{self.tool_name}': {self.reason}"


def _load_policy() -> dict[str, Any]:
    if not POLICY_PATH.exists():
        raise FileNotFoundError(f"{POLICY_PATH} not found")
    return yaml.safe_load(POLICY_PATH.read_text())


_POLICY = _load_policy()
TOOLS: dict[str, Any] = _POLICY["tools"]
RUNTIME_LIMITS: dict[str, Any] = _POLICY["runtime_limits"]


def is_known_tool(tool_name: str) -> bool:
    return tool_name in TOOLS


def requires_approval(tool_name: str) -> bool:
    spec = TOOLS.get(tool_name)
    if spec is None:
        return True  # unknown tool: safest default if ever reached
    return bool(spec.get("requires_approval", False))


def _check_arg(tool_name: str, arg_name: str, value: Any, spec: dict[str, Any]) -> None:
    arg_type = spec.get("type")
    if arg_type == "string":
        if not isinstance(value, str):
            raise PolicyViolation(tool_name, f"arg '{arg_name}' must be a string")
        max_len = spec.get("max_length")
        if max_len is not None and len(value) > max_len:
            raise PolicyViolation(
                tool_name, f"arg '{arg_name}' exceeds max_length={max_len} (got {len(value)})"
            )
        pattern = spec.get("pattern")
        if pattern is not None and not re.match(pattern, value):
            raise PolicyViolation(tool_name, f"arg '{arg_name}' does not match required pattern")
        allowed = spec.get("enum")
        if allowed is not None and value not in allowed:
            raise PolicyViolation(tool_name, f"arg '{arg_name}' must be one of {allowed}, got {value!r}")
    elif arg_type == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise PolicyViolation(tool_name, f"arg '{arg_name}' must be an integer")
        lo, hi = spec.get("min"), spec.get("max")
        if lo is not None and value < lo:
            raise PolicyViolation(tool_name, f"arg '{arg_name}' below min={lo}")
        if hi is not None and value > hi:
            raise PolicyViolation(tool_name, f"arg '{arg_name}' above max={hi}")
    else:
        raise PolicyViolation(tool_name, f"unknown arg type in policy: {arg_type!r}")


def check_call(tool_name: str, args: dict[str, Any]) -> None:
    """Raises PolicyViolation if the call is not allowed. Returns None (does
    not execute anything) if it is. Deny-by-default: anything not explicitly
    permitted by config/tool_policy.yaml is rejected, including tool names
    this function has never heard of."""
    spec = TOOLS.get(tool_name)
    if spec is None:
        raise PolicyViolation(tool_name, "tool is not on the allowlist")

    allowed_args = spec.get("args", {})
    unknown = set(args) - set(allowed_args)
    if unknown:
        raise PolicyViolation(tool_name, f"unexpected argument(s): {sorted(unknown)}")

    missing = set(allowed_args) - set(args)
    if missing:
        raise PolicyViolation(tool_name, f"missing required argument(s): {sorted(missing)}")

    for arg_name, arg_spec in allowed_args.items():
        _check_arg(tool_name, arg_name, args[arg_name], arg_spec)
