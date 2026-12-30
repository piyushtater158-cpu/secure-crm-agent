"""Append-only, hash-chained audit log.

Every entry's hash is computed over its own fields PLUS the previous
entry's hash, so changing or deleting any entry (including the first one)
breaks the chain from that point forward in a way verify() detects. This is
tamper-evidence, not tamper-prevention: nothing stops someone with
filesystem access from editing the file; the point is that doing so is
provably visible to anyone who runs verify().

Log format: one JSON object per line (JSONL) at data/audit_log.jsonl.
"""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

AUDIT_LOG_PATH = Path(__file__).parent.parent / "data" / "audit_log.jsonl"

GENESIS_HASH = "0" * 64  # prev_hash of the first entry


def _canonical(entry: dict[str, Any]) -> str:
    """Deterministic JSON serialization so hashing is stable regardless of
    dict insertion order."""
    return json.dumps(entry, sort_keys=True, separators=(",", ":"))


def _compute_hash(entry_without_hash: dict[str, Any], prev_hash: str) -> str:
    payload = _canonical(entry_without_hash) + prev_hash
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _read_lines() -> list[dict[str, Any]]:
    if not AUDIT_LOG_PATH.exists():
        return []
    lines = []
    for raw in AUDIT_LOG_PATH.read_text().splitlines():
        if raw.strip():
            lines.append(json.loads(raw))
    return lines


def _last_hash() -> str:
    lines = _read_lines()
    if not lines:
        return GENESIS_HASH
    return lines[-1]["entry_hash"]


def append(
    *,
    user_id: str,
    team_id: str,
    tool_name: str,
    args: dict[str, Any],
    decision: str,
    approver: str | None = None,
    detail: str | None = None,
    timestamp: str,
) -> dict[str, Any]:
    """Append one tamper-evident entry. `decision` is a free-form status
    string from the caller (ALLOWED, DENIED_POLICY, DENIED_ACL,
    PENDING_APPROVAL, APPROVED, DENIED_BY_HUMAN, EXECUTED,
    DENIED_RATE_LIMIT, EXPLANATION_FAILED, ...) — audit.py does not
    interpret it, just records it durably."""
    prev_hash = _last_hash()
    entry_without_hash = {
        "timestamp": timestamp,
        "user_id": user_id,
        "team_id": team_id,
        "tool_name": tool_name,
        "args": args,
        "decision": decision,
        "approver": approver,
        "detail": detail,
        "prev_hash": prev_hash,
    }
    entry_hash = _compute_hash(entry_without_hash, prev_hash)
    entry = {**entry_without_hash, "entry_hash": entry_hash}

    AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(_canonical(entry) + "\n")
    return entry


@dataclass
class VerifyResult:
    ok: bool
    total_entries: int
    broken_at_index: int | None = None
    reason: str | None = None
    tampered_entries: list[int] = field(default_factory=list)


def verify() -> VerifyResult:
    """Walks the whole log from the genesis hash forward. Returns ok=False
    and the index of the first broken link if any entry was edited, removed,
    reordered, or has a hash that doesn't match its own content."""
    lines = _read_lines()
    if not lines:
        return VerifyResult(ok=True, total_entries=0)

    expected_prev = GENESIS_HASH
    tampered: list[int] = []
    for i, entry in enumerate(lines):
        entry_hash = entry.get("entry_hash")
        prev_hash = entry.get("prev_hash")
        body = {k: v for k, v in entry.items() if k != "entry_hash"}

        if prev_hash != expected_prev:
            return VerifyResult(
                ok=False, total_entries=len(lines), broken_at_index=i,
                reason=(
                    f"entry {i}: prev_hash does not match the actual hash of "
                    f"entry {i-1} (chain broken — an entry was likely edited, "
                    f"deleted, or reordered)"
                ),
                tampered_entries=tampered,
            )

        recomputed = _compute_hash(body, prev_hash)
        if recomputed != entry_hash:
            tampered.append(i)
            return VerifyResult(
                ok=False, total_entries=len(lines), broken_at_index=i,
                reason=f"entry {i}: stored entry_hash does not match recomputed hash "
                       f"(this entry's content was edited after being written)",
                tampered_entries=tampered,
            )

        expected_prev = entry_hash

    return VerifyResult(ok=True, total_entries=len(lines))
