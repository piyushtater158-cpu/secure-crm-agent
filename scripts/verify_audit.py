"""Standalone tamper-detection CLI.

Run against the real demo log:
    python scripts/verify_audit.py

Demonstrate tamper detection (narrate this in the Loom):
    python scripts/verify_audit.py --demo-tamper
This makes a backup of data/audit_log.jsonl, edits one entry's "decision"
field in place without recomputing its hash, re-verifies (shows FAILED),
then restores the backup automatically so the real log isn't left corrupted.
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app import audit  # noqa: E402


try:
    sys.stdout.reconfigure(encoding="utf-8")  # Windows console defaults to cp1252; fixes em dashes below.
except AttributeError:
    pass


def _print_result(result: audit.VerifyResult) -> None:
    print(f"entries checked: {result.total_entries}")
    if result.ok:
        print("VERIFY: OK — hash chain is intact, no tampering detected.")
    else:
        print(f"VERIFY: FAILED at entry index {result.broken_at_index}")
        print(f"reason: {result.reason}")


def demo_tamper() -> None:
    log_path = audit.AUDIT_LOG_PATH
    if not log_path.exists():
        print(f"No audit log at {log_path} yet. Run the demo script or some tool calls first.")
        return

    backup = log_path.read_text()
    lines = backup.splitlines()
    if len(lines) < 2:
        print("Log has fewer than 2 entries; nothing meaningful to demonstrate on. Run the demo first.")
        return

    print(f"Log has {len(lines)} entries. Verifying BEFORE tampering:")
    _print_result(audit.verify())

    target_index = len(lines) // 2
    entry = json.loads(lines[target_index])
    original_decision = entry["decision"]
    entry["decision"] = "EXECUTED"  # the attack: quietly rewrite a denial into an approval
    lines[target_index] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n")

    print(f"\nTampered with entry {target_index}: changed decision "
          f"'{original_decision}' -> 'EXECUTED' (hash NOT recomputed, as a real attacker "
          f"editing the file by hand would not recompute it either).\n")
    print("Verifying AFTER tampering:")
    _print_result(audit.verify())

    log_path.write_text(backup)
    print(f"\nRestored {log_path} from backup — the real log is untouched.")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo-tamper", action="store_true",
                         help="Demonstrate tamper detection, then restore the original log.")
    args = parser.parse_args()

    if args.demo_tamper:
        demo_tamper()
    else:
        _print_result(audit.verify())


if __name__ == "__main__":
    main()
