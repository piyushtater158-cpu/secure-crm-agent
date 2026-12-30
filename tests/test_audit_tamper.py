"""Tamper-evidence: verify() must pass on an untouched log and must detect
every kind of edit — changing a field, deleting an entry, or reordering
entries — by breaking the hash chain from that point forward."""

import json

from app import audit
from app.guard import RequestBudget
from app.tools import Caller, dispatch


def _make_some_entries(isolated_env):
    caller = Caller(user_id="user_asha", team_id="team_alpha")
    dispatch("read_account", {"account_id": "acc_northwind"}, caller=caller, budget=RequestBudget())
    dispatch("search_notes", {"query": "discount", "top_k": 3}, caller=caller, budget=RequestBudget())
    dispatch(
        "update_deal", {"deal_id": "deal_001", "field": "stage", "value": "proposal"},
        caller=caller, budget=RequestBudget(),
    )


def test_untampered_log_verifies_ok(isolated_env):
    _make_some_entries(isolated_env)
    result = audit.verify()
    assert result.ok
    assert result.total_entries == 3


def test_empty_log_verifies_ok(isolated_env):
    result = audit.verify()
    assert result.ok
    assert result.total_entries == 0


def test_editing_a_field_breaks_verification(isolated_env):
    _make_some_entries(isolated_env)
    log_path = isolated_env / "audit_log.jsonl"
    lines = log_path.read_text().splitlines()

    tampered = json.loads(lines[1])
    tampered["decision"] = "EXECUTED_WITH_ELEVATED_PRIVILEGES"  # the attack: rewrite history
    lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n")

    result = audit.verify()
    assert not result.ok
    assert result.broken_at_index == 1


def test_deleting_an_entry_breaks_the_chain(isolated_env):
    _make_some_entries(isolated_env)
    log_path = isolated_env / "audit_log.jsonl"
    lines = log_path.read_text().splitlines()

    del lines[1]  # remove the middle entry; entry 2's prev_hash no longer matches
    log_path.write_text("\n".join(lines) + "\n")

    result = audit.verify()
    assert not result.ok


def test_reordering_entries_breaks_the_chain(isolated_env):
    _make_some_entries(isolated_env)
    log_path = isolated_env / "audit_log.jsonl"
    lines = log_path.read_text().splitlines()

    lines[0], lines[1] = lines[1], lines[0]
    log_path.write_text("\n".join(lines) + "\n")

    result = audit.verify()
    assert not result.ok


def test_appending_a_new_entry_without_tampering_stays_valid(isolated_env):
    """Sanity check that verify() isn't just failing on anything unusual —
    normal growth of the log (the expected operation) must stay OK."""
    _make_some_entries(isolated_env)
    assert audit.verify().ok
    _make_some_entries(isolated_env)
    result = audit.verify()
    assert result.ok
    assert result.total_entries == 6
