"""Shared test fixtures.

Every test gets its own throwaway data directory (pytest's tmp_path),
re-seeded fresh from the exact same fixtures as the real demo. Tests never
read or write the real data/ directory — this is what lets the injection
and cross-user tests be destructive (attempt writes, corrupt audit entries)
without ever touching the actual seed data a human would run the demo
against.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
SEED_MODULE_PATH = REPO_ROOT / "data" / "seed.py"


def _load_seed_module():
    spec = importlib.util.spec_from_file_location("seed", SEED_MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    """Points every module with on-disk state at tmp_path and seeds it.
    Returns tmp_path for tests that want to inspect files directly (e.g.
    the audit-tamper test edits the audit log file by hand)."""
    seed = _load_seed_module()
    seed.write_seed(tmp_path)

    from app import approval, audit, storage, tools

    monkeypatch.setattr(storage, "DATA_DIR", tmp_path)
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "audit_log.jsonl")
    monkeypatch.setattr(approval, "APPROVALS_PATH", tmp_path / "approvals.json")
    monkeypatch.setattr(tools, "EMAIL_DRAFTS_PATH", tmp_path / "email_drafts.json")

    return tmp_path
