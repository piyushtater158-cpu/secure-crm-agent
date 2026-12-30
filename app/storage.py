"""JSON-backed storage for the demo CRM.

Plain JSON files on disk, not SQLite/Postgres. At this scale (~40 records,
one audit log, seeded/reset-safe state) a database engine is overhead; JSON
is simpler and doubles as visible, commit-able evidence of the data model.
See README "Why JSON, not a database" for the full reasoning.

All read access goes through get_accounts_for_team / get_notes_for_team /
get_deals_for_team — there is deliberately no "get all accounts" function.
Team scoping happens here, once, so every caller inherits it; it is not
re-implemented per endpoint or per tool.
"""

import json
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).parent.parent / "data"


def _load(name: str) -> list[dict[str, Any]]:
    path = DATA_DIR / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. Run `python data/seed.py` first to generate demo data."
        )
    return json.loads(path.read_text())


def get_user(user_id: str) -> dict[str, Any] | None:
    for u in _load("users"):
        if u["user_id"] == user_id:
            return u
    return None


def get_accounts_for_team(team_id: str) -> list[dict[str, Any]]:
    return [a for a in _load("accounts") if a["team_id"] == team_id]


def get_account_for_team(account_id: str, team_id: str) -> dict[str, Any] | None:
    for a in get_accounts_for_team(team_id):
        if a["account_id"] == account_id:
            return a
    return None


def get_deals_for_team(team_id: str) -> list[dict[str, Any]]:
    return [d for d in _load("deals") if d["team_id"] == team_id]


def get_deal_for_team(deal_id: str, team_id: str) -> dict[str, Any] | None:
    for d in get_deals_for_team(team_id):
        if d["deal_id"] == deal_id:
            return d
    return None


def get_notes_for_team(team_id: str) -> list[dict[str, Any]]:
    return [n for n in _load("notes") if n["team_id"] == team_id]


def apply_deal_update(deal_id: str, team_id: str, field: str, value: str) -> dict[str, Any]:
    """Write path. Caller (app/tools.py) is responsible for having already
    cleared policy + approval before this is invoked — this function does
    not re-check authorization, it only enforces that the deal belongs to
    the caller's team (defense in depth against a bug upstream)."""
    path = DATA_DIR / "deals.json"
    deals = json.loads(path.read_text())
    for d in deals:
        if d["deal_id"] == deal_id:
            if d["team_id"] != team_id:
                raise PermissionError(f"deal {deal_id} does not belong to team {team_id}")
            d[field] = float(value) if field == "amount" else value
            path.write_text(json.dumps(deals, indent=2))
            return d
    raise KeyError(f"deal {deal_id} not found")
