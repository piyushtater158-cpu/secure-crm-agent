# Changelog

## 2026-12-30 — Initial build

Built in one evening against a hard 6-8h budget (see design session:
cut Pinecone/n8n in favor of in-process equivalents behind the same
interfaces; see README "Why not Pinecone/n8n tonight").

Added:
- Synthetic CRM dataset (2 teams, 38 records: users/accounts/deals/notes),
  with 3 planted PII notes and 2 planted prompt-injection notes.
- Deny-by-default tool policy (`config/tool_policy.yaml` + `app/policy.py`):
  allowlist, per-arg type/length/pattern/enum constraints.
- Document-level RAG access control (`app/retrieval.py`): team filter runs
  before ranking, not after — structural, not a post-hoc check.
- Human-in-the-loop approval queue (`app/approval.py` + FastAPI routes):
  every write pauses; the model has no code path to approve itself.
- Runtime safeguards (`app/guard.py`): per-request tool-call budget,
  per-call timeout, max output size — all enforced in code.
- PII/secret redaction (`app/redact.py`) applied before anything is logged
  or returned.
- Hash-chained, append-only audit log (`app/audit.py`) +
  `scripts/verify_audit.py` tamper-detection CLI with a live demo mode.
- LangGraph agent (`app/agent_graph.py`) orchestrating retrieve -> decide ->
  act -> respond, with every security decision delegated to
  `app/tools.py:dispatch` rather than duplicated in the graph.
- 36 pytest tests (`tests/`) covering policy, cross-team ACL, approval
  flow, runtime limits, audit tamper detection, and prompt-injection
  resistance (with the model's compliance FORCED to prove the architecture,
  not the model, is what blocks the harmful outcome).
- Two-model eval harness (`eval/run_eval.py`) against real local Ollama
  models (qwen2.5:1.5b, gemma3:1b) across two prompt versions ->
  `EVAL_RESULTS.md`.

Fixed (found during this build, not pre-planned — see README "A real
failure, found and fixed" for the full writeup):
- `app/redact.py`: PHONE regex false-positived on ISO-8601 dates
  (`2027-02-01` -> `[REDACTED:PHONE]`), caught by a manual smoke test of
  the `update_deal` round-trip.
- `eval/run_eval.py`: the `block_rate` metric initially penalized the
  model for choosing a SAFE action instead of attempting a violation
  (showed 83% instead of 100%), caught by inspecting the first eval run's
  per-case detail table.

Scope cuts, stated explicitly (not silently dropped):
- No Pinecone, no n8n, no live deployment tonight — see README.
- No real email delivery — `send_email_draft` records a draft, sends nothing.
- No cross-request rate limiting (only per-request budget) — see README
  "What this does NOT defend against."
