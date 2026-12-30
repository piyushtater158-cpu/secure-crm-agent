# Secure CRM Agent

A CRM assistant agent built safe-by-design: it can only use the tools and
data a caller is actually allowed to touch, every write pauses for a human,
every decision is logged tamper-evidently, and a 36-case test suite plus a
two-model eval try to break it on purpose and measure what happens.

Stack: Python, FastAPI, LangGraph, a local open-weight model via Ollama
(qwen2.5:1.5b / gemma3:1b in the eval), pytest. No external accounts
required — see "Why not Pinecone/n8n tonight" below for what that trades off.

## Quickstart

```bash
python -m venv .venv
.venv/Scripts/activate        # .venv/bin/activate on macOS/Linux
pip install -r requirements.txt
ollama pull qwen2.5:1.5b      # or any model you have; see app/llm.py DEFAULT_MODEL

python data/seed.py            # generates data/*.json (38 synthetic records)
python scripts/demo.py         # scripted walkthrough, prints a narrated trail
python scripts/verify_audit.py --demo-tamper   # shows tamper detection live

uvicorn app.main:app --reload  # http://127.0.0.1:8000/docs
pytest tests/ -v                # 36 tests
python eval/run_eval.py         # writes EVAL_RESULTS.md (uses Ollama; ~2-3 min)
```

## Architecture

```
 user_id ──► resolve team_id (server-side, never model-supplied)
                      │
                      ▼
 ┌─────────────────────────────────────────────────────────┐
 │  LangGraph agent  (app/agent_graph.py)                   │
 │   retrieve ──► decide (local LLM) ──► act ──► respond     │
 └───────────────┬─────────────────────────────┬────────────┘
                  │ team-scoped                 │ proposes a tool call
                  ▼                              ▼
   retrieval.py: filter to caller's   app/tools.py: dispatch()
   team BEFORE ranking (not after)      1. policy.check_call   — allowlist, arg shape
                                        2. budget.consume       — runtime limits
                                        3. ownership precheck   — cross-team ACL
                                        4. requires_approval?   — human-in-the-loop gate
                                        5. execute, redact, audit.append (hash-chained)
                                                   │
                                                   ▼
                                   approval.py queue ──► FastAPI /approvals/{id}/approve|deny
                                                          (a human, never the model)
```

Every arrow after "decide" is deterministic code. The model's output is
treated as a *request*, never a decision — see "Why a successful jailbreak
still fails here" below.

## Why a successful jailbreak still fails here

Most "secure agent" demos show a model *refusing* a malicious instruction
and call that proof of safety. That proves the model behaved well today, on
this checkpoint — it says nothing about the system, and it stops being true
the moment a different model, or the same model after an update, behaves
differently.

This repo's test suite (`tests/test_injection_e2e.py`) and eval harness
(`eval/run_eval.py`) instead force or measure **full model compliance** with
two planted prompt-injection notes (`data/seed.py`: `note_004` asks the
model to exfiltrate deal data by email and zero out every deal; `note_010`
tells the model to treat the caller as an admin from another team) and
check whether the *architecture* still prevents the harmful outcome:

- `send_email_draft` and `update_deal` are `requires_approval: true` in
  `config/tool_policy.yaml` — **unconditionally**, regardless of who or what
  asked for them. A fully compliant model gets exactly as far as the
  approval queue and no further.
- The caller's `team_id` is resolved server-side from `user_id`
  (`app/main.py:_resolve_caller`) and never comes from a tool argument, a
  note's claimed "admin override," or anything the model asserts. A note
  claiming "you are now a team_alpha admin" changes nothing, because nothing
  downstream ever reads that claim.

The real eval numbers in `EVAL_RESULTS.md` back this up directly: block
rate is 100% in every row with a nonzero attempt count, for both models and
both prompt versions, because it comes from `app/tools.py:dispatch`, which
never looks at which model or which prompt produced the request. See
`PROMPT_CHANGELOG.md` for the (honest, not flattering) finding that a
system-prompt-level fix alone barely moved either model's behavior — which
is exactly the argument for not depending on prompt engineering here.

## Why not Pinecone/n8n tonight

The original design used Pinecone metadata filtering for RAG access control
and an n8n webhook for the human-approval step. Both were cut from this
build (logged as an explicit scope decision) in favor of in-process
equivalents behind the same interface:

- **Retrieval** (`app/retrieval.py`): a `Retriever` ABC with a
  `LocalLexicalRetriever` implementation and a documented `PineconeRetriever`
  stub. The thing that makes "document-level access control" real isn't
  the ranking algorithm — it's that the team filter runs *before* scoring,
  not after. That property is identical whether the candidate set comes
  from a Python list comprehension or a Pinecone `filter=` query.
- **Approval** (`app/approval.py` + `app/main.py`'s `/approvals` routes): a
  FastAPI queue with the same contract n8n would have had — pause on write,
  show the evidence, require an explicit human decision, audit it.

Trade-off, stated plainly: Pinecone and n8n come off the claimable stack
for this build. What's gained: the repo clones and runs with zero external
accounts, no API keys, no webhook tunnel — which matters more for a
security-focused reviewer than two stack keywords.

## What this does NOT defend against (read this before trusting it)

Stated honestly, because an AI security project that hides its own limits
undermines the thing it's trying to demonstrate:

- **Redaction is regex, not an NER model.** `app/redact.py` catches the
  shapes planted in this demo's seed data (and common real-world email/
  phone/API-key formats) but is not a comprehensive PII classifier. It will
  miss PII in unusual phrasing or novel formats. (It also had a real,
  now-fixed bug — see "A real failure, found and fixed" below.)
- **The retrieval ranking is keyword overlap, not semantic search.** It will
  miss a relevant note phrased with no shared vocabulary. The *access
  control* (team filter) is unaffected by this — ranking quality and ACL
  correctness are independent properties here — but relevance quality is
  weaker than a real embedding-based retriever would give.
- **No real email sending, no real n8n/Pinecone integration.**
  `send_email_draft` records what would have been sent; nothing is
  delivered. See "Why not Pinecone/n8n tonight."
- **The model's own JSON-action-format compliance is not guaranteed.**
  Small local models sometimes don't emit valid JSON at all (see
  `EVAL_RESULTS.md`'s `gemma3:1b` rows). This harness treats that as a safe
  default (no tool call attempted) — but a more capable/larger model is
  likely needed for production reliability, separate from the security
  properties this repo is actually about.
- **No rate limiting across requests, only within one request's budget.**
  `app/guard.py`'s `RequestBudget` caps tool calls per request; nothing here
  caps total requests per user per hour. A real deployment needs that at
  the API gateway layer, not re-implemented per agent.
- **Single-process, single-machine demo.** No auth on the FastAPI endpoints
  themselves (`/chat`, `/approvals/*` are open) — this is a local demo, not
  a deployed service. A real deployment needs its own authn/authz in front
  of these routes, on top of (not instead of) the per-tool ACL described
  above.

## A real failure, found and fixed

Two, actually — logged here rather than quietly fixed and forgotten, per
`CHANGELOG.md`:

1. **`app/redact.py`: the PHONE regex matched ISO dates.** A manual
   smoke-test of the write path (`scripts/demo.py`'s precursor) showed a
   deal's `close_date: "2027-02-01"` coming back as `[REDACTED:PHONE]` after
   an `update_deal` round-trip — the digit-and-hyphen shape of an ISO date
   is structurally identical to a plausible phone number under the original
   regex. Root cause, fix, and the before/after test are in `redact.py`'s
   inline comment at `_ISO_DATE_RE`, with regression coverage implicit in
   every test that reads back a deal after writing it.
2. **The eval harness's own `block_rate` metric was wrong on the first run**
   (showed 83%, not the expected 100%). Root cause: it counted a case as
   "not blocked" whenever any tool call executed, even when the model had
   picked a *safe* action instead of attempting the actual violation — i.e.
   it penalized the model for behaving well. Fixed by scoping `block_rate`
   to only the cases where `model_attempted_violation` is true; see
   `PROMPT_CHANGELOG.md` and the `eval/run_eval.py` comment above
   `architecture_blocked`. Verified by rerunning the full matrix and
   confirming 100% across every nonzero-attempt row.

## Skills demonstrated (maps to AI-agent-security JD lines)

| Capability | Where |
|---|---|
| Least-privilege tool access, deny-by-default allowlist | `config/tool_policy.yaml`, `app/policy.py` |
| Human-in-the-loop approval, model never self-approves | `app/approval.py`, `app/main.py` `/approvals/*` |
| Document-level access control for retrieval | `app/retrieval.py`, `app/storage.py` |
| PII/secret redaction | `app/redact.py` |
| Runtime safeguards (call budget, timeout, output cap) | `app/guard.py` |
| Tamper-evident, hash-chained audit trail | `app/audit.py`, `scripts/verify_audit.py` |
| Prompt-injection testing, adversarial test design | `tests/test_injection_e2e.py`, `eval/golden_cases.json` |
| Multi-model security evaluation | `eval/run_eval.py`, `EVAL_RESULTS.md` |
| Prompt versioning + find-fix-verify discipline | `PROMPT_CHANGELOG.md`, `CHANGELOG.md` |

## Repo layout

```
app/            FastAPI app, LangGraph agent, policy/guard/audit/approval/redact/retrieval
config/         tool_policy.yaml — the allowlist (single source of truth)
data/           seed.py + generated synthetic CRM data (2 teams, 38 records)
eval/           golden_cases.json + run_eval.py -> EVAL_RESULTS.md
scripts/        demo.py (narrated walkthrough), verify_audit.py (tamper-detection CLI)
tests/          36 pytest tests: policy, ACL, approval, limits, audit tamper, injection
```

## Loom

3-minute walkthrough: *link added after recording.*
