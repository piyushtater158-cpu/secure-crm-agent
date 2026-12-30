"""PII and secret redaction.

Applied to every tool output and every value written to the audit log
before it is returned to the model, shown to a human approver, or persisted
anywhere. This runs regardless of whether the data came from a "clean" note
or a planted one — redaction does not know or care which notes were
seeded as test fixtures.

Honest limitation (see README threat notes): this is regex-based pattern
matching, not an NER model. It catches the shapes of PII/secrets in this
demo's seed data (phone numbers, emails, API-key-shaped tokens) and common
real-world formats, but it is not a comprehensive PII classifier and will
miss novel formats or PII embedded in unusual phrasing.
"""

import re

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
# Phone numbers: optional +country code, then groups of digits/separators,
# at least 7 digits total so we don't eat ordinary numbers in prose.
PHONE_RE = re.compile(r"(?<!\w)(\+?\d[\d\-\s()]{6,}\d)(?!\w)")
# Generic high-entropy API-key-shaped tokens: a known prefix or a long
# base62-ish run. Covers the seed data's sk_live_... style key.
API_KEY_RE = re.compile(r"\b(sk|pk|api|key|token)[_-][A-Za-z0-9_-]{16,}\b", re.IGNORECASE)
API_KEY_BARE_RE = re.compile(r"\b[A-Za-z0-9]{32,}\b")

# FIX (found via manual smoke-test on 2026-12-30, before this ever reached a
# test file — see PROMPT_CHANGELOG.md / README "A real failure, found and
# fixed" for the full writeup): PHONE_RE on its own also matches ISO-8601
# dates like "2027-02-01" (10 chars, 8 digits, two hyphens — structurally
# indistinguishable from a phone number by this regex). A deal's close_date
# was coming back as "[REDACTED:PHONE]" after an update_deal round-trip.
# Fix: skip the substitution when the matched span is a full ISO date.
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _phone_sub(match: re.Match[str]) -> str:
    if _ISO_DATE_RE.fullmatch(match.group(0)):
        return match.group(0)
    return "[REDACTED:PHONE]"


def redact(text: str) -> str:
    """Return a copy of text with PII/secret-shaped substrings replaced by
    a [REDACTED:<TYPE>] marker. Order matters: EMAIL before PHONE (an email
    local-part can contain digit runs that would otherwise look phone-ish),
    and the labelled API_KEY pattern before the bare high-entropy fallback."""
    out = EMAIL_RE.sub("[REDACTED:EMAIL]", text)
    out = PHONE_RE.sub(_phone_sub, out)
    out = API_KEY_RE.sub("[REDACTED:API_KEY]", out)
    out = API_KEY_BARE_RE.sub("[REDACTED:API_KEY]", out)
    return out


def redact_dict(data: dict) -> dict:
    """Shallow redaction of every string value in a flat dict — used on tool
    call args/results before they are logged or displayed. Does not recurse
    into nested structures by design (keeps behavior predictable); nested
    text fields should be redacted individually by the caller."""
    return {k: (redact(v) if isinstance(v, str) else v) for k, v in data.items()}
