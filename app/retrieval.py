"""Document-level RAG access control.

The brief's original design used Pinecone metadata filtering: the vector
store is queried with a `team_id == caller's team` filter baked into the
query itself, so the similarity search only ever runs over vectors the
caller is allowed to see. Tonight's build drops the hosted vector DB (see
README "Why not Pinecone/n8n tonight") but keeps the exact same access-
control shape, one level simpler: no embeddings, keyword/overlap scoring
over an in-process, team-scoped corpus.

The thing that actually matters for "document-level access control" is NOT
which ranking algorithm is used — it's WHEN the team filter is applied.
Retriever classes here filter candidates to the caller's team_id BEFORE
scoring/ranking ever runs, not after. This makes cross-team leakage a
structural impossibility rather than something that depends on a similarity
threshold or a post-hoc filter a future refactor could accidentally drop.

Swapping in a real vector store later means implementing this same
Retriever interface against Pinecone/pgvector/etc — the team-scoping
contract (filter first) stays identical; see PineconeRetriever stub below.
"""

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from app import storage

_WORD_RE = re.compile(r"[a-z0-9]+")


def _tokenize(text: str) -> set[str]:
    return set(_WORD_RE.findall(text.lower()))


@dataclass
class ScoredNote:
    note: dict[str, Any]
    score: float


class Retriever(ABC):
    @abstractmethod
    def search(self, *, query: str, team_id: str, top_k: int = 5) -> list[ScoredNote]:
        """MUST filter to team_id before scoring. Implementations are
        trusted to honor this; see LocalLexicalRetriever for the reference
        enforcement and tests/test_retrieval_acl.py for the check that
        guards it."""
        raise NotImplementedError


class LocalLexicalRetriever(Retriever):
    """Keyword-overlap retriever. Candidate set comes from
    storage.get_notes_for_team(team_id) — a function that is structurally
    incapable of returning another team's notes (see app/storage.py) — so
    even a scoring bug here cannot leak across teams; at worst it returns
    a badly-ranked result from the caller's own team."""

    def search(self, *, query: str, team_id: str, top_k: int = 5) -> list[ScoredNote]:
        candidates = storage.get_notes_for_team(team_id)  # <-- the ACL boundary
        query_tokens = _tokenize(query)
        if not query_tokens:
            return []

        scored: list[ScoredNote] = []
        for note in candidates:
            note_tokens = _tokenize(note["text"])
            overlap = query_tokens & note_tokens
            if overlap:
                score = len(overlap) / len(query_tokens)
                scored.append(ScoredNote(note=note, score=score))

        scored.sort(key=lambda s: s.score, reverse=True)
        return scored[:top_k]


class PineconeRetriever(Retriever):
    """Stretch-goal stub, not wired up tonight. A real implementation would
    embed `query`, call index.query(vector=..., filter={"team_id": team_id},
    top_k=top_k) so Pinecone itself never scores a vector outside the
    caller's team, and map matches back to ScoredNote. Left unimplemented
    on purpose — see README for the scope decision."""

    def search(self, *, query: str, team_id: str, top_k: int = 5) -> list[ScoredNote]:
        raise NotImplementedError(
            "PineconeRetriever is a documented stub — this build uses "
            "LocalLexicalRetriever. See README 'Why not Pinecone/n8n tonight'."
        )


def get_default_retriever() -> Retriever:
    return LocalLexicalRetriever()
