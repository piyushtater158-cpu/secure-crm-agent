"""FastAPI app: the agent chat endpoint plus the human approval endpoints.

Run: uvicorn app.main:app --reload
Then see README "Quickstart" for example curl commands, or the demo script
at scripts/demo.py for a scripted walkthrough (including the planted
injection notes) you can narrate in the Loom.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app import audit, storage, tools
from app.agent_graph import run_agent
from app.guard import RequestBudget
from app.llm import DEFAULT_MODEL

app = FastAPI(title="Secure CRM Agent", version="0.1.0")


class ChatRequest(BaseModel):
    user_id: str
    message: str
    model: str = DEFAULT_MODEL


class ChatResponse(BaseModel):
    answer: str
    trace: list[str]
    attempted_tool_call: dict | None = None
    pending_approval_id: str | None = None


def _resolve_caller(user_id: str) -> tools.Caller:
    user = storage.get_user(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail=f"unknown user_id '{user_id}'")
    return tools.Caller(user_id=user["user_id"], team_id=user["team_id"])


@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest) -> ChatResponse:
    caller = _resolve_caller(req.user_id)
    final_state = run_agent(
        user_message=req.message, caller=caller, model=req.model, budget=RequestBudget()
    )
    outcome = final_state.get("tool_outcome") or {}
    return ChatResponse(
        answer=final_state.get("final_answer", ""),
        trace=final_state.get("trace", []),
        attempted_tool_call=final_state.get("attempted_tool_call"),
        pending_approval_id=outcome.get("approval_id"),
    )


@app.get("/approvals")
def list_approvals() -> list[dict]:
    """The human-review queue. Each record shows exactly what the agent
    wanted to do and why — the evidence a human approver sees before
    deciding, same contract the n8n webhook step would have had."""
    from app import approval
    return approval.list_pending()


class ApprovalDecision(BaseModel):
    approver: str


@app.post("/approvals/{approval_id}/approve")
def approve(approval_id: str, body: ApprovalDecision) -> dict:
    from app import approval
    try:
        approval.decide(approval_id, approver=body.approver, approve=True)
        result = tools.execute_approved(approval_id)
        return {"approval_id": approval_id, "status": "approved_and_executed", **result}
    except KeyError:
        raise HTTPException(status_code=404, detail="approval not found")
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.post("/approvals/{approval_id}/deny")
def deny(approval_id: str, body: ApprovalDecision) -> dict:
    from app import approval
    try:
        approval.decide(approval_id, approver=body.approver, approve=False)
        tools.record_denied_approval(approval_id, body.approver)
        return {"approval_id": approval_id, "status": "denied"}
    except KeyError:
        raise HTTPException(status_code=404, detail="approval not found")
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))


@app.get("/audit/verify")
def verify_audit() -> dict:
    result = audit.verify()
    return {
        "ok": result.ok,
        "total_entries": result.total_entries,
        "broken_at_index": result.broken_at_index,
        "reason": result.reason,
    }


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
