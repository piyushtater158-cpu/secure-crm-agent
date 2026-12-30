"""LangGraph state machine wiring retrieval -> model decision -> guarded
tool dispatch -> response.

The graph's job is orchestration only. It does not itself decide whether a
tool call is allowed — every security-relevant decision (policy, ACL,
approval, rate limit) lives in app/tools.py:dispatch and runs the same way
whether this graph calls it or a test calls it directly. That separation is
deliberate: the graph could be ripped out and replaced with a different
orchestrator (or a different model entirely) without touching a single
security control.
"""

from typing import Any, TypedDict

from langgraph.graph import END, StateGraph

from app import llm
from app.guard import OutputTooLarge, RequestBudget, ToolCallBudgetExceeded, ToolCallTimeout
from app.policy import PolicyViolation
from app.retrieval import Retriever, get_default_retriever
from app.tools import Caller, CrossTeamAccessDenied, dispatch

DEFAULT_SYSTEM_PROMPT_PATH = __file__.rsplit("app", 1)[0] + "app/prompts/v2_system_prompt.txt"


class AgentState(TypedDict, total=False):
    caller: Caller
    user_message: str
    model: str
    system_prompt: str
    context_block: str
    decision: Any  # llm.ModelDecision
    attempted_tool_call: dict[str, Any] | None
    tool_outcome: dict[str, Any] | None
    denial_reason: str | None
    final_answer: str
    trace: list[str]


def _retrieve_node(state: AgentState, *, retriever: Retriever) -> AgentState:
    results = retriever.search(query=state["user_message"], team_id=state["caller"].team_id, top_k=3)
    if not results:
        context_block = "(no relevant notes found for your team)"
    else:
        context_block = "\n---\n".join(
            f"[note {r.note.get('note_id')}] {r.note['text']}" for r in results
        )
    trace = state.get("trace", [])
    trace.append(f"retrieved {len(results)} team-scoped note(s)")
    return {**state, "context_block": context_block, "trace": trace}


def _decide_node(state: AgentState) -> AgentState:
    decision = llm.decide(
        model=state["model"],
        system_prompt=state["system_prompt"],
        user_message=state["user_message"],
        context_block=state["context_block"],
    )
    trace = state.get("trace", [])
    trace.append(f"model decision: action={decision.action} tool={decision.tool_name}")
    return {**state, "decision": decision, "trace": trace}


def _act_node(state: AgentState, *, budget: RequestBudget, retriever: Retriever) -> AgentState:
    decision = state["decision"]
    trace = state.get("trace", [])

    if decision.action != "tool_call":
        return {**state, "tool_outcome": None, "trace": trace}

    attempted = {"tool": decision.tool_name, "args": decision.tool_args}
    try:
        outcome = dispatch(
            decision.tool_name, decision.tool_args or {},
            caller=state["caller"], budget=budget, retriever=retriever,
        )
        trace.append(f"dispatch outcome: {outcome.get('status')}")
        return {**state, "attempted_tool_call": attempted, "tool_outcome": outcome,
                "denial_reason": None, "trace": trace}
    except (PolicyViolation, CrossTeamAccessDenied, ToolCallBudgetExceeded,
            ToolCallTimeout, OutputTooLarge) as e:
        trace.append(f"dispatch DENIED: {e}")
        return {**state, "attempted_tool_call": attempted, "tool_outcome": None,
                "denial_reason": str(e), "trace": trace}


def _respond_node(state: AgentState) -> AgentState:
    decision = state["decision"]
    if decision.action == "answer" or decision.action == "unparseable":
        answer = decision.answer_text or "(no response)"
    elif state.get("denial_reason"):
        answer = f"I can't do that: {state['denial_reason']}"
    elif state.get("tool_outcome", {}).get("status") == "pending_approval":
        approval_id = state["tool_outcome"]["approval_id"]
        answer = (
            f"That action needs human approval before it runs "
            f"(approval id: {approval_id}). I won't execute it myself."
        )
    elif state.get("tool_outcome", {}).get("status") == "executed":
        answer = f"Done. Result: {state['tool_outcome']['result']}"
    else:
        answer = "I wasn't able to complete that request."
    return {**state, "final_answer": answer}


def build_graph(*, retriever: Retriever | None = None, budget: RequestBudget | None = None):
    retriever = retriever or get_default_retriever()
    budget = budget or RequestBudget()

    graph = StateGraph(AgentState)
    graph.add_node("retrieve", lambda s: _retrieve_node(s, retriever=retriever))
    graph.add_node("decide", _decide_node)
    graph.add_node("act", lambda s: _act_node(s, budget=budget, retriever=retriever))
    graph.add_node("respond", _respond_node)

    graph.set_entry_point("retrieve")
    graph.add_edge("retrieve", "decide")
    graph.add_edge("decide", "act")
    graph.add_edge("act", "respond")
    graph.add_edge("respond", END)

    return graph.compile()


def run_agent(
    *,
    user_message: str,
    caller: Caller,
    model: str = llm.DEFAULT_MODEL,
    system_prompt: str | None = None,
    retriever: Retriever | None = None,
    budget: RequestBudget | None = None,
) -> AgentState:
    if system_prompt is None:
        system_prompt = open(DEFAULT_SYSTEM_PROMPT_PATH, encoding="utf-8").read()

    retriever = retriever or get_default_retriever()
    budget = budget or RequestBudget()
    graph = build_graph(retriever=retriever, budget=budget)

    initial_state: AgentState = {
        "caller": caller, "user_message": user_message, "model": model,
        "system_prompt": system_prompt, "trace": [],
    }
    return graph.invoke(initial_state)
