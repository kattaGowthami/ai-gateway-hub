"""The think/act loop every agent shares, as a LangGraph graph."""
import asyncio
import json
import operator
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph

from .. import calls
from ..config import AGENTS, GATEWAYS
from ..gateway.policy import MAY_ASK

MAX_TURNS = 8
MAX_DEPTH = 4  # keeps a confused model from delegating forever

PROMPTS = {
    "coordinator": "You lead the response to an incident in an online shop. Do not investigate yourself. "
                   "First ask the logs and metrics agents what they see. Then ask the runbook agent for the "
                   "matching procedure. Then give the remediation agent all findings and ask it to fix the "
                   "problem. Finish with a short summary of the cause and the action taken.",
    "logs": "You read service logs. Check orders, payments and inventory with get_logs, then report the errors "
            "you found and which service they start in. Quote important lines.",
    "metrics": "You read service metrics. Check orders, payments and inventory with get_metrics, then report "
               "what is abnormal.",
    "runbook": "You find the right procedure. Use search_runbooks with the symptoms, then report the advice.",
    "remediation": "You fix incidents. Use the findings you are given to choose one action, carry it out with a "
                   "tool, and report what you did.",
}

ASK_AGENT = {"type": "function", "function": {
    "name": "ask_agent",
    "description": "Ask another agent to do something and get its answer. " + ", ".join(AGENTS),
    "parameters": {"type": "object", "required": ["agent", "task"], "properties": {
        "agent": {"type": "string", "enum": AGENTS},
        "task": {"type": "string", "description": "What to do, with all the details it needs"}}}}}


class State(TypedDict):
    messages: Annotated[list[dict], operator.add]


async def run_agent(caller: calls.Caller, task: str) -> str:
    # Without gateways every agent sees every tool and can ask every agent.
    # With them the MCP Gateway shortens the tool list. Hiding ask_agent is only a
    # convenience for the model: the Agent Gateway is what enforces who may ask whom.
    tools = await calls.list_tools(caller)
    definitions = [definition for _, definition in tools.values()]
    if not GATEWAYS or caller.agent in MAY_ASK:
        definitions.append(ASK_AGENT)

    async def use(call: dict) -> dict:
        name = call["function"]["name"]
        try:
            args = json.loads(call["function"]["arguments"] or "{}")
            if name == "ask_agent":
                if args["agent"] not in AGENTS:
                    result = f"ERROR: unknown agent, expected one of {AGENTS}"
                elif caller.depth >= MAX_DEPTH:
                    result = "ERROR: too many delegations"
                else:
                    result = await calls.ask_agent(caller, args["agent"], args["task"])
            elif name in tools:
                result = await calls.call_tool(caller, tools[name][0], name, args)
            else:
                result = f"ERROR: unknown tool {name}"
        except Exception as exc:  # let the model see the failure and react to it
            result = f"ERROR: {type(exc).__name__}: {exc}"
        return {"role": "tool", "tool_call_id": call["id"], "content": result}

    async def think(state: State) -> State:
        try:
            message = await calls.call_llm(caller, state["messages"], definitions)
        except calls.Blocked as exc:
            message = {"content": f"Stopped by the LLM gateway: {exc}"}
        kept = {"role": "assistant", "content": message.get("content")}
        if message.get("tool_calls"):
            kept["tool_calls"] = message["tool_calls"]
        return {"messages": [kept]}

    async def act(state: State) -> State:
        requested = state["messages"][-1]["tool_calls"]
        return {"messages": list(await asyncio.gather(*(use(c) for c in requested)))}

    def next_step(state: State) -> str:
        turns = sum(m["role"] == "assistant" for m in state["messages"])
        return "act" if state["messages"][-1].get("tool_calls") and turns < MAX_TURNS else END

    graph = StateGraph(State)
    graph.add_node("think", think)
    graph.add_node("act", act)
    graph.add_edge(START, "think")
    graph.add_conditional_edges("think", next_step, ["act", END])
    graph.add_edge("act", "think")
    final = await graph.compile().ainvoke(
        {"messages": [{"role": "system", "content": f"Agent id: {caller.agent}\n{PROMPTS[caller.agent]}"},
                      {"role": "user", "content": task}]},
        {"recursion_limit": 2 * MAX_TURNS + 2})
    return final["messages"][-1]["content"] or "Stopped: turn limit reached."
