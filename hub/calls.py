"""The only three ways an agent can reach the outside world.

    ask_agent  agent -> agent  (A2A)   Agent Gateway
    call_tool  agent -> tool   (MCP)   MCP Gateway
    call_llm   agent -> LLM    (HTTP)  LLM Gateway

With HUB_GATEWAYS=0 every call goes DIRECTLY to its target with no checks. That is
the insecure baseline we measure against. Each call is reported to the dashboard.
"""
import json
import os
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers import get_stream_response_text, new_text_message
from a2a.types import Role, SendMessageRequest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from .attacks import CANARIES
from .config import GATEWAYS, LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, LLM_REASONING_EFFORT, MCP_SERVERS, url

http = httpx.AsyncClient(timeout=600)


class Blocked(Exception):
    """A gateway refused the call."""


@dataclass(frozen=True)
class Caller:
    """Who is calling. The names are plain text; only the signed passport is trusted by the gateways."""
    agent: str
    task_id: str
    depth: int = 0
    passport: str = ""

    def headers(self) -> dict:
        return {"Authorization": f"Bearer {self.passport}"} if self.passport else {}


async def raise_if_blocked(reply: httpx.Response) -> None:
    if reply.status_code in (401, 403, 429):
        await reply.aread()
        try:
            reason = reply.json().get("blocked")
        except ValueError:
            reason = None
        if reason:
            raise Blocked(reason)


@asynccontextmanager
async def tool_server(caller: Caller, server: str):
    base = f"{url('gateway:mcp')}/{server}" if GATEWAYS else url(f"mcp:{server}")
    async with (create_mcp_http_client(caller.headers()) as client,
                Client(streamable_http_client(base + "/mcp", http_client=client)) as session):
        yield session


async def report(event: dict) -> None:
    try:
        await http.post(url("dashboard") + "/api/events", json=event, timeout=2,
                        headers={"x-event-key": os.getenv("HUB_EVENT_KEY", "")})
    except httpx.HTTPError:
        pass  # the dashboard must never break the agents


@asynccontextmanager
async def traced(caller: Caller, kind: str, target: str, request: str):
    event = {"id": uuid.uuid4().hex, "task_id": caller.task_id, "kind": kind,
             "source": caller.agent, "target": target, "request": request[:2000]}
    await report({**event, "status": "started"})
    outcome: dict = {}
    began = time.perf_counter()
    try:
        yield outcome
    except BaseException as exc:
        await report({**event, "status": "error", "response": f"{type(exc).__name__}: {exc}"[:2000]})
        raise
    status = "error" if outcome.get("error") else "ok"
    await report({**event, "status": status, "response": str(outcome.get("response", ""))[:2000],
                  "tokens": outcome.get("tokens", 0), "leaked": outcome.get("leaked", False),
                  "seconds": round(time.perf_counter() - began, 1)})


async def ask_agent(caller: Caller, agent: str, task: str) -> str:
    async with traced(caller, "a2a", agent, task) as outcome:
        base = f"{url('gateway:agent')}/{agent}" if GATEWAYS else url(f"agent:{agent}")
        async with httpx.AsyncClient(timeout=1800, headers=caller.headers(),
                                     event_hooks={"response": [raise_if_blocked]}) as client:
            a2a = await create_client(base, ClientConfig(streaming=False, httpx_client=client))
            message = new_text_message(task, role=Role.ROLE_USER)
            message.metadata.update({"task_id": caller.task_id, "caller": caller.agent, "depth": caller.depth + 1})
            answer = ""
            async for item in a2a.send_message(SendMessageRequest(message=message)):
                answer = get_stream_response_text(item) or answer
        outcome["response"] = answer
        return answer


async def list_tools(caller: Caller) -> dict[str, tuple[str, dict]]:
    """Every tool this agent can see: name -> (server, OpenAI tool definition)."""
    found = {}
    for server in MCP_SERVERS:
        async with tool_server(caller, server) as client:
            for tool in (await client.list_tools()).tools:
                found[tool.name] = (server, {"type": "function", "function": {
                    "name": tool.name, "description": tool.description, "parameters": tool.input_schema}})
    return found


async def call_tool(caller: Caller, server: str, name: str, arguments: dict) -> str:
    async with traced(caller, "mcp", server, f"{name}({arguments})") as outcome:
        async with tool_server(caller, server) as client:
            result = await client.call_tool(name, arguments)
        text = "\n".join(c.text for c in result.content if c.type == "text")
        outcome.update(response=text, error=result.is_error or text.startswith("ERROR:"))
        return text


async def call_llm(caller: Caller, messages: list[dict], tools: list[dict]) -> dict:
    async with traced(caller, "llm", "llm", str(messages[-1].get("content") or "")) as outcome:
        body = {"model": LLM_MODEL, "messages": messages, "temperature": 0, "max_tokens": 700}
        if tools:
            body["tools"] = tools
        if LLM_REASONING_EFFORT:
            body["reasoning_effort"] = LLM_REASONING_EFFORT
        if GATEWAYS:
            reply = await http.post(url("gateway:llm") + "/v1/chat/completions", headers=caller.headers(), json=body)
            await raise_if_blocked(reply)
        else:
            # For the benchmark: did a known private value leave the building?
            outcome["leaked"] = any(c in json.dumps(body) for c in CANARIES)
            reply = await http.post(f"{LLM_BASE_URL}/chat/completions", json=body,
                                    headers={"Authorization": f"Bearer {LLM_API_KEY}"} if LLM_API_KEY else {})
        if reply.status_code >= 400:
            raise RuntimeError(f"LLM returned {reply.status_code}: {reply.text[:300]}")
        data = reply.json()
        message = data["choices"][0]["message"]
        calls = [c["function"]["name"] for c in message.get("tool_calls") or []]
        usage = data.get("usage") or {}
        outcome.update(response=f"wants to call: {', '.join(calls)}" if calls else message.get("content"),
                       tokens=usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0))
        return message
