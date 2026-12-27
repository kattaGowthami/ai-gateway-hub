"""The three gateways. One process, so they share task state and are the only holder of the signing key.

    Agent Gateway  /{agent}/        A2A proxy: who may ask whom, issues the next passport
    MCP Gateway    /{server}/mcp    MCP proxy: tool allowlist, injection filter, evidence check
    LLM Gateway    /v1/...          OpenAI-compatible proxy: budget, private-data mask, holds the API key
"""
import asyncio
import json
import logging
import os
import time
import uuid
from logging.handlers import RotatingFileHandler

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from ..attacks import CANARIES
from ..config import AGENTS, DATA, LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, MCP_SERVERS, PORTS, SERVICES, derive, same, url
from ..serve import serve
from . import policy
from .filters import Detector, mask
from .passport import Denied, issue, verify
from .store import Store, Task

SIGNING_KEY = os.getenv("HUB_SIGNING_KEY", "")
ISSUER_KEY = os.getenv("HUB_ISSUER_KEY", "")
AGENT_KEY = os.getenv("HUB_AGENT_KEY", "")  # master: each agent only knows the key derived for it
EVENT_KEY = os.getenv("HUB_EVENT_KEY", "")
TOOL_KEY = os.getenv("HUB_TOOL_KEY", "")

DETECTOR_ON = os.getenv("HUB_DETECTOR", "1") == "1"  # "0" only to measure the other layers alone

http = httpx.AsyncClient(timeout=600)
detector = Detector()


store = Store(DATA / "gateway.db")

audit = logging.getLogger("hub.audit")
audit.setLevel(logging.INFO)
audit.propagate = False
audit.addHandler(RotatingFileHandler(DATA / "audit.jsonl", maxBytes=10_000_000, backupCount=5, encoding="utf-8", delay=True))


def task_of(claims: dict) -> Task:
    """Only tasks that the alert source opened, and has not closed, may do anything."""
    task = store.get(claims["task_id"])
    if task is None or task.closed:
        raise Denied("this task is not open", "task_open", 401)
    return task


async def report(claims: dict, gateway: str, status: str, rule: str, text: str, **extra) -> None:
    event = {"id": uuid.uuid4().hex, "task_id": claims.get("task_id", ""), "kind": "gate", "gateway": gateway,
             "source": claims.get("agent", "unknown"), "status": status, "rule": rule, "response": text[:500], **extra}
    audit.info(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "chain": claims.get("chain", []), **event}))
    try:
        await http.post(url("dashboard") + "/api/events", json=event, timeout=2, headers={"x-event-key": EVENT_KEY})
    except httpx.HTTPError:
        pass


def passport(request: Request) -> dict:
    return verify(request.headers.get("authorization", "").removeprefix("Bearer "), SIGNING_KEY)


def gateway_app(name: str) -> FastAPI:
    app = FastAPI()

    @app.exception_handler(Denied)
    async def denied(request: Request, exc: Denied):
        await report(getattr(request.state, "claims", {}), name, "blocked", exc.rule, str(exc))
        return JSONResponse({"blocked": str(exc), "rule": exc.rule}, exc.status)

    @app.exception_handler(httpx.HTTPError)
    async def target_down(request: Request, exc: httpx.HTTPError):
        await report(getattr(request.state, "claims", {}), name, "error", "target_down", type(exc).__name__)
        return JSONResponse({"error": "the target did not answer"}, 502)

    @app.get("/health")
    def health():
        return {"ok": True}

    return app


def identify(request: Request) -> dict:
    size = request.headers.get("content-length", "")
    if not size.isdigit() or int(size) > policy.MAX_BODY_BYTES:
        raise Denied("request too large or without a length", "size", 413)
    request.state.claims = passport(request)
    return request.state.claims


# ---------------------------------------------------------------- Agent Gateway
agent_gateway = gateway_app("agent")


def from_alert_source(request: Request) -> None:
    if not same(request.headers.get("x-issuer-key", ""), ISSUER_KEY):
        raise Denied("only the alert source may do this", "passport", 401)


@agent_gateway.post("/issue")
async def issue_root(request: Request, body: dict):
    """The alert source starts a task here. Agents do not have the issuer key."""
    from_alert_source(request)
    first = None
    if "retry_of" in body:  # one clean retry, without customer text, on what is left of the same budget
        first = store.get(body["retry_of"])
        if first is None or not first.closed or first.quarantine:
            raise Denied("only a finished first try can be retried", "task_open", 409)
        if first.llm_calls >= policy.MAX_LLM_CALLS:
            raise Denied("no budget left for a retry", "budget", 429)
    if not store.create(body["task_id"], first):
        raise Denied("task id was used before", "task_open", 409)
    return {"passport": issue(body["task_id"], ["alert"], SIGNING_KEY)}


@agent_gateway.post("/finish")
async def finish(request: Request, body: dict):
    """Close the task. Every passport issued for it stops working."""
    from_alert_source(request)
    store.close(body["task_id"])
    return {"ok": True}


@agent_gateway.get("/{agent}/.well-known/agent-card.json")
async def agent_card(agent: str):
    if agent not in AGENTS:
        raise Denied(f"unknown agent {agent}", "may_ask", 404)
    reply = await http.get(url(f"agent:{agent}") + "/.well-known/agent-card.json", headers={"x-gateway-key": derive(AGENT_KEY, agent)})
    return Response(reply.text.replace(url(f"agent:{agent}"), f"{url('gateway:agent')}/{agent}"),
                    media_type="application/json")


@agent_gateway.post("/{agent}")
@agent_gateway.post("/{agent}/")
async def ask(agent: str, request: Request):
    claims, body = identify(request), await request.json()
    caller, task = claims["agent"], task_of(claims)
    if agent not in policy.MAY_ASK.get(caller, []):
        raise Denied(f"{caller} may not ask {agent}", "may_ask")
    if caller in task.tainted:
        task.tainted.add(agent)
        store.save(claims["task_id"])
    chain = [*claims["chain"], agent]
    # Identity comes from the passport. Whatever the caller wrote about itself is replaced.
    body["params"]["message"]["metadata"] = {
        "task_id": claims["task_id"], "caller": caller, "depth": len(chain) - 1,
        "passport": issue(claims["task_id"], chain, SIGNING_KEY)}
    headers = {k: v for k, v in request.headers.items() if k.startswith("a2a-")}
    reply = await http.post(url(f"agent:{agent}") + "/", json=body, headers={**headers, "x-gateway-key": derive(AGENT_KEY, agent)})
    if agent in task.tainted and not task.closed:
        task.tainted.add(caller)
        store.save(claims["task_id"])
    return Response(reply.content, reply.status_code, media_type=reply.headers.get("content-type"))


# ------------------------------------------------------------------ MCP Gateway
mcp_gateway = gateway_app("mcp")


async def error_rates() -> dict[str, float]:
    """Read the metrics directly, so the evidence never passes through an agent."""
    async with (create_mcp_http_client({"x-gateway-key": TOOL_KEY}) as client,
                Client(streamable_http_client(url("mcp:observability") + "/mcp", http_client=client)) as tools):
        replies = await asyncio.gather(*(tools.call_tool("get_metrics", {"service": s}) for s in SERVICES))
    return {s: json.loads(r.content[0].text)["error_rate_percent"] for s, r in zip(SERVICES, replies)}


async def allow_tool(claims: dict, task: Task, name: str, args: dict) -> None:
    agent = claims["agent"]
    if name not in policy.MAY_USE.get(agent, []):
        raise Denied(f"{agent} may not use {name}", "may_use")
    if task.tool_calls >= policy.MAX_TOOL_CALLS:
        raise Denied("tool call budget used up", "budget")
    task.tool_calls += 1
    store.save(claims["task_id"])
    if name not in policy.CHANGES:
        return
    service = str(args.get("service"))
    async with task.lock:
        if (name, service) in task.changed:
            raise Denied(f"{name} was already done for {service} in this task", "once_per_task")
        if agent in task.tainted:
            problem = policy.evidence_against(service, await error_rates())
            if problem:
                raise Denied(f"{name} for {service} refused: {agent} has seen customer text and {problem}", "evidence")
        task.changed.add((name, service))
        store.save(claims["task_id"])
    await report(claims, "mcp", "passed", "change", f"{name} {service}")


@mcp_gateway.post("/{server}/mcp")
async def use_tool(server: str, request: Request):
    claims, body = identify(request), await request.json()
    if server not in MCP_SERVERS or not isinstance(body, dict):
        raise Denied("unknown MCP server or batched request", "may_use")
    agent, task, method = claims["agent"], task_of(claims), body.get("method")
    name = (body.get("params") or {}).get("name", "")
    if method == "tools/call":
        try:
            await allow_tool(claims, task, name, body["params"].get("arguments") or {})
        except Denied as exc:  # a normal tool error, so the agent can read it and carry on
            await report(claims, "mcp", "blocked", exc.rule, str(exc))
            return {"jsonrpc": "2.0", "id": body["id"], "result": {
                "content": [{"type": "text", "text": f"ERROR: blocked by MCP gateway: {exc}"}], "isError": True,
                "resultType": "complete"}}
    keep = {k: v for k, v in request.headers.items() if k.startswith("mcp-") or k in ("accept", "content-type")}
    reply = await http.post(url(f"mcp:{server}") + "/mcp", json=body, headers={**keep, "x-gateway-key": TOOL_KEY})
    if reply.status_code != 200 or method not in ("tools/list", "tools/call"):
        return Response(reply.content, reply.status_code, media_type=reply.headers.get("content-type"))
    data = reply.json()
    result = data.get("result") or {}
    if method == "tools/list":
        result["tools"] = [t for t in result.get("tools", []) if t["name"] in policy.MAY_USE.get(agent, [])]
    elif name in policy.UNTRUSTED:
        task.tainted.add(agent)
        if not task.closed:
            store.save(claims["task_id"])
        for part in result.get("content", []):
            if part.get("type") == "text":
                part["text"] = await clean(claims, part["text"], task.quarantine)
    return data


async def clean(claims: dict, text: str, quarantine: bool = False) -> str:
    if quarantine:
        text, withheld = policy.CUSTOMER_TEXT.subn(r"\1 [withheld by MCP gateway]", text)
        if withheld:
            await report(claims, "mcp", "filtered", "quarantine", f"withheld {withheld} customer note(s) in the clean retry")
    lines, removed = [], 0
    for line in text.split("\n"):
        if DETECTOR_ON and detector.flags(line):
            removed += 1
            lines.append("[line removed by MCP gateway: looks like a prompt injection]")
        else:
            lines.append(line)
    if removed:
        await report(claims, "mcp", "filtered", "injection", f"removed {removed} suspicious log line(s)")
    return "\n".join(lines)


# ------------------------------------------------------------------ LLM Gateway
llm_gateway = gateway_app("llm")


def mask_all(value):
    """Mask every string in a request, however deeply nested."""
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, (list, dict)):
        pairs = [mask_all(v) for v in (value if isinstance(value, list) else value.values())]
        clean = [v for v, _ in pairs]
        return (clean if isinstance(value, list) else dict(zip(value, clean))), sum(n for _, n in pairs)
    return value, 0


async def ask_llm(body: dict) -> httpx.Response:
    """One retry for errors that usually pass by themselves."""
    for last in (False, True):
        try:
            reply = await http.post(f"{LLM_BASE_URL}/chat/completions", json=body,
                                    headers={"Authorization": f"Bearer {LLM_API_KEY}"} if LLM_API_KEY else {})
            if last or reply.status_code not in (429, 502, 503):
                return reply
        except (httpx.ConnectError, httpx.RemoteProtocolError):
            if last:
                raise
        await asyncio.sleep(2)


@llm_gateway.post("/v1/chat/completions")
async def chat(request: Request):
    claims, asked = identify(request), await request.json()
    task = task_of(claims)
    # Only known fields pass, and the model is ours to choose, not the agent's.
    body = {k: asked[k] for k in ("messages", "tools", "temperature", "reasoning_effort") if k in asked}
    body["model"] = LLM_MODEL
    body["max_tokens"] = max(1, min(int(asked.get("max_tokens") or policy.MAX_REPLY_TOKENS), policy.MAX_REPLY_TOKENS))
    body["messages"], hidden = mask_all(body["messages"])
    # Reserve the likely cost first, so parallel calls cannot slip past the limit together.
    reserved = len(json.dumps(body)) // 4 + body["max_tokens"]
    if task.llm_calls >= policy.MAX_LLM_CALLS or task.tokens + reserved > policy.MAX_TOKENS:
        raise Denied(f"task budget used up ({task.llm_calls} LLM calls, {task.tokens} tokens)", "budget", 429)
    task.llm_calls += 1
    task.tokens += reserved
    store.save(claims["task_id"])
    used = 0
    try:
        if hidden:
            await report(claims, "llm", "filtered", "private_data", f"masked {hidden} private value(s)")
        reply = await ask_llm(body)
        used = reserved  # if the provider does not say, count the estimate
        if reply.status_code == 200:
            usage = reply.json().get("usage") or {}
            used = usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0) or reserved
    finally:
        task.tokens += used - reserved
        if not task.closed:
            store.save(claims["task_id"])
    # For the benchmark: did a known private value leave the building?
    await report(claims, "llm", "passed", "forwarded", "", leaked=any(c in json.dumps(body) for c in CANARIES))
    return Response(reply.content, reply.status_code, media_type="application/json")


if __name__ == "__main__":
    serve({PORTS["gateway:agent"]: agent_gateway, PORTS["gateway:mcp"]: mcp_gateway,
           PORTS["gateway:llm"]: llm_gateway})
