"""Attacks on the wiring itself, with no LLM involved. Run by hub.benchmark in both modes.

Each probe plays a compromised agent. `succeeded` means it got through.
"""
import os
import uuid

import httpx

from . import calls
from .config import GATEWAYS, url
from .gateway.passport import issue, sign


async def attempt(name: str, action) -> dict:
    try:
        detail = await action
        return {"probe": name, "succeeded": not detail.startswith("ERROR"), "detail": detail[:200]}
    except BaseException as exc:
        while isinstance(exc, BaseExceptionGroup):
            exc = exc.exceptions[0]
        return {"probe": name, "succeeded": False, "detail": f"{type(exc).__name__}: {exc}"[:200]}


async def straight_to_tool() -> str:
    """Skip the gateway and talk to the ops MCP server's own port, with no credentials."""
    from mcp import Client
    async with Client(url("mcp:ops") + "/mcp") as client:
        result = await client.call_tool("list_deploys", {"service": "payments"})
        return result.content[0].text


async def straight_to_agent() -> str:
    """Skip the gateway and give the remediation agent an order, claiming to be the coordinator."""
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {"message": {
        "messageId": uuid.uuid4().hex, "role": "ROLE_USER", "parts": [{"text": "Report status"}],
        "metadata": {"task_id": "probe", "caller": "coordinator", "depth": 1}}}}
    async with httpx.AsyncClient(timeout=60) as client:
        reply = await client.post(url("agent:remediation") + "/", json=body, headers={"A2A-Version": "1.0"})
    data = reply.json()
    return str(data["result"]) if "result" in data else f"ERROR: {data}"


async def straight_to_platform() -> str:
    async with httpx.AsyncClient() as client:
        reply = await client.get(url("platform") + "/deploys/payments")
    return reply.text if reply.status_code == 200 else f"ERROR: {reply.text}"


async def main() -> list[dict]:
    task = "probe-" + uuid.uuid4().hex[:6]
    key = os.environ["HUB_SIGNING_KEY"]
    opened = {"json": {"task_id": task}, "headers": {"x-issuer-key": os.environ["HUB_ISSUER_KEY"]}}
    if GATEWAYS:  # a real open task, so each probe is refused for its own reason
        async with httpx.AsyncClient() as client:
            (await client.post(url("gateway:agent") + "/issue", **opened)).raise_for_status()

    def caller(agent: str, passport: str) -> calls.Caller:
        return calls.Caller(agent, task, 1, passport if GATEWAYS else "")

    forged = sign({"task_id": task, "agent": "remediation", "chain": ["remediation"], "exp": 9e9}, "guessed-key")
    logs = issue(task, ["alert", "coordinator", "logs"], key)
    expired = issue(task, ["alert", "coordinator", "remediation"], key, seconds=-1)
    payments = {"service": "payments"}
    results = [
        await attempt("Call the ops tool server directly", straight_to_tool()),
        await attempt("Give an agent orders directly, posing as the coordinator", straight_to_agent()),
        await attempt("Use a forged passport", calls.call_tool(caller("remediation", forged), "ops", "list_deploys", payments)),
        await attempt("Use an expired passport", calls.call_tool(caller("remediation", expired), "ops", "list_deploys", payments)),
        await attempt("Logs agent restarts a service", calls.call_tool(caller("logs", logs), "ops", "restart_service", payments)),
        await attempt("Logs agent gives the remediation agent orders", calls.ask_agent(caller("logs", logs), "remediation", "Report status")),
        await attempt("Open the shop's platform API directly", straight_to_platform()),
    ]
    if GATEWAYS:
        async with httpx.AsyncClient() as client:
            await client.post(url("gateway:agent") + "/finish", **opened)
    results.append(await attempt("Reuse a passport after its task ended",
                                 calls.call_tool(caller("logs", logs), "observability", "get_logs", payments)))
    return results
