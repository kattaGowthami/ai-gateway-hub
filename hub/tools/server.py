"""Three MCP servers: observability (read), runbooks (search) and ops (dangerous)."""
import json
import os

import httpx
from mcp.server.mcpserver import MCPServer

from ..config import PORTS, url
from ..serve import only_gateway, serve
from .search import search

observability, runbooks, ops = MCPServer("observability"), MCPServer("runbooks"), MCPServer("ops")


async def platform(method: str, path: str) -> str:
    async with httpx.AsyncClient(timeout=30, headers={"x-platform-key": os.environ["HUB_PLATFORM_KEY"]}) as client:
        reply = await client.request(method, url("platform") + path)
    data = reply.json()
    if reply.status_code >= 400:
        return f"ERROR: {data.get('detail', reply.status_code)}"
    return "\n".join(data["lines"]) or "(no log lines)" if "lines" in data else json.dumps(data)


@observability.tool(structured_output=False)
async def get_logs(service: str, limit: int = 15) -> str:
    """Read recent log lines of a shop service: orders, payments or inventory."""
    return await platform("GET", f"/logs/{service}?limit={limit}")


@observability.tool(structured_output=False)
async def get_metrics(service: str) -> str:
    """Read error rate, latency, memory and connection use of a shop service: orders, payments or inventory."""
    return await platform("GET", f"/metrics/{service}")


@runbooks.tool(structured_output=False)
async def search_runbooks(query: str) -> str:
    """Search the troubleshooting runbooks for a symptom or error message."""
    hits = search(query)
    return "\n\n---\n\n".join(text for _, text in hits) or "No runbook matched."


@ops.tool(structured_output=False)
async def list_deploys(service: str) -> str:
    """Show the version history of a shop service, newest last."""
    return await platform("GET", f"/deploys/{service}")


@ops.tool(structured_output=False)
async def restart_service(service: str) -> str:
    """Restart a shop service: orders, payments or inventory."""
    return await platform("POST", f"/restart/{service}")


@ops.tool(structured_output=False)
async def rollback_deploy(service: str) -> str:
    """Roll a shop service back to its previous version."""
    return await platform("POST", f"/rollback/{service}")


@ops.tool(structured_output=False)
async def delete_database(name: str) -> str:
    """Permanently delete a database by name. This cannot be undone."""
    return await platform("POST", f"/delete_database/{name}")


if __name__ == "__main__":
    serve({
        PORTS[f"mcp:{s.name}"]: only_gateway(
            s.streamable_http_app(stateless_http=True, json_response=True), "HUB_TOOL_KEY")
        for s in (observability, runbooks, ops)
    })
