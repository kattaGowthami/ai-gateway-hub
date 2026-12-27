"""Serve one agent as its own process and A2A server:  python -m hub.agents.server logs"""
import sys

from a2a.helpers import get_message_text, new_text_message
from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill
from starlette.applications import Starlette

from ..calls import Caller
from ..config import AGENTS, PORTS, url
from ..serve import only_gateway, serve
from .agent import PROMPTS, run_agent


class Executor(AgentExecutor):
    def __init__(self, name: str) -> None:
        self.name = name

    async def execute(self, context, event_queue) -> None:
        meta = context.message.metadata
        caller = Caller(self.name, str(meta["task_id"]), int(meta["depth"]),
                        str(meta["passport"]) if "passport" in meta else "")
        answer = await run_agent(caller, get_message_text(context.message))
        await event_queue.enqueue_event(new_text_message(answer, context_id=context.context_id))

    async def cancel(self, context, event_queue) -> None:
        raise NotImplementedError("agents answer in one message, so there is nothing to cancel")


def build(name: str) -> Starlette:
    card = AgentCard(
        name=name, description=PROMPTS[name], version="0.1.0",
        supported_interfaces=[AgentInterface(url=url(f"agent:{name}"), protocol_binding="JSONRPC", protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["text/plain"], default_output_modes=["text/plain"],
        skills=[AgentSkill(id=name, name=name, description=PROMPTS[name], tags=["incident-response"])])
    handler = DefaultRequestHandler(agent_executor=Executor(name), task_store=InMemoryTaskStore(), agent_card=card)
    return Starlette(routes=[*create_agent_card_routes(card), *create_jsonrpc_routes(handler, "/")])


if __name__ == "__main__":
    name = sys.argv[1]
    if name not in AGENTS:
        sys.exit(f"unknown agent, expected one of {AGENTS}")
    serve({PORTS[f"agent:{name}"]: only_gateway(build(name), "HUB_AGENT_KEY")})
