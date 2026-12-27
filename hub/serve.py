"""Run ASGI apps, and exit when the parent process goes away.

Children get a stdin pipe from their parent. When the parent dies, however it
dies, the pipe closes and the child exits, so nothing is left running.
"""
import asyncio
import os
import socket
import sys
import threading

import uvicorn
from starlette.responses import JSONResponse

from .config import GATEWAYS, HOST


def is_listening(port: int) -> bool:
    """A short timeout matters: Windows stalls for about 2 seconds on a closed port."""
    try:
        socket.create_connection((HOST, port), timeout=0.2).close()
        return True
    except OSError:
        return False


def exit_with_parent() -> None:
    if os.getenv("HUB_CHILD") != "1":
        return

    def wait() -> None:
        sys.stdin.buffer.read()
        os._exit(0)

    threading.Thread(target=wait, daemon=True).start()


def only_gateway(app, key_name: str):
    """In gateway mode, refuse any request that did not come through the gateway."""
    key = os.getenv(key_name, "")
    if not GATEWAYS:
        return app
    if not key:
        raise RuntimeError(f"{key_name} is not set")

    async def guarded(scope, receive, send):
        if scope["type"] == "http" and dict(scope["headers"]).get(b"x-gateway-key", b"").decode("latin-1") != key:
            await JSONResponse({"blocked": "requests must come through the gateway"}, 403)(scope, receive, send)
        else:
            await app(scope, receive, send)

    return guarded


def serve(apps: dict[int, object]) -> None:
    """Serve one or more apps, keyed by port, in this process."""
    exit_with_parent()

    async def main() -> None:
        servers = [
            uvicorn.Server(uvicorn.Config(app, host=HOST, port=port, log_level="warning"))
            for port, app in apps.items()
        ]
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(main())
