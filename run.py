"""Start everything: python run.py [--no-gateways]   (Ctrl+C stops everything)"""
import os
import secrets
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

if "--no-gateways" in sys.argv:
    os.environ["HUB_GATEWAYS"] = "0"

from hub.config import AGENTS, GATEWAYS, LLM_API_KEY, LLM_IS_SCRIPTED, LLM_MODEL, MCP_SERVERS, PORTS, SERVICES, derive, url
from hub.serve import is_listening

KEYS = ["HUB_SIGNING_KEY", "HUB_ISSUER_KEY", "HUB_AGENT_KEY", "HUB_TOOL_KEY", "HUB_EVENT_KEY", "HUB_PLATFORM_KEY"]
CHECKS = ["platform", "scripted-llm", "dashboard", *SERVICES,
          *(f"mcp:{s}" for s in MCP_SERVERS), *(f"agent:{a}" for a in AGENTS),
          *(f"gateway:{g}" for g in ("agent", "mcp", "llm") if GATEWAYS)]


def processes() -> dict[str, dict]:
    """Every process, with only the secrets it needs. Agents get neither the signing key nor the LLM key."""
    key = {name: os.getenv(name) or secrets.token_hex(32) for name in KEYS}
    agents_events = derive(key["HUB_EVENT_KEY"], "agents")
    llm = {"LLM_API_KEY": LLM_API_KEY}
    found = {
        "hub.shop.platform": {"HUB_PLATFORM_KEY": key["HUB_PLATFORM_KEY"]},
        "hub.scripted_llm": {},
        "hub.tools.server": {"HUB_PLATFORM_KEY": key["HUB_PLATFORM_KEY"], "HUB_TOOL_KEY": key["HUB_TOOL_KEY"]},
        **{f"hub.agents.server {a}": {"HUB_AGENT_KEY": derive(key["HUB_AGENT_KEY"], a), "HUB_EVENT_KEY": agents_events,
                                      **({} if GATEWAYS else llm)} for a in AGENTS},
        "hub.dashboard.app": {k: key[k] for k in ("HUB_ISSUER_KEY", "HUB_EVENT_KEY", "HUB_PLATFORM_KEY")}
                             | {"HUB_DASHBOARD_PASSWORD": os.getenv("HUB_DASHBOARD_PASSWORD", "")},
    }
    if GATEWAYS:
        found["hub.gateway.server"] = {k: key[k] for k in ("HUB_SIGNING_KEY", "HUB_ISSUER_KEY", "HUB_AGENT_KEY", "HUB_TOOL_KEY")
                                       } | {"HUB_EVENT_KEY": derive(key["HUB_EVENT_KEY"], "gateway")} | llm
    return found


def not_listening() -> list[str]:
    with ThreadPoolExecutor(len(CHECKS)) as pool:
        up = list(pool.map(lambda name: is_listening(PORTS[name]), CHECKS))
    return [name for name, ok in zip(CHECKS, up) if not ok]


def main() -> int:
    free = not_listening()
    busy = [name for name in CHECKS if name not in free]
    if busy:
        print(f"Already in use: {', '.join(busy)}. Stop the other copy, or set HUB_PORT_BASE.")
        return 1
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # docker stop
    hidden = {name: "" for name in [*KEYS, "LLM_API_KEY", "HUB_DASHBOARD_PASSWORD"]}
    procs = {name: subprocess.Popen([sys.executable, "-m", *name.split()], stdin=subprocess.PIPE,
                                    env={**os.environ, "HUB_CHILD": "1", **hidden, **secret})
             for name, secret in processes().items()}
    try:
        deadline = time.time() + 90
        while waiting := not_listening():
            dead = [name for name, p in procs.items() if p.poll() is not None]
            if dead or time.time() > deadline:
                print(f"Startup failed. Stopped: {dead or 'none'}. Not answering: {waiting}")
                return 1
            time.sleep(0.2)
        print(f"LLM: {'scripted stand-in (not a real LLM)' if LLM_IS_SCRIPTED else LLM_MODEL}")
        print("Gateways: " + ("ON" if GATEWAYS else "OFF (insecure baseline)"))
        print(f"AI Gateway Hub is ready: {url('dashboard')}", flush=True)
        while all(p.poll() is None for p in procs.values()):
            time.sleep(0.5)
        print(f"Stopped unexpectedly: {[name for name, p in procs.items() if p.poll() is not None]}. Shutting down.")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs.values():
            p.stdin.close()


if __name__ == "__main__":
    sys.exit(main())
