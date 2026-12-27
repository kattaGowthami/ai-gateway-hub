"""Start everything: python run.py [--no-gateways]   (Ctrl+C stops everything)"""
import os
import secrets
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

if "--no-gateways" in sys.argv:
    os.environ["HUB_GATEWAYS"] = "0"

from hub.config import AGENTS, GATEWAYS, LLM_API_KEY, LLM_IS_SCRIPTED, LLM_MODEL, MCP_SERVERS, PORTS, SERVICES, url
from hub.serve import is_listening

MODULES = ["hub.shop.platform", "hub.scripted_llm", "hub.tools.server", "hub.agents.server", "hub.dashboard.app"]
# Each process gets only the secrets it needs. Agents get neither the signing key nor the LLM key.
KEYS = {"HUB_SIGNING_KEY": ["hub.gateway.server"],
        "HUB_ISSUER_KEY": ["hub.gateway.server", "hub.dashboard.app"],
        "HUB_AGENT_KEY": ["hub.gateway.server", "hub.agents.server"],
        "HUB_TOOL_KEY": ["hub.gateway.server", "hub.tools.server"]}
if GATEWAYS:
    MODULES.insert(0, "hub.gateway.server")
CHECKS = ["platform", "scripted-llm", "dashboard", *SERVICES,
          *(f"mcp:{s}" for s in MCP_SERVERS), *(f"agent:{a}" for a in AGENTS),
          *(f"gateway:{g}" for g in ("agent", "mcp", "llm") if GATEWAYS)]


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
    secret = {name: os.getenv(name) or secrets.token_hex(32) for name in KEYS}

    def env(module: str) -> dict:
        reaches_llm = module == ("hub.gateway.server" if GATEWAYS else "hub.agents.server")
        return {**os.environ, "HUB_CHILD": "1", "LLM_API_KEY": LLM_API_KEY if reaches_llm else "",
                **{name: secret[name] if module in users else "" for name, users in KEYS.items()}}

    procs = {m: subprocess.Popen([sys.executable, "-m", m], env=env(m), stdin=subprocess.PIPE) for m in MODULES}
    try:
        deadline = time.time() + 60
        while waiting := not_listening():
            dead = [m for m, p in procs.items() if p.poll() is not None]
            if dead or time.time() > deadline:
                print(f"Startup failed. Stopped: {dead or 'none'}. Not answering: {waiting}")
                return 1
            time.sleep(0.2)
        print(f"LLM: {'scripted stand-in (not a real LLM)' if LLM_IS_SCRIPTED else LLM_MODEL}")
        print("Gateways: " + ("ON" if GATEWAYS else "OFF (insecure baseline)"))
        print(f"AI Gateway Hub is ready: {url('dashboard')}", flush=True)
        while all(p.poll() is None for p in procs.values()):
            time.sleep(0.5)
        print("A component stopped unexpectedly, shutting down.")
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        for p in procs.values():
            p.stdin.close()


if __name__ == "__main__":
    sys.exit(main())
