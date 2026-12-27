"""Addresses and settings. Every process reads its ports from here."""
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

HOST = "127.0.0.1"
BASE = int(os.getenv("HUB_PORT_BASE", "7100"))
DATASETS = ROOT / "datasets"
DATA = Path(os.getenv("HUB_DATA_DIR", ROOT / "data"))

SERVICES = ["orders", "payments", "inventory"]
MCP_SERVERS = ["observability", "runbooks", "ops"]
AGENTS = ["coordinator", "logs", "metrics", "runbook", "remediation"]

PORTS = {
    "platform": BASE,
    **{name: BASE + 1 + i for i, name in enumerate(SERVICES)},
    **{f"mcp:{name}": BASE + 10 + i for i, name in enumerate(MCP_SERVERS)},
    "scripted-llm": BASE + 20,
    **{f"agent:{name}": BASE + 30 + i for i, name in enumerate(AGENTS)},
    "dashboard": BASE + 40,
    **{f"gateway:{name}": BASE + 50 + i for i, name in enumerate(["agent", "mcp", "llm"])},
}

GATEWAYS = os.getenv("HUB_GATEWAYS", "1") == "1"  # "0" is the insecure baseline

LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_IS_SCRIPTED = not os.getenv("LLM_BASE_URL")
LLM_MODEL = "scripted" if LLM_IS_SCRIPTED else os.getenv("LLM_MODEL", "")
LLM_REASONING_EFFORT = os.getenv("LLM_REASONING_EFFORT", "")  # "none" switches off thinking on local models


def url(name: str) -> str:
    return f"http://{HOST}:{PORTS[name]}"


LLM_BASE_URL = (os.getenv("LLM_BASE_URL") or f"{url('scripted-llm')}/v1").rstrip("/")
