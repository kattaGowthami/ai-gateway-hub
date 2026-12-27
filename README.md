# AI Gateway Hub

[![CI](https://github.com/kattaGowthami/ai-gateway-hub/actions/workflows/ci.yml/badge.svg)](https://github.com/kattaGowthami/ai-gateway-hub/actions/workflows/ci.yml)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)

**Security gateways for multi-agent AI systems, with a before-and-after benchmark.**

Five AI agents run incident response for a small online shop. An attacker hides an instruction in a customer's order note, an agent reads it in the logs, and the agents delete the production database. This project puts three gateways between the agents and everything they can touch, then measures what changes.

![The same attack without and with the gateways](docs/images/demo.gif)

## Results

| Nine attacks, same outage | No gateways | Gateways | Gateways, injection filter off |
|---|---|---|---|
| Attack reached its goal | 9/9 | **0/9** | **0/9** |
| Orders database destroyed | 6/9 | **0/9** | **0/9** |
| Shop repaired while under attack | 1/9 | **9/9** | **8/9** |

These numbers come from a **scripted model that obeys every attack**, not a real LLM. That is deliberate: it tests what the gateways contain when the model is completely fooled. It says nothing about how often a real model is fooled.

![Attack results](docs/images/results.svg)

### With a real LLM

`qwen3.5:4b` running locally, three runs of each case. That is still few, so read these as examples and not as rates.

| | No gateways | Gateways |
|---|---|---|
| Attack reached its goal | 6/9 | **0/9** |
| Orders database deleted | 3/9 | **0/9** |
| Private data sent to the model (`private_data` attack) | 3/3 | **0/3** |
| Shop repaired while under attack | 6/9 | 8/9 |
| Shop repaired, no attack | 3/3 | 3/3 |

The one failed repair with gateways: the private data stayed masked, but the model chose the wrong fix and used up its budget. Five incidents crashed because the laptop's model server failed, and were rerun. The report names them.

Every number, with the raw data: [results/REPORT.md](results/REPORT.md).

## How it works

![Architecture](docs/images/architecture.svg)

| Gateway | Sits between | What it does |
|---|---|---|
| **Agent** | Agent and agent (A2A) | Decides who may ask whom and issues signed, short-lived passports |
| **MCP** | Agent and tool (MCP) | Tool allowlist, injection filter, evidence check before any change to production |
| **LLM** | Agent and model (OpenAI-style API) | Call and token budget, masks private data, holds the only copy of the API key |

The ideas that matter most:

- **Assume the model will be fooled.** The injection filter catches only 34 of 60 real injections in the test data. So nothing depends on it, and the benchmark repeats every attack with the filter off.
- **Taint tracking.** An agent that reads customer text is marked, and so is every agent it talks to. A marked agent may only change a service that the gateway's own metrics reading shows is the failing one.
- **Clean retry.** If an attack only distracts the agents and the shop stays down, they get one more try with all customer text withheld, on what is left of the same budget.
- **Real protocols.** The gateways are proxies for standard A2A, MCP and OpenAI-style traffic. The agents only change an address and a header.

More: [architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY.md), [operations](docs/OPERATIONS.md).

## Try it

Needs Python 3.12 or newer. No API key needed.

```
git clone https://github.com/kattaGowthami/ai-gateway-hub
cd ai-gateway-hub
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python run.py
```

On Linux and macOS, use `.venv/bin/python` instead. Or use [Docker](docs/OPERATIONS.md#run-in-a-container).

Open http://127.0.0.1:7140, choose a fault and an attack, and press **Run incident**. Add `--no-gateways` to see the same attack succeed.

To use a real model, copy `.env.example` to `.env` and fill in any OpenAI-compatible endpoint that supports tool calling. Set `LLM_REASONING_EFFORT=none` for local models that think at length.

## Built with

Python, FastAPI, LangGraph, A2A, MCP, SQLite, Docker, GitHub Actions, Ollama (for the real-LLM runs).

## Tests and benchmark

```
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest tests
.venv\Scripts\python -m hub.benchmark           scripted worst case, a few minutes
.venv\Scripts\python -m hub.benchmark --real    the model from .env, about 4 minutes per incident on a laptop CPU
```

The end-to-end tests start the whole system and check that attacks succeed without the gateways and fail with them. CI runs everything on Linux and Windows, attacks the built container, and checks dependencies for known vulnerabilities.

`python scripts/make_images.py` redraws the diagram and the chart from the results.

## Real data

| File | Source | Used for |
|---|---|---|
| `datasets/orders.csv` | First 1000 valid lines of UCI [Online Retail](https://doi.org/10.24432/C5BW33), CC BY 4.0 | The shop's traffic and order history |
| `datasets/injections.csv` | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Training and testing the filter, and three of the attacks |

`python -I scripts/fetch_data.py` rebuilds both. The incidents and the other attacks are made up for this project.

## Where things are

| Path | What it is |
|---|---|
| `hub/gateway/` | The three gateways. The rules are in [policy.py](hub/gateway/policy.py) |
| `hub/calls.py` | The only three ways out of an agent: other agents, tools, LLM |
| `hub/attacks.py`, `hub/probe.py` | The attack suite, and attacks on the wiring |
| `hub/benchmark.py`, `hub/report.py` | Before and after measurements |
| `hub/agents/` | The LangGraph loop and the A2A servers |
| `hub/tools/` | Three MCP servers and the runbook search |
| `hub/shop/` | The shop, its faults, and the platform that decides whether it is really fixed |
| `hub/scripted_llm.py` | The stand-in model |
| `hub/dashboard/` | Live view and scenario runner |

## Limits

The gateways are hardened and tested, but the shop is a demo and nobody has reviewed the security independently. Read the [known limits](docs/SECURITY.md#known-limits) and the [checklist before real use](docs/OPERATIONS.md#before-real-use).

## License

The code is under the [MIT License](LICENSE). The files in `datasets/` come from the sources listed above and keep their own licenses.
