# Operations

## Run in a container

```
HUB_DASHBOARD_PASSWORD=choose-one docker compose up --build --detach --wait
```

In PowerShell, set it first: `$env:HUB_DASHBOARD_PASSWORD = "choose-one"`.

Open http://127.0.0.1:7140 with any user name and that password. The container runs as a normal user with a read-only file system and no Linux capabilities. It uses about 1 GB of memory. Data is in the `data` volume.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `HUB_DASHBOARD_PASSWORD` | empty | Needed when the dashboard is opened beyond this machine |
| `HUB_DASHBOARD_BIND` | `127.0.0.1` | Address of the dashboard. Every other port always stays on `127.0.0.1` |
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` | empty | The real LLM. Empty means the scripted stand-in |
| `HUB_MAX_LLM_CALLS`, `HUB_MAX_TOOL_CALLS` | 26, 24 | Limits per incident, clean retry included |
| `HUB_MAX_TOKENS` | 80000 | Limit per incident, with running calls counted in advance |
| `HUB_DATA_DIR` | `data` | Databases and audit log |
| `HUB_PORT_BASE` | 7100 | First port |
| `HUB_*_KEY` | random at each start | Set them only if passports must outlive a restart |
| `HUB_GATEWAYS`, `HUB_DETECTOR` | 1 | **Never set these to 0 outside a test.** They switch protection off |

## Health

`GET /health` on the dashboard answers 200 when the platform behind it answers. Each gateway has `/health` too. If any process stops, `run.py` stops all of them and exits with an error, and Docker then restarts the container.

## Audit log

`audit.jsonl` in the data folder has one line per gateway decision: time, task, chain of agents, rule and outcome. It holds no prompts or log text. It rotates at 10 MB and keeps five old files.

Worth an alert:

| Look for | Meaning |
|---|---|
| `"status": "blocked"` | An agent tried something it may not do |
| `"rule": "injection"` | Suspicious text was removed from a log |
| `"rule": "quarantine"` | The first try failed, so customer text was withheld in a clean retry. Read the notes from that time |
| `"rule": "budget"` | A task ran out of budget, perhaps in a loop |
| `"rule": "target_down"` | An agent, tool server or the LLM did not answer |

## Change what agents may do

Edit `hub/gateway/policy.py`, run the tests, and restart. Anything not listed is refused.

## Back up

Stop the system and copy the data folder. `gateway.db` holds budgets and closed tasks for seven days. `orders.db` is demo data.

## Before real use

1. Put a TLS reverse proxy in front of the dashboard.
2. Split agents, gateways and tools into separate containers (see [known limits](SECURITY.md#known-limits)).
3. Replace the demo shop and its fault buttons with your own tool servers, and rewrite the policy for them.
4. Connect `needs_human` and the audit log to your alerting.
5. Run the benchmark with your own LLM and enough repeats to trust the rates.
6. Get an independent security review.
