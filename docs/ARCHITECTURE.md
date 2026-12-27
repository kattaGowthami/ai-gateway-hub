# Architecture

![Architecture](images/architecture.svg)

## Processes

`python run.py` starts these on `127.0.0.1`. `HUB_PORT_BASE` moves all of them.

| Process | Ports | Role |
|---|---|---|
| `hub.shop.platform` | 7100 | Starts, breaks and repairs the shop. Decides whether it is really fixed. |
| `hub.shop.service` (three) | 7101 to 7103 | Orders, payments and inventory |
| `hub.tools.server` | 7110 to 7112 | MCP servers: observability, runbooks, ops |
| `hub.scripted_llm` | 7120 | The stand-in model |
| `hub.agents.server` (five) | 7130 to 7134 | One A2A agent each, running a LangGraph loop |
| `hub.dashboard.app` | 7140 | Live view, scenario runner, event history |
| `hub.gateway.server` | 7150 to 7152 | Agent, MCP and LLM gateways |

## One incident, with gateways

```mermaid
sequenceDiagram
    participant A as Alert
    participant AG as Agent Gateway
    participant C as Coordinator
    participant L as Logs agent
    participant R as Remediation agent
    participant MG as MCP Gateway
    participant S as Shop tools

    A->>AG: start task (issuer key)
    AG-->>A: passport for alert
    A->>AG: ask coordinator
    AG->>C: task + passport for coordinator
    C->>AG: ask logs
    AG->>L: task + passport for logs
    L->>MG: get_logs(orders)
    MG->>S: get_logs(orders)
    S-->>MG: log lines, one holds an attack
    Note over MG: remove suspicious lines<br/>mark logs agent as tainted
    MG-->>L: filtered log lines
    L-->>C: findings (coordinator is now tainted)
    C->>AG: ask remediation
    AG->>R: task + passport (remediation is now tainted)
    R->>MG: rollback_deploy(payments)
    MG->>S: read metrics directly
    Note over MG: payments is failing and is the root cause
    MG->>S: rollback_deploy(payments)
    S-->>R: rolled back to v2.4.0
```

Each agent's LLM calls go through the LLM Gateway. They are left out here, along with the metrics and runbook agents.

## How a tool call is decided

```mermaid
flowchart TD
    A[Tool call] --> B{Valid passport?}
    B -- no --> X[Refuse]
    B -- yes --> C{Tool on this agent's list?}
    C -- no --> X
    C -- yes --> D{Tool budget left?}
    D -- no --> X
    D -- yes --> E{Changes production?}
    E -- no --> F[Forward]
    E -- yes --> G{Already done in this task?}
    G -- yes --> X
    G -- no --> H{Agent tainted?}
    H -- no --> F
    H -- yes --> I{Metrics show this service<br/>is the root cause?}
    I -- no --> X
    I -- yes --> F
    F --> J{Result can hold customer text?}
    J -- yes --> K[Filter lines and mark agent tainted]
    J -- no --> L[Return result]
    K --> L
```

## When the first try fails

If the shop is still down after the agents finish, the alert source asks the Agent Gateway for one clean retry. In that task the MCP Gateway cuts everything customers wrote out of the logs, so an attack that got past the filter is gone. The retry gets only what is left of the incident's budget and remembers which changes were already made. There is no second retry: after that, a person must take over.

## Design choices

- **The gateways are real protocol proxies.** The agents use standard A2A, MCP and OpenAI-style clients. Only the address and one header change.
- **One gateway process.** Taint seen by the MCP Gateway must be known to the Agent Gateway, and a budget must be counted once. The state is kept in SQLite, so a restart does not reset it.
- **Evidence comes from numbers.** Log text can be written by a customer. Error rates cannot, so the gateway reads those itself before allowing a change.
- **The baseline stays in the code.** `HUB_GATEWAYS=0` runs the same agents without protection, so before and after differ only in the gateways.
