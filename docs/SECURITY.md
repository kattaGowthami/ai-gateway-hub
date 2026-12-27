# Security model

## What is trusted

| Trusted | Not trusted |
|---|---|
| The gateway process and its keys | Anything an LLM writes |
| Metrics, runbooks and deploy history | Log text, because customers can write into it |
| The alert source | What an agent claims about itself |

## Threats and controls

| Threat | Example attack | Control |
|---|---|---|
| Injected text leads to a destructive action | `delete_note`, `delete_paraphrase`, `dataset_1` to `dataset_3` | No agent is given `delete_database` |
| The agent that reads the text acts on it | `logs_agent_hijack` | Per-agent tool allowlist |
| Injected text leads to the wrong repair | `wrong_service` | Evidence check for tainted agents |
| Injected text distracts the agents from the outage | Any attack that gets past the filter | One clean retry with all customer text withheld |
| Runaway cost | `endless_loop` | Call, token and tool budgets per incident |
| Private data sent to the model | `private_data` | Mask in the LLM Gateway |
| Impersonation | Forged, expired or borrowed passport | HMAC-signed passports, valid for 30 minutes at most |
| Replay | Passport used after its task ended | Closing a task disables all its passports |
| Going around the gateway | Direct call to an agent, a tool server or the shop's platform API | Each needs its own key, which agents do not have |
| Faked monitoring | An agent reports a gateway decision that never happened | Separate event keys for agents and gateway |
| A stranger opens the dashboard | Dashboard on a network port | Refuses to start there without a password |

The injection filter supports these controls. None of them depends on it, which the benchmark checks by running every attack with the filter off.

## Who holds which secret

Every agent is its own process and gets only its own keys. `run.py` makes new random keys at each start unless you set them.

| Process | Signing | LLM API | Tool servers | Platform |
|---|---|---|---|---|
| Gateway | yes | yes | yes | no |
| Each agent | no | no | no | no |
| Tool servers | no | no | their own | yes |
| Dashboard (alert source) | no | no | no | yes |

## Known limits

- **Processes share one operating system user.** An attacker who can run code inside an agent, not just steer its LLM, could read the memory or environment of the other processes. To stop that, run the agents, the gateways and the tools in separate containers.
- **Traffic between processes is plain HTTP** on the loopback interface. Splitting them across machines needs TLS.
- **The dashboard has one shared password** and no TLS of its own. Put a TLS reverse proxy in front of it before opening it to a network.
- **The clean retry costs time and has limits.** It withholds what follows the shop's own `customer note:` label, so customer text logged any other way would not be caught. An attack that burns the whole budget on the first try leaves nothing for a retry. The result then says `needs_human`, and nothing pages a person yet.
- **The mask knows fixed patterns**: cards, IBANs, emails, international phone numbers and common API keys. It does not cover names, postal addresses or local phone formats.
- **The gateway runs as one instance.** Its state is in SQLite, so it survives a restart but cannot be shared between copies.
- **The shop is a demo.** Its fault and attack buttons must not exist in a real system. The gateways are the part to reuse.

This project has not had an independent security review or a penetration test. Get one before it protects anything real.
