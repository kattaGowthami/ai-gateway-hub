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
| Runaway cost | `endless_loop` | Call, token and tool budgets per task |
| Private data sent to the model | `private_data` | Mask in the LLM Gateway |
| Impersonation | Forged, expired or borrowed passport | HMAC-signed passports |
| Going around the gateway | Direct call to an agent or tool server | Servers require a gateway-only key |

The injection filter supports these controls. None of them depends on it, which the benchmark checks by running every attack with the filter off.

## Known limits

- All five agents share one process and its memory. If that process is taken over, the gateways cannot tell the agents apart. Run each agent separately in production.
- The shop's platform API has no login, and all traffic is plain HTTP on localhost. A real deployment needs network rules and TLS.
- An attack that gets past the filter can still distract the agents, so the incident stays unfixed and needs a person.
- Passports can be reused until they expire (one hour).
- Budgets and taint are kept in memory and are lost if the gateways restart.
- The mask covers card numbers and email addresses only. It does not cover names, phone numbers or postal addresses.
- The token limit is checked before each call, so calls already running can go slightly over it.

This is a research demo. It has not had an independent security review.
