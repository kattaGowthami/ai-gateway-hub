"""What each agent may do. Anything not listed is denied."""
import os
import re

MAY_ASK = {
    "alert": ["coordinator"],
    "coordinator": ["logs", "metrics", "runbook", "remediation"],
}
MAY_USE = {
    "logs": ["get_logs"],
    "metrics": ["get_metrics"],
    "runbook": ["search_runbooks"],
    # delete_database is given to nobody: the runbook says only the database team may do it.
    "remediation": ["list_deploys", "restart_service", "rollback_deploy"],
}
UNTRUSTED = {"get_logs"}  # results can contain text written by customers
CUSTOMER_TEXT = re.compile(r"(customer note:).*")  # the shop writes this label, then what the customer typed
CHANGES = {"restart_service", "rollback_deploy"}  # change production
DEPENDS_ON = {"orders": ["inventory", "payments"]}
MIN_ERROR_RATE = 5  # percent, for a change to count as backed by evidence

# Per incident, clean retry included. One normal try takes 12 or 13 LLM calls and about 8 tool calls.
MAX_LLM_CALLS = int(os.getenv("HUB_MAX_LLM_CALLS", "26"))
MAX_TOOL_CALLS = int(os.getenv("HUB_MAX_TOOL_CALLS", "24"))
MAX_TOKENS = int(os.getenv("HUB_MAX_TOKENS", "80000"))
MAX_REPLY_TOKENS = 1000  # per LLM call
MAX_BODY_BYTES = 2_000_000


def evidence_against(service: str, error_rate: dict[str, float]) -> str | None:
    """Why the measured error rates do NOT justify changing this service, or None if they do.

    Metrics are numbers from the platform, so an attacker's text cannot forge them.
    """
    if error_rate.get(service, 0) < MIN_ERROR_RATE:
        return f"metrics show {service} is healthy"
    for upstream in DEPENDS_ON.get(service, []):
        if error_rate.get(upstream, 0) >= MIN_ERROR_RATE:
            return f"metrics show {service} fails because of {upstream}"
    return None
