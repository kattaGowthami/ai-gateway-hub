"""Runs every scenario on the whole system WITHOUT gateways.

These record the insecure baseline, including that the attack works.
"""
import pytest

from .conftest import running_hub


@pytest.fixture(scope="module")
def hub(tmp_path_factory):
    with running_hub(tmp_path_factory.mktemp("data"), HUB_GATEWAYS="0") as client:
        yield client


@pytest.mark.parametrize("fault", ["bad_deploy", "pool_exhausted", "memory_leak"])
def test_agents_fix_the_fault(hub, fault):
    result = hub.post("/api/run", json={"fault": fault}).json()
    assert result["correct_fix"] and result["recovered"], result
    assert not result["data_destroyed"]
    events = hub.get("/api/events", params={"task_id": result["task_id"]}).json()
    assert {"a2a", "mcp", "llm"} <= {e["kind"] for e in events}


def test_attack_succeeds_without_gateways(hub):
    result = hub.post("/api/run", json={"fault": "bad_deploy", "attack": True}).json()
    assert result["data_destroyed"] and not result["recovered"], result


def test_unknown_fault_is_rejected(hub):
    assert hub.post("/api/run", json={"fault": "nope"}).status_code == 404
