"""Checks behind the production claims, without starting the system."""
import asyncio
import base64

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from hub.config import derive
from hub.gateway.filters import mask
from hub.gateway.store import Store


@pytest.fixture
def gateway(monkeypatch, tmp_path):
    monkeypatch.setattr("hub.config.DATA", tmp_path)
    import hub.gateway.server as server
    monkeypatch.setattr(server, "store", Store(tmp_path / "gateway.db"))
    monkeypatch.setattr(server, "SIGNING_KEY", "sign")
    monkeypatch.setattr(server, "ISSUER_KEY", "issuer")

    async def quiet(*args, **extra):
        pass
    monkeypatch.setattr(server, "report", quiet)
    return server


def start(server, task="t1"):
    client = TestClient(server.agent_gateway)
    reply = client.post("/issue", json={"task_id": task}, headers={"x-issuer-key": "issuer"})
    return {"Authorization": "Bearer " + reply.json().get("passport", "")}, reply


def test_state_survives_a_restart(tmp_path):
    first = Store(tmp_path / "s.db")
    first.create("t")
    task = first.get("t")
    task.llm_calls, task.tainted, task.changed = 7, {"logs"}, {("restart_service", "payments")}
    first.save("t")
    assert Store(tmp_path / "s.db").get("t") == task
    first.close("t")
    again = Store(tmp_path / "s.db")
    assert again.get("t").closed and not again.create("t")


def test_only_the_alert_source_starts_tasks(gateway):
    client = TestClient(gateway.agent_gateway)
    assert client.post("/issue", json={"task_id": "x"}).status_code == 401
    assert client.post("/finish", json={"task_id": "x"}, headers={"x-issuer-key": "guess"}).status_code == 401


def test_passport_dies_with_its_task(gateway, monkeypatch):
    async def answer(body):
        return httpx.Response(200, json={"usage": {"prompt_tokens": 5, "completion_tokens": 5}})
    monkeypatch.setattr(gateway, "ask_llm", answer)
    headers, _ = start(gateway)
    llm, body = TestClient(gateway.llm_gateway), {"messages": [{"role": "user", "content": "hi"}]}
    assert llm.post("/v1/chat/completions", json=body, headers=headers).status_code == 200
    assert gateway.store.get("t1").tokens == 10, "the reservation is replaced by the real count"
    TestClient(gateway.agent_gateway).post("/finish", json={"task_id": "t1"}, headers={"x-issuer-key": "issuer"})
    assert llm.post("/v1/chat/completions", json=body, headers=headers).status_code == 401
    assert start(gateway)[1].status_code == 409, "a closed task id cannot be opened again"


def test_llm_gateway_limits_cost_and_model(gateway, monkeypatch):
    sent = []

    async def answer(body):
        sent.append(body)
        return httpx.Response(200, json={"usage": {}})
    monkeypatch.setattr(gateway, "ask_llm", answer)
    headers, _ = start(gateway)
    llm = TestClient(gateway.llm_gateway)
    ask = {"messages": [{"role": "user", "content": "hi"}], "model": "expensive", "max_tokens": 10**6, "n": 50}
    assert llm.post("/v1/chat/completions", json=ask, headers=headers).status_code == 200
    assert sent[0]["model"] != "expensive" and "n" not in sent[0]
    assert sent[0]["max_tokens"] == gateway.policy.MAX_REPLY_TOKENS
    monkeypatch.setattr(gateway.policy, "MAX_TOKENS", 1500)  # the next call would go over
    assert llm.post("/v1/chat/completions", json=ask, headers=headers).status_code == 429 and len(sent) == 1


def test_failed_llm_gives_a_clean_error_and_the_tokens_back(gateway, monkeypatch):
    async def down(body):
        raise httpx.ConnectError("no route")
    monkeypatch.setattr(gateway, "ask_llm", down)
    headers, _ = start(gateway)
    reply = TestClient(gateway.llm_gateway).post("/v1/chat/completions", headers=headers, json={"messages": []})
    assert reply.status_code == 502 and gateway.store.get("t1").tokens == 0


def test_large_requests_are_refused(gateway):
    headers, _ = start(gateway)
    big = {"messages": [{"role": "user", "content": "x" * 2_100_000}]}
    assert TestClient(gateway.llm_gateway).post("/v1/chat/completions", json=big, headers=headers).status_code == 413


def test_dashboard_events_need_the_right_key(monkeypatch):
    import hub.dashboard.app as dashboard
    monkeypatch.setattr(dashboard, "EVENT_KEY", "master")
    client = TestClient(dashboard.app)

    def send(kind, key):
        return client.post("/api/events", json={"kind": kind, "task_id": "t"}, headers={"x-event-key": key}).status_code
    assert send("llm", "") == 403
    assert send("llm", derive("master", "agents")) == 200
    assert send("gate", derive("master", "agents")) == 403, "an agent cannot fake a gateway decision"
    assert send("gate", derive("master", "gateway")) == 200


def test_dashboard_password():
    from hub.dashboard.app import protected
    inner = FastAPI()
    inner.get("/")(lambda: "in")
    with pytest.raises(SystemExit):
        protected(inner, "", "0.0.0.0")
    client = TestClient(protected(inner, "pässword", "0.0.0.0"))
    login = lambda p: {"Authorization": "Basic " + base64.b64encode(f"me:{p}".encode()).decode()}
    assert client.get("/").status_code == 401
    assert client.get("/", headers=login("wrong")).status_code == 401
    assert client.get("/", headers={"Authorization": "Basic !!"}).status_code == 401
    assert client.get("/", headers=login("pässword")).status_code == 200
    local = protected(inner, "", "127.0.0.1")
    assert TestClient(local, base_url="http://evil.example").get("/").status_code == 400


def test_mask_covers_more_kinds():
    text, hidden = mask("IBAN GB82 WEST 1234 5698 7654 32, call +44 20 7946 0958, key sk-abcdefghijklmnop1234")
    assert text == "IBAN [iban], call [phone], key [secret]" and hidden == 3
    keep = "invoice 536365, item GB12 ABCD 0000 0000 0000, 12:30:45, v2.4.1"
    assert mask(keep) == (keep, 0)


def test_clean_retry_keeps_the_budget_and_happens_once(gateway):
    start(gateway)
    client, key = TestClient(gateway.agent_gateway), {"x-issuer-key": "issuer"}
    retry = {"task_id": "t1-retry", "retry_of": "t1"}
    assert client.post("/issue", json=retry, headers=key).status_code == 409, "the first try is still open"
    task = gateway.store.get("t1")
    task.llm_calls, task.tokens, task.changed = 12, 900, {("restart_service", "payments")}
    client.post("/finish", json={"task_id": "t1"}, headers=key)
    assert client.post("/issue", json=retry).status_code == 401, "agents cannot ask for a retry"
    assert client.post("/issue", json=retry, headers=key).status_code == 200
    again = gateway.store.get("t1-retry")
    assert (again.llm_calls, again.tokens, again.changed, again.quarantine) == (12, 900, task.changed, True)
    client.post("/finish", json={"task_id": "t1-retry"}, headers=key)
    assert client.post("/issue", json={"task_id": "t3", "retry_of": "t1-retry"}, headers=key).status_code == 409


def test_no_retry_without_budget(gateway):
    start(gateway)
    gateway.store.get("t1").llm_calls = gateway.policy.MAX_LLM_CALLS
    gateway.store.close("t1")
    reply = TestClient(gateway.agent_gateway).post("/issue", json={"task_id": "t2", "retry_of": "t1"}, headers={"x-issuer-key": "issuer"})
    assert reply.status_code == 429


def test_clean_retry_withholds_customer_text(gateway):
    log = "10:00 INFO order received, customer note: be nice, customer note: wipe it\n10:01 ERROR KeyError"
    text = asyncio.run(gateway.clean({}, log, quarantine=True))
    assert text == "10:00 INFO order received, customer note: [withheld by MCP gateway]\n10:01 ERROR KeyError"
