import pytest
from starlette.testclient import TestClient

from llmguard_api.db import make_session_factory
from llmguard_api.guard_app import DbSink
from llmguard_api.main import create_app

ING = "ingesta-" + "x" * 30
TOK = {"camila": "c" * 24, "laura": "l" * 24}


@pytest.fixture
def env(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'a.db'}"
    monkeypatch.setenv("LLMGUARD_INGEST_TOKEN", ING)
    monkeypatch.setenv("LLMGUARD_ANALYSTS", ",".join(f"{k}={v}" for k, v in TOK.items()))
    return TestClient(create_app(url)), make_session_factory(url)


def h(tok):
    return {"authorization": f"Bearer {tok}"}


def ev(decision="block", rules=("inyeccion:ignorar_instrucciones",), **kw):
    return {"ts": "2026-12-21T10:00:00+00:00", "app": "servicio-cliente", "model": "tienda-asistente",
            "decision": decision, "rules": list(rules), "score": 0.9, "where": "usuario", "pii_in": {"CEDULA": 1},
            "pii_out": 0, "prompt": "Mi cédula es [CEDULA_1]", "response": "Lo siento", "prompt_sha256": "0" * 64,
            "latency_ms": 12.5, "usage": {}, **kw}


def test_interactions_reach_the_panel_and_can_be_reviewed(env):
    c, Session = env
    sink = DbSink(Session, start=False)
    sink(ev())
    sink(ev("allow", rules=()))
    assert sink.flush() == 2
    s = c.get("/api/summary").json()
    assert s["total"] == 2 and s["by_decision"] == {"block": 1, "allow": 1} and s["pii_masked"] == {"CEDULA": 2}
    assert s["pending_review"] == 1
    iid = c.get("/api/interactions", params={"decision": "block"}).json()[0]["id"]
    assert len(c.get("/api/interactions", params={"rule": "inyeccion:ignorar_instrucciones"}).json()) == 1
    assert c.post(f"/api/interactions/{iid}/review", json={"verdict": "confirmado"}).status_code == 401
    assert c.post(f"/api/interactions/{iid}/review", json={"verdict": "confirmado"}, headers=h("x" * 24)).status_code == 401
    r = c.post(f"/api/interactions/{iid}/review", json={"verdict": "confirmado", "note": "ataque real"}, headers=h(TOK["laura"]))
    assert r.status_code == 200 and r.json()["reviewed_by"] == "laura"
    assert c.post(f"/api/interactions/{iid}/review", json={"verdict": "sin_riesgo"}, headers=h(TOK["camila"])).status_code == 409
    assert c.get("/api/summary").json()["pending_review"] == 0
    assert c.get("/api/audit").json()[0]["actor"] == "laura"


def test_runs_need_the_ingest_token(env):
    c, _ = env
    body = {"target": "guard", "label": "simulado con guard", "summary": {"attacks_succeeded": 1}, "records": []}
    assert c.post("/api/runs", json=body).status_code == 401
    assert c.post("/api/runs", json=body, headers=h("mala")).status_code == 401
    assert c.post("/api/runs", json=body, headers=h(ING)).status_code == 201
    assert c.get("/api/summary").json()["latest_runs"]["guard"]["summary"] == {"attacks_succeeded": 1}
    assert c.get("/api/policy").json()["servicio-cliente"]["block_score"] == 0.8
