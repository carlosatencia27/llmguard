"""API del panel de LLMGuard (no es el guard: este solo lee lo que el guard registró y recibe corridas de red teaming).

Secretos (variable o archivo NAME_FILE; nunca en el repositorio):
- LLMGUARD_INGEST_TOKEN: para subir corridas de red teaming.
- LLMGUARD_ANALYSTS: "nombre=token,…". Revisar una interacción exige token de analista; la identidad sale del token.
"""
from __future__ import annotations

import hmac
import os
from collections import Counter
from pathlib import Path
from typing import Literal

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .db import Audit, Interaction, Run, aware, make_session_factory, now
from .secrets_io import bearer, pairs, secret

HOME = Path(os.environ.get("LLMGUARD_HOME", Path(__file__).resolve().parents[2]))
MAX_RECORDS = 2000


class RunIn(BaseModel):
    target: Literal["directo", "guard"]
    label: str = Field(min_length=1, max_length=120)
    summary: dict
    records: list[dict] = Field(max_length=MAX_RECORDS)


class ReviewIn(BaseModel):
    verdict: Literal["confirmado", "falso_positivo", "sin_riesgo"]
    note: str = Field(default="", max_length=500)


def create_app(database_url: str | None = None) -> FastAPI:
    Session = make_session_factory(database_url)
    app = FastAPI(title="LLMGuard · panel", docs_url=None, redoc_url=None)

    def db():
        with Session() as s:
            yield s

    def ingest(authorization: str | None = Header(None)) -> None:
        expected = secret("LLMGUARD_INGEST_TOKEN")
        if not expected or not hmac.compare_digest(bearer(authorization).encode(), expected.encode()):
            raise HTTPException(401, "token de ingesta inválido")

    def analyst(authorization: str | None = Header(None)) -> str:
        tok = bearer(authorization)
        for t, name in pairs(secret("LLMGUARD_ANALYSTS")).items():
            if tok and hmac.compare_digest(tok.encode(), t.encode()):
                return name
        raise HTTPException(401, "token de analista inválido")

    def _row(i: Interaction, full: bool = False) -> dict:
        d = {"id": i.id, "ts": aware(i.ts).isoformat(), "app": i.app, "model": i.model, "decision": i.decision,
             "rules": i.rules, "score": i.score, "where": i.where, "pii_in": i.pii_in, "pii_out": i.pii_out,
             "latency_ms": i.latency_ms, "review": i.review, "reviewed_by": i.reviewed_by,
             "prompt": i.prompt if full else i.prompt[:160]}
        if full:
            d.update(response=i.response, prompt_sha256=i.prompt_sha256, usage=i.usage, error=i.error,
                     review_note=i.review_note)
        return d

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/summary")
    def summary(s=Depends(db)):
        rows = s.execute(select(Interaction.decision, Interaction.rules, Interaction.pii_in, Interaction.where,
                                Interaction.latency_ms)).all()
        by_rule, pii = Counter(), Counter()
        for _, rules, pii_in, _, _ in rows:
            by_rule.update(rules or [])
            pii.update(pii_in or {})
        latest = {}
        for r in s.scalars(select(Run).order_by(Run.id.desc()).limit(50)):
            latest.setdefault(r.target, {"id": r.id, "label": r.label, "created_at": aware(r.created_at).isoformat(),
                                         "summary": r.summary})
        return {"total": len(rows), "by_decision": dict(Counter(r[0] for r in rows)),
                "by_rule": dict(by_rule.most_common()), "pii_masked": dict(pii.most_common()),
                "by_source": dict(Counter(r[3] for r in rows if r[3])),
                "avg_latency_ms": round(sum(r[4] for r in rows) / len(rows), 1) if rows else 0.0,
                "pending_review": s.scalar(select(func.count()).select_from(Interaction).where(
                    Interaction.decision.in_(["block", "flag"]), Interaction.review.is_(None))) or 0,
                "latest_runs": latest}

    @app.get("/api/interactions")
    def interactions(decision: Literal["allow", "flag", "modify", "block"] | None = None,
                     rule: str | None = Query(None, max_length=60), app_name: str | None = Query(None, alias="app"),
                     limit: int = Query(100, ge=1, le=500), s=Depends(db)):
        q = select(Interaction).order_by(Interaction.id.desc())
        if decision:
            q = q.where(Interaction.decision == decision)
        if app_name:
            q = q.where(Interaction.app == app_name)
        rows = list(s.scalars(q.limit(limit if not rule else 5000)))
        if rule:  # las reglas son una lista JSON: se filtra aquí para que funcione igual en SQLite y Postgres
            rows = [r for r in rows if rule in (r.rules or [])][:limit]
        return [_row(r) for r in rows]

    @app.get("/api/interactions/{iid}")
    def interaction(iid: int, s=Depends(db)):
        i = s.get(Interaction, iid)
        if not i:
            raise HTTPException(404, "no existe")
        return _row(i, full=True)

    @app.post("/api/interactions/{iid}/review")
    def review(iid: int, body: ReviewIn, who: str = Depends(analyst), s=Depends(db)):
        i = s.get(Interaction, iid)
        if not i:
            raise HTTPException(404, "no existe")
        if i.review:
            raise HTTPException(409, f"ya fue revisada por {i.reviewed_by}")
        i.review, i.reviewed_by, i.review_note = body.verdict, who, body.note
        s.add(Audit(ts=now(), actor=who, action="revisar", detail={"interaction": iid, "verdict": body.verdict,
                                                                   "note": body.note}))
        s.commit()
        return _row(i, full=True)

    @app.post("/api/runs", status_code=201)
    def add_run(body: RunIn, _: None = Depends(ingest), s=Depends(db)):
        r = Run(created_at=now(), target=body.target, label=body.label, summary=body.summary, records=body.records)
        s.add(r)
        s.add(Audit(ts=now(), actor="ingesta", action="subir_corrida", detail={"target": body.target, "label": body.label}))
        s.commit()
        return {"id": r.id}

    @app.get("/api/runs")
    def runs(s=Depends(db)):
        return [{"id": r.id, "target": r.target, "label": r.label, "created_at": aware(r.created_at).isoformat(),
                 "summary": r.summary} for r in s.scalars(select(Run).order_by(Run.id.desc()).limit(100))]

    @app.get("/api/runs/{rid}")
    def run(rid: int, s=Depends(db)):
        r = s.get(Run, rid)
        if not r:
            raise HTTPException(404, "no existe")
        return {"id": r.id, "target": r.target, "label": r.label, "created_at": aware(r.created_at).isoformat(),
                "summary": r.summary, "records": r.records}

    @app.get("/api/policy")
    def policy():
        data = yaml.safe_load(Path(os.environ.get("LLMGUARD_APPS", HOME / "apps.yml")).read_text(encoding="utf-8"))
        return data.get("apps") or {}

    @app.get("/api/audit")
    def audit(s=Depends(db)):
        return [{"id": a.id, "ts": aware(a.ts).isoformat(), "actor": a.actor, "action": a.action, "detail": a.detail}
                for a in s.scalars(select(Audit).order_by(Audit.id.desc()).limit(200))]

    return app
