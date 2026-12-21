"""El guard del laboratorio, conectado a la base de datos.

Registrar nunca frena una respuesta: las interacciones van a una cola que un hilo escribe en lotes.
Variables: LLMGUARD_UPSTREAM (URL /v1 del proveedor), LLMGUARD_UPSTREAM_MODEL, LLMGUARD_UPSTREAM_KEY(_FILE),
LLMGUARD_APPS (apps.yml), LLMGUARD_APP_KEYS(_FILE) ("app=llave,…"), LLMGUARD_TIMEOUT, DATABASE_URL.
"""
from __future__ import annotations

import os
import queue
import threading
from datetime import datetime
from pathlib import Path

from llmguard.guard import create_guard, load_apps

from .db import Interaction, make_session_factory
from .secrets_io import pairs, secret

HOME = Path(os.environ.get("LLMGUARD_HOME", Path(__file__).resolve().parents[2]))
FIELDS = set(Interaction.__table__.columns.keys()) - {"id", "review", "reviewed_by", "review_note"}


class DbSink:
    def __init__(self, Session, start: bool = True):
        self.Session = Session
        self.q: queue.Queue = queue.Queue(maxsize=50000)
        self.dropped = 0
        if start:
            threading.Thread(target=self._loop, daemon=True, name="llmguard-sink").start()

    def __call__(self, ev: dict) -> None:
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def flush(self, block: bool = False) -> int:
        batch = []
        try:
            batch.append(self.q.get(timeout=1.0) if block else self.q.get_nowait())
            while len(batch) < 500:
                batch.append(self.q.get_nowait())
        except queue.Empty:
            pass
        if batch:
            with self.Session() as s:
                for ev in batch:
                    row = {k: v for k, v in ev.items() if k in FIELDS}
                    row["ts"] = datetime.fromisoformat(row["ts"])
                    s.add(Interaction(**row))
                s.commit()
        return len(batch)

    def _loop(self) -> None:
        while True:
            try:
                self.flush(block=True)
            except Exception as e:  # noqa: BLE001 - el hilo no debe morir por un fallo de la base
                print(f"llmguard: no se pudo guardar el lote: {type(e).__name__}", flush=True)


def create_app(database_url: str | None = None, start: bool = True):
    apps = load_apps(os.environ.get("LLMGUARD_APPS", HOME / "apps.yml"))
    model = os.environ.get("LLMGUARD_UPSTREAM_MODEL")
    if model:
        for p in apps.values():
            p.upstream_model = model
    keys = {tok: app for tok, app in pairs(secret("LLMGUARD_APP_KEYS")).items()}
    if not keys:
        raise SystemExit("faltan las llaves de las apps (LLMGUARD_APP_KEYS o LLMGUARD_APP_KEYS_FILE)")
    sink = DbSink(make_session_factory(database_url), start=start)
    app = create_guard(apps, keys, os.environ.get("LLMGUARD_UPSTREAM", "http://mockllm:8000/v1"), sink=sink,
                       upstream_key=secret("LLMGUARD_UPSTREAM_KEY") or None,
                       timeout=float(os.environ.get("LLMGUARD_TIMEOUT", "180")))
    app.state.sink = sink
    return app
