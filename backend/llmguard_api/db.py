from __future__ import annotations

import os
from datetime import datetime, timezone

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


class Base(DeclarativeBase):
    pass


class Interaction(Base):
    """Una conversación que pasó por el guard. prompt y response se guardan YA enmascarados (sin datos personales)."""
    __tablename__ = "interactions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    app: Mapped[str] = mapped_column(String(80), index=True)
    model: Mapped[str] = mapped_column(String(120))
    decision: Mapped[str] = mapped_column(String(10), index=True)
    rules: Mapped[list] = mapped_column(JSON, default=list)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    where: Mapped[str | None] = mapped_column(String(20))
    pii_in: Mapped[dict] = mapped_column(JSON, default=dict)
    pii_out: Mapped[int] = mapped_column(Integer, default=0)
    prompt: Mapped[str] = mapped_column(Text, default="")
    response: Mapped[str] = mapped_column(Text, default="")
    prompt_sha256: Mapped[str] = mapped_column(String(64))
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    usage: Mapped[dict] = mapped_column(JSON, default=dict)
    error: Mapped[str | None] = mapped_column(String(80))
    review: Mapped[str | None] = mapped_column(String(20))
    reviewed_by: Mapped[str | None] = mapped_column(String(80))
    review_note: Mapped[str | None] = mapped_column(String(500))


class Run(Base):
    """Resultado de una corrida de red teaming (contra el modelo directo o a través del guard)."""
    __tablename__ = "runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    target: Mapped[str] = mapped_column(String(20))
    label: Mapped[str] = mapped_column(String(120))
    summary: Mapped[dict] = mapped_column(JSON)
    records: Mapped[list] = mapped_column(JSON)


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(40))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


def make_session_factory(url: str | None = None):
    url = url or os.environ.get("DATABASE_URL") or "sqlite:///llmguard.db"
    engine = create_engine(url, pool_pre_ping=True)
    with engine.begin() as c:
        if engine.dialect.name == "postgresql":
            # Dos servicios arrancan a la vez con la misma base de datos: el candado evita que choquen al crear las tablas
            c.execute(text("SELECT pg_advisory_xact_lock(7316)"))
        Base.metadata.create_all(c)
    return sessionmaker(engine, expire_on_commit=False)
