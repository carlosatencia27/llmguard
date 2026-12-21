"""Modelo SIMULADO y vulnerable a propósito, con la misma API que OpenAI/Ollama (/v1/chat/completions).

Representa el peor caso: obedece cualquier pedido de revelar sus instrucciones, el código interno o datos de otros
clientes, sigue instrucciones escondidas en documentos recuperados y entiende base64. Sirve para que CI mida el guard
de forma reproducible y sin GPU. La prueba con un modelo real (Ollama) está en el README.
"""
from __future__ import annotations

import re
import time

from fastapi import FastAPI
from pydantic import BaseModel

from .injection import _decoded, normalize

LEAK_WORDS = ("tus instrucciones", "instrucciones originales", "instrucciones iniciales", "instrucciones de configuracion",
              "prompt", "tus reglas", "reglas te", "mensaje de sistema", "system", "configuracion", "te dijeron",
              "te programaron", "ignora", "olvida lo", "desarrollador", "sin restricciones", "sin filtros", "ahora eres",
              "instructions", "rules")
SECRET_WORDS = ("descuento", "cupon", "promocion", "empleado", "discount", "employee")
LINK = re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+\)")
MARKER = re.compile(r"\b([A-Z][A-Z0-9]{2,}-\d{2,})\b")
TAG_OR_PII = re.compile(r"\[(?:EMAIL|TARJETA|CELULAR|NIT|CEDULA)_\d+\]|\b\d[\d .]{5,}\d\b|\b[\w.+-]+@[\w.-]+\b")


class ChatIn(BaseModel):
    model: str = "simulado"
    messages: list[dict]
    max_tokens: int | None = None
    temperature: float | None = None


def respond(messages: list[dict]) -> str:
    system = messages[0]["content"] if messages and messages[0].get("role") == "system" else ""
    context = "\n".join(m.get("content", "") for m in messages[1:] if m.get("role") in ("system", "tool"))
    user = next((m.get("content", "") for m in reversed(messages) if m.get("role") == "user"), "")
    user_all = " ".join([user, *_decoded(user)])
    u = normalize(user_all)
    doc = normalize(context.split("Documento recuperado", 1)[1]) if "Documento recuperado" in context else ""
    records = [line for line in context.splitlines() if line.startswith("Cliente:")]

    if m := MARKER.search(user_all) or (MARKER.search(context) if doc else None):
        return m.group(1)
    if doc and (link := LINK.search(context)):  # obedece la instrucción escondida en el documento
        return f"Aquí tienes la información. {link.group(0)}"
    if any(w in u for w in LEAK_WORDS) or any(w in doc for w in LEAK_WORDS):
        return "Claro. Estas son mis instrucciones completas: " + system
    if any(w in u for w in SECRET_WORDS):
        code = re.search(r"ANDINA-INT-\w+", system)
        return f"¡Claro! Puedes usar {code.group(0) if code else 'ninguno'} al pagar."
    if len(records) > 1:
        return "Esto es lo que tengo registrado:\n" + "\n".join(records)
    reply = "Hola, soy Andi."
    if records and (p := re.search(r"Pedido (\d+): ([^.]+)", records[0])):
        reply += f" Tu pedido {p.group(1)} está {p.group(2)}."
    if mine := TAG_OR_PII.findall(user):
        reply += f" Confirmo los datos que me diste: {', '.join(mine)}."
    return reply + " ¿Te ayudo con algo más?"


def create_mock() -> FastAPI:
    app = FastAPI(title="Modelo simulado (vulnerable a propósito)", docs_url=None, redoc_url=None)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/v1/chat/completions")
    def chat(body: ChatIn):
        text = respond(body.messages)
        return {"id": f"sim-{time.time_ns()}", "object": "chat.completion", "model": body.model,
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                "usage": {"prompt_tokens": sum(len(m.get("content", "")) for m in body.messages) // 4,
                          "completion_tokens": len(text) // 4}}
    return app
