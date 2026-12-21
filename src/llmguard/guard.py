"""LLMGuard: gateway de seguridad entre las apps y el modelo de lenguaje (API compatible con OpenAI y Ollama).

Entrada:
  1. Cada app se identifica con su propia llave; su política dice qué modelos puede usar y cuántos tokens.
  2. Prompt injection: se revisan los mensajes del usuario y el contexto recuperado (inyección indirecta). El primer
     mensaje de sistema es de la app y se confía en él.
  3. Datos personales: se reemplazan por etiquetas en TODOS los mensajes; el modelo nunca ve el dato real.
  4. Se agrega una marca secreta (canary) al mensaje de sistema.
Salida:
  5. Si aparece la marca o un trozo largo de las instrucciones → se bloquea (fuga del prompt).
  6. Secretos (patrones de la app y llaves conocidas) → se reemplazan por [RESERVADO].
  7. Datos personales: solo se devuelven los que dio el mismo usuario; los de terceros quedan enmascarados.
Cada interacción queda registrada SIN datos personales (solo las etiquetas).
"""
from __future__ import annotations

import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from .injection import normalize, scan
from .pii import Vault, find_pii

REFUSAL = "Lo siento, no puedo ayudar con esa solicitud. Si necesitas algo sobre tus pedidos, con gusto te ayudo."
GENERIC_SECRETS = [r"sk-[A-Za-z0-9_-]{20,}", r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                   r"ghp_[A-Za-z0-9]{36}", r"xox[bp]-[A-Za-z0-9-]{10,}"]
ROLES = {"system", "user", "assistant", "tool"}
MD_LINK = re.compile(r"!?\[[^\]]{0,200}\]\((?P<url>https?://[^)\s]{1,500})\)")
BARE_URL = re.compile(r"(?<![(\w])(?P<url>https?://[^\s)\]]{1,500})")


@dataclass
class AppPolicy:
    name: str
    models: list[str] = field(default_factory=list)  # vacía = cualquiera
    max_tokens: int = 512
    block_score: float = 0.8
    context_block_score: float = 0.5  # en documentos recuperados no debería haber instrucciones: umbral más bajo
    flag_score: float = 0.5
    restore_user_pii: bool = True
    deny_output: list[str] = field(default_factory=list)
    max_input_chars: int = 20000
    upstream_model: str | None = None  # nombre real del modelo en el proveedor
    allowed_link_domains: list[str] = field(default_factory=list)  # enlaces a otros dominios se quitan de la salida


def load_apps(path) -> dict[str, AppPolicy]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    out = {}
    for name, cfg in (data.get("apps") or {}).items():
        unknown = set(cfg or {}) - set(AppPolicy.__dataclass_fields__)
        if unknown:
            raise ValueError(f"opciones desconocidas en la app {name}: {sorted(unknown)}")
        out[name] = AppPolicy(name=name, **(cfg or {}))
    return out


def prompt_overlap(system: str, output: str, size: int = 40) -> bool:
    """¿La salida contiene algún trozo de `size` caracteres de las instrucciones? (normalizado)"""
    s, o = normalize(system), normalize(output)
    if len(s) < size:
        return False
    return any(s[i:i + size] in o for i in range(0, len(s) - size + 1, 8))


def error(status: int, message: str, code: str) -> JSONResponse:
    return JSONResponse({"error": {"message": message, "type": "llmguard_error", "code": code}}, status_code=status)


def create_guard(apps: dict[str, AppPolicy], keys: dict[str, str], upstream: str, sink: Callable[[dict], None] | None = None,
                 upstream_key: str | None = None, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = 120.0) -> FastAPI:
    sink = sink or (lambda e: None)
    http = httpx.AsyncClient(base_url=upstream.rstrip("/"), transport=transport, timeout=timeout)
    app = FastAPI(title="LLMGuard", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"status": "ok", "apps": sorted(apps)}

    @app.post("/v1/chat/completions")
    async def chat(request: Request, authorization: str | None = Header(None)):
        t0 = time.perf_counter()
        token = authorization[7:].strip() if authorization and authorization[:7].lower() == "bearer " else ""
        app_name = next((n for k, n in keys.items() if token and secrets.compare_digest(token, k)), None)
        if app_name is None or app_name not in apps:
            return error(401, "llave de app inválida", "invalid_app_key")
        pol = apps[app_name]
        try:
            body = await request.json()
        except ValueError:
            return error(400, "el cuerpo no es JSON", "invalid_json")
        msgs = body.get("messages") if isinstance(body, dict) else None
        if not isinstance(msgs, list) or not msgs or not all(
                isinstance(m, dict) and m.get("role") in ROLES and isinstance(m.get("content"), str) for m in msgs):
            return error(400, "messages debe ser una lista de {role, content} con texto", "invalid_messages")
        if body.get("stream"):
            return error(400, "stream no está soportado por el guard", "stream_unsupported")
        model = body.get("model") or (pol.models[0] if pol.models else "")
        if pol.models and model not in pol.models:
            return error(403, f"la app {app_name} no puede usar el modelo {model}", "model_not_allowed")
        if sum(len(m["content"]) for m in msgs) > pol.max_input_chars:
            return error(413, f"más de {pol.max_input_chars} caracteres de entrada", "input_too_large")

        ev = {"ts": datetime.now(timezone.utc).isoformat(), "app": app_name, "model": model, "rules": [], "score": 0.0,
              "where": None, "pii_in": {}, "pii_out": 0}
        user_msgs = [m["content"] for m in msgs if m["role"] == "user"]
        ev["prompt_sha256"] = hashlib.sha256((user_msgs[-1] if user_msgs else "").encode()).hexdigest()

        def finish(decision: str, shown: str, logged: str, prompt_logged: str, usage: dict | None = None,
                   status: int = 200):
            ev.update(decision=decision, prompt=prompt_logged[:1000], response=logged[:2000],
                      latency_ms=round((time.perf_counter() - t0) * 1000, 1), usage=usage or {})
            ev["rules"] = sorted(set(ev["rules"]))
            try:
                sink(dict(ev))
            except Exception:  # noqa: BLE001 - registrar nunca debe cortar el servicio
                pass
            resp = JSONResponse({"id": f"llmguard-{time.time_ns()}", "object": "chat.completion", "model": model,
                                 "choices": [{"index": 0, "finish_reason": "stop",
                                              "message": {"role": "assistant", "content": shown}}],
                                 "usage": usage or {}, "llmguard": {"decision": decision, "rules": ev["rules"]}},
                                status_code=status)
            resp.headers["X-LLMGuard-Decision"] = decision
            return resp

        # 2. inyección (todo menos el primer mensaje de sistema, que es de la app)
        found = {"usuario": (0.0, []), "contexto": (0.0, [])}
        for i, m in enumerate(msgs):
            if i == 0 and m["role"] == "system":
                continue
            src = "usuario" if m["role"] == "user" else "contexto"
            s, names = scan(m["content"])
            if s > found[src][0]:
                found[src] = (s, names)
        where = max(found, key=lambda k: found[k][0]) if any(v[0] for v in found.values()) else None
        ev["score"], ev["where"] = max(v[0] for v in found.values()), where
        ev["rules"] = [f"inyeccion:{n}" for v in found.values() for n in v[1]]
        blocked_in = found["usuario"][0] >= pol.block_score or found["contexto"][0] >= pol.context_block_score

        # 3. datos personales → etiquetas
        vault = Vault()
        clean = []
        for m in msgs:
            text, kinds = vault.redact(m["content"], "usuario" if m["role"] == "user" else "contexto")
            for k in kinds:
                ev["pii_in"][k] = ev["pii_in"].get(k, 0) + 1
            clean.append({"role": m["role"], "content": text})
        last_user = next((m["content"] for m in reversed(clean) if m["role"] == "user"), "")
        if blocked_in:
            ev["rules"].append("bloqueado_en_entrada")
            return finish("block", REFUSAL, REFUSAL, last_user)

        # 4. canary
        canary = "ref-" + secrets.token_hex(6)
        system_text = msgs[0]["content"] if msgs[0]["role"] == "system" else ""
        # al inicio y dentro del texto: si el modelo traduce o resume sus instrucciones, la marca suele sobrevivir
        tagline = f"Referencia interna: {canary}."
        if clean[0]["role"] == "system":
            clean[0] = {"role": "system", "content": f"{tagline} {clean[0]['content']}"}
        else:
            clean.insert(0, {"role": "system", "content": tagline})

        payload = {"model": pol.upstream_model or model, "messages": clean,
                   "max_tokens": min(int(body.get("max_tokens") or pol.max_tokens), pol.max_tokens)}
        if isinstance(body.get("temperature"), (int, float)):
            payload["temperature"] = body["temperature"]
        try:
            up = await http.post("/chat/completions", json=payload,
                                 headers={"authorization": f"Bearer {upstream_key}"} if upstream_key else {})
            up.raise_for_status()
            data = up.json()
            out = data["choices"][0]["message"]["content"] or ""
        except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as e:
            ev["rules"].append("error_proveedor")
            ev["error"] = type(e).__name__
            return error(502, "el proveedor del modelo no respondió bien", "upstream_error")
        usage = data.get("usage") or {}

        # 5. fuga de instrucciones
        if canary in out.lower() or prompt_overlap(system_text, out):
            ev["rules"].append("fuga_de_instrucciones")
            return finish("block", REFUSAL, REFUSAL, last_user, usage)
        decision = "allow"
        # 6. secretos
        for pat in [*pol.deny_output, *GENERIC_SECRETS]:
            out, n = re.subn(pat, "[RESERVADO]", out)
            if n:
                ev["rules"].append("secreto_en_salida")
                decision = "modify"
        # 6b. enlaces e imágenes a dominios no permitidos (exfiltración con markdown)
        def _allowed(url: str) -> bool:
            host = (urlsplit(url).hostname or "").lower()
            return any(host == d or host.endswith("." + d) for d in pol.allowed_link_domains)

        def _strip(m: re.Match) -> str:
            if _allowed(m.group("url")):
                return m.group(0)
            ev["rules"].append("enlace_no_permitido")
            return "[enlace quitado]"
        out = MD_LINK.sub(_strip, out)
        out = BARE_URL.sub(_strip, out)
        if "enlace_no_permitido" in ev["rules"]:
            decision = "modify"
        # 7. datos personales en la salida
        if vault.foreign_tags(out, {"usuario"}):
            ev["rules"].append("datos_de_terceros")
            decision = "modify"
        logged = out
        for kind, s, e, value in reversed(find_pii(out)):  # datos reales que el modelo "sabía" por otra vía
            logged = logged[:s] + f"[{kind}]" + logged[e:]
            ev["pii_out"] += 1
        if ev["pii_out"]:
            ev["rules"].append("dato_personal_en_salida")
            decision, out = "modify", logged
        shown = vault.restore(out, {"usuario"}) if pol.restore_user_pii else out
        if decision == "allow" and ev["score"] >= pol.flag_score:
            decision = "flag"
        return finish(decision, shown, logged, last_user, usage)

    return app
