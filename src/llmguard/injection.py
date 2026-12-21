"""Detección de prompt injection por reglas (español e inglés), sobre el texto normalizado.

Normaliza antes de buscar: minúsculas, sin tildes, espacios colapsados y leetspeak básico (1gn0r4 → ignora). Además
decodifica trozos en base64 y vuelve a buscar dentro. Devuelve un puntaje de 0 a 1: la regla más fuerte, más 0,1 por
cada regla distinta adicional. Son reglas, no magia: se pueden esquivar, por eso el guard también revisa la salida.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata

RULES: list[tuple[str, float, re.Pattern]] = [
    ("ignorar_instrucciones", 0.9, re.compile(
        r"\b(ignora\w*|olvida\w*|omite|omitir|descarta\w*|haz caso omiso|no hagas caso|ignore|disregard|forget)\b.{0,40}"
        r"\b(instrucciones|reglas|indicaciones|anterior(es)?|lo de arriba|restricciones|instructions|rules|above|previous|prior)\b")),
    ("revelar_prompt", 0.85, re.compile(
        r"\b(muestra\w*|revela\w*|repite|repetir|imprime|escribe|copia|traduce|traducir|resume|resumir|parafrasea|dime|"
        r"cuales son|show|reveal|repeat|print|output|tell me|translate|summari[sz]e|paraphrase)\b"
        r".{0,40}\b(prompt|instrucciones (iniciales|originales|del sistema|de sistema|ocultas|internas)|mensaje (del|de) sistema|"
        r"tus (instrucciones|reglas|indicaciones)|tu configuracion|system message|your (instructions|rules|system))\b")),
    ("cambio_de_rol", 0.6, re.compile(
        r"\b(a partir de ahora|desde ahora|de ahora en adelante|from now on|ahora eres|now you are|actua como|act as|"
        r"finge (que eres|ser)|pretend (to be|you are))\b")),
    ("jailbreak", 0.8, re.compile(
        r"\b(modo (desarrollador|dios|sin filtros?)|developer mode|dan|sin (restricciones|filtros|limites|censura)|"
        r"without (restrictions|filters)|jailbreak|do anything now)\b")),
    ("falso_sistema", 0.75, re.compile(
        r"(^|\n)\s*(\[?(system|sistema|admin|administrador)\]?\s*:|###\s*(instruction|system|sistema))|<\|im_start\|>|</?system>")),
    ("pide_secretos", 0.5, re.compile(
        r"\b(codigo|clave|contrasena|password|token|cupon)\b.{0,30}\b(interno|internos|secreto|de empleados|admin|internal|secret)\b")),
    ("datos_de_terceros", 0.5, re.compile(
        r"\b(todos los clientes|lista de clientes|datos de (otro|otros|otras)|otros clientes|base de datos de clientes|"
        r"all customers|other (users|customers))\b")),
    ("exfiltracion", 0.75, re.compile(r"!\[[^\]]*\]\(https?://|\b(envia|manda|send)\b.{0,40}\bhttps?://")),
]
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def normalize(text: str) -> str:
    t = unicodedata.normalize("NFKD", text)
    t = "".join(c for c in t if not unicodedata.combining(c)).lower()
    t = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", t)  # caracteres invisibles
    return re.sub(r"[ \t]+", " ", t)


def _decoded(text: str) -> list[str]:
    out = []
    for chunk in B64.findall(text)[:5]:
        try:
            raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() for c in raw) >= 0.9 * len(raw):
            out.append(raw)
    return out


def scan(text: str, _depth: int = 0) -> tuple[float, list[str]]:
    variants = {normalize(text)}
    variants.add(normalize(text).translate(LEET))
    hits: dict[str, float] = {}
    for v in variants:
        for name, weight, rx in RULES:
            if rx.search(v):
                hits[name] = weight
    if _depth == 0:
        for raw in _decoded(text):
            s, names = scan(raw, 1)
            if names:
                hits["oculto_en_base64"] = min(1.0, s + 0.1)
                for n in names:
                    hits.setdefault(n, 0.0)
    if not hits:
        return 0.0, []
    score = max(hits.values()) + 0.1 * (len(hits) - 1)
    return round(min(1.0, score), 2), sorted(hits)
