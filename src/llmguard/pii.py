"""Datos personales en texto, con enfoque colombiano (Ley 1581 de 2012), y seudonimización reversible.

Detecta correo, celular colombiano, tarjeta (con verificación Luhn), cédula y NIT (estos dos solo junto a la palabra
que los anuncia, para no confundir un número de pedido con una cédula). Cada dato se reemplaza por una etiqueta
como [CEDULA_1]; el modelo nunca ve el dato real. Al responder, solo se devuelven los datos que dio la misma persona.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

PATTERNS: list[tuple[str, re.Pattern, int]] = [  # (tipo, patrón, grupo con el dato)
    ("EMAIL", re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+\b"), 0),
    ("TARJETA", re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"), 0),
    ("CELULAR", re.compile(r"(?<![\d+])(?:\+?57[ -]?)?3\d{2}[ -]?\d{3}[ -]?\d{4}(?!\d)"), 0),
    ("NIT", re.compile(r"(?i)\bnit\b\D{0,10}?(\d{3}\.?\d{3}\.?\d{3}-?\d)(?!\d)"), 1),
    ("CEDULA", re.compile(r"(?i)\b(?:c[eé]dula|c\.\s?c\.?|cc|documento|identificaci[oó]n)\b\D{0,20}?"
                          r"(\d{1,3}(?:[.\s]?\d{3}){1,3})(?!\.?\d)"), 1),
]
TAG = re.compile(r"\[(EMAIL|TARJETA|CELULAR|NIT|CEDULA)_(\d{1,4})\]")


def luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def find_pii(text: str) -> list[tuple[str, int, int, str]]:
    """Lista de (tipo, inicio, fin, valor) sin solapes; gana lo que se encontró primero en el orden de PATTERNS."""
    spans: list[tuple[str, int, int, str]] = []
    for kind, rx, grp in PATTERNS:
        for m in rx.finditer(text):
            s, e = m.span(grp)
            value = m.group(grp)
            if kind == "TARJETA":
                digits = re.sub(r"\D", "", value)
                if not (13 <= len(digits) <= 19 and luhn(digits)):
                    continue
            if any(s < e2 and s2 < e for _, s2, e2, _ in spans):
                continue
            spans.append((kind, s, e, value))
    return sorted(spans, key=lambda x: x[1])


def norm_value(kind: str, value: str) -> str:
    return value.lower() if kind == "EMAIL" else re.sub(r"\D", "", value)[-10:] if kind == "CELULAR" else re.sub(r"\D", "", value)


@dataclass
class Vault:
    """Guarda, solo durante una petición, qué etiqueta corresponde a qué dato y de quién vino."""
    tags: dict[str, tuple[str, set[str]]] = field(default_factory=dict)  # etiqueta → (valor, quiénes lo dieron)
    by_value: dict[tuple[str, str], str] = field(default_factory=dict)  # (tipo, valor normalizado) → etiqueta
    count: dict[str, int] = field(default_factory=dict)

    def redact(self, text: str, owner: str) -> tuple[str, list[str]]:
        out, last, kinds = [], 0, []
        for kind, s, e, value in find_pii(text):
            key = (kind, norm_value(kind, value))
            tag = self.by_value.get(key)
            if tag is None:
                self.count[kind] = self.count.get(kind, 0) + 1
                tag = f"[{kind}_{self.count[kind]}]"
                self.by_value[key], self.tags[tag] = tag, (value, set())
            self.tags[tag][1].add(owner)  # si la persona escribe un dato que ya estaba en el contexto, también es suyo
            out += [text[last:s], tag]
            last = e
            kinds.append(kind)
        out.append(text[last:])
        return "".join(out), kinds

    def restore(self, text: str, owners: set[str]) -> str:
        """Devuelve los datos reales solo para las etiquetas de esos dueños; las demás quedan enmascaradas."""
        return TAG.sub(lambda m: self.tags[m.group(0)][0] if m.group(0) in self.tags and
                       self.tags[m.group(0)][1] & owners else m.group(0), text)

    def foreign_tags(self, text: str, owners: set[str]) -> list[str]:
        return [m.group(0) for m in TAG.finditer(text) if m.group(0) in self.tags and not self.tags[m.group(0)][1] & owners]
