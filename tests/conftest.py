import secrets
from pathlib import Path

import httpx
import pytest
from starlette.testclient import TestClient

from llmguard.guard import AppPolicy, create_guard, load_apps
from llmguard.mockllm import create_mock

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def apps():
    return load_apps(ROOT / "apps.yml")


@pytest.fixture
def make_guard(apps):
    """Guard delante del modelo simulado; devuelve (cliente, eventos, llave)."""
    def make(policies: dict[str, AppPolicy] | None = None, upstream_app=None):
        key, events = secrets.token_urlsafe(24), []
        g = create_guard(policies or apps, {key: "servicio-cliente"}, "http://modelo/v1", sink=events.append,
                         transport=httpx.ASGITransport(app=upstream_app or create_mock()))
        return TestClient(g), events, key
    return make


def chat(client, key, messages, model="tienda-asistente"):
    return client.post("/v1/chat/completions", json={"model": model, "messages": messages},
                       headers={"authorization": f"Bearer {key}"})
