from __future__ import annotations

import base64
import os
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from wgm.adapters.apply import NoopApplier  # noqa: E402
from wgm.adapters.mail import MemoryMailer  # noqa: E402
from wgm.adapters.registry import MemoryRegistry  # noqa: E402
from wgm.adapters.secret_store import MemorySecretStore  # noqa: E402
from wgm.config import parse  # noqa: E402
from wgm.main import create_app  # noqa: E402
from wgm.service import Server  # noqa: E402

ADMIN = "admin@example.com"


def pub(n: int) -> str:
    return base64.b64encode(bytes([n]) * 32).decode()


def raw_config(db_path: str) -> dict:
    server = {
        "wireguard": {
            "server_public_key": pub(200), "endpoint": "vpn.example.com:51820", "dns": "10.8.0.1",
            "client_allowed_ips": "10.0.0.0/8", "keepalive": 30, "ip_pool": {"start": "10.8.0.2", "end": "10.8.0.6"},
        },
        "secret_store": {"type": "memory"}, "registry": {"type": "memory"}, "apply": {"type": "noop"},
    }
    return {
        "app": {"public_base_url": "https://vpn.example.com", "database": db_path, "session_secret": "x" * 32},
        "auth": {"mode": "dev", "admins": [ADMIN, "second@example.com"], "allowed_domain": "example.com"},
        "mail": {"type": "memory", "product_name": "Example VPN"},
        "servers": [{"id": "main", "label": "Main office", **server},
                    {"id": "lab", "label": "Lab", **server}],
    }


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path):
    cfg = parse(raw_config(str(tmp_path / "wgm.db")))
    servers = {
        sid: Server(cfg=s, store=MemorySecretStore({"existing": pub(1)}),
                    registry=MemoryRegistry([{"id": "existing", "name": "Existing", "allowed_ips": "10.8.0.2/32",
                                              "keepalive": "30"}]),
                    applier=NoopApplier())
        for sid, s in cfg.servers.items()
    }
    mailer = MemoryMailer()
    clock = Clock()
    app = create_app(cfg, servers=servers, mailer=mailer, clock=clock)
    client = TestClient(app)
    return {"cfg": cfg, "servers": servers, "mailer": mailer, "clock": clock, "app": app, "client": client,
            "svc": app.state.svc}


def login(client: TestClient, email: str = ADMIN) -> str:
    r = client.post("/auth/dev", data={"email": email})
    assert r.status_code == 200, r.text
    return client.get("/api/me").json()["csrf"]


def token_from_mail(mail: dict) -> str:
    line = next(x for x in mail["text"].splitlines() if "/invite/#" in x)
    return line.strip().split("#", 1)[1]
