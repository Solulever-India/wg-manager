from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SERVER_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


class ConfigError(Exception):
    pass


def read_secret_file(path: str | None) -> str | None:
    if not path:
        return None
    return Path(path).read_text(encoding="utf-8").strip()


@dataclass
class AppCfg:
    public_base_url: str
    database: str
    invite_hours: int = 24
    session_secret_file: str | None = None
    session_secret: str | None = None
    trusted_proxies: list[str] = field(default_factory=list)


@dataclass
class AuthCfg:
    mode: str
    admins: list[str]
    allowed_domain: str | None = None
    google_client_id: str | None = None
    google_client_secret_file: str | None = None
    admin_base_url: str | None = None


@dataclass
class WireGuardCfg:
    server_public_key: str
    endpoint: str
    pool_start: str
    pool_end: str
    client_allowed_ips: str
    dns: str | None = None
    keepalive: int = 25
    mtu: int | None = None
    address_prefix: int = 32


@dataclass
class ServerCfg:
    id: str
    label: str
    wireguard: WireGuardCfg
    secret_store: dict[str, Any]
    registry: dict[str, Any]
    apply: dict[str, Any]


@dataclass
class Config:
    app: AppCfg
    auth: AuthCfg
    mail: dict[str, Any]
    servers: dict[str, ServerCfg]


def _need(d: dict, key: str, where: str) -> Any:
    if not isinstance(d, dict) or key not in d or d[key] in (None, ""):
        raise ConfigError(f"missing {where}.{key}")
    return d[key]


def _wireguard(w: dict, where: str) -> WireGuardCfg:
    pool = _need(w, "ip_pool", where)
    wg = WireGuardCfg(
        server_public_key=str(_need(w, "server_public_key", where)),
        endpoint=str(_need(w, "endpoint", where)),
        pool_start=str(_need(pool, "start", where + ".ip_pool")),
        pool_end=str(_need(pool, "end", where + ".ip_pool")),
        client_allowed_ips=str(_need(w, "client_allowed_ips", where)),
        dns=w.get("dns"),
        keepalive=int(w.get("keepalive", 25)),
        mtu=int(w["mtu"]) if w.get("mtu") else None,
        address_prefix=int(w.get("address_prefix", 32)),
    )
    if ipaddress.ip_address(wg.pool_start) > ipaddress.ip_address(wg.pool_end):
        raise ConfigError(f"{where}.ip_pool start is after end")
    return wg


def parse(raw: dict) -> Config:
    a = raw.get("app") or {}
    au = raw.get("auth") or {}
    app = AppCfg(
        public_base_url=str(_need(a, "public_base_url", "app")).rstrip("/"),
        database=str(_need(a, "database", "app")),
        invite_hours=int(a.get("invite_hours", 24)),
        session_secret_file=a.get("session_secret_file"),
        session_secret=a.get("session_secret"),
        trusted_proxies=list(a.get("trusted_proxies") or []),
    )
    if not (app.session_secret or app.session_secret_file):
        raise ConfigError("set app.session_secret_file")
    auth = AuthCfg(
        mode=str(_need(au, "mode", "auth")),
        admins=[x.lower() for x in _need(au, "admins", "auth")],
        allowed_domain=au.get("allowed_domain"),
        google_client_id=au.get("google_client_id"),
        google_client_secret_file=au.get("google_client_secret_file"),
        admin_base_url=(au.get("admin_base_url") or "").rstrip("/") or None,
    )
    if auth.mode not in ("google", "dev"):
        raise ConfigError("auth.mode must be google or dev")
    if auth.mode == "google":
        for k in ("google_client_id", "google_client_secret_file", "admin_base_url"):
            if not getattr(auth, k):
                raise ConfigError(f"missing auth.{k} for google login")
    servers: dict[str, ServerCfg] = {}
    for i, s in enumerate(_need(raw, "servers", "")):
        where = f"servers[{i}]"
        sid = str(_need(s, "id", where))
        if not SERVER_ID_RE.match(sid):
            raise ConfigError(f"{where}.id must be lowercase letters, digits and dashes")
        if sid in servers:
            raise ConfigError(f"duplicate server id {sid}")
        servers[sid] = ServerCfg(
            id=sid,
            label=str(s.get("label") or sid),
            wireguard=_wireguard(_need(s, "wireguard", where), where + ".wireguard"),
            secret_store=dict(_need(s, "secret_store", where)),
            registry=dict(_need(s, "registry", where)),
            apply=dict(_need(s, "apply", where)),
        )
    return Config(app=app, auth=auth, mail=dict(_need(raw, "mail", "")), servers=servers)


def load(path: str) -> Config:
    with open(path, encoding="utf-8") as f:
        return parse(yaml.safe_load(f) or {})
