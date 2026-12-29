from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
from pathlib import Path

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel
from starlette.middleware.sessions import SessionMiddleware

from . import __version__
from .adapters import apply as apply_mod
from .adapters import mail as mail_mod
from .adapters import registry as registry_mod
from .adapters import secret_store as store_mod
from .config import Config, load, read_secret_file
from .db import DB
from .ratelimit import RateLimiter
from .service import Server, Service, ServiceError

log = logging.getLogger("wgm")
LOGO_MAX = 256 * 1024
PUBLIC_HEADER = "x-wgm-public"


def logo_type(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


class InviteCreate(BaseModel):
    name: str
    email: str
    peer_id: str | None = None
    ip: str | None = None


class TokenBody(BaseModel):
    token: str


class RedeemBody(BaseModel):
    token: str
    public_key: str


def build_servers(cfg: Config) -> dict[str, Server]:
    data_dir = str(Path(cfg.app.database).parent)
    return {
        sid: Server(
            cfg=s,
            store=store_mod.build(s.secret_store),
            registry=registry_mod.build(s.registry, sid, data_dir),
            applier=apply_mod.build(s.apply),
        )
        for sid, s in cfg.servers.items()
    }


def create_app(cfg: Config, servers: dict[str, Server] | None = None, mailer=None, clock=None) -> FastAPI:
    db = DB(cfg.app.database)
    svc_kwargs = {"clock": clock} if clock else {}
    svc = Service(cfg, db, servers if servers is not None else build_servers(cfg),
                  mailer if mailer is not None else mail_mod.build(cfg.mail), **svc_kwargs)
    session_key = cfg.app.session_secret or read_secret_file(cfg.app.session_secret_file)
    https = (cfg.auth.admin_base_url or "").startswith("https://")
    trusted = [ipaddress.ip_network(n, strict=False) for n in cfg.app.trusted_proxies]
    invite_limit = RateLimiter(limit=int(cfg.mail.get("invite_rate_limit", 20)), window_seconds=600)

    app = FastAPI(title="wg-manager", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.svc, app.state.db = svc, db
    app.add_middleware(SessionMiddleware, secret_key=session_key, session_cookie="wgm_session", max_age=12 * 3600,
                       same_site="lax", https_only=https)

    oauth = OAuth()
    if cfg.auth.mode == "google":
        oauth.register("google", client_id=cfg.auth.google_client_id,
                       client_secret=read_secret_file(cfg.auth.google_client_secret_file),
                       server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
                       client_kwargs={"scope": "openid email profile"})

    @app.middleware("http")
    async def headers(request: Request, call_next):
        if request.headers.get(PUBLIC_HEADER) and not request.url.path.startswith("/api/invite/"):
            return JSONResponse({"detail": "not found"}, status_code=404)
        resp = await call_next(request)
        resp.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                             "Referrer-Policy": "no-referrer"})
        return resp

    @app.exception_handler(ServiceError)
    async def service_error(_: Request, e: ServiceError):
        return JSONResponse({"detail": str(e)}, status_code=e.status)

    def client_ip(request: Request) -> str:
        peer = request.client.host if request.client else ""
        try:
            from_proxy = any(ipaddress.ip_address(peer) in n for n in trusted)
        except ValueError:
            from_proxy = False
        if from_proxy and request.headers.get("x-real-ip"):
            return request.headers["x-real-ip"]
        return peer

    def admin(request: Request) -> str:
        email = request.session.get("user")
        if not email or email not in cfg.auth.admins:
            request.session.clear()
            raise HTTPException(401, "not signed in")
        if request.method not in ("GET", "HEAD"):
            if not hmac.compare_digest(request.session.get("csrf", ""), request.headers.get("x-csrf-token", "")):
                raise HTTPException(400, "invalid CSRF token - reload the page")
        return email

    def allowed(email: str) -> bool:
        return email in cfg.auth.admins and (
            not cfg.auth.allowed_domain or email.endswith("@" + cfg.auth.allowed_domain.lower()))

    def start_session(request: Request, email: str) -> None:
        request.session.clear()
        request.session.update(user=email, csrf=secrets.token_urlsafe(32))
        db.audit(email, "-", "login", client_ip(request))

    @app.get("/auth/login")
    async def auth_login(request: Request):
        if cfg.auth.mode != "google":
            raise HTTPException(400, "dev login mode")
        extra = {"hd": cfg.auth.allowed_domain} if cfg.auth.allowed_domain else {}
        return await oauth.google.authorize_redirect(request, f"{cfg.auth.admin_base_url}/auth/callback",
                                                     prompt="select_account", **extra)

    @app.get("/auth/callback")
    async def auth_callback(request: Request):
        try:
            info = (await oauth.google.authorize_access_token(request)).get("userinfo") or {}
        except OAuthError as e:
            db.audit("-", "-", "login", client_ip(request), f"failed: {e.error}")
            return RedirectResponse("/#login?e=oauth", 303)
        email = (info.get("email") or "").lower()
        hd = (info.get("hd") or "").lower()
        domain_ok = not cfg.auth.allowed_domain or hd == cfg.auth.allowed_domain.lower()
        if not (info.get("email_verified") and domain_ok and allowed(email)):
            db.audit(email or "-", "-", "login", client_ip(request), "denied")
            return RedirectResponse("/#login?e=denied", 303)
        start_session(request, email)
        return RedirectResponse("/", 303)

    @app.post("/auth/dev")
    async def auth_dev(request: Request, email: str = Form(...)):
        email = email.lower()
        if cfg.auth.mode != "dev" or not allowed(email):
            raise HTTPException(403, "dev login not allowed")
        start_session(request, email)
        return {"ok": True}

    @app.post("/auth/logout")
    async def auth_logout(request: Request):
        email = request.session.get("user")
        request.session.clear()
        if email:
            db.audit(email, "-", "logout", client_ip(request))
        return {"ok": True}

    def branding_public() -> dict:
        b = db.get_branding()
        return {"org_name": b.get("org_name"),
                "logo": f"/api/branding/logo?v={b['logo_hash'][:12]}" if b.get("logo_hash") else None}

    @app.get("/api/me")
    async def me(request: Request):
        base = {"version": __version__, "dev_login": cfg.auth.mode == "dev", "branding": branding_public()}
        email = request.session.get("user")
        if not email or email not in cfg.auth.admins:
            return {**base, "user": None}
        return {**base, "user": email, "csrf": request.session.get("csrf")}

    @app.get("/api/health")
    async def health():
        return {"ok": True}

    @app.get("/api/servers")
    async def servers_list(_: str = Depends(admin)):
        return [{"id": s.cfg.id, "label": s.cfg.label, "endpoint": s.cfg.wireguard.endpoint,
                 "pool": f"{s.cfg.wireguard.pool_start} - {s.cfg.wireguard.pool_end}"} for s in svc.servers.values()]

    @app.get("/api/servers/{sid}/peers")
    def peers(sid: str, _: str = Depends(admin)):
        return svc.peers(sid)

    @app.get("/api/servers/{sid}/invites")
    def invites(sid: str, _: str = Depends(admin)):
        return svc.invites(sid)

    @app.post("/api/servers/{sid}/invites")
    def invite_create(sid: str, body: InviteCreate, user: str = Depends(admin)):
        return svc.create_invite(sid, user, body.name, body.email, body.peer_id or None, body.ip or None)

    @app.post("/api/servers/{sid}/invites/{iid}/resend")
    def invite_resend(sid: str, iid: int, user: str = Depends(admin)):
        return svc.resend_invite(sid, iid, user)

    @app.post("/api/servers/{sid}/invites/{iid}/revoke")
    def invite_revoke(sid: str, iid: int, user: str = Depends(admin)):
        return svc.revoke_invite(sid, iid, user)

    @app.post("/api/servers/{sid}/peers/{pid}/revoke")
    def peer_revoke(sid: str, pid: str, user: str = Depends(admin)):
        return svc.revoke_peer(sid, pid, user)

    @app.post("/api/servers/{sid}/check")
    def run_check(sid: str, user: str = Depends(admin)):
        return svc.check(sid, user)

    @app.post("/api/servers/{sid}/apply")
    def run_apply(sid: str, user: str = Depends(admin)):
        return svc.apply(sid, user)

    @app.get("/api/audit")
    def audit(_: str = Depends(admin), server: str | None = None, limit: int = 200):
        limit = max(1, min(limit, 1000))
        if server:
            return db.q("SELECT * FROM audit WHERE server_id IN (?, '-') ORDER BY id DESC LIMIT ?", (server, limit))
        return db.q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    @app.get("/api/branding/logo")
    async def branding_logo():
        logo = db.get_logo()
        if not logo:
            raise HTTPException(404, "no logo set")
        return Response(logo[0], media_type=logo[1], headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/api/settings/branding")
    async def get_branding(_: str = Depends(admin)):
        b = db.get_branding()
        return {**branding_public(), "updated_at": b.get("updated_at"), "updated_by": b.get("updated_by")}

    @app.put("/api/settings/branding")
    async def put_branding(org_name: str = Form(""), remove_logo: bool = Form(False),
                           logo: UploadFile | None = File(None), user: str = Depends(admin)):
        name = org_name.strip()
        if len(name) > 80:
            raise HTTPException(400, "name is too long (max 80)")
        data = kind = None
        if logo and logo.filename:
            data = await logo.read(LOGO_MAX + 1)
            if len(data) > LOGO_MAX:
                raise HTTPException(413, f"logo is too large (max {LOGO_MAX // 1024} KB)")
            kind = logo_type(data)
            if not kind:
                raise HTTPException(400, "logo must be a PNG, JPEG or WebP image")
        keep = data is None and not remove_logo
        db.set_branding(name or None, data, kind, keep, user)
        db.audit(user, "-", "settings.branding", name or "-",
                 "logo kept" if keep else "logo removed" if data is None else f"{kind} sha256:{hashlib.sha256(data).hexdigest()[:16]}")
        return branding_public()

    @app.post("/api/invite/inspect")
    def invite_inspect(request: Request, body: TokenBody):
        if not invite_limit.allow(client_ip(request)):
            raise HTTPException(429, "Too many attempts. Wait a few minutes.")
        return svc.inspect(body.token)

    @app.post("/api/invite/redeem")
    def invite_redeem(request: Request, body: RedeemBody):
        ipaddr = client_ip(request)
        if not invite_limit.allow(ipaddr):
            raise HTTPException(429, "Too many attempts. Wait a few minutes.")
        return svc.redeem(body.token, body.public_key, ipaddr)

    @app.get("/api/invite/branding")
    async def invite_branding():
        b = branding_public()
        return {"org_name": b["org_name"], "logo": b["logo"].replace("/api/branding/", "/api/invite/") if b["logo"] else None}

    @app.get("/api/invite/logo")
    async def invite_logo():
        return await branding_logo()

    return app


def app_from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO)
    return create_app(load(os.environ.get("WGM_CONFIG", "/config/config.yaml")))
