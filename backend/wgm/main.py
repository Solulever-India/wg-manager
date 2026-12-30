from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import re
import secrets
import time
from email.utils import formataddr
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
from .adapters.mail import MailError
from .keys import valid_email
from .mailsettings import MailSettings, MailSettingsError, SettingsMailer
from .ratelimit import RateLimiter
from .service import Server, Service, ServiceError

log = logging.getLogger("wgm")
LOGO_MAX = 256 * 1024
PUBLIC_HEADER = "x-wgm-public"
ROLES = {"viewer": 1, "operator": 2, "admin": 3}


def logo_type(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"\x00\x00\x01\x00":
        return "image/x-icon"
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

    mail_settings = MailSettings(db, cfg.mail, session_key, cfg.auth.admins)
    def profile():
        product, cc = mail_settings.profile()
        return db.get_branding().get("product_name") or product, cc

    def sender():
        b = db.get_branding()
        if not b.get("sender_email"):
            return None
        return formataddr((b.get("sender_name") or "", b["sender_email"]))

    svc.profile = profile
    svc.mailer = SettingsMailer(mail_settings, svc.mailer, sender)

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

    def role_of(email: str | None) -> str | None:
        if not email:
            return None
        if email in cfg.auth.admins:
            return "admin"
        row = db.one("SELECT role FROM users WHERE email=?", (email,))
        return row["role"] if row and row["role"] in ROLES else None

    def need(level: str):
        def dep(request: Request) -> str:
            email = request.session.get("user")
            role = role_of(email)
            if not role:
                request.session.clear()
                raise HTTPException(401, "not signed in")
            if ROLES[role] < ROLES[level]:
                raise HTTPException(403, f"this needs the {level} role (you are {role})")
            if request.method not in ("GET", "HEAD"):
                if not hmac.compare_digest(request.session.get("csrf", ""), request.headers.get("x-csrf-token", "")):
                    raise HTTPException(400, "invalid CSRF token - reload the page")
            return email
        return dep

    viewer, operator, admin = need("viewer"), need("operator"), need("admin")

    def domain_ok(email: str) -> bool:
        return not cfg.auth.allowed_domain or email.endswith("@" + cfg.auth.allowed_domain.lower())

    def allowed(email: str) -> bool:
        return bool(role_of(email)) and domain_ok(email)

    def start_session(request: Request, email: str) -> None:
        request.session.clear()
        request.session.update(user=email, csrf=secrets.token_urlsafe(32))
        db.run("UPDATE users SET last_login=? WHERE email=?", (int(time.time()), email))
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
        v = lambda h: h[:12] if h else ""
        return {"org_name": b.get("org_name"), "console_title": b.get("console_title"),
                "product_name": b.get("product_name"), "accent": b.get("accent"),
                "support_email": b.get("support_email"), "invite_note": b.get("invite_note"),
                "logo": f"/api/branding/logo?v={v(b.get('logo_hash'))}" if b.get("logo_hash") else None,
                "favicon": f"/api/branding/favicon?v={v(b.get('favicon_hash'))}" if b.get("favicon_hash") else None}

    @app.get("/api/me")
    async def me(request: Request):
        base = {"version": __version__, "dev_login": cfg.auth.mode == "dev", "branding": branding_public()}
        email = request.session.get("user")
        role = role_of(email)
        if not role:
            return {**base, "user": None}
        return {**base, "user": email, "role": role, "csrf": request.session.get("csrf")}

    @app.get("/api/health")
    async def health():
        return {"ok": True}

    @app.get("/api/servers")
    async def servers_list(_: str = Depends(viewer)):
        return [{"id": s.cfg.id, "label": s.cfg.label, "endpoint": s.cfg.wireguard.endpoint,
                 "pool": f"{s.cfg.wireguard.pool_start} - {s.cfg.wireguard.pool_end}",
                 "auto_apply": svc.auto_apply(s.cfg.id)} for s in svc.servers.values()]

    @app.put("/api/servers/{sid}/auto-apply")
    def put_auto_apply(sid: str, body: dict, user: str = Depends(admin)):
        if not isinstance(body.get("enabled"), bool):
            raise HTTPException(400, "enabled must be true or false")
        return svc.set_auto_apply(sid, body["enabled"], user)

    @app.get("/api/servers/{sid}/peers")
    def peers(sid: str, _: str = Depends(viewer)):
        return svc.peers(sid)

    @app.get("/api/servers/{sid}/invites")
    def invites(sid: str, _: str = Depends(viewer)):
        return svc.invites(sid)

    @app.post("/api/servers/{sid}/invites")
    def invite_create(sid: str, body: InviteCreate, user: str = Depends(operator)):
        return svc.create_invite(sid, user, body.name, body.email, body.peer_id or None, body.ip or None)

    @app.post("/api/servers/{sid}/invites/{iid}/resend")
    def invite_resend(sid: str, iid: int, user: str = Depends(operator)):
        return svc.resend_invite(sid, iid, user)

    @app.post("/api/servers/{sid}/invites/{iid}/revoke")
    def invite_revoke(sid: str, iid: int, user: str = Depends(operator)):
        return svc.revoke_invite(sid, iid, user)

    @app.post("/api/servers/{sid}/peers/{pid}/revoke")
    def peer_revoke(sid: str, pid: str, user: str = Depends(admin)):
        return svc.revoke_peer(sid, pid, user)

    @app.put("/api/servers/{sid}/peers/{pid}")
    def peer_edit(sid: str, pid: str, body: dict, user: str = Depends(operator)):
        return svc.edit_peer(sid, pid, user, body.get("name"), body.get("email"))

    @app.post("/api/servers/{sid}/peers/{pid}/disable")
    def peer_disable(sid: str, pid: str, user: str = Depends(operator)):
        return svc.set_peer_enabled(sid, pid, False, user)

    @app.post("/api/servers/{sid}/peers/{pid}/enable")
    def peer_enable(sid: str, pid: str, user: str = Depends(operator)):
        return svc.set_peer_enabled(sid, pid, True, user)

    @app.delete("/api/servers/{sid}/peers/{pid}")
    def peer_delete(sid: str, pid: str, user: str = Depends(admin)):
        return svc.delete_peer(sid, pid, user)

    @app.post("/api/servers/{sid}/check")
    def run_check(sid: str, user: str = Depends(operator)):
        return svc.check(sid, user)

    @app.post("/api/servers/{sid}/apply")
    def run_apply(sid: str, user: str = Depends(operator)):
        return svc.apply(sid, user)

    @app.get("/api/audit")
    def audit(_: str = Depends(viewer), server: str | None = None, limit: int = 200):
        limit = max(1, min(limit, 1000))
        if server:
            return db.q("SELECT * FROM audit WHERE server_id IN (?, '-') ORDER BY id DESC LIMIT ?", (server, limit))
        return db.q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))

    def image(kind: str):
        img = db.get_image(kind)
        if not img:
            raise HTTPException(404, f"no {kind} set")
        return Response(img[0], media_type=img[1], headers={"Cache-Control": "public, max-age=86400",
                                                            "X-Content-Type-Options": "nosniff"})

    @app.get("/api/branding/logo")
    async def branding_logo():
        return image("logo")

    @app.get("/api/branding/favicon")
    async def branding_favicon():
        return image("favicon")

    @app.get("/api/settings/branding")
    async def get_branding(_: str = Depends(admin)):
        b = db.get_branding()
        return {**branding_public(), "sender_name": b.get("sender_name"), "sender_email": b.get("sender_email"),
                "updated_at": b.get("updated_at"), "updated_by": b.get("updated_by")}

    async def read_image(f: UploadFile | None, what: str, kinds) -> tuple[bytes, str] | None:
        if not (f and f.filename):
            return None
        data = await f.read(LOGO_MAX + 1)
        if len(data) > LOGO_MAX:
            raise HTTPException(413, f"{what} is too large (max {LOGO_MAX // 1024} KB)")
        kind = logo_type(data)
        if kind not in kinds:
            raise HTTPException(400, f"{what} must be {' or '.join(k.split('/')[1].upper() for k in kinds)}")
        return data, kind

    @app.put("/api/settings/branding")
    async def put_branding(org_name: str | None = Form(None), console_title: str | None = Form(None),
                           product_name: str | None = Form(None), accent: str | None = Form(None),
                           support_email: str | None = Form(None), sender_name: str | None = Form(None),
                           sender_email: str | None = Form(None), invite_note: str | None = Form(None),
                           clear: str = Form(""), remove_logo: bool = Form(False), remove_favicon: bool = Form(False),
                           logo: UploadFile | None = File(None), favicon: UploadFile | None = File(None),
                           user: str = Depends(admin)):
        limits = {"org_name": 80, "console_title": 60, "product_name": 60, "accent": 7, "support_email": 254,
                  "sender_name": 80, "sender_email": 254, "invite_note": 500}
        raw = dict(org_name=org_name, console_title=console_title, product_name=product_name, accent=accent,
                   support_email=support_email, sender_name=sender_name, sender_email=sender_email,
                   invite_note=invite_note)
        text = {k: "" for k in clear.split(",") if k in raw}
        for k, val in raw.items():
            if val is None:
                continue
            val = "".join(c for c in val.strip() if c == "\n" or c >= " ") if k == "invite_note" else \
                "".join(c for c in val.strip() if c >= " ")
            if len(val) > limits[k]:
                raise HTTPException(400, f"{k.replace('_', ' ')} is too long (max {limits[k]})")
            text[k] = val
        if text.get("accent") and not re.fullmatch(r"#[0-9a-fA-F]{6}", text["accent"]):
            raise HTTPException(400, "accent colour must look like #c8102e")
        for k in ("support_email", "sender_email"):
            if text.get(k):
                text[k] = text[k].lower()
                if not valid_email(text[k]):
                    raise HTTPException(400, f"{k.replace('_', ' ')} is not a valid email address")
        if any(c in (text.get("sender_name") or "") for c in '<>"'):
            raise HTTPException(400, "sender name cannot contain < > or quotes")
        images = {}
        lg = await read_image(logo, "logo", ("image/png", "image/jpeg", "image/webp"))
        fv = await read_image(favicon, "favicon", ("image/png", "image/x-icon"))
        if lg:
            images["logo"] = lg
        elif remove_logo:
            images["logo"] = None
        if fv:
            images["favicon"] = fv
        elif remove_favicon:
            images["favicon"] = None
        cur = db.get_branding()
        text = {k: v for k, v in text.items() if (v or None) != cur.get(k)}
        if not text and not images:
            return branding_public()
        db.set_branding(text, images, user)
        db.audit(user, "-", "settings.branding", ",".join(sorted(text)) or "-",
                 ", ".join(f"{k} {'removed' if v is None else 'sha256:' + hashlib.sha256(v[0]).hexdigest()[:16]}"
                           for k, v in images.items()) or "ok")
        return branding_public()

    @app.get("/api/settings/mail")
    def get_mail(_: str = Depends(admin)):
        return mail_settings.public()

    @app.put("/api/settings/mail")
    def put_mail(body: dict, user: str = Depends(admin)):
        try:
            out = mail_settings.save(body, user)
        except MailSettingsError as e:
            raise HTTPException(400, str(e)) from None
        summary = "; ".join(f"{','.join(r['domains'])}->{r['host']}:{r['port']}/{r['security']}" for r in out["routes"])
        db.audit(user, "-", "settings.mail", out["from"], summary[:1000])
        return out

    @app.post("/api/settings/mail/reset")
    def reset_mail(user: str = Depends(admin)):
        mail_settings.reset()
        db.audit(user, "-", "settings.mail", "-", "reset to config file")
        return mail_settings.public()

    @app.post("/api/settings/mail/test")
    def test_mail(body: dict, user: str = Depends(admin)):
        to = str(body.get("to") or "").strip().lower()
        if not valid_email(to):
            raise HTTPException(400, "enter a valid email address")
        product = mail_settings.profile()[0]
        try:
            svc.mailer.send([to], f"{product}: test mail", f"This is a test mail from wg-manager, sent by {user}.\n")
        except MailError as e:
            db.audit(user, "-", "settings.mail.test", to, f"failed: {e}")
            raise HTTPException(502, str(e)) from None
        db.audit(user, "-", "settings.mail.test", to, "sent")
        return {"ok": True}

    @app.get("/api/servers/{sid}/ip-check")
    def ip_check(sid: str, ip: str | None = None, _: str = Depends(viewer)):
        return svc.ip_status(sid, ip)

    def users_view() -> list[dict]:
        rows = db.q("SELECT email, role, added_by, added_at, last_login FROM users ORDER BY email")
        logins = {r["actor"]: r["at"] for r in db.q(
            "SELECT actor, MAX(at) AS at FROM audit WHERE action='login' AND result='ok' GROUP BY actor")}
        owners = [{"email": e, "role": "admin", "added_by": "config file", "added_at": None,
                   "last_login": logins.get(e), "fixed": True} for e in cfg.auth.admins]
        return owners + [{**r, "fixed": False} for r in rows if r["email"] not in cfg.auth.admins]

    @app.get("/api/users")
    def users_list(_: str = Depends(admin)):
        return {"users": users_view(), "roles": list(ROLES), "domain": cfg.auth.allowed_domain}

    @app.post("/api/users")
    def users_add(body: dict, user: str = Depends(admin)):
        email = str(body.get("email") or "").strip().lower()
        role = body.get("role")
        if not valid_email(email):
            raise HTTPException(400, "enter a valid email address")
        if not domain_ok(email):
            raise HTTPException(400, f"only @{cfg.auth.allowed_domain} accounts can sign in")
        if role not in ROLES:
            raise HTTPException(400, f"role must be one of {', '.join(ROLES)}")
        if email in cfg.auth.admins or db.one("SELECT 1 AS x FROM users WHERE email=?", (email,)):
            raise HTTPException(409, f"{email} already has access")
        db.run("INSERT INTO users(email, role, added_by, added_at) VALUES (?,?,?,?)", (email, role, user, int(time.time())))
        db.audit(user, "-", "user.add", email, role)
        return {"users": users_view()}

    @app.put("/api/users/{email}")
    def users_role(email: str, body: dict, user: str = Depends(admin)):
        email, role = email.lower(), body.get("role")
        if role not in ROLES:
            raise HTTPException(400, f"role must be one of {', '.join(ROLES)}")
        if email in cfg.auth.admins:
            raise HTTPException(400, "owners from the config file cannot be changed here")
        if email == user:
            raise HTTPException(400, "you cannot change your own role")
        if not db.run("UPDATE users SET role=? WHERE email=?", (role, email)).rowcount:
            raise HTTPException(404, "no such user")
        db.audit(user, "-", "user.role", email, role)
        return {"users": users_view()}

    @app.delete("/api/users/{email}")
    def users_remove(email: str, user: str = Depends(admin)):
        email = email.lower()
        if email in cfg.auth.admins:
            raise HTTPException(400, "owners from the config file cannot be removed here")
        if email == user:
            raise HTTPException(400, "you cannot remove yourself")
        if not db.run("DELETE FROM users WHERE email=?", (email,)).rowcount:
            raise HTTPException(404, "no such user")
        db.audit(user, "-", "user.remove", email)
        return {"users": users_view()}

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
        out = {k: b[k] for k in ("org_name", "product_name", "accent", "support_email", "invite_note")}
        out["logo"] = b["logo"].replace("/api/branding/", "/api/invite/") if b["logo"] else None
        out["favicon"] = b["favicon"].replace("/api/branding/", "/api/invite/") if b["favicon"] else None
        return out

    @app.get("/api/invite/logo")
    async def invite_logo():
        return image("logo")

    @app.get("/api/invite/favicon")
    async def invite_favicon():
        return image("favicon")

    return app


def app_from_env() -> FastAPI:
    logging.basicConfig(level=logging.INFO)
    return create_app(load(os.environ.get("WGM_CONFIG", "/config/config.yaml")))
