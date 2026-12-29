from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from email.utils import parseaddr

from cryptography.fernet import Fernet, InvalidToken

from .adapters.mail import MailError, Mailer, SmtpRouter
from .keys import valid_email

SECURITY = ("starttls", "ssl", "none")
DOMAIN_RE = re.compile(r"^(\*|[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+)$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
MAX_ROUTES = 10


class MailSettingsError(ValueError):
    pass


def _security(r: dict) -> str:
    if r.get("security") in SECURITY:
        return r["security"]
    if r.get("ssl"):
        return "ssl"
    return "starttls" if r.get("starttls", True) else "none"


def _clean(v, limit: int, what: str) -> str:
    v = "" if v is None else str(v).strip()
    if len(v) > limit or "\r" in v or "\n" in v:
        raise MailSettingsError(f"{what} is invalid")
    return v


class MailSettings:
    """Mail settings edited in the UI (SQLite), falling back to the config file. Passwords are encrypted at rest and
    never returned by the API."""

    def __init__(self, db, cfg_mail: dict, secret: str, admins: list[str]):
        self.db, self.cfg_mail, self.admins = db, cfg_mail, [a.lower() for a in admins]
        key = base64.urlsafe_b64encode(hashlib.sha256(b"wgm-mail-settings-v1:" + secret.encode()).digest())
        self.fernet = Fernet(key)

    def _stored(self) -> dict | None:
        row = self.db.one("SELECT value, updated_at, updated_by FROM settings WHERE key='mail'")
        if not row:
            return None
        return {**json.loads(row["value"]), "updated_at": row["updated_at"], "updated_by": row["updated_by"]}

    def _from_config(self) -> dict:
        c = self.cfg_mail
        routes = []
        for r in c.get("routes") or []:
            routes.append({k: v for k, v in {
                "domains": [d.lower() for d in r.get("domains", ["*"])], "host": r.get("host", ""),
                "port": int(r.get("port", 587)), "security": _security(r), "username": r.get("username"),
                "username_file": r.get("username_file"), "password_file": r.get("password_file"),
            }.items() if v is not None})
        return {"from": c.get("from", ""), "product_name": c.get("product_name", "VPN"),
                "admin_cc": [x.lower() for x in c.get("admin_cc", self.admins)], "routes": routes}

    def effective(self) -> dict:
        return self._stored() or {**self._from_config(), "source": "config"}

    def source(self) -> str:
        return "ui" if self._stored() else "config"

    def public(self) -> dict:
        e = self.effective()
        routes = [{"domains": r["domains"], "host": r["host"], "port": r["port"], "security": r["security"],
                   "username": r.get("username") or "", "username_from_file": bool(r.get("username_file")),
                   "password_set": bool(r.get("password_enc") or r.get("password_file"))} for r in e["routes"]]
        return {"source": self.source(), "from": e["from"], "product_name": e["product_name"],
                "admin_cc": e["admin_cc"], "routes": routes, "updated_at": e.get("updated_at"),
                "updated_by": e.get("updated_by"), "mail_enabled": self.cfg_mail.get("type", "smtp") == "smtp"}

    def profile(self) -> tuple[str, list[str]]:
        e = self.effective()
        return e["product_name"], e["admin_cc"]

    def save(self, body: dict, actor: str) -> dict:
        sender = _clean(body.get("from"), 200, "From")
        if sender and not valid_email(parseaddr(sender)[1]):
            raise MailSettingsError("default sender must contain a valid email address")
        product = _clean(body.get("product_name"), 60, "product name") or self.effective()["product_name"] or "VPN"
        cc = body.get("admin_cc") or []
        if not isinstance(cc, list) or len(cc) > 20 or not all(isinstance(x, str) and valid_email(x.strip()) for x in cc):
            raise MailSettingsError("admin Cc must be a list of up to 20 email addresses")
        raw_routes = body.get("routes")
        if not isinstance(raw_routes, list) or not 1 <= len(raw_routes) <= MAX_ROUTES:
            raise MailSettingsError(f"add 1 to {MAX_ROUTES} routes")
        prior = {r["host"].lower(): r for r in self.effective()["routes"]}
        routes = []
        for i, r in enumerate(raw_routes, 1):
            if not isinstance(r, dict):
                raise MailSettingsError(f"route {i} is invalid")
            domains = r.get("domains") or []
            if isinstance(domains, str):
                domains = [d for d in re.split(r"[,\s]+", domains) if d]
            domains = [str(d).strip().lower() for d in domains]
            if not domains or not all(DOMAIN_RE.match(d) for d in domains):
                raise MailSettingsError(f"route {i}: domains must be domain names or *")
            host = _clean(r.get("host"), 253, f"route {i} host")
            if not HOST_RE.match(host):
                raise MailSettingsError(f"route {i}: host is invalid")
            try:
                port = int(r.get("port"))
            except (TypeError, ValueError):
                raise MailSettingsError(f"route {i}: port is invalid") from None
            if not 1 <= port <= 65535:
                raise MailSettingsError(f"route {i}: port is invalid")
            security = r.get("security")
            if security not in SECURITY:
                raise MailSettingsError(f"route {i}: security must be one of {', '.join(SECURITY)}")
            username = _clean(r.get("username"), 256, f"route {i} username")
            password = r.get("password")
            if password is not None:
                password = str(password)
                if len(password) > 1024 or "\r" in password or "\n" in password:
                    raise MailSettingsError(f"route {i}: password is invalid")
            out = {"domains": domains, "host": host, "port": port, "security": security}
            old = prior.get(host.lower(), {})
            if username:
                out["username"] = username
            elif old.get("username_file") and not r.get("clear_auth"):
                out["username_file"] = old["username_file"]
            same_user = (username and username == old.get("username")) or ("username_file" in out)
            if r.get("clear_auth"):
                out.pop("username", None)
                out.pop("username_file", None)
            elif password:
                out["password_enc"] = self.fernet.encrypt(password.encode()).decode()
            elif same_user and (old.get("password_enc") or old.get("password_file")):
                for k in ("password_enc", "password_file"):
                    if old.get(k):
                        out[k] = old[k]
            if (out.get("username") or out.get("username_file")) and not (out.get("password_enc") or out.get("password_file")):
                raise MailSettingsError(f"route {i}: enter the password for {host}")
            routes.append(out)
        value = {"from": sender, "product_name": product, "admin_cc": [x.strip().lower() for x in cc], "routes": routes}
        self.db.run("INSERT INTO settings(key, value, updated_at, updated_by) VALUES ('mail', ?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, "
                    "updated_by=excluded.updated_by", (json.dumps(value), int(time.time()), actor))
        return self.public()

    def reset(self) -> None:
        self.db.run("DELETE FROM settings WHERE key='mail'")

    def router(self) -> SmtpRouter:
        e = self._stored()
        routes = []
        for r in e["routes"]:
            rr = {k: v for k, v in r.items() if k != "password_enc"}
            if r.get("password_enc"):
                try:
                    rr["password"] = self.fernet.decrypt(r["password_enc"].encode()).decode()
                except InvalidToken:
                    raise MailError(f"stored password for {r['host']} cannot be decrypted - enter it again") from None
            routes.append(rr)
        return SmtpRouter(e["from"], routes, int(self.cfg_mail.get("timeout_seconds", 30)))


class SettingsMailer(Mailer):
    def __init__(self, settings: MailSettings, fallback: Mailer, sender=lambda: None):
        self.settings, self.fallback, self.sender = settings, fallback, sender

    def send(self, to, subject, text, cc=None):
        m = self.settings.router() if self.settings.source() == "ui" else self.fallback
        override = self.sender()
        if override and isinstance(m, SmtpRouter):
            m = SmtpRouter(override, m.routes, m.timeout)
        if isinstance(m, SmtpRouter) and not valid_email(parseaddr(m.sender or "")[1]):
            raise MailError("no sender address: set one in Branding or in the mail settings")
        return m.send(to, subject, text, cc)
