from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from ..config import read_secret_file


class MailError(Exception):
    pass


class Mailer:
    def send(self, to: list[str], subject: str, text: str, cc: list[str] | None = None) -> None:
        raise NotImplementedError


class MemoryMailer(Mailer):
    def __init__(self):
        self.outbox: list[dict] = []
        self.fail_next = False

    def send(self, to, subject, text, cc=None):
        if self.fail_next:
            self.fail_next = False
            raise MailError("simulated failure")
        self.outbox.append({"to": list(to), "cc": list(cc or []), "subject": subject, "text": text})


class SmtpRouter(Mailer):
    """Picks an SMTP relay per recipient domain; '*' matches any domain."""

    def __init__(self, sender: str, routes: list[dict], timeout: int = 30):
        if not routes:
            raise ValueError("mail.routes is empty")
        self.sender, self.routes, self.timeout = sender, routes, timeout

    def route_for(self, address: str) -> dict:
        domain = address.rsplit("@", 1)[-1].lower()
        for r in self.routes:
            doms = [d.lower() for d in r.get("domains", ["*"])]
            if domain in doms or "*" in doms:
                return r
        raise MailError(f"no mail route for domain {domain}")

    def send(self, to, subject, text, cc=None):
        cc = list(cc or [])
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = ", ".join(to)
        if cc:
            msg["Cc"] = ", ".join(cc)
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=False)
        msg["Message-ID"] = make_msgid()
        msg.set_content(text)
        groups: dict[int, list[str]] = {}
        for addr in [*to, *cc]:
            groups.setdefault(id(self.route_for(addr)), []).append(addr)
        by_id = {id(r): r for r in self.routes}
        for rid, rcpts in groups.items():
            self._deliver(by_id[rid], msg, rcpts)

    def _deliver(self, r: dict, msg: EmailMessage, rcpts: list[str]) -> None:
        host, port = r["host"], int(r.get("port", 587))
        security = r.get("security") or ("ssl" if r.get("ssl") else "starttls" if r.get("starttls", True) else "none")
        try:
            if security == "ssl":
                s = smtplib.SMTP_SSL(host, port, timeout=self.timeout, context=ssl.create_default_context())
            else:
                s = smtplib.SMTP(host, port, timeout=self.timeout)
            with s:
                s.ehlo()
                if security == "starttls":
                    s.starttls(context=ssl.create_default_context())
                    s.ehlo()
                user = r.get("username") or read_secret_file(r.get("username_file"))
                if user:
                    pw = r["password"] if r.get("password") is not None else read_secret_file(r.get("password_file"))
                    s.login(user, pw or "")
                s.send_message(msg, to_addrs=rcpts)
        except (smtplib.SMTPException, OSError) as e:
            raise MailError(f"mail via {host} failed: {type(e).__name__}") from None


def build(cfg: dict) -> Mailer:
    kind = cfg.get("type", "smtp")
    if kind == "smtp":
        return SmtpRouter(cfg["from"], cfg.get("routes") or [], int(cfg.get("timeout_seconds", 30)))
    if kind == "memory":
        return MemoryMailer()
    raise ValueError(f"unknown mail.type {kind!r}")
