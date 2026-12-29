from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from . import ipalloc, keys
from .adapters.apply import Applier
from .adapters.mail import MailError, Mailer
from .adapters.registry import Registry, RegistryError
from .adapters.secret_store import SecretStore, SecretStoreError
from .config import Config, ServerCfg
from .db import DB


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


INVALID_INVITE = "This invite link is not valid any more. Ask your administrator for a new one."


@dataclass
class Server:
    cfg: ServerCfg
    store: SecretStore
    registry: Registry
    applier: Applier

    def __post_init__(self):
        self.lock = threading.RLock()


class Service:
    def __init__(self, cfg: Config, db: DB, servers: dict[str, Server], mailer: Mailer, clock=time.time):
        self.cfg, self.db, self.servers, self.mailer, self.clock = cfg, db, servers, mailer, clock
        self.product = cfg.mail.get("product_name", "VPN")
        self.admin_cc = [x.lower() for x in cfg.mail.get("admin_cc", cfg.auth.admins)]

    def server(self, server_id: str) -> Server:
        s = self.servers.get(server_id)
        if not s:
            raise ServiceError("unknown server", 404)
        return s

    def now(self) -> int:
        return int(self.clock())

    def _open_invites(self, server_id: str) -> list[dict]:
        self.db.expire_old(self.now())
        return self.db.q("SELECT * FROM invites WHERE server_id=? AND status IN ('pending','redeeming','redeemed')",
                         (server_id,))

    def peers(self, server_id: str) -> list[dict]:
        s = self.server(server_id)
        store_ids = set(s.store.list_peers())
        invites = {i["peer_id"]: i for i in self._open_invites(server_id)}
        emails = {r["peer_id"]: r["email"] for r in self.db.q(
            "SELECT peer_id, email FROM invites WHERE server_id=? AND status IN ('redeemed','applied') ORDER BY id",
            (server_id,))}
        out = []
        for e in s.registry.list():
            inv = invites.get(e["id"])
            state = "active"
            if e["id"] not in store_ids:
                state = "missing-key"
            elif inv and inv["status"] == "redeemed":
                state = "waiting-for-apply"
            out.append({**e, "state": state, "email": inv["email"] if inv else emails.get(e["id"])})
        reg_ids = {e["id"] for e in out}
        for pid in sorted(store_ids - reg_ids):
            out.append({"id": pid, "name": pid, "allowed_ips": "", "keepalive": "", "state": "missing-in-registry",
                        "email": None})
        return out

    def invites(self, server_id: str) -> list[dict]:
        self.server(server_id)
        self.db.expire_old(self.now())
        rows = self.db.q("SELECT * FROM invites WHERE server_id=? ORDER BY id DESC LIMIT 500", (server_id,))
        for r in rows:
            r.pop("token_sha256", None)
        return rows

    def _used_ips(self, s: Server, server_id: str) -> set[str]:
        used = {ipalloc.first_host(e["allowed_ips"]) for e in s.registry.list()}
        used |= {i["ip"] for i in self._open_invites(server_id)}
        return {x for x in used if x}

    def _link(self, token: str) -> str:
        return f"{self.cfg.app.public_base_url}/invite/#{token}"

    def _invite_mail(self, inv: dict, link: str, label: str) -> None:
        hours = self.cfg.app.invite_hours
        text = (
            f"Hello {inv['name']},\n\n"
            f"You have been given access to {self.product} ({label}).\n\n"
            f"1. Install the WireGuard app on the device that will use the VPN: https://www.wireguard.com/install/\n"
            f"2. Open this link on that device within {hours} hours (it works once):\n\n   {link}\n\n"
            f"3. The page creates your personal key on your device and gives you a config file (or QR code)\n"
            f"   to import into WireGuard. Your private key never leaves your device; save the file, it is shown once.\n\n"
            f"You will get another mail when your access is switched on.\n"
            f"If you did not expect this mail, ignore it.\n"
        )
        self.mailer.send([inv["email"]], f"Your {self.product} invite ({label})", text)

    def create_invite(self, server_id: str, actor: str, name: str, email: str, peer_id: str | None = None,
                      ip: str | None = None) -> dict:
        s = self.server(server_id)
        name = (name or "").strip()
        email = (email or "").strip().lower()
        if not name or len(name) > 80 or any(c in name for c in "\r\n\t"):
            raise ServiceError("name must be 1-80 characters")
        if not keys.valid_email(email):
            raise ServiceError("invalid email")
        peer_id = (peer_id or keys.slug(name)).strip()
        if not keys.valid_peer_id(peer_id):
            raise ServiceError("peer id must be lowercase letters, digits and dashes")
        with s.lock:
            taken = {e["id"] for e in s.registry.list()} | set(s.store.list_peers())
            taken |= {i["peer_id"] for i in self._open_invites(server_id)}
            if peer_id in taken:
                raise ServiceError(f"peer id {peer_id} is already used on this server", 409)
            used = self._used_ips(s, server_id)
            wg = s.cfg.wireguard
            if ip:
                ip = ip.strip()
                try:
                    ok = ipalloc.in_pool(ip, wg.pool_start, wg.pool_end)
                except ValueError:
                    ok = False
                if not ok:
                    raise ServiceError("ip is not in this server's pool")
                if ip in used:
                    raise ServiceError(f"ip {ip} is already used", 409)
            else:
                ip = ipalloc.next_free(wg.pool_start, wg.pool_end, used)
                if not ip:
                    raise ServiceError("no free ip left in the pool", 409)
            token = keys.new_token()
            now = self.now()
            cur = self.db.run(
                "INSERT INTO invites(server_id, peer_id, name, email, ip, token_sha256, created_by, created_at, expires_at,"
                " status) VALUES (?,?,?,?,?,?,?,?,?, 'pending')",
                (server_id, peer_id, name, email, ip, keys.token_hash(token), actor, now,
                 now + self.cfg.app.invite_hours * 3600),
            )
            inv = self.db.one("SELECT * FROM invites WHERE id=?", (cur.lastrowid,))
        link = self._link(token)
        mail_error = None
        try:
            self._invite_mail(inv, link, s.cfg.label)
        except MailError as e:
            mail_error = str(e)
        self.db.audit(actor, server_id, "invite.create", f"{peer_id} <{email}> {ip}", mail_error or "mail sent")
        inv.pop("token_sha256", None)
        return {"invite": inv, "link": link, "mail_error": mail_error}

    def resend_invite(self, server_id: str, invite_id: int, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            self.db.expire_old(self.now())
            inv = self.db.one("SELECT * FROM invites WHERE id=? AND server_id=?", (invite_id, server_id))
            if not inv or inv["status"] not in ("pending", "expired"):
                raise ServiceError("only pending or expired invites can be resent", 409)
            token = keys.new_token()
            now = self.now()
            self.db.run("UPDATE invites SET token_sha256=?, expires_at=?, status='pending' WHERE id=?",
                        (keys.token_hash(token), now + self.cfg.app.invite_hours * 3600, invite_id))
            inv = self.db.one("SELECT * FROM invites WHERE id=?", (invite_id,))
        link = self._link(token)
        mail_error = None
        try:
            self._invite_mail(inv, link, s.cfg.label)
        except MailError as e:
            mail_error = str(e)
        self.db.audit(actor, server_id, "invite.resend", f"{inv['peer_id']} <{inv['email']}>", mail_error or "mail sent")
        inv.pop("token_sha256", None)
        return {"invite": inv, "link": link, "mail_error": mail_error}

    def revoke_invite(self, server_id: str, invite_id: int, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            inv = self.db.one("SELECT * FROM invites WHERE id=? AND server_id=?", (invite_id, server_id))
            if not inv:
                raise ServiceError("invite not found", 404)
            if inv["status"] in ("pending", "expired"):
                self.db.run("UPDATE invites SET status='revoked', token_sha256=NULL WHERE id=?", (invite_id,))
                self.db.audit(actor, server_id, "invite.revoke", inv["peer_id"])
                return {"revoked": True, "apply": None}
        if inv["status"] in ("redeemed", "applied"):
            return self.revoke_peer(server_id, inv["peer_id"], actor)
        raise ServiceError(f"invite is {inv['status']}", 409)

    def inspect(self, token: str) -> dict:
        inv = self._by_token(token)
        s = self.server(inv["server_id"])
        return {"name": inv["name"], "server": s.cfg.label, "expires_at": inv["expires_at"]}

    def _by_token(self, token: str) -> dict:
        if not isinstance(token, str) or not 20 <= len(token) <= 100:
            raise ServiceError(INVALID_INVITE, 404)
        inv = self.db.one("SELECT * FROM invites WHERE token_sha256=? AND status='pending' AND expires_at>?",
                          (keys.token_hash(token), self.now()))
        if not inv:
            raise ServiceError(INVALID_INVITE, 404)
        return inv

    def redeem(self, token: str, public_key: str, client_ip: str) -> dict:
        try:
            keys.validate_public_key(public_key)
        except keys.KeyError_ as e:
            raise ServiceError(str(e)) from None
        inv = self._by_token(token)
        s = self.server(inv["server_id"])
        with s.lock:
            cur = self.db.run(
                "UPDATE invites SET status='redeeming' WHERE id=? AND status='pending' AND expires_at>?",
                (inv["id"], self.now()),
            )
            if cur.rowcount != 1:
                raise ServiceError(INVALID_INVITE, 404)
            try:
                if public_key in s.store.list_peers().values():
                    raise ServiceError("This key is already in use. Reload the page to create a new one.", 409)
                s.store.add_peer(inv["peer_id"], public_key)
                try:
                    s.registry.add({"id": inv["peer_id"], "name": inv["name"],
                                    "allowed_ips": f"{inv['ip']}/32", "keepalive": str(s.cfg.wireguard.keepalive)},
                                   actor=f"invite:{inv['peer_id']}")
                except Exception:
                    s.store.remove_peer(inv["peer_id"])
                    raise
            except ServiceError:
                self.db.run("UPDATE invites SET status='pending' WHERE id=?", (inv["id"],))
                raise
            except (SecretStoreError, RegistryError, OSError) as e:
                self.db.run("UPDATE invites SET status='pending' WHERE id=?", (inv["id"],))
                self.db.audit(f"invite:{inv['peer_id']}", inv["server_id"], "invite.redeem", inv["peer_id"],
                              f"failed: {e}")
                raise ServiceError("Could not register your key right now. Try again in a few minutes.", 503) from None
            self.db.run(
                "UPDATE invites SET status='redeemed', token_sha256=NULL, redeemed_at=?, redeemed_ip=? WHERE id=?",
                (self.now(), client_ip, inv["id"]),
            )
        self.db.audit(f"invite:{inv['peer_id']}", inv["server_id"], "invite.redeem", inv["peer_id"], f"from {client_ip}")
        wg = s.cfg.wireguard
        return {
            "peer_id": inv["peer_id"],
            "server": s.cfg.id,
            "address": f"{inv['ip']}/{wg.address_prefix}",
            "dns": wg.dns,
            "mtu": wg.mtu,
            "server_public_key": wg.server_public_key,
            "endpoint": wg.endpoint,
            "allowed_ips": wg.client_allowed_ips,
            "keepalive": wg.keepalive,
        }

    def check(self, server_id: str, actor: str) -> dict:
        s = self.server(server_id)
        rc, out = s.applier.check()
        self.db.audit(actor, server_id, "apply.check", "-", f"rc={rc}")
        return {"rc": rc, "output": out}

    def apply(self, server_id: str, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            waiting = self.db.q("SELECT * FROM invites WHERE server_id=? AND status='redeemed'", (server_id,))
            rc, out = s.applier.apply()
            self.db.audit(actor, server_id, "apply.run", ",".join(i["peer_id"] for i in waiting) or "-", f"rc={rc}")
            if rc != 0:
                return {"rc": rc, "output": out, "activated": []}
            live = set(s.store.list_peers())
            activated = []
            for inv in waiting:
                if inv["peer_id"] not in live:
                    continue
                self.db.run("UPDATE invites SET status='applied', applied_at=? WHERE id=?", (self.now(), inv["id"]))
                activated.append(inv["peer_id"])
                try:
                    self.mailer.send(
                        [inv["email"]], f"Your {self.product} access is active ({s.cfg.label})",
                        f"Hello {inv['name']},\n\nYour {self.product} access on {s.cfg.label} is active now.\n"
                        f"Switch on the tunnel in the WireGuard app.\n",
                        cc=[a for a in self.admin_cc if a != inv["email"]],
                    )
                except MailError as e:
                    self.db.audit("system", server_id, "mail.active", inv["peer_id"], f"failed: {e}")
        return {"rc": rc, "output": out, "activated": activated}

    def revoke_peer(self, server_id: str, peer_id: str, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            in_reg = s.registry.remove(peer_id, actor)
            in_store = s.store.remove_peer(peer_id)
            self.db.run(
                "UPDATE invites SET status='revoked', token_sha256=NULL WHERE server_id=? AND peer_id=?"
                " AND status IN ('pending','redeemed','applied','expired')",
                (server_id, peer_id),
            )
            if not (in_reg or in_store):
                self.db.audit(actor, server_id, "peer.revoke", peer_id, "not found")
                raise ServiceError("peer not found", 404)
            self.db.audit(actor, server_id, "peer.revoke", peer_id, f"registry={in_reg} store={in_store}")
        result = self.apply(server_id, actor)
        return {"revoked": True, "apply": result}
