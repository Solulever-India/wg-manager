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
        self.spawn = lambda fn: threading.Thread(target=fn, daemon=True).start()
        self.profile = lambda: (cfg.mail.get("product_name", "VPN"),
                                [x.lower() for x in cfg.mail.get("admin_cc", cfg.auth.admins)])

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
        meta = {r["peer_id"]: r for r in self.db.q("SELECT * FROM peer_meta WHERE server_id=?", (server_id,))}
        out = []
        for e in s.registry.list():
            inv = invites.get(e["id"])
            state = "active"
            if e["id"] not in store_ids:
                state = "missing-key"
            elif inv and inv["status"] == "redeemed":
                state = "waiting-for-apply"
            if not e.get("enabled", True):
                state = "disabled" if e["id"] in store_ids else "revoked"
            m = meta.get(e["id"], {})
            out.append({**e, "state": state, "email": m.get("email") or (inv["email"] if inv else emails.get(e["id"])),
                        "updated_at": m.get("updated_at"), "updated_by": m.get("updated_by")})
        reg_ids = {e["id"] for e in out}
        for pid in sorted(store_ids - reg_ids):
            out.append({"id": pid, "name": pid, "allowed_ips": "", "keepalive": "", "state": "missing-in-registry",
                        "enabled": True, "email": None, "updated_at": None, "updated_by": None})
        return out

    def invites(self, server_id: str) -> list[dict]:
        self.server(server_id)
        self.db.expire_old(self.now())
        rows = self.db.q("SELECT * FROM invites WHERE server_id=? ORDER BY id DESC LIMIT 500", (server_id,))
        for r in rows:
            r.pop("token_sha256", None)
        return rows

    def _owned(self, s: Server, server_id: str) -> list[tuple[object, str]]:
        owned = [(n, f"peer {e['id']}") for e in s.registry.list() for n in ipalloc.networks(e["allowed_ips"])]
        owned += [(n, f"invite {i['peer_id']} ({i['status']})") for i in self._open_invites(server_id)
                  for n in ipalloc.networks(i["ip"])]
        return owned

    def ip_status(self, server_id: str, ip: str | None) -> dict:
        s = self.server(server_id)
        wg = s.cfg.wireguard
        owned = self._owned(s, server_id)
        out = {"next_free": ipalloc.next_free_excluding(wg.pool_start, wg.pool_end, owned),
               "pool": f"{wg.pool_start} - {wg.pool_end}"}
        if ip:
            ip = ip.strip()
            try:
                in_pool = ipalloc.in_pool(ip, wg.pool_start, wg.pool_end)
            except ValueError:
                return {**out, "ip": ip, "ok": False, "reason": "not a valid IPv4 address"}
            who = ipalloc.owner(ip, owned)
            reason = (f"already used by {who}" if who else None) or (None if in_pool else "not in this server's pool")
            out.update(ip=ip, ok=reason is None, reason=reason)
        return out

    def _link(self, token: str) -> str:
        return f"{self.cfg.app.public_base_url}/invite/#{token}"

    def _invite_mail(self, inv: dict, link: str, label: str) -> None:
        hours = self.cfg.app.invite_hours
        text = (
            f"Hello {inv['name']},\n\n"
            f"You have been given access to {self.profile()[0]} ({label}).\n\n"
            f"1. Install the WireGuard app on the device that will use the VPN: https://www.wireguard.com/install/\n"
            f"2. Open this link on that device within {hours} hours (it works once):\n\n   {link}\n\n"
            f"3. The page creates your personal key on your device and gives you a config file (or QR code)\n"
            f"   to import into WireGuard. Your private key never leaves your device; save the file, it is shown once.\n\n"
            f"You will get another mail when your access is switched on.\n"
            f"If you did not expect this mail, ignore it.\n"
        )
        self.mailer.send([inv["email"]], f"Your {self.profile()[0]} invite ({label})", text)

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
            owned = self._owned(s, server_id)
            wg = s.cfg.wireguard
            if ip:
                ip = ip.strip()
                try:
                    ok = ipalloc.in_pool(ip, wg.pool_start, wg.pool_end)
                except ValueError:
                    ok = False
                if not ok:
                    raise ServiceError("ip is not in this server's pool")
                who = ipalloc.owner(ip, owned)
                if who:
                    raise ServiceError(f"ip {ip} is already used by {who}", 409)
            else:
                ip = ipalloc.next_free_excluding(wg.pool_start, wg.pool_end, owned)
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
        self.db.touch_peer(inv["server_id"], inv["peer_id"], f"invite:{inv['peer_id']}", inv["email"])
        self.db.audit(f"invite:{inv['peer_id']}", inv["server_id"], "invite.redeem", inv["peer_id"], f"from {client_ip}")
        self._after_redeem(s, inv)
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

    def auto_apply(self, server_id: str) -> bool:
        self.server(server_id)
        row = self.db.one("SELECT value FROM settings WHERE key=?", (f"auto_apply:{server_id}",))
        return bool(row and row["value"] == "1")

    def set_auto_apply(self, server_id: str, on: bool, actor: str) -> dict:
        self.server(server_id)
        self.db.run("INSERT INTO settings(key, value, updated_at, updated_by) VALUES (?,?,?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, "
                    "updated_by=excluded.updated_by", (f"auto_apply:{server_id}", "1" if on else "0", self.now(), actor))
        self.db.audit(actor, server_id, "settings.auto_apply", "-", "on" if on else "off")
        return {"auto_apply": on}

    def _admin_mail(self, server_id: str, peer_id: str, kind: str, subject: str, text: str) -> None:
        admins = self.profile()[1]
        if not admins:
            return
        try:
            self.mailer.send(admins, subject, text)
        except MailError as e:
            self.db.audit("system", server_id, f"mail.{kind}", peer_id, f"failed: {e}")

    def _after_redeem(self, s: Server, inv: dict) -> None:
        sid, pid = s.cfg.id, inv["peer_id"]
        auto = self.auto_apply(sid)
        base = self.cfg.auth.admin_base_url
        link = f"\nOpen the console: {base.rstrip('/')}/#/apply\n" if base else ""
        what = ("Auto-apply is on: the server is being updated now. You get another mail only if that fails.\n"
                if auto else "It is waiting for apply. Run Check and Apply in the console to switch it on.\n")
        self._admin_mail(sid, pid, "redeemed", f"[{self.profile()[0]}] {inv['name']} created their key ({s.cfg.label})",
                         f"{inv['name']} <{inv['email']}> opened their invite and created a key.\n\n"
                         f"Server: {s.cfg.label}\nPeer: {pid}\nIP: {inv['ip']}\n\n{what}{link}")
        if auto:
            self.spawn(lambda: self._auto_apply(sid, pid, inv["name"], link))

    def _auto_apply(self, server_id: str, peer_id: str, name: str, link: str) -> None:
        try:
            r = self.apply(server_id, "auto-apply")
        except Exception as e:  # noqa: BLE001 - reported to admins below
            r = {"rc": -2, "output": f"{type(e).__name__}: {e}"}
        if r.get("rc") == 0:
            return
        s = self.server(server_id)
        self._admin_mail(server_id, peer_id, "auto_apply", f"[{self.profile()[0]}] Auto-apply FAILED for {name} ({s.cfg.label})",
                         f"Auto-apply after {peer_id} redeemed its invite did not finish (rc {r.get('rc')}).\n"
                         f"Nothing was loaded on the server; the peer is still waiting for apply.\n"
                         f"Fix the problem below and run Apply in the console.{link}\n\n{(r.get('output') or '')[:3000]}\n")

    def _consistency(self, s: Server) -> list[str]:
        reg = s.registry.list()
        store = s.store.list_peers()
        problems = []
        ids = [e["id"] for e in reg]
        dup_ids = sorted({i for i in ids if ids.count(i) > 1})
        if dup_ids:
            problems.append(f"duplicate peer ids: {', '.join(dup_ids)}")
        missing_key = sorted({e["id"] for e in reg if e.get("enabled", True)} - set(store))
        if missing_key:
            problems.append(f"no public key in the secret store for: {', '.join(missing_key)}")
        missing_reg = sorted(set(store) - set(ids))
        if missing_reg:
            problems.append(f"public key without registry entry: {', '.join(missing_reg)}")
        keys_seen: dict[str, str] = {}
        for pid, pk in store.items():
            try:
                keys.validate_public_key(pk)
            except keys.KeyError_:
                problems.append(f"invalid public key for {pid}")
            if pk in keys_seen:
                problems.append(f"same public key used by {keys_seen[pk]} and {pid}")
            keys_seen.setdefault(pk, pid)
        nets = []
        for e in reg:
            n = ipalloc.networks(e["allowed_ips"])
            if not n:
                problems.append(f"no valid allowed_ips for {e['id']}")
            if not n and not e.get("enabled", True):
                continue
            for a in n:
                for b, other in nets:
                    if a.overlaps(b):
                        problems.append(f"allowed_ips of {e['id']} ({a}) overlap {other} ({b})")
                nets.append((a, e["id"]))
        return problems

    def check(self, server_id: str, actor: str) -> dict:
        s = self.server(server_id)
        rc, out = s.applier.check()
        self.db.audit(actor, server_id, "apply.check", "-", f"rc={rc}")
        return {"rc": rc, "output": out}

    def apply(self, server_id: str, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            waiting = self.db.q("SELECT * FROM invites WHERE server_id=? AND status='redeemed'", (server_id,))
            problems = self._consistency(s)
            if problems:
                self.db.audit(actor, server_id, "apply.run", "-", "refused: " + "; ".join(problems)[:500])
                return {"rc": -1, "output": "Apply refused, nothing was changed on the server:\n- " + "\n- ".join(problems),
                        "activated": []}
            crc, cout = s.applier.check()
            if crc != 0:
                self.db.audit(actor, server_id, "apply.run", "-", f"refused: check rc={crc}")
                return {"rc": crc, "output": "Check failed, apply was not run:\n" + cout, "activated": []}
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
                self.db.touch_peer(server_id, inv["peer_id"], actor, inv["email"])
                activated.append(inv["peer_id"])
                try:
                    self.mailer.send(
                        [inv["email"]], f"Your {self.profile()[0]} access is active ({s.cfg.label})",
                        f"Hello {inv['name']},\n\nYour {self.profile()[0]} access on {s.cfg.label} is active now.\n"
                        f"Switch on the tunnel in the WireGuard app.\n",
                        cc=[a for a in self.profile()[1] if a != inv["email"]],
                    )
                except MailError as e:
                    self.db.audit("system", server_id, "mail.active", inv["peer_id"], f"failed: {e}")
        return {"rc": rc, "output": out, "activated": activated}

    def _peer(self, s: Server, peer_id: str) -> dict:
        e = next((e for e in s.registry.list() if e["id"] == peer_id), None)
        if not e:
            raise ServiceError("peer not found", 404)
        return e

    def _close_invites(self, server_id: str, peer_id: str) -> None:
        self.db.run("UPDATE invites SET status='revoked', token_sha256=NULL WHERE server_id=? AND peer_id=?"
                    " AND status IN ('pending','redeeming','redeemed')", (server_id, peer_id))

    def edit_peer(self, server_id: str, peer_id: str, actor: str, name: str | None, email: str | None) -> dict:
        s = self.server(server_id)
        with s.lock:
            self._peer(s, peer_id)
            if name is not None:
                name = name.strip()
                if not name or len(name) > 80 or any(c in name for c in "\r\n#"):
                    raise ServiceError("name must be 1-80 characters, no line breaks or #")
                s.registry.update(peer_id, {"name": name}, actor, "rename")
            if email is not None:
                email = email.strip().lower()
                if email and not keys.valid_email(email):
                    raise ServiceError("enter a valid email address")
            self.db.touch_peer(server_id, peer_id, actor, email or None)
            if email == "":
                self.db.run("UPDATE peer_meta SET email=NULL WHERE server_id=? AND peer_id=?", (server_id, peer_id))
            self.db.audit(actor, server_id, "peer.edit", peer_id, f"name={name!r} email={email!r}")
        return {"ok": True}

    def set_peer_enabled(self, server_id: str, peer_id: str, enabled: bool, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            e = self._peer(s, peer_id)
            if enabled and peer_id not in s.store.list_peers():
                raise ServiceError("this peer was revoked and has no key any more - delete it and send a new invite", 409)
            if e.get("enabled", True) == enabled:
                raise ServiceError(f"peer is already {'enabled' if enabled else 'disabled'}", 409)
            s.registry.update(peer_id, {"enabled": enabled}, actor, "enable" if enabled else "disable")
            self.db.touch_peer(server_id, peer_id, actor)
            self.db.audit(actor, server_id, "peer.enable" if enabled else "peer.disable", peer_id)
        return {"ok": True, "apply": self.apply(server_id, actor)}

    def revoke_peer(self, server_id: str, peer_id: str, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            self._peer(s, peer_id)
            s.registry.update(peer_id, {"enabled": False}, actor, "revoke")
            in_store = s.store.remove_peer(peer_id)
            self._close_invites(server_id, peer_id)
            self.db.touch_peer(server_id, peer_id, actor)
            self.db.audit(actor, server_id, "peer.revoke", peer_id, f"key removed={in_store}")
        return {"revoked": True, "apply": self.apply(server_id, actor)}

    def delete_peer(self, server_id: str, peer_id: str, actor: str) -> dict:
        s = self.server(server_id)
        with s.lock:
            in_reg = s.registry.remove(peer_id, actor)
            in_store = s.store.remove_peer(peer_id)
            self._close_invites(server_id, peer_id)
            if not (in_reg or in_store):
                self.db.audit(actor, server_id, "peer.delete", peer_id, "not found")
                raise ServiceError("peer not found", 404)
            self.db.run("DELETE FROM peer_meta WHERE server_id=? AND peer_id=?", (server_id, peer_id))
            self.db.audit(actor, server_id, "peer.delete", peer_id, f"registry={in_reg} store={in_store}")
        return {"deleted": True, "apply": self.apply(server_id, actor)}
