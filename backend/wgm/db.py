from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    ip TEXT NOT NULL,
    token_sha256 TEXT UNIQUE,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    status TEXT NOT NULL,
    redeemed_at INTEGER,
    redeemed_ip TEXT,
    applied_at INTEGER
);
CREATE INDEX IF NOT EXISTS invites_status ON invites(server_id, status);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    server_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    result TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS branding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    org_name TEXT,
    logo BLOB,
    logo_type TEXT,
    logo_hash TEXT,
    updated_at INTEGER,
    updated_by TEXT
);
INSERT OR IGNORE INTO branding(id) VALUES (1);
CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    added_by TEXT NOT NULL,
    added_at INTEGER NOT NULL,
    last_login INTEGER
);
CREATE TABLE IF NOT EXISTS peer_meta (
    server_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    email TEXT,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL,
    PRIMARY KEY (server_id, peer_id)
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER,
    updated_by TEXT
);
"""

BRANDING_TEXT = ("org_name", "console_title", "product_name", "accent", "support_email", "sender_name",
                 "sender_email", "invite_note")
BRANDING_COLUMNS = {**{k: "TEXT" for k in BRANDING_TEXT}, "favicon": "BLOB", "favicon_type": "TEXT",
                    "favicon_hash": "TEXT"}

OPEN_STATES = ("pending", "redeeming", "redeemed")


class DB:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)
            have = {r[1] for r in self.conn.execute("PRAGMA table_info(branding)")}
            for col, kind in BRANDING_COLUMNS.items():
                if col not in have:
                    self.conn.execute(f"ALTER TABLE branding ADD COLUMN {col} {kind}")

    def q(self, sql: str, args: tuple = ()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql: str, args: tuple = ()) -> dict | None:
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def run(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn.execute(sql, args)

    def audit(self, actor: str, server_id: str, action: str, target: str, result: str = "ok") -> None:
        self.run(
            "INSERT INTO audit(at, actor, server_id, action, target, result) VALUES (?,?,?,?,?,?)",
            (int(time.time()), actor, server_id, action, target, result[:4000]),
        )

    def touch_peer(self, server_id: str, peer_id: str, actor: str, email: str | None = None) -> None:
        self.run("INSERT INTO peer_meta(server_id, peer_id, email, updated_at, updated_by) VALUES (?,?,?,?,?) "
                 "ON CONFLICT(server_id, peer_id) DO UPDATE SET updated_at=excluded.updated_at, "
                 "updated_by=excluded.updated_by, email=COALESCE(excluded.email, peer_meta.email)",
                 (server_id, peer_id, email, int(time.time()), actor))

    def expire_old(self, now: int) -> None:
        self.run("UPDATE invites SET status='expired', token_sha256=NULL WHERE status='pending' AND expires_at<=?", (now,))

    def get_branding(self) -> dict:
        cols = ", ".join(BRANDING_TEXT)
        return self.one(f"SELECT {cols}, logo_type, logo_hash, favicon_type, favicon_hash, updated_at, updated_by "
                        "FROM branding WHERE id=1") or {}

    def get_image(self, kind: str) -> tuple[bytes, str] | None:
        col = {"logo": "logo", "favicon": "favicon"}[kind]
        r = self.one(f"SELECT {col} AS data, {col}_type AS type FROM branding WHERE id=1")
        return (r["data"], r["type"]) if r and r["data"] else None

    def get_logo(self) -> tuple[bytes, str] | None:
        return self.get_image("logo")

    def set_branding(self, text: dict, images: dict, actor: str) -> None:
        import hashlib

        sets, args = [], []
        for k in BRANDING_TEXT:
            if k in text:
                sets.append(f"{k}=?")
                args.append(text[k] or None)
        for kind, val in images.items():
            data, typ = val if val else (None, None)
            sets += [f"{kind}=?", f"{kind}_type=?", f"{kind}_hash=?"]
            args += [data, typ, hashlib.sha256(data).hexdigest() if data else None]
        sets += ["updated_at=?", "updated_by=?"]
        args += [int(time.time()), actor]
        self.run(f"UPDATE branding SET {', '.join(sets)} WHERE id=1", tuple(args))
