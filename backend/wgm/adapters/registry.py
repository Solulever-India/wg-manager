from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import threading
from pathlib import Path

import yaml


class RegistryError(Exception):
    pass


def entry_line(indent: str, entry: dict) -> str:
    q = json.dumps
    return (
        f'{indent}- {{ id: {q(entry["id"])}, name: {q(entry["name"])}, '
        f'allowed_ips: {q(entry["allowed_ips"])}, keepalive: {q(str(entry.get("keepalive", "")))}'
        + ("" if entry.get("enabled", True) else ", enabled: false") + " }"
    )


def _list_span(lines: list[str], key: str) -> tuple[int, int, str]:
    """Return (key_line_index, end_exclusive, item_indent) of a YAML list of one-line flow items."""
    head = re.compile(rf"^{re.escape(key)}:\s*$")
    idx = next((i for i, line in enumerate(lines) if head.match(line)), None)
    if idx is None:
        raise RegistryError(f"no top-level '{key}:' list in registry file")
    end = idx + 1
    indent = None
    while end < len(lines):
        m = re.match(r"^(\s+)- ", lines[end])
        if not m:
            break
        if indent is None:
            indent = m.group(1)
        if not lines[end].rstrip().endswith("}"):
            raise RegistryError("registry list items must be one-line flow mappings: - { id: ..., ... }")
        end += 1
    return idx, end, indent or "  "


def add_to_text(text: str, key: str, entry: dict) -> str:
    lines = text.split("\n")
    _, end, indent = _list_span(lines, key)
    lines.insert(end, entry_line(indent, entry))
    return "\n".join(lines)


def remove_from_text(text: str, key: str, peer_id: str) -> tuple[str, bool]:
    lines = text.split("\n")
    idx, end, _ = _list_span(lines, key)
    keep, removed = [], False
    for i, line in enumerate(lines):
        if idx < i < end:
            item = yaml.safe_load(line.strip()[2:])
            if isinstance(item, dict) and str(item.get("id")) == peer_id:
                removed = True
                continue
        keep.append(line)
    return "\n".join(keep), removed


def replace_in_text(text: str, key: str, peer_id: str, change: dict) -> tuple[str, bool]:
    lines = text.split("\n")
    idx, end, indent = _list_span(lines, key)
    found = False
    for i in range(idx + 1, end):
        item = yaml.safe_load(lines[i].strip()[2:])
        if isinstance(item, dict) and str(item.get("id")) == peer_id:
            cur = entries_from_text(f"{key}:\n{lines[i]}", key)[0]
            new = {**cur, **change}
            if new == cur:
                return text, False
            lines[i] = entry_line(indent, new)
            found = True
    return "\n".join(lines), found


def entries_from_text(text: str, key: str) -> list[dict]:
    data = yaml.safe_load(text) or {}
    items = data.get(key) or []
    out = []
    for it in items:
        out.append({
            "id": str(it["id"]),
            "name": str(it.get("name", it["id"])),
            "allowed_ips": str(it.get("allowed_ips", "")),
            "keepalive": str(it.get("keepalive", "")),
            "enabled": it.get("enabled", True) is not False,
        })
    return out


class Registry:
    def list(self) -> list[dict]:
        raise NotImplementedError

    def add(self, entry: dict, actor: str) -> None:
        raise NotImplementedError

    def remove(self, peer_id: str, actor: str) -> bool:
        raise NotImplementedError

    def update(self, peer_id: str, change: dict, actor: str, action: str = "update") -> bool:
        raise NotImplementedError


class MemoryRegistry(Registry):
    def __init__(self, entries: list[dict] | None = None):
        self.entries = [dict(e) for e in (entries or [])]
        self.fail_next = False

    def list(self) -> list[dict]:
        return [dict(e) for e in self.entries]

    def add(self, entry: dict, actor: str) -> None:
        if self.fail_next:
            self.fail_next = False
            raise RegistryError("simulated failure")
        if any(e["id"] == entry["id"] for e in self.entries):
            raise RegistryError(f"peer {entry['id']} already in registry")
        self.entries.append(dict(entry))

    def remove(self, peer_id: str, actor: str) -> bool:
        before = len(self.entries)
        self.entries = [e for e in self.entries if e["id"] != peer_id]
        return len(self.entries) != before

    def update(self, peer_id: str, change: dict, actor: str, action: str = "update") -> bool:
        for e in self.entries:
            if e["id"] == peer_id:
                e.update(change)
                return True
        return False


class GitYamlRegistry(Registry):
    """Peer list kept as one-line flow items under a top-level key of a YAML file in a git repo."""

    def __init__(self, repo: str, path: str, workdir: str, branch: str = "main", list_key: str = "wg_peers",
                 ssh_key_file: str | None = None, known_hosts_file: str | None = None,
                 token_file: str | None = None, token_username: str = "x-token-auth",
                 author_name: str = "wg-manager", author_email: str = "wg-manager@localhost",
                 commit_message: str = "wg-manager: {action} peer {id} ({actor})", timeout: int = 120):
        self.repo, self.path, self.workdir, self.branch, self.key = repo, path, Path(workdir), branch, list_key
        self.author_name, self.author_email, self.msg, self.timeout = author_name, author_email, commit_message, timeout
        self.env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        if ssh_key_file:
            ssh = ["ssh", "-i", ssh_key_file, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"]
            if known_hosts_file:
                ssh += ["-o", f"UserKnownHostsFile={known_hosts_file}", "-o", "StrictHostKeyChecking=yes"]
            self.env["GIT_SSH_COMMAND"] = " ".join(ssh)
        if token_file:
            helper = (f'!f() {{ test "$1" = get || exit 0; echo username={shlex.quote(token_username)}; '
                      f'printf "password=%s\\n" "$(cat {shlex.quote(token_file)})"; }}; f')
            self.env.update(GIT_CONFIG_COUNT="2", GIT_CONFIG_KEY_0="credential.helper", GIT_CONFIG_VALUE_0="",
                            GIT_CONFIG_KEY_1="credential.helper", GIT_CONFIG_VALUE_1=helper)
        self.lock = threading.Lock()

    def _git(self, *args: str, cwd: Path | None = None) -> str:
        p = subprocess.run(["git", *args], cwd=cwd or self.workdir, env=self.env, capture_output=True, text=True,
                           timeout=self.timeout)
        if p.returncode != 0:
            raise RegistryError(f"git {args[0]} failed: {(p.stderr or p.stdout).strip()[-300:]}")
        return p.stdout

    def _sync(self) -> None:
        if not (self.workdir / ".git").exists():
            if self.workdir.exists():
                shutil.rmtree(self.workdir)
            self.workdir.parent.mkdir(parents=True, exist_ok=True)
            self._git("clone", "--branch", self.branch, "--single-branch", self.repo, str(self.workdir),
                      cwd=self.workdir.parent)
            self._git("config", "user.name", self.author_name)
            self._git("config", "user.email", self.author_email)
            self._git("config", "core.autocrlf", "false")
        else:
            self._git("fetch", "-q", "origin", self.branch)
            self._git("reset", "-q", "--hard", f"origin/{self.branch}")
            self._git("clean", "-qfdx")

    def _file(self) -> Path:
        return self.workdir / self.path

    def list(self) -> list[dict]:
        with self.lock:
            self._sync()
            return entries_from_text(self._file().read_text(encoding="utf-8"), self.key)

    def _change(self, action: str, peer_id: str, actor: str, edit) -> bool:
        with self.lock:
            for attempt in range(2):
                self._sync()
                f = self._file()
                old = f.read_text(encoding="utf-8")
                new, changed = edit(old)
                if not changed:
                    return False
                entries_from_text(new, self.key)
                f.write_bytes(new.encode("utf-8"))
                self._git("add", "--", self.path)
                self._git("commit", "-q", "-m", self.msg.format(action=action, id=peer_id, actor=actor), "--", self.path)
                try:
                    self._git("push", "-q", "origin", f"HEAD:{self.branch}")
                    return True
                except RegistryError:
                    if attempt == 1:
                        raise
            return False

    def add(self, entry: dict, actor: str) -> None:
        def edit(text):
            if any(e["id"] == entry["id"] for e in entries_from_text(text, self.key)):
                raise RegistryError(f"peer {entry['id']} already in registry")
            new = add_to_text(text, self.key, entry)
            if entry["id"] not in [e["id"] for e in entries_from_text(new, self.key)]:
                raise RegistryError("registry edit did not add the peer")
            return new, True
        self._change("add", entry["id"], actor, edit)

    def remove(self, peer_id: str, actor: str) -> bool:
        def edit(text):
            new, removed = remove_from_text(text, self.key, peer_id)
            if removed and peer_id in [e["id"] for e in entries_from_text(new, self.key)]:
                raise RegistryError("registry edit did not remove the peer")
            return new, removed
        return self._change("remove", peer_id, actor, edit)

    def update(self, peer_id: str, change: dict, actor: str, action: str = "update") -> bool:
        found = []

        def edit(text):
            new, changed = replace_in_text(text, self.key, peer_id, change)
            found.append(changed or any(e["id"] == peer_id for e in entries_from_text(text, self.key)))
            if changed and not any(e["id"] == peer_id and all(e[k] == v for k, v in change.items())
                                   for e in entries_from_text(new, self.key)):
                raise RegistryError("registry edit did not change the peer")
            return new, changed
        self._change(action, peer_id, actor, edit)
        return bool(found and found[-1])


def build(cfg: dict, server_id: str, data_dir: str) -> Registry:
    kind = cfg.get("type")
    if kind == "git":
        return GitYamlRegistry(
            repo=cfg["repo"], path=cfg["path"], branch=cfg.get("branch", "main"), list_key=cfg.get("list_key", "wg_peers"),
            workdir=cfg.get("workdir") or str(Path(data_dir) / "git" / server_id),
            ssh_key_file=cfg.get("ssh_key_file"), known_hosts_file=cfg.get("known_hosts_file"),
            token_file=cfg.get("token_file"), token_username=cfg.get("token_username", "x-token-auth"),
            author_name=cfg.get("author_name", "wg-manager"), author_email=cfg.get("author_email", "wg-manager@localhost"),
            commit_message=cfg.get("commit_message", "wg-manager: {action} peer {id} ({actor})"),
        )
    if kind == "memory":
        return MemoryRegistry(cfg.get("entries"))
    raise ValueError(f"unknown registry.type {kind!r}")
