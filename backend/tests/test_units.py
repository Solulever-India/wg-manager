from __future__ import annotations

import subprocess

import pytest

from wgm import ipalloc, keys
from wgm.adapters.mail import MailError, SmtpRouter
from wgm.adapters.registry import GitYamlRegistry, RegistryError, add_to_text, entries_from_text, remove_from_text
from wgm.adapters.secret_store import FlatJsonBundle, SecretStoreError
from wgm.config import ConfigError, parse

from conftest import pub, raw_config

REG = """gsm_bundle: x
wg_peers:
  - { id: "a", name: "A", allowed_ips: "10.8.0.2/32", keepalive: "30" }
  - { id: "b", name: "B", allowed_ips: "10.8.0.3/32", keepalive: "30" }
other: 1
"""


def test_registry_text_edits():
    new = add_to_text(REG, "wg_peers", {"id": "c", "name": 'C "x"', "allowed_ips": "10.8.0.4/32", "keepalive": "30"})
    ids = [e["id"] for e in entries_from_text(new, "wg_peers")]
    assert ids == ["a", "b", "c"]
    assert entries_from_text(new, "wg_peers")[2]["name"] == 'C "x"'
    assert new.endswith("other: 1\n")
    removed, ok = remove_from_text(new, "wg_peers", "a")
    assert ok and [e["id"] for e in entries_from_text(removed, "wg_peers")] == ["b", "c"]
    same, ok = remove_from_text(REG, "wg_peers", "zzz")
    assert not ok and same == REG


def test_registry_rejects_block_style():
    with pytest.raises(RegistryError):
        add_to_text("wg_peers:\n  - id: a\n    name: A\n", "wg_peers", {"id": "c", "name": "C", "allowed_ips": "", "keepalive": ""})


def test_git_registry_roundtrip(tmp_path):
    origin = tmp_path / "origin.git"
    seed = tmp_path / "seed"
    run = lambda *a, cwd=None: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)  # noqa: E731
    run("init", "-q", "--bare", "-b", "main", str(origin))
    run("clone", "-q", str(origin), str(seed))
    (seed / "vars.yml").write_text(REG, encoding="utf-8")
    run("-c", "user.name=t", "-c", "user.email=t@t", "add", "vars.yml", cwd=seed)
    run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "seed", cwd=seed)
    run("push", "-q", "origin", "HEAD:main", cwd=seed)
    reg = GitYamlRegistry(repo=str(origin), path="vars.yml", workdir=str(tmp_path / "work"))
    assert [e["id"] for e in reg.list()] == ["a", "b"]
    reg.add({"id": "c", "name": "C", "allowed_ips": "10.8.0.4/32", "keepalive": "30"}, actor="admin@x")
    assert reg.remove("a", actor="admin@x")
    assert not reg.remove("a", actor="admin@x")
    other = GitYamlRegistry(repo=str(origin), path="vars.yml", workdir=str(tmp_path / "work2"))
    assert [e["id"] for e in other.list()] == ["b", "c"]
    log = subprocess.run(["git", "log", "--format=%s", "main"], cwd=origin, capture_output=True, text=True).stdout
    assert "remove peer a (admin@x)" in log and "add peer c (admin@x)" in log


class FakeBundle(FlatJsonBundle):
    def __init__(self, data):
        super().__init__()
        self.data = data

    def _read(self):
        return dict(self.data)

    def _write(self, data):
        self.data = dict(data)


def test_flat_bundle():
    b = FakeBundle({"server_private_key": "secret", "peer__a": pub(1)})
    assert b.list_peers() == {"a": pub(1)}
    b.add_peer("c", pub(3))
    assert b.data["peer__c"] == pub(3) and b.data["server_private_key"] == "secret"
    with pytest.raises(SecretStoreError):
        b.add_peer("c", pub(4))
    assert b.remove_peer("a") and not b.remove_peer("a")
    with pytest.raises(SecretStoreError):
        FakeBundle({"peers": {"a": "x"}}).list_peers()


def test_keys_and_slugs():
    assert keys.validate_public_key(pub(9)) == pub(9)
    for bad in ["", pub(9)[:-1], "=" * 44]:
        with pytest.raises(keys.KeyError_):
            keys.validate_public_key(bad)
    assert keys.slug("Latika Verma - Intern") == "latika-verma-intern"
    assert keys.valid_peer_id("a-b-1") and not keys.valid_peer_id("A_b") and not keys.valid_peer_id("-a")
    assert keys.token_hash("x") != keys.token_hash("y")


def test_ip_alloc():
    assert ipalloc.first_host("10.8.0.5/32,192.168.100.0/24") == "10.8.0.5"
    assert ipalloc.first_host("192.168.100.0/24") is None
    assert ipalloc.next_free("10.8.0.2", "10.8.0.4", ["10.8.0.2", "10.8.0.3"]) == "10.8.0.4"
    assert ipalloc.next_free("10.8.0.2", "10.8.0.3", ["10.8.0.2", "10.8.0.3"]) is None


def test_mail_routing():
    r = SmtpRouter("VPN <vpn@example.com>", [
        {"domains": ["example.com"], "host": "internal-relay", "port": 25},
        {"domains": ["*"], "host": "ses", "port": 587},
    ])
    assert r.route_for("a@Example.com")["host"] == "internal-relay"
    assert r.route_for("b@gmail.com")["host"] == "ses"
    only_internal = SmtpRouter("x@example.com", [{"domains": ["example.com"], "host": "h"}])
    with pytest.raises(MailError):
        only_internal.route_for("b@gmail.com")


def test_config_validation(tmp_path):
    raw = raw_config(str(tmp_path / "db"))
    raw["servers"][1]["id"] = "main"
    with pytest.raises(ConfigError):
        parse(raw)
    raw = raw_config(str(tmp_path / "db"))
    raw["auth"]["mode"] = "google"
    with pytest.raises(ConfigError):
        parse(raw)
    raw = raw_config(str(tmp_path / "db"))
    raw["servers"][0]["wireguard"]["ip_pool"] = {"start": "10.8.0.9", "end": "10.8.0.2"}
    with pytest.raises(ConfigError):
        parse(raw)


def test_git_registry_token_credentials(tmp_path):
    tok = tmp_path / "token with space"
    tok.write_text("s3cr3t-token\n", encoding="utf-8")
    reg = GitYamlRegistry(repo="https://git.example.com/org/repo.git", path="vars.yml", workdir=str(tmp_path / "w"),
                          token_file=str(tok))
    p = subprocess.run(["git", "credential", "fill"], input="protocol=https\nhost=git.example.com\n\n",
                       env=reg.env, capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    assert "username=x-token-auth" in p.stdout and "password=s3cr3t-token" in p.stdout
    assert "s3cr3t" not in " ".join(v for k, v in reg.env.items() if k.startswith("GIT_CONFIG"))
