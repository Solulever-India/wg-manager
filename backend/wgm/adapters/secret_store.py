from __future__ import annotations

import json
import threading


class SecretStoreError(Exception):
    pass


class SecretStore:
    """Public keys by peer id. Never holds private keys."""

    def list_peers(self) -> dict[str, str]:
        raise NotImplementedError

    def add_peer(self, peer_id: str, public_key: str) -> None:
        raise NotImplementedError

    def remove_peer(self, peer_id: str) -> bool:
        raise NotImplementedError


class MemorySecretStore(SecretStore):
    def __init__(self, peers: dict[str, str] | None = None):
        self.peers = dict(peers or {})
        self.fail_next = False

    def list_peers(self) -> dict[str, str]:
        return dict(self.peers)

    def add_peer(self, peer_id: str, public_key: str) -> None:
        if self.fail_next:
            self.fail_next = False
            raise SecretStoreError("simulated failure")
        if peer_id in self.peers:
            raise SecretStoreError(f"peer {peer_id} already in secret store")
        self.peers[peer_id] = public_key

    def remove_peer(self, peer_id: str) -> bool:
        return self.peers.pop(peer_id, None) is not None


class FlatJsonBundle(SecretStore):
    """One secret holding a flat JSON object of strings; peers are keys <prefix><id>."""

    def __init__(self, key_prefix: str = "peer__"):
        self.prefix = key_prefix
        self.lock = threading.Lock()

    def _read(self) -> dict[str, str]:
        raise NotImplementedError

    def _write(self, data: dict[str, str]) -> None:
        raise NotImplementedError

    def _load(self) -> dict[str, str]:
        data = self._read()
        if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
            raise SecretStoreError("secret is not a flat JSON object of strings")
        return data

    def list_peers(self) -> dict[str, str]:
        return {k[len(self.prefix):]: v for k, v in self._load().items() if k.startswith(self.prefix)}

    def add_peer(self, peer_id: str, public_key: str) -> None:
        key = self.prefix + peer_id
        with self.lock:
            data = self._load()
            if key in data:
                raise SecretStoreError(f"peer {peer_id} already in secret store")
            data[key] = public_key
            self._write(data)
            if self._load().get(key) != public_key:
                raise SecretStoreError("secret store did not keep the new key")

    def remove_peer(self, peer_id: str) -> bool:
        key = self.prefix + peer_id
        with self.lock:
            data = self._load()
            if key not in data:
                return False
            del data[key]
            self._write(data)
            if key in self._load():
                raise SecretStoreError("secret store still has the removed key")
            return True


class GcpSecretStore(FlatJsonBundle):
    def __init__(self, project: str, secret: str, credentials_file: str | None = None, key_prefix: str = "peer__"):
        super().__init__(key_prefix)
        from google.cloud import secretmanager

        if credentials_file:
            self.client = secretmanager.SecretManagerServiceClient.from_service_account_file(credentials_file)
        else:
            self.client = secretmanager.SecretManagerServiceClient()
        self.name = f"projects/{project}/secrets/{secret}"

    def _read(self) -> dict[str, str]:
        try:
            r = self.client.access_secret_version(name=self.name + "/versions/latest")
        except Exception as e:
            raise SecretStoreError(f"read failed: {type(e).__name__}") from None
        try:
            return json.loads(r.payload.data.decode("utf-8"))
        except ValueError:
            raise SecretStoreError("secret is not JSON") from None

    def _write(self, data: dict[str, str]) -> None:
        try:
            self.client.add_secret_version(
                parent=self.name, payload={"data": json.dumps(data, separators=(",", ":")).encode("utf-8")}
            )
        except Exception as e:
            raise SecretStoreError(f"write failed: {type(e).__name__}") from None


def build(cfg: dict) -> SecretStore:
    kind = cfg.get("type")
    if kind == "gcp":
        return GcpSecretStore(cfg["project"], cfg["secret"], cfg.get("credentials_file"), cfg.get("key_prefix", "peer__"))
    if kind == "memory":
        return MemorySecretStore(cfg.get("peers"))
    raise ValueError(f"unknown secret_store.type {kind!r}")
