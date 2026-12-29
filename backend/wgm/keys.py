from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets

PEER_ID_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class KeyError_(ValueError):
    pass


def validate_public_key(value: str) -> str:
    if not isinstance(value, str) or len(value) != 44 or not value.endswith("="):
        raise KeyError_("public key must be 44 characters of base64")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as e:
        raise KeyError_("public key is not valid base64") from e
    if len(raw) != 32:
        raise KeyError_("public key must be 32 bytes")
    if raw == bytes(32):
        raise KeyError_("public key is all zeros")
    return value


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def valid_peer_id(peer_id: str) -> bool:
    return bool(PEER_ID_RE.match(peer_id)) and len(peer_id) <= 63


def valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email)) and len(email) <= 254
