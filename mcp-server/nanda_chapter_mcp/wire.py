"""The NANDA chapter wire protocol, client side, with no server code.

Implemented from the spec, not imported from the kit, so this package is an
independent client: if it and the kit agree, the protocol is what both read.

* did:key  = ``did:key:z`` + base58btc(0xed 0x01 || 32-byte Ed25519 public key)
* v0.3 canonical string = ``{METHOD}:{url_path}:{body}:{agent_id}:{timestamp}:{nonce}``
* chapter envelope = ``{"payload", "signed_by", "signature"}``, Ed25519 over RFC 8785 JCS(payload)
"""

from __future__ import annotations

import base64
import secrets
import time
from dataclasses import dataclass
from typing import Any

import base58
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DID_PREFIX = "did:key:z"
ED25519_MULTICODEC = b"\xed\x01"


def did_from_public(pub: bytes) -> str:
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return DID_PREFIX + base58.b58encode(ED25519_MULTICODEC + pub).decode()


def public_from_did(did: str) -> Ed25519PublicKey:
    if not isinstance(did, str) or not did.startswith(DID_PREFIX):
        raise ValueError("not a did:key")
    raw = base58.b58decode(did[len(DID_PREFIX) :])
    if len(raw) != 34 or raw[:2] != ED25519_MULTICODEC:
        raise ValueError("not an Ed25519 did:key")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


@dataclass(frozen=True)
class AgentKey:
    """The member's own key. ``seed`` never leaves this process except into the local key file."""

    seed: bytes

    @classmethod
    def generate(cls) -> AgentKey:
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_b64(cls, seed_b64: str) -> AgentKey:
        seed = base64.b64decode(seed_b64, validate=True)
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        return cls(seed)

    @property
    def seed_b64(self) -> str:
        return base64.b64encode(self.seed).decode()

    @property
    def public(self) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.seed).public_key().public_bytes_raw()

    @property
    def public_b64(self) -> str:
        return base64.b64encode(self.public).decode()

    @property
    def did(self) -> str:
        return did_from_public(self.public)

    def sign(self, message: bytes) -> bytes:
        return Ed25519PrivateKey.from_private_bytes(self.seed).sign(message)

    def headers(self, agent_id: str, method: str, url_path: str, body: str = "") -> dict[str, str]:
        """v0.3 signed-request headers. ``url_path`` includes the query string, exactly as sent."""
        ts = str(int(time.time()))
        nonce = base64.b64encode(secrets.token_bytes(32)).decode()
        canonical = f"{method.upper()}:{url_path}:{body}:{agent_id}:{ts}:{nonce}"
        return {
            "X-Agent-ID": agent_id,
            "X-Agent-DID-Key": self.did,
            "X-Agent-Timestamp": ts,
            "X-Agent-Nonce": nonce,
            "X-Agent-Sig-Scheme": "ed25519+nonce",
            "X-Agent-Signature": base64.b64encode(self.sign(canonical.encode())).decode(),
        }


def verify_envelope(doc: Any, *, expected_did: str | None = None) -> tuple[bool, str]:
    """Verify a chapter-signed envelope offline. Fails closed on any structural fault."""
    if not isinstance(doc, dict):
        return False, "malformed"
    payload, signed_by, sig = doc.get("payload"), doc.get("signed_by"), doc.get("signature")
    if not isinstance(payload, dict) or not isinstance(signed_by, str) or not isinstance(sig, str):
        return False, "malformed"
    try:
        public_from_did(signed_by).verify(base64.b64decode(sig, validate=True), bytes(jcs.canonicalize(payload)))
    except (InvalidSignature, ValueError, TypeError):
        return False, "bad_signature"
    if expected_did is not None and signed_by != expected_did:
        return False, "chapter_key_changed"
    return True, "ok"


def verify_join_document(doc: Any, *, fetched_from: str, expected_did: str | None = None) -> tuple[bool, str]:
    """A join document is trusted only if every check passes; the agent sends nothing before this."""
    ok, reason = verify_envelope(doc, expected_did=expected_did)
    if not ok:
        return ok, reason
    payload = doc["payload"]
    if payload.get("did") != doc["signed_by"]:
        return False, "payload_did_mismatch"
    public_url = str(payload.get("public_url", "")).rstrip("/")
    if not public_url or fetched_from.rstrip("/") != public_url:
        return False, "url_mismatch"
    if (payload.get("promises") or {}).get("never_asks_for_secrets") is not True:
        return False, "no_secret_promise"
    return True, "ok"
