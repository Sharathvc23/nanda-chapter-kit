"""spec/0.8 naming, member side: claim your chapter-granted name, renew it, withdraw it, and verify anyone's.

A chapter in the ``naming`` profile holds ``urn:ai:key:<chapter key>/chapter`` in a
NANDA Index v3 log and grants each member ``…/chapter/members/<agent_id>``. Only the
member can register that name, because v3 requires the subject's own signature over
the registration intent, and the member's key never leaves this machine.

Written from the published formats, not imported from v3. These are the byte formats:

* registration intent  ``b"nanda-index-v3/intent-v2:" + JCS({id, subject_key, next_hop, media_type, nonce, audience, not_after, prev})``
* grant                ``b"nanda-index-v3/grant:" + JCS({owner, scope, subject, subject_key, expiry})``
* record signature     ``b"nanda-index-v3/record:" + JCS(record without sig)`` by the index root key
* tree head signature  ``b"nanda-index-v3/sth:" + JCS({tree_size, root_hash, timestamp, key_id, signed_time})``
* log leaf             RFC 6962 over ``sha256(JCS(record with sig))``
* withdrawal intent    ``b"nanda-index-v3/withdraw-intent-v1:" + JCS({format, index_id, id, record_hash, not_after})``

``verify_member`` checks one resolution: the record and the tree head are signed by
the pinned root, the record is included in that tree, and the evidence matches its
hash. It then applies spec/0.8 §N.4. It does **not** replay the whole log. That
would show the record is the identity's latest, and only ``nanda-replay`` does it.
The report says so.
"""

from __future__ import annotations

import base64
import hashlib
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

import httpx
import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .client import LOCAL_HOSTS, TIMEOUT_S, ChapterError
from .wire import AgentKey, public_from_did

INTENT_CONTEXT = b"nanda-index-v3/intent-v2:"
INTENT_FIELDS = ("id", "subject_key", "next_hop", "media_type", "nonce", "audience", "not_after", "prev")
GRANT_CONTEXT = b"nanda-index-v3/grant:"
GRANT_FIELDS = ("owner", "scope", "subject", "subject_key", "expiry")
RECORD_CONTEXT = b"nanda-index-v3/record:"
RECORD_FIELDS = ("id", "subject_key", "next_hop", "media_type", "anchor", "seq", "prev", "issued_at", "expires_at", "key_id")
STH_CONTEXT = b"nanda-index-v3/sth:"
STH_FIELDS = ("tree_size", "root_hash", "timestamp", "key_id", "signed_time")
WITHDRAW_CONTEXT = b"nanda-index-v3/withdraw-intent-v1:"
WITHDRAW_FORMAT = "nanda-index-v3/withdrawal/v1"

MEMBER_NAME = re.compile(r"^urn:ai:key:(u[A-Za-z0-9_-]{43})/chapter/members/([A-Za-z0-9_@.-]{1,64})$")
MAX_GRANT = timedelta(days=7)
RECORD_TTL_S = 72 * 3600
RENEW_BELOW = timedelta(hours=48)
UTC = timezone.utc


def now() -> datetime:
    return datetime.now(UTC)


def rfc3339(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp without a timezone")
    return dt.astimezone(UTC)


def canon(obj: Any) -> bytes:
    return bytes(jcs.canonicalize(obj))


def multibase_of(raw: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def raw_of_multibase(mb: str) -> bytes:
    if not isinstance(mb, str) or not mb.startswith("u"):
        raise ValueError("not multibase base64url")
    raw = base64.urlsafe_b64decode(mb[1:] + "=" * (-len(mb[1:]) % 4))
    if len(raw) != 32:
        raise ValueError("not a 32-byte key")
    return raw


def chapter_name_of_did(did: str) -> str:
    return f"urn:ai:key:{multibase_of(public_from_did(did).public_bytes_raw())}/chapter"


def _https_or_loopback(url: str) -> bool:
    p = urlparse(url)
    return bool(p.hostname) and (p.scheme == "https" or (p.scheme == "http" and p.hostname in LOCAL_HOSTS))


# ── what the chapter advertises (spec/0.8 §N.5) ───────────────────────


def naming_block(join_doc: dict[str, Any]) -> tuple[dict[str, str] | None, str | None]:
    """The join document's naming block, checked; (None, None) if the chapter has none.

    Call only on a join document that already verified. A block that names another
    key's chapter, or an index this client will not talk to, is refused: (None, why).
    """
    block = join_doc["payload"].get("naming")
    if block is None:
        return None, None
    if not isinstance(block, dict) or not all(
        isinstance(block.get(k), str) for k in ("index_id", "index_url", "index_root", "chapter_name", "member_prefix")
    ):
        return None, "naming block malformed"
    expected = chapter_name_of_did(join_doc["signed_by"])
    if block["chapter_name"] != expected or block["member_prefix"] != expected + "/members/":
        return None, "naming block names a chapter other than the key that signed the join document"
    if not _https_or_loopback(block["index_url"]):
        return None, "naming index is not https"
    try:
        key_id, root_mb = block["index_root"].split(":")
        raw_of_multibase(root_mb)
        if not key_id:
            raise ValueError("empty key id")
    except ValueError:
        return None, "naming index_root is not <key_id>:<multibase Ed25519 key>"
    return {k: block[k] for k in ("index_id", "index_url", "index_root", "chapter_name", "member_prefix")}, None


# ── the grant the chapter hands you (spec/0.8 §N.3) ───────────────────


def check_grant(out: Any, *, naming: dict[str, str], chapter_did: str, agent_id: str, key: AgentKey, at: datetime) -> None:
    """Refuse a grant that is not for exactly my name and my key, signed by the chapter key I pinned."""
    if not isinstance(out, dict) or not isinstance(out.get("grant"), dict) or not isinstance(out.get("grant_sig"), str):
        raise ChapterError("name grant malformed")
    g = out["grant"]
    if set(g) != set(GRANT_FIELDS):
        raise ChapterError("name grant has the wrong fields")
    want = f"{naming['chapter_name']}/members/{agent_id}"
    checks = (
        (g["owner"] == naming["chapter_name"], "grant owner is not this chapter's name"),
        (g["scope"] == naming["member_prefix"], "grant scope is not the chapter's member prefix"),
        (g["subject"] == want == out.get("name"), f"grant is not for my name {want}"),
        (g["subject_key"] == multibase_of(key.public), "grant names a key other than mine"),
    )
    for ok, why in checks:
        if not ok:
            raise ChapterError(f"name grant refused: {why}")
    try:
        public_from_did(chapter_did).verify(base64.b64decode(out["grant_sig"], validate=True), GRANT_CONTEXT + canon(g))
    except (InvalidSignature, ValueError, TypeError):
        raise ChapterError("name grant refused: not signed by the chapter key pinned at join") from None
    expiry = parse_ts(g["expiry"])
    if not at < expiry <= at + MAX_GRANT + timedelta(minutes=5):
        raise ChapterError(f"name grant refused: expiry {g['expiry']} is not within 7 days")


# ── the index ─────────────────────────────────────────────────────────


class IndexClient:
    """One NANDA Index v3, pinned by index id and root key. Published endpoints only."""

    def __init__(self, naming: dict[str, str], *, transport: httpx.BaseTransport | None = None) -> None:
        self.index_id = naming["index_id"]
        self.root_key_id, root_mb = naming["index_root"].split(":")
        self.root = Ed25519PublicKey.from_public_bytes(raw_of_multibase(root_mb))
        self.root_mb = root_mb
        self._http = httpx.Client(
            base_url=naming["index_url"].rstrip("/"), timeout=TIMEOUT_S, follow_redirects=False, transport=transport
        )

    def close(self) -> None:
        self._http.close()

    def check_pin(self) -> None:
        wk = self._http.get("/.well-known/nanda-index").json()
        if wk.get("index_id") != self.index_id:
            raise ChapterError(f"index refused: it serves {wk.get('index_id')!r}, the chapter pinned {self.index_id!r}")
        active = [k for k in wk.get("keys", []) if k.get("key_id") == wk.get("active_key_id")]
        if not active or active[0].get("key_id") != self.root_key_id or active[0].get("public_key") != self.root_mb:
            raise ChapterError("index refused: its active root key is not the one the chapter pinned")

    def register(self, key: AgentKey, *, name: str, next_hop: str, media_type: str, grant_out: dict[str, Any]) -> dict[str, Any]:
        want = {"id": name, "subject_key": multibase_of(key.public), "next_hop": next_hop, "media_type": media_type}
        r = self._http.post("/v1/register", json={**want, "anchor_type": "delegation", "ttl_seconds": RECORD_TTL_S})
        if r.status_code not in (200, 201):
            raise ChapterError(f"index refused the registration: {r.text[:300]}")
        ch = r.json().get("challenge") or {}
        for k, v in want.items():
            if ch.get(k) != v:
                raise ChapterError(f"index challenge refused: {k} is not what was asked for; nothing signed")
        if ch.get("audience") != self.index_id:
            raise ChapterError("index challenge refused: addressed to another index; nothing signed")
        sig = base64.b64encode(key.sign(INTENT_CONTEXT + canon({k: ch[k] for k in INTENT_FIELDS}))).decode()
        p = self._http.post(
            "/v1/prove",
            json={
                "challenge_id": ch["challenge_id"],
                "response": {"subject_sig": sig, "grant": grant_out["grant"], "grant_sig": grant_out["grant_sig"]},
            },
        )
        if p.status_code not in (200, 201):
            raise ChapterError(f"index refused the proof: {p.text[:300]}")
        rec = p.json().get("record") or {}
        self._verify_record_sig(rec)
        if rec.get("id") != name or rec.get("subject_key") != want["subject_key"]:
            raise ChapterError("index returned a record that is not the one requested")
        return dict(rec)

    def resolve_verified(self, name: str, at: datetime) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """The live record for ``name`` and its evidence, checked against the pin, or None if not live."""
        r = self._http.get("/v1/resolve", params={"id": name})
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise ChapterError(f"index resolve failed (HTTP {r.status_code})")
        b = r.json()
        rec, sth, evidence = b.get("record") or {}, b.get("sth") or {}, b.get("evidence")
        self._verify_record_sig(rec)
        self._verify_sth(sth)
        leaf = hashlib.sha256(canon({**{k: rec[k] for k in RECORD_FIELDS}, "sig": rec["sig"]})).digest()
        if not _included(
            leaf,
            int(b.get("leaf_index", -1)),
            int(sth["tree_size"]),
            [bytes.fromhex(h) for h in b.get("inclusion_proof", [])],
            bytes.fromhex(sth["root_hash"]),
        ):
            raise ChapterError("index answer refused: the record is not included in the signed tree head")
        if rec.get("id") != name:
            raise ChapterError("index answer refused: a record for a different name")
        if not isinstance(evidence, dict) or hashlib.sha256(canon(evidence)).hexdigest() != rec["anchor"]["proof_ref"]:
            raise ChapterError("index answer refused: evidence does not match the record's proof_ref")
        if at >= parse_ts(rec["expires_at"]):
            return None
        return rec, evidence

    def withdraw(self, key: AgentKey, record: dict[str, Any], at: datetime) -> dict[str, Any]:
        record_hash = hashlib.sha256(canon({**{k: record[k] for k in RECORD_FIELDS}, "sig": record["sig"]})).hexdigest()
        intent = {
            "format": WITHDRAW_FORMAT,
            "index_id": self.index_id,
            "id": record["id"],
            "record_hash": record_hash,
            "not_after": rfc3339(at + timedelta(minutes=4)),
        }
        sig = base64.b64encode(key.sign(WITHDRAW_CONTEXT + canon(intent))).decode()
        r = self._http.post("/v1/withdraw", json={"intent": intent, "subject_sig": sig})
        if r.status_code != 200:
            raise ChapterError(f"index refused the withdrawal: {r.text[:200]}")
        return dict(r.json().get("event") or {})

    def _verify_record_sig(self, rec: dict[str, Any]) -> None:
        try:
            if rec.get("key_id") != self.root_key_id:
                raise ValueError("signed by a key other than the pinned root")
            self.root.verify(
                base64.b64decode(rec["sig"], validate=True), RECORD_CONTEXT + canon({k: rec[k] for k in RECORD_FIELDS})
            )
        except (InvalidSignature, ValueError, KeyError, TypeError) as e:
            raise ChapterError(f"index record refused: not signed by the pinned root ({type(e).__name__})") from None

    def _verify_sth(self, sth: dict[str, Any]) -> None:
        try:
            if sth.get("key_id") != self.root_key_id:
                raise ValueError("tree head signed by a key other than the pinned root")
            self.root.verify(base64.b64decode(sth["sig"], validate=True), STH_CONTEXT + canon({k: sth[k] for k in STH_FIELDS}))
        except (InvalidSignature, ValueError, KeyError, TypeError) as e:
            raise ChapterError(f"index tree head refused: not signed by the pinned root ({type(e).__name__})") from None


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _included(value: bytes, index: int, size: int, proof: list[bytes], root: bytes) -> bool:
    """RFC 6962 inclusion: rebuild the root from the leaf and its audit path."""
    if not 0 <= index < size:
        return False

    def up(lh: bytes, i: int, n: int, path: list[bytes]) -> bytes:
        if n == 1:
            if path:
                raise ValueError("proof longer than the tree")
            return lh
        k = 1
        while k << 1 < n:
            k <<= 1
        if not path:
            raise ValueError("proof too short")
        sib, rest = path[-1], path[:-1]
        return _node(up(lh, i, k, rest), sib) if i < k else _node(sib, up(lh, i - k, n - k, rest))

    try:
        return up(hashlib.sha256(b"\x00" + value).digest(), index, size, list(proof)) == root
    except ValueError:
        return False


# ── verifying anyone's membership (spec/0.8 §N.4) ─────────────────────


def verify_member(index: IndexClient, member_name: str, at: datetime) -> dict[str, Any]:
    """§N.4 for one name. Returns a report; ``member`` is True only if every check passed."""
    report: dict[str, Any] = {"name": member_name, "member": False, "checked_at": rfc3339(at)}
    m = MEMBER_NAME.match(member_name)
    if not m or m.group(2) in (".", ".."):
        return {**report, "refused": "not a chapter member name (urn:ai:key:<k>/chapter/members/<agent_id>)"}
    chapter_mb, agent_id = m.group(1), m.group(2)
    owner = f"urn:ai:key:{chapter_mb}/chapter"
    report.update(chapter_name=owner, agent_id=agent_id, index_id=index.index_id)
    got = index.resolve_verified(member_name, at)
    if got is None:
        return {**report, "refused": "no live record for this name at the index (never registered, expired or withdrawn)"}
    rec, ev = got
    g, sig = ev.get("grant"), ev.get("grant_sig")
    steps = (
        (rec["anchor"]["type"] == "delegation", "the record was not admitted under a chapter grant"),
        (isinstance(g, dict) and isinstance(sig, str) and set(GRANT_FIELDS) <= set(g or {}), "the evidence carries no grant"),
    )
    for ok, why in steps:
        if not ok:
            return {**report, "refused": why}
    assert isinstance(g, dict) and isinstance(sig, str)
    for ok, why in (
        (g["owner"] == owner, "the grant is from a different chapter than the name says"),
        (g["subject"] == member_name, "the grant is for a different member"),
        (g["subject_key"] == rec["subject_key"], "the record's key is not the granted key"),
        (g["scope"] == owner + "/members/", "the grant scope is not the chapter's member prefix"),
    ):
        if not ok:
            return {**report, "refused": why}
    try:
        Ed25519PublicKey.from_public_bytes(raw_of_multibase(chapter_mb)).verify(
            base64.b64decode(sig, validate=True), GRANT_CONTEXT + canon({k: g[k] for k in GRANT_FIELDS})
        )
    except (InvalidSignature, ValueError, TypeError):
        return {**report, "refused": "the grant is not signed by the chapter key in the name"}
    if at >= parse_ts(g["expiry"]):
        return {**report, "refused": f"the grant expired at {g['expiry']}: membership is not current"}
    return {
        **report,
        "member": True,
        "member_key": rec["subject_key"],
        "member_until": g["expiry"],
        "record": {"seq": rec["seq"], "expires_at": rec["expires_at"], "next_hop": rec["next_hop"]},
        "verified": [
            "record and tree head signed by the pinned index root",
            "record included in that tree head",
            "evidence matches the record's proof_ref",
            "grant signed by the chapter key spelled in the name",
            "grant names this member and the record's key, and has not expired",
        ],
        "not_verified": [
            "that this is the identity's latest record: that needs a full log replay (nanda-replay)",
            "who the chapter key belongs to: compare the chapter_name with a chapter join document you verified",
        ],
    }
