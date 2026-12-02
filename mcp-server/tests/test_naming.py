"""spec/0.8 naming, member side, verified offline against a recorded real resolution.

``data/v3-member-resolution.json`` was recorded from a real NANDA Index v3 and
a real chapter runtime. Its record signature, tree head and inclusion proof are
genuine, so verifying it exercises the same bytes a live index serves. Each
tamper below breaks one thing, and the verifier must refuse it **for that
reason**.
"""

from __future__ import annotations

import base64
import copy
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from nanda_chapter_mcp import naming as nm
from nanda_chapter_mcp.client import ChapterError
from nanda_chapter_mcp.wire import AgentKey, did_from_public

FIX = json.loads((Path(__file__).parent / "data" / "v3-member-resolution.json").read_text())
AT = nm.parse_ts(FIX["resolve"]["record"]["issued_at"]) + timedelta(hours=1)


def index(
    resolve: dict[str, Any] | None = None, well_known: dict[str, Any] | None = None, naming: dict[str, str] | None = None
) -> nm.IndexClient:
    res, wk = resolve or FIX["resolve"], well_known or FIX["well_known"]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/.well-known/nanda-index":
            return httpx.Response(200, json=wk)
        if req.url.path == "/v1/resolve":
            return httpx.Response(200, json=res) if req.url.params["id"] == res["record"]["id"] else httpx.Response(404)
        return httpx.Response(404)

    return nm.IndexClient(naming or FIX["naming"], transport=httpx.MockTransport(handler))


def tampered(fn: Any) -> dict[str, Any]:
    r = copy.deepcopy(FIX["resolve"])
    fn(r)
    return r


# ── adversarial: each tamper refused for its own reason ───────────────


@pytest.mark.parametrize(
    ("label", "mutate", "why"),
    [
        (
            "record field changed",
            lambda r: r["record"].__setitem__("next_hop", "https://evil.example"),
            "not signed by the pinned root",
        ),
        ("record re-keyed", lambda r: r["record"].__setitem__("key_id", "root-2"), "not signed by the pinned root"),
        ("tree head changed", lambda r: r["sth"].__setitem__("tree_size", r["sth"]["tree_size"] + 1), "tree head refused"),
        (
            "audit path changed",
            lambda r: r.__setitem__("inclusion_proof", ["00" * 32] * len(r["inclusion_proof"])),
            "not included",
        ),
        ("leaf index changed", lambda r: r.__setitem__("leaf_index", r["leaf_index"] + 1), "not included"),
        (
            "evidence swapped",
            lambda r: r["evidence"]["grant"].__setitem__("expiry", "2099-01-01T00:00:00Z"),
            "evidence does not match",
        ),
    ],
)
def test_ADVERSARIAL_tampered_index_answers_are_refused(label: str, mutate: Any, why: str) -> None:
    with pytest.raises(ChapterError, match=why):
        nm.verify_member(index(tampered(mutate)), FIX["member_name"], AT)


def test_ADVERSARIAL_an_index_with_another_root_is_refused_before_anything() -> None:
    wk = copy.deepcopy(FIX["well_known"])
    wk["keys"][0]["public_key"] = nm.multibase_of(b"\x0a" * 32)
    with pytest.raises(ChapterError, match="active root key"):
        index(well_known=wk).check_pin()
    wk = copy.deepcopy(FIX["well_known"]) | {"index_id": "urn:nanda-index:other"}
    with pytest.raises(ChapterError, match="serves"):
        index(well_known=wk).check_pin()


def test_ADVERSARIAL_a_pin_to_another_root_refuses_genuine_answers() -> None:
    other = {**FIX["naming"], "index_root": "root-1:" + nm.multibase_of(b"\x0b" * 32)}
    with pytest.raises(ChapterError, match="not signed by the pinned root"):
        nm.verify_member(index(naming=other), FIX["member_name"], AT)


def test_ADVERSARIAL_names_that_are_not_member_names() -> None:
    owner = FIX["naming"]["chapter_name"]
    for bad in (owner, owner + "/council/x", owner + "/members/..", "urn:ai:domain:x.example/chapter/members/a"):
        assert nm.verify_member(index(), bad, AT)["member"] is False


# ── the grant check (§N.3) ────────────────────────────────────────────

CHAPTER = Ed25519PrivateKey.from_private_bytes(b"\x61" * 32)
CHAPTER_DID = did_from_public(CHAPTER.public_key().public_bytes_raw())
OWNER = nm.chapter_name_of_did(CHAPTER_DID)
NAMING = {**FIX["naming"], "chapter_name": OWNER, "member_prefix": OWNER + "/members/"}
ME = AgentKey(b"\x62" * 32)


def grant_out(**over: Any) -> dict[str, Any]:
    g = {
        "owner": OWNER,
        "scope": OWNER + "/members/",
        "subject": OWNER + "/members/ada",
        "subject_key": nm.multibase_of(ME.public),
        "expiry": nm.rfc3339(AT + timedelta(hours=72)),
    } | over
    signer = over.pop("_signer", CHAPTER) if "_signer" in over else CHAPTER
    g.pop("_signer", None)
    sig = base64.b64encode(signer.sign(nm.GRANT_CONTEXT + nm.canon(g))).decode()
    return {"name": g["subject"], "grant": g, "grant_sig": sig}


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"subject": OWNER + "/members/bob"}, "not for my name"),
        ({"subject_key": nm.multibase_of(b"\x05" * 32)}, "key other than mine"),
        ({"scope": OWNER + "/"}, "scope"),
        ({"expiry": nm.rfc3339(AT + timedelta(days=30))}, "not within 7 days"),
        ({"expiry": nm.rfc3339(AT - timedelta(seconds=1))}, "not within 7 days"),
        ({"_signer": Ed25519PrivateKey.from_private_bytes(b"\x64" * 32)}, "not signed by the chapter key"),
    ],
)
def test_ADVERSARIAL_grants_not_for_exactly_me_are_refused(over: dict[str, Any], why: str) -> None:
    with pytest.raises(ChapterError, match=why):
        nm.check_grant(grant_out(**over), naming=NAMING, chapter_did=CHAPTER_DID, agent_id="ada", key=ME, at=AT)


def test_ADVERSARIAL_join_document_naming_block_must_name_the_signer() -> None:
    doc = {"signed_by": CHAPTER_DID, "payload": {"naming": {**NAMING}}}
    assert nm.naming_block(doc)[0] is not None
    other = nm.chapter_name_of_did(did_from_public(b"\x07" * 32))
    doc["payload"]["naming"] = {**NAMING, "chapter_name": other, "member_prefix": other + "/members/"}
    assert nm.naming_block(doc) == (None, "naming block names a chapter other than the key that signed the join document")
    doc["payload"]["naming"] = {**NAMING, "index_url": "http://index.example"}
    assert nm.naming_block(doc)[1] == "naming index is not https"


# ── edge / happy ──────────────────────────────────────────────────────


def test_EDGE_membership_ends_when_the_grant_does() -> None:
    expiry = nm.parse_ts(FIX["resolve"]["evidence"]["grant"]["expiry"])
    assert nm.verify_member(index(), FIX["member_name"], expiry - timedelta(seconds=1))["member"] is True
    assert nm.verify_member(index(), FIX["member_name"], expiry)["member"] is False


def test_EDGE_no_naming_block_is_not_an_error() -> None:
    assert nm.naming_block({"signed_by": CHAPTER_DID, "payload": {}}) == (None, None)


def test_HAPPY_a_genuine_resolution_verifies() -> None:
    r = nm.verify_member(index(), FIX["member_name"], AT)
    assert r["member"] is True, r
    assert r["member_key"] == FIX["resolve"]["record"]["subject_key"]
    assert any("latest record" in s for s in r["not_verified"]), "the report must say what a single resolution cannot show"


def test_HAPPY_a_correct_grant_passes() -> None:
    nm.check_grant(grant_out(), naming=NAMING, chapter_did=CHAPTER_DID, agent_id="ada", key=ME, at=AT)


def test_HAPPY_inclusion_matches_rfc6962_for_every_tree_shape() -> None:
    """The verifier's audit-path walk agrees with a reference Merkle tree for sizes 1..17."""
    import hashlib

    def mth(leaves: list[bytes]) -> bytes:
        if len(leaves) == 1:
            return hashlib.sha256(b"\x00" + leaves[0]).digest()
        k = 1
        while k << 1 < len(leaves):
            k <<= 1
        return nm._node(mth(leaves[:k]), mth(leaves[k:]))

    def path(leaves: list[bytes], i: int) -> list[bytes]:
        if len(leaves) == 1:
            return []
        k = 1
        while k << 1 < len(leaves):
            k <<= 1
        return path(leaves[:k], i) + [mth(leaves[k:])] if i < k else path(leaves[k:], i - k) + [mth(leaves[:k])]

    for n in range(1, 18):
        leaves = [bytes([i]) * 32 for i in range(n)]
        root = mth(leaves)
        for i in range(n):
            assert nm._included(leaves[i], i, n, path(leaves, i), root)
            assert not nm._included(leaves[i], (i + 1) % n, n, path(leaves, i), root) or n == 1
