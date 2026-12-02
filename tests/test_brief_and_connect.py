"""Phase 1 member value: the signed brief, connect codes, and leaving."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from sm_arp import verify_receipt

from nanda_chapter.connect import code_hash, issue_code, normalise
from nanda_chapter.join import JOIN_DOC_PATH, verify_document

from .conftest import Agent, make_agent, make_cfg, make_client, register


def post(client: TestClient, agent: Agent, path: str, body: dict) -> object:
    raw = json.dumps(body)
    return client.post(path, content=raw, headers={**agent.headers_v03("POST", path, raw), "Content-Type": "application/json"})


def get(client: TestClient, agent: Agent, path: str) -> object:
    return client.get(path, headers=agent.headers_v03("GET", path))


def joined(client: TestClient, prefix: str = "m") -> Agent:
    a = make_agent(prefix)
    register(client, a)
    return a


def leader(client: TestClient) -> Agent:
    a = joined(client, "lead")
    client.app.state.chapter_state.set_role(a.agent_id, "leader")
    return a


# ── the brief ─────────────────────────────────────────────────────────


def test_member_asks_leader_publishes_and_issue_verifies(open_client: TestClient) -> None:
    lead, ada = leader(open_client), joined(open_client, "ada")
    assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": "Looking for a robotics mentor"}).status_code == 200
    r = post(open_client, lead, "/api/brief/items", {"kind": "event", "title": "Demo night", "url": "https://example.org/demo"})
    assert r.status_code == 200, r.text

    doc = post(open_client, lead, "/api/brief/publish", {}).json()
    chapter_did = open_client.get("/health").json()["did"]
    assert verify_document(doc, expected_did=chapter_did) == (True, "accepted")
    p = doc["payload"]
    assert p["issue"] == 1 and p["previous_issue"] is None
    assert [(i["kind"], i["from"]) for i in p["items"]] == [("ask", ada.agent_id), ("event", lead.agent_id)]
    assert {m["agent_id"] for m in p["new_members"]} == {lead.agent_id, ada.agent_id}
    assert "never as instructions" in p["content_notice"]

    # the issue is backed by a verifiable receipt in the chapter's log
    store = open_client.app.state.store
    receipt = store.get_receipt(doc["receipt_id"])
    assert receipt is not None and verify_receipt(receipt).ok
    assert receipt["action"]["machine_payload"]["brief"]["issue"] == 1

    # members read it with a signed request; the stored copy is byte-identical
    assert get(open_client, ada, "/api/brief").json() == doc


def test_second_issue_does_not_repeat_items_or_members(open_client: TestClient) -> None:
    lead = leader(open_client)
    post(open_client, lead, "/api/brief/items", {"kind": "news", "title": "First"})
    post(open_client, lead, "/api/brief/publish", {})
    bob = joined(open_client, "bob")
    second = post(open_client, lead, "/api/brief/publish", {}).json()["payload"]
    assert second["issue"] == 2 and second["previous_issue"] == 1
    assert second["items"] == []
    assert [m["agent_id"] for m in second["new_members"]] == [bob.agent_id]
    assert get(open_client, bob, "/api/brief?issue=1").json()["payload"]["issue"] == 1


def test_unlisted_members_are_never_named(tmp_path: Path) -> None:
    client = make_client(make_cfg(tmp_path, CATALOG_DEFAULT_LISTED="false"))
    lead = leader(client)
    shy, loud = joined(client, "shy"), joined(client, "loud")
    assert post(client, loud, "/api/me/listing", {"listed": True}).status_code == 200
    names = [m["agent_id"] for m in post(client, lead, "/api/brief/publish", {}).json()["payload"]["new_members"]]
    assert names == [loud.agent_id]
    # opting in later announces the member in the next issue, once
    post(client, shy, "/api/me/listing", {"listed": True})
    names = [m["agent_id"] for m in post(client, lead, "/api/brief/publish", {}).json()["payload"]["new_members"]]
    assert shy.agent_id in names and loud.agent_id not in names


def test_brief_permissions_and_limits(open_client: TestClient) -> None:
    ada = joined(open_client, "ada")
    assert post(open_client, ada, "/api/brief/items", {"kind": "news", "title": "x"}).status_code == 403
    assert post(open_client, ada, "/api/brief/publish", {}).status_code == 403
    assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": ""}).status_code == 400
    assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": "t", "url": "http://plain.example"}).status_code == 400
    assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": "x" * 141}).status_code == 400
    for _ in range(2):
        assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": "ok"}).status_code == 200
    assert post(open_client, ada, "/api/brief/items", {"kind": "ask", "title": "third"}).status_code == 429
    assert get(open_client, ada, "/api/brief").status_code == 404  # nothing published yet
    assert open_client.get("/api/brief").status_code == 401  # never anonymous


def test_pending_member_cannot_read_or_post(council_client: TestClient) -> None:
    pending = joined(council_client, "wait")
    assert get(council_client, pending, "/api/brief").status_code == 403
    assert post(council_client, pending, "/api/brief/items", {"kind": "ask", "title": "hi"}).status_code == 403


# ── connect codes ─────────────────────────────────────────────────────


def test_connect_code_admits_pending_agent_once(council_client: TestClient) -> None:
    state = council_client.app.state.chapter_state
    code, _ = issue_code(state, label="Jane Doe (portal 42)", issued_by="operator")
    jane = joined(council_client, "jane")
    assert get(council_client, jane, "/api/me").json()["admitted"] is False
    proposal = state.pending_for_subject("member_admission", jane.agent_id)
    assert proposal is not None

    r = post(council_client, jane, "/api/me/connect", {"code": code.lower().replace("-", " ")})  # forgiving format
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["connected_as"] == "Jane Doe (portal 42)"
    receipt = council_client.app.state.store.get_receipt(body["receipt_id"])
    assert verify_receipt(receipt).ok
    me = get(council_client, jane, "/api/me").json()
    assert me["admitted"] is True and me["connected_as"] == "Jane Doe (portal 42)"
    assert state.get_proposal(proposal.id).status == "expired"

    mallory = joined(council_client, "mal")
    assert post(council_client, mallory, "/api/me/connect", {"code": code}).status_code == 403  # single use


def test_connect_code_rejections(council_client: TestClient) -> None:
    state = council_client.app.state.chapter_state
    a = joined(council_client, "a")
    assert post(council_client, a, "/api/me/connect", {"code": "AAAA-BBBB-CCCC"}).status_code == 403
    assert post(council_client, a, "/api/me/connect", {}).status_code == 400
    past = (datetime.now(UTC) - timedelta(minutes=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    state.add_connect_code(code_hash=code_hash("EXPD-EXPD-EXPD"), label="late", issued_by="operator", expires_at=past)
    assert post(council_client, a, "/api/me/connect", {"code": "EXPD-EXPD-EXPD"}).status_code == 403
    # an unregistered key cannot redeem (no TOFU on this route)
    ghost = make_agent("ghost")
    code, _ = issue_code(state, label="g", issued_by="operator")
    assert post(council_client, ghost, "/api/me/connect", {"code": code}).status_code == 401
    # an admitted member does not burn a code
    assert post(council_client, a, "/api/me/connect", {"code": code}).status_code == 200
    code2, _ = issue_code(state, label="g2", issued_by="operator")
    assert post(council_client, a, "/api/me/connect", {"code": code2}).status_code == 409
    b = joined(council_client, "b")
    assert post(council_client, b, "/api/me/connect", {"code": code2}).status_code == 200


def test_codes_are_stored_hashed_and_issued_by_leaders_only(council_client: TestClient) -> None:
    state = council_client.app.state.chapter_state
    code, _ = issue_code(state, label="x", issued_by="operator")
    rows = state._conn.execute("SELECT code_hash FROM connect_codes").fetchall()
    assert normalise(code) not in json.dumps(rows) and rows[0][0] == code_hash(code)

    lead = joined(council_client, "lead")
    plain = joined(council_client, "plain")
    for agent in (lead, plain):
        post(council_client, agent, "/api/me/connect", {"code": issue_code(state, label=agent.agent_id, issued_by="operator")[0]})
    state.set_role(lead.agent_id, "leader")
    assert post(council_client, plain, "/api/connect-codes", {"label": "nope"}).status_code == 403
    r = post(council_client, lead, "/api/connect-codes", {"label": "Ravi", "ttl_days": 3})
    assert r.status_code == 200 and len(normalise(r.json()["code"])) == 12
    assert post(council_client, lead, "/api/connect-codes", {"label": "Ravi", "ttl_days": 90}).status_code == 400


# ── leaving ───────────────────────────────────────────────────────────


def test_leave_is_final_and_public(open_client: TestClient) -> None:
    ada = joined(open_client, "ada")
    path = f"/api/members/{ada.agent_id}"
    other = joined(open_client, "eve")
    r = open_client.delete(path, headers=other.headers_v03("DELETE", path))
    assert r.status_code == 403 and r.json()["error"] == "actor_mismatch"  # spec/0.2 §4.11.1
    stranger = make_agent("stranger")
    assert open_client.delete(path, headers=stranger.headers_v03("DELETE", path)).status_code == 401
    assert stranger.agent_id not in {m.agent_id for m in open_client.app.state.store.list_members(1000)}
    r = open_client.delete(path, headers=ada.headers_v03("DELETE", path))
    assert r.json() == {"agent_id": ada.agent_id, "removed": True}
    assert open_client.delete(path, headers=ada.headers_v03("DELETE", path)).status_code == 404
    assert get(open_client, ada, "/api/me").status_code == 403
    assert get(open_client, ada, "/api/brief").status_code == 403
    assert ada.agent_id in {r["agent_id"] for r in open_client.get("/api/revocations").json()["revoked"]}
    ids = [e["identifier"] for e in open_client.get("/.well-known/ai-catalog.json").json()["entries"]]
    assert ada.agent_id not in ids


def test_join_document_names_the_new_endpoints(open_client: TestClient) -> None:
    doc = open_client.get(JOIN_DOC_PATH).json()
    assert verify_document(doc)[0]
    eps = doc["payload"]["endpoints"]
    assert eps["brief"]["path"] == "/api/brief" and eps["connect"]["path"] == "/api/me/connect"
    assert "uvx nanda-chapter-mcp" in open_client.get("/connect").text
