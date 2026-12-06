# Changelog — nanda-chapter-mcp

## 0.3.0 — unreleased

Protocol v0.9 `town` profile, member side (spec/0.9 §T.1–§T.6).

- The server announces tool-list changes. The card tools appear and disappear
  mid-session (join, leave, or a re-read join document), and a client that caches
  `tools/list` kept offering the stale set. After any tool call that changed it, the
  client now gets `notifications/tools/list_changed` (handshake era, with
  `tools.listChanged: true` advertised) or a `subscriptions/listen` tools event
  (2026-07-28).
- `join_chapter` takes an optional `endpoint`: your agent's own `https` URL. It is
  registered with your public key (spec §4.1 `endpoint`), and a chapter serving
  `town` tests it on join. Anything but a plain `https` URL of at most 200
  characters, without credentials or a fragment, is refused before anything is sent.
- `test_my_agent`: ask the chapter to test your registered endpoint with NANDA
  Town's Path harness (`POST /api/town/tests`, signed). The chapter's refusals
  (`403 target_not_member_endpoint`, `422 endpoint_not_https`, `429`) pass through.
- `read_agent_test`: one result by `test_id`, or your latest. A result is shown only
  after it verifies: Ed25519 over JCS(payload), `signed_by` = `payload.chapter` =
  the chapter DID pinned from the verified join document, and the result names your
  agent id, your key and the test asked for. Otherwise it is refused by name.
  Stages and verdict are shown verbatim, the answer says the result is a scoped
  observation (profile, harness version, target, time) and not a certificate, and
  it carries the signed envelope for you to share. A test id is checked before it
  goes into a request path; another member's test is the chapter's `404`.
- `publish_agent_card`, `read_agent_card_publication`, `unpublish_agent_card`:
  offered only while a chapter you belong to lists `endpoints.town_card` in its
  verified join document. They appear in the same session after such a join and are
  withdrawn when no chapter offers them. The publication envelope is verified the
  same way (owner field `chapter`).
- `read_chapter_observations`: a chapter's signed observations of public NANDA
  Town 2 listings, optionally for one `subject`. Every item verifies (owner field
  `observer`) under the pinned key, or the page is refused.
- `chapter_status` shows `GET /api/me` → `latest_test` verified, or a named refusal
  in its place.
- Every town call re-fetches the join document and verifies it under the pinned key,
  so the tools follow what the chapter advertises now.
- The verifier is a vendored copy of the protocol's reference verifier
  (`conformance/test_town_v09.py`), with the protocol's `schema/0.9` JSON Schemas
  shipped in the package. `tests/data/town-cases.json` is a copy of the protocol's
  `vectors/town/v09/town-cases.json`; the tests accept every valid case and refuse
  every invalid one for its stated reason.
- New direct dependency `jsonschema>=4.20` (already required by the MCP SDK).

## 0.2.0 — 2026-12-01

Protocol v0.8 `naming`: `claim_chapter_name` and `verify_chapter_member`;
`join_chapter` claims the member name a chapter grants, `leave_chapter` withdraws
it, and `chapter_status` reports when renewal is due.

## 0.1.0 — 2026-12-01

First release: join a chapter from any MCP agent with a key that stays on the
machine, a verified join document, the signed brief, asks, directory listing,
the inbox and leaving.
