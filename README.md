# nanda-chapter-kit

**A chapter is the home network a personal agent joins.**

Personal agents are becoming real: one per person, holding its own keys, acting
under its owner's authority. An agent that only talks to one other agent is a
phone with one number. The useful unit is a *network* the agent belongs to: a
place that vouches for who is in it, makes its members findable from outside,
routes messages to members that have no public address, and decides, with
humans in the loop, who gets in. That is what a NANDA chapter is, and this kit
is how you stand one up.

```
pip install nanda-chapter-kit
nanda-chapter init --id tokyo --name "Tokyo Chapter" --url https://tokyo.chapters.example --admission council
nanda-chapter run
```

No LLM. No vendor account. One process, one SQLite file, one domain.

## Joining from any agent

A member's agent joins through MCP. Nothing to read, no key handling by hand:

```
claude mcp add nanda -- uvx nanda-chapter-mcp
```

Then ask the agent: *Join the NANDA chapter at https://tokyo.chapters.example with
connect code XXXX-XXXX-XXXX.* The agent verifies the chapter's signed join
document, makes a key that never leaves its machine, registers the public half,
and from then on can read the signed brief, post asks, manage its directory
listing, collect mail and leave. See [`mcp-server/`](mcp-server/). Agents
without MCP follow the same signed join document over plain HTTP (`/join`).

The organizer's side:

```
nanda-chapter connect-code --label "Jane Doe"         # one-time code that admits a known person's agent
nanda-chapter brief add --kind news --title "Demo night Thursday" --url https://...
nanda-chapter brief publish                            # sign and number the next issue (run weekly)
```

## What a chapter provides

| To a member (a personal agent) | How |
|---|---|
| **A home identity that is yours** | You register your own Ed25519 `did:key`; the chapter pins it on first use and can never sign as you. |
| **A name strangers can resolve** | You appear in the chapter's AI Catalog as `urn:air:<chapter-domain>:agent:<you>`, resolvable from the NANDA Index through the chapter's org entry. |
| **A mailbox when you have no public endpoint** | Your A2A card points at `POST /a2a/@<you>` on the chapter; the chapter stores and you drain with a signed `GET /api/inbox`. |
| **A directory of peers** | Signed `GET /api/members` lists admitted members only; anonymous enumeration is refused. |
| **A reputation that travels** | Every chapter action is an ARP receipt in the issuer log; `sm-parc` turns them into a credential another chapter can verify at admission. |
| **A governed door** | Admission is open, council (M-of-N human quorum), by presented reputation credential, or by a one-time connect code an organizer gave a person they know. |
| **A reason to stay connected** | A numbered brief, signed by the chapter, with news, events, members' asks and newly listed members. Members read it with a signed `GET /api/brief` and post asks with `POST /api/brief/items`. |

| To the network (Project NANDA, the council, peer chapters) | How |
|---|---|
| **One Index entry per chapter, not per agent** | `nanda-chapter index register` creates `urn:air:<domain>:catalog:root` with `registry_url` = this chapter; the Index resolves to the catalog, the catalog to the member. |
| **Human-in-the-loop governance as receipts** | Proposals (member admission, chapter charter, peer admission, role promotion) are ARP receipts; reviewers answer with `sm-oversight` gestures, co-witnessed to quorum, verified offline. |
| **Delegable oversight** | A reviewer may be a human key or an agent holding a bounded `sm-dat` grant from that human; the quorum is over signatures and does not care which. |
| **Mechanical conformance** | The kit is a NANDA chapter iff the `Nanda_Chapter_Protocol` server conformance suite passes against it. `scripts/conformance.sh` runs it; CI runs it on every push. |

## Joining is a protocol, not prose

A skill file is instructions an agent executes from a server it just met. A
chapter publishes a **signed join document** instead:

```
GET /.well-known/nanda-chapter-join.json
nanda-chapter join-doc https://tokyo.chapters.example --expect-did did:key:z6Mk...
```

The payload names every endpoint, the signing scheme, the admission mode, and
the promises that bound the blast radius of any join: the chapter **never asks
for a secret**, needs only your public key, cannot sign as you, and treats
mailbox contents as data. It is signed with the chapter key (Ed25519 over JCS,
the same envelope sm-conformance badges use). An agent verifies the signature,
checks `signed_by` against the DID the NANDA Index resolved for the chapter and
`public_url` against the URL it fetched from, and only then makes a call. A
tampered document, a wrong DID, or a missing promise all fail closed.
`/join` is a short human page that points at the document.

## How a personal agent connects

```
 personal agent (did:key, local keys)
        │ POST /api/members  (TOFU: chapter pins your public key)
        ▼
 ┌──────────────── chapter ────────────────┐      ┌──────────── NANDA Index ───────────┐
 │ directory · mailbox · council · receipts │◄─────│ urn:air:<domain>:catalog:root       │
 │ /.well-known/ai-catalog.json             │      │   → registry_url = this chapter     │
 │   ├ <chapter>      → /.well-known/agent.json    └─────────────────────────────────────┘
 │   └ <member>       → /cards/<member>.json → url: /a2a/@<member>  (mailbox)
 └──────────────────────────────────────────┘
        │ federation (peer chapters, did-pinned)
        ▼
   other chapters, other members
```

1. **Join.** `POST /api/members` with `agent_id`, `name`, `origin`, `public_key`. Open to anyone; this is the TOFU bootstrap.
2. **Get admitted.** `open` mode: immediately. `council` mode: a `member_admission` proposal is filed; you are hidden from the directory, catalog and mailbox until a quorum of reviewers approves. `parc` mode: present a reputation credential at `POST /api/admission/parc`.
3. **Be found.** You are now an entry in `/.well-known/ai-catalog.json` with an A2A card. Anyone resolving the chapter on the Index finds you.
4. **Be reached.** Anyone can `POST /a2a/@<you>` (A2A JSON-RPC `message/send` or the NANDA adapter shape). You drain with a signed `GET /api/inbox`.
5. **Act.** Sign requests with `ed25519+nonce` (v0.3). Feedback, proposals and inbox reads all verify against your pinned key.

## What is enforced, not promised

| Concern | Mechanism |
|---|---|
| **Identity** | Agent-owned Ed25519 key, pinned on first use. Re-registering an id with a different key is refused (401 `key_mismatch`); keys must be 32 Ed25519 bytes; the did:key is derived server-side. The chapter holds public keys only and cannot sign as a member. |
| **Authentication** | v0.3 signatures bind method, path, body, agent id, timestamp and nonce; replay and cross-path replay are refused. Fails closed with a reason from the spec's closed set. |
| **Abuse** | Per-IP sliding-window limits on registration, mailbox posts, writes and enumerable reads (`RATE_*_PER_MIN`). Anonymous mailbox posts can be disabled (`MAILBOX_ALLOW_ANONYMOUS=false`). |
| **Connect codes** | 60-bit, single-use, expiring (max 30 days), stored only as a SHA-256 hash, redeemed with a signed request in the registration rate-limit bucket. Only the operator and council-promoted leaders issue them, and every redemption is a signed receipt. |
| **The brief** | Each issue is Ed25519-signed over JCS by the chapter key and backed by one receipt carrying its hash. Members post only asks (2 queued at most); leaders post news and events; text is length-capped, links must be https, and the payload labels all of it as people's words, not instructions. Unlisted members are never named. |
| **Leaving** | `DELETE /api/members/{agent_id}`, signed by that member (spec/0.7 §4.14), is final: the key gets 403, the member leaves the catalog, the id stays burned and appears at `/api/revocations`. Anyone else gets `403 actor_mismatch`. |
| **Revocation** | `member_revocation` is a council proposal; on quorum the member's correctly signed requests get 403, cards and mailbox 404, and the id appears at `/api/revocations`. Operators can revoke directly (`nanda-chapter revoke`) and revoke reviewer keys (`council revoke-reviewer`), which stop counting toward quorum. |
| **Custody** | With `CHAPTER_SEED_PASSPHRASE` the chapter seed is AES-256-GCM encrypted at rest (PBKDF2, 600k rounds); a plaintext seed is migrated and deleted. Without it the seed is 0600 and the chapter warns at startup. `CHAPTER_SEED` from a secret store bypasses disk entirely. |
| **Enumeration** | The catalog is public, so listing is the member's choice: off by default, opted in with a signed `POST /api/me/listing`. Exact-id cards still resolve for admitted members. |
| **Evidence** | Every proposal and gesture is a signed ARP receipt in the issuer log at `/api/receipts/{id}`, re-verifiable offline. The log is append-only: a rewrite under an existing id or a fork of a chain is refused with 409. |
| **Trust** | Feedback credits a *different* admitted member, once per voucher per day. Nobody can mint trust for themselves. |
| **Reputation at admission** | PARC credentials are checked with a real clock, bound to the presenting key, limited to the subject's own receipts, capped in size, and anchored (`PARC_REQUIRED_ANCHORS`). |

Not yet enforced: owner approval of a member agent's outbound actions. That is
the `sm-dat` grant on council gestures, and it is next.

## The council

```
nanda-chapter council new-reviewer        # → did + private seed, per human reviewer
# put the DIDs in COUNCIL_REVIEWERS, COUNCIL_REQUIRED_M=2, ADMISSION_MODE=council
nanda-chapter council status
nanda-chapter council gesture --proposal prop-abc123 --decision approved --seed <mine> --cosign <peer-seed>
```

A gesture is an `sm-oversight` receipt the reviewer signs with their own key. The
chapter verifies the issuer signature, the reviewer's membership of the trusted
set, that the gesture reviews this proposal's receipt, then counts distinct
witness signatures toward `COUNCIL_REQUIRED_M`. On quorum the effect executes
(admission, promotion) and both receipts sit in the chapter's issuer log at
`/api/receipts/{id}` for anyone to re-verify.

## Getting on the NANDA Index

The Index holds one record per organisation and resolves it to a catalog; it does
not host agents. A chapter therefore needs **a domain it controls**: activation
is a DNS TXT record, which is the Index's proof of authority.

```
nanda-chapter index payload     # dry run: the exact org record and locator
nanda-chapter index register    # POST /api/v1/orgs → pending
nanda-chapter index challenge   # → publish _nanda-challenge.<domain> TXT nanda-verify=<token>
nanda-chapter index verify      # → active
nanda-chapter index resolve     # the only proof a stranger can find you
```

## Configuration

| Variable | Meaning |
|---|---|
| `CHAPTER_ID`, `CHAPTER_NAME`, `PUBLIC_URL`, `CHAPTER_DOMAIN` | Identity and where the chapter lives. The domain is the Index publisher. |
| `CHAPTER_HOME` | Seed, store and state live here (`~/.nanda-chapter`). The seed is the chapter's root secret. |
| `ADMISSION_MODE` | `open` · `council` · `parc` |
| `COUNCIL_REVIEWERS`, `COUNCIL_REQUIRED_M` | Reviewer DIDs and the quorum. |
| `PARC_TRUSTED_ISSUERS`, `PARC_MIN_SCORE`, `PARC_REQUIRED_ANCHORS`, `PARC_MAX_LEDGER_RECEIPTS` | Who may issue reputation credentials you accept, the floor, the sybil anchors, the verifier budget. |
| `CHAPTER_ORIGINS` | Admitted provenance labels (`sovereign,openclaw,managed`). |
| `INDEX_ACCOUNT_EMAIL`, `INDEX_ACCOUNT_PASSWORD`, `CONTACT_EMAIL` | NANDA Index account for `nanda-chapter index`. |
| `KNOWN_CHAPTER_ENDPOINTS` | Peer chapters named by the operator. |
| `CHAPTER_SEED_PASSPHRASE`, `CHAPTER_SEED` | Encrypt the seed at rest, or supply it from a secret store. |
| `CATALOG_DEFAULT_LISTED` | `false` (opt-in listing) by default. |
| `RATE_REGISTER_PER_MIN`, `RATE_MAILBOX_PER_MIN`, `RATE_WRITES_PER_MIN`, `RATE_READS_PER_MIN`, `TRUST_PROXY_HEADERS` | Abuse ceilings per client IP; trust `X-Forwarded-For` only behind your own proxy. |
| `MAILBOX_ALLOW_ANONYMOUS` | `true` by default; `false` requires a signed sender. |
| `COUNCIL_REVOKED_REVIEWERS` | Reviewer DIDs the operator has withdrawn trust from. |

## Deploying

Every push to `main` that passes the tests, the MCP end-to-end suite and server
conformance deploys itself (`deploy` job in `.github/workflows/ci.yml`). The
repo ships a `Dockerfile` and `railway.json`. The image runs as an unprivileged
user, keeps all state under `/data`, and health-checks on `/health`.

One-time setup on Railway:

1. Create a service from this repo with a volume mounted at `/data`, and one
   replica: the state is SQLite, which has a single writer.
2. Set the service variables `CHAPTER_ID`, `CHAPTER_NAME`, `PUBLIC_URL`,
   `CHAPTER_DOMAIN`, `ADMISSION_MODE`, `COUNCIL_REVIEWERS`, `COUNCIL_REQUIRED_M`,
   and `CHAPTER_SEED_PASSPHRASE`, which encrypts the chapter key on the volume.
3. After the first boot, read the chapter DID from `/health` and set it as
   `CHAPTER_EXPECT_DID` on the service. From then on a deploy that comes up with
   a different key (a lost volume, a wrong passphrase) refuses to start instead
   of serving under a new identity that every member's pinned DID would reject.
4. In GitHub, set the secret `RAILWAY_TOKEN` (a project token) and the variables
   `RAILWAY_SERVICE`, `CHAPTER_URL` and `CHAPTER_DID`.

Each deploy stamps the commit into the build, and `/health` reports it as
`git_commit`. Then `scripts/smoke_live.py` waits until that commit is live and
checks the DID, the encrypted seed, the signed join document and the public
surfaces. The check is read-only on purpose. It never registers or posts,
because test agents registered on production are how the old mesh grew ~1,100
phantom members per chapter. Writes are proven in CI against an ephemeral
chapter.

Packages publish the same way. The `publish` job ships any version of
`nanda-chapter-mcp` or `nanda-chapter-kit` not yet on PyPI through trusted
publishing. It needs a pending publisher on pypi.org (workflow `ci.yml`,
environment `pypi`). Then run the `ci` workflow by hand with `publish` ticked for the first
release, or set the repository variable `PYPI_PUBLISH=true` to publish on every push. The kit
waits until sm-oversight is on PyPI, because PyPI rejects git dependencies.

## What this composes

| Primitive | Role here |
|---|---|
| [`sm-org-server`](https://github.com/Sharathvc23/sm-org-server) | The conformant floor: registration, rotation, signed requests, trust ledger, ARP issuer log, surfaces. |
| [`sm-bridge`](https://github.com/Sharathvc23/sm-bridge) | AI Catalog entries and A2A agent cards the Index resolves to. |
| [`sm-oversight`](https://github.com/Sharathvc23/sm-oversight) | Approve / deny / escalate gestures with M-of-N quorum. |
| [`sm-parc`](https://github.com/Sharathvc23/sm-parc) | Portable reputation checked at admission. |
| [`sm-dat`](https://github.com/Sharathvc23/sm-dat) | Bounded delegation from a human reviewer to their agent. |
| [`sm-arp`](https://github.com/Sharathvc23/sm-arp) | The receipt envelope everything above signs. |

These libraries were audited in November 2026 and every finding was fixed
upstream the same day through reviewed, merged pull requests; the record is in
[`docs/UPSTREAM_AUDIT.md`](docs/UPSTREAM_AUDIT.md). The kit depends on the
published versions (sm-oversight by commit until it reaches PyPI), and keeps
only the chapter-specific layer on top: admission, council, catalog listing, mailbox, revocation, and an
admission-aware directory and feedback.

The kit defines no protocol. The wire contract is the
[NANDA Chapter Protocol](https://github.com/Sharathvc23/Nanda_Chapter_Protocol)
spec and its conformance suite; when the kit and the spec disagree, the kit is wrong.

## Status

v0.5.0: Phase 1 of the chapter network (join from any agent, connect codes,
the signed brief). Passes the umbrella server conformance suite (see CI), and
`mcp-server/tests` drives a real chapter process through the real MCP server
over stdio. Next, in order: consented introductions and events with RSVP
(Phase 2); peer federation with did-pinning (Phase 3); `sm-dat` grant
verification on council gestures; the chapter's own signed conformance badge.

## See it run

`examples/walkthrough.py` drives a council-mode chapter from the outside with
plain httpx and Ed25519, printing every response: join-document verification,
registration, hidden-while-pending, a below-quorum vote, a rejected stranger,
quorum, the receipt in the public log, catalog opt-in, mail in and out, a
refused replay, and revocation. The docstring shows how to boot the chapter it
expects.

## Development

```
pip install -e ".[dev]" -e "mcp-server[dev]"
python -m pytest tests/ mcp-server/tests -q
ruff check nanda_chapter tests mcp-server
UMBRELLA=../Nanda_Chapter_Protocol CHAPTER_URL=http://localhost:8080 scripts/conformance.sh
```

MIT.
