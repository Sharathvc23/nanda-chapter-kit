"""Post-deploy check against a LIVE chapter. Read-only by design.

It never registers, posts or signs anything: conformance agents registered on
production chapters are how the old mesh grew ~1,100 phantom members each.
Writes are proven in CI against an ephemeral chapter; this script only proves
the deploy that just went out is the one running and is the same chapter.

    python scripts/smoke_live.py --url https://chapter.example --commit <sha> [--expect-did did:key:...]

Exit 0 only if every check passes. Uses the MCP package's independent verifier.
"""

from __future__ import annotations

import argparse
import sys
import time

import httpx
from nanda_chapter_mcp.wire import verify_join_document

JOIN_DOC_PATH = "/.well-known/nanda-chapter-join.json"


def wait_for_commit(http: httpx.Client, commit: str, timeout_s: int) -> dict:
    deadline = time.monotonic() + timeout_s
    seen = None
    while time.monotonic() < deadline:
        try:
            r = http.get("/health")
            if r.status_code == 200:
                health = r.json()
                seen = health.get("git_commit")
                if seen == commit:
                    return health
        except httpx.HTTPError:
            pass
        time.sleep(10)
    raise SystemExit(f"FAIL deploy not live after {timeout_s}s: /health reports git_commit={seen!r}, expected {commit}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--expect-did", default="")
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()
    url = a.url.rstrip("/")
    http = httpx.Client(base_url=url, timeout=15, follow_redirects=False)

    health = wait_for_commit(http, a.commit, a.timeout)
    print(f"ok   live commit {health['git_commit']} (kit {health.get('kit_version')})")
    did = health.get("did")
    if a.expect_did and did != a.expect_did:
        print(f"FAIL chapter DID changed: {did} != expected {a.expect_did}")
        return 1
    print(f"ok   chapter DID {did}" + (" (matches the pinned DID)" if a.expect_did else " (no pinned DID configured)"))
    if not health.get("seed_encrypted"):
        print("FAIL chapter seed is plaintext on disk; set CHAPTER_SEED_PASSPHRASE or CHAPTER_SEED")
        return 1
    print("ok   seed encrypted at rest")

    ok, reason = verify_join_document(http.get(JOIN_DOC_PATH).json(), fetched_from=url, expected_did=did)
    if not ok:
        print(f"FAIL join document: {reason}")
        return 1
    print("ok   signed join document verifies for this URL and DID")

    version = http.get("/api/version").json()
    if version.get("preferred_version") != "0.3":
        print(f"FAIL preferred protocol version {version.get('preferred_version')!r}")
        return 1
    print("ok   protocol v0.3 preferred")

    for path in ("/.well-known/ai-catalog.json", "/.well-known/agent-card.json", "/connect", "/join"):
        status = http.get(path).status_code
        if status != 200:
            print(f"FAIL {path} -> HTTP {status}")
            return 1
    print("ok   catalog, agent card, /connect and /join serve")
    if http.get("/api/brief").status_code != 401:
        print("FAIL /api/brief answered an unsigned request")
        return 1
    print("ok   brief refuses unsigned reads")
    return 0


if __name__ == "__main__":
    sys.exit(main())
