"""Talk to one chapter: fetch and verify its join document, register, make signed calls."""

from __future__ import annotations

import json
import re
import secrets
from typing import Any
from urllib.parse import urlparse

import httpx

from .wire import AgentKey, verify_envelope, verify_join_document

JOIN_DOC_PATH = "/.well-known/nanda-chapter-join.json"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
TIMEOUT_S = 15.0
DEFAULT_PATHS = {
    "register": "/api/members",
    "me": "/api/me",
    "listing": "/api/me/listing",
    "connect": "/api/me/connect",
    "leave": "/api/members/{agent_id}",  # DELETE, spec/0.7 §4.14
    "brief": "/api/brief",
    "brief_items": "/api/brief/items",
    "inbox": "/api/inbox",
    "name_grant": "/api/me/name-grant",  # spec/0.8 §N.3
    "profile": "/api/member/{agent_id}/profile",
    # spec/0.9 town (§T.6). Offered only when the verified join document lists them.
    "observations": "/api/town/observations",
    "town_tests": "/api/town/tests",
    "town_test": "/api/town/tests/{test_id}",
    "town_card": "/api/town/card",
}


class ChapterError(Exception):
    """A refusal the agent should show its human as-is."""


def normalise_url(url: str) -> str:
    url = url.strip().rstrip("/")
    p = urlparse(url)
    if p.scheme not in ("https", "http") or not p.hostname:
        raise ChapterError(f"not a chapter URL: {url!r}")
    if p.scheme == "http" and p.hostname not in LOCAL_HOSTS:
        raise ChapterError("refusing plain http for a remote chapter; use https")
    if p.query or p.fragment or p.username or p.password:
        raise ChapterError("a chapter URL has no query, fragment or credentials")
    return url


def agent_id_for(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24].strip("-") or "agent"
    return f"{slug}-{secrets.token_hex(3)}"


def _detail(r: httpx.Response) -> str:
    try:
        body = r.json()
    except ValueError:
        return r.text[:200]
    if isinstance(body, dict):
        return str(body.get("detail") or body.get("error") or body)[:300]
    return str(body)[:300]


class ChapterClient:
    def __init__(self, base_url: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self.base = normalise_url(base_url)
        self.paths = dict(DEFAULT_PATHS)
        self._http = httpx.Client(base_url=self.base, timeout=TIMEOUT_S, follow_redirects=False, transport=transport)

    def close(self) -> None:
        self._http.close()

    # ── before any trust: the signed join document ──────────────────
    def fetch_join_document(self, *, expected_did: str | None) -> dict[str, Any]:
        r = self._http.get(JOIN_DOC_PATH)
        if r.status_code != 200:
            raise ChapterError(f"no join document at {self.base}{JOIN_DOC_PATH} (HTTP {r.status_code})")
        try:
            doc = r.json()
        except ValueError:
            raise ChapterError("join document is not JSON") from None
        ok, reason = verify_join_document(doc, fetched_from=self.base, expected_did=expected_did)
        if not ok:
            raise ChapterError(f"join document refused: {reason}. Nothing was sent to this chapter.")
        for name, ep in (doc["payload"].get("endpoints") or {}).items():
            if name in self.paths and isinstance(ep, dict) and isinstance(ep.get("path"), str) and ep["path"].startswith("/"):
                self.paths[name] = ep["path"]
        return doc

    # ── registration: only the public key goes out ──────────────────
    def register(self, key: AgentKey, *, agent_id: str, name: str, origin: str, endpoint: str = "") -> dict[str, Any]:
        body = {"agent_id": agent_id, "name": name, "origin": origin, "public_key": key.public_b64}
        if endpoint:  # spec §4.1 `endpoint`: where the agent answers; spec/0.9 tests it
            body["endpoint"] = endpoint
        r = self._http.post(self.paths["register"], json=body)
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if r.status_code != 200 or not body.get("registered"):
            raise ChapterError(f"registration refused: {_detail(r)}")
        return body

    # ── signed calls ─────────────────────────────────────────────────
    def call(self, key: AgentKey, agent_id: str, method: str, path: str, body: Any = None) -> dict[str, Any]:
        raw = "" if body is None else json.dumps(body, separators=(",", ":"))
        headers = key.headers(agent_id, method, path, raw)
        if raw:
            headers["Content-Type"] = "application/json"
        r = self._http.request(method, path, content=raw.encode() if raw else None, headers=headers)
        if r.status_code >= 400:
            raise ChapterError(f"{method} {path} refused (HTTP {r.status_code}): {_detail(r)}")
        data = r.json()
        if not isinstance(data, dict):
            raise ChapterError(f"{method} {path}: unexpected response")
        return data

    def get_open(self, path: str, params: dict[str, Any] | None = None) -> Any:
        """An unsigned read of an open endpoint. The answer is untrusted until the caller verifies it."""
        r = self._http.get(path, params=params)
        if r.status_code >= 400:
            raise ChapterError(f"GET {path} refused (HTTP {r.status_code}): {_detail(r)}")
        try:
            return r.json()
        except ValueError:
            raise ChapterError(f"GET {path}: the answer is not JSON") from None

    def verified_brief(self, key: AgentKey, agent_id: str, chapter_did: str, issue: int = 0) -> dict[str, Any]:
        path = self.paths["brief"] + (f"?issue={issue}" if issue else "")
        doc = self.call(key, agent_id, "GET", path)
        ok, reason = verify_envelope(doc, expected_did=chapter_did)
        if not ok or doc["payload"].get("chapter_did") != chapter_did or doc["payload"].get("type") != "nanda-chapter-brief":
            raise ChapterError(f"brief refused: {reason if not ok else 'not a brief from this chapter'}")
        return doc
