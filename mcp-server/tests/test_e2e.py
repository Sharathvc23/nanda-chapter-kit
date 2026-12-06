"""End to end, as deployed: a kit chapter process, the operator CLI, and the MCP
server spoken to over stdio by an MCP client, exactly as Claude Desktop would.

Needs both packages installed (``pip install -e .. -e .``). Nothing is mocked.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, ClassVar

import anyio
import httpx
import pytest

pytest.importorskip("nanda_chapter", reason="the chapter kit is needed for end-to-end tests")

from mcp import Client, StdioServerParameters
from sm_arp import Identity

BIN = Path(sys.executable).parent
TOOLS = {
    "join_chapter",
    "chapter_status",
    "read_chapter_brief",
    "post_chapter_ask",
    "set_directory_listing",
    "check_chapter_inbox",
    "list_chapter_memberships",
    "leave_chapter",
    "claim_chapter_name",
    "verify_chapter_member",
    # spec/0.9 town. The card tools (publish_agent_card, ...) are offered only once a
    # chapter's join document lists town_card; the kit chapter does not serve town.
    "test_my_agent",
    "read_agent_test",
    "read_chapter_observations",
}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def operator(home: Path, *args: str) -> dict[str, Any]:
    """Run ``nanda-chapter`` as the chapter's operator would."""
    out = subprocess.run(
        [str(BIN / "nanda-chapter"), *args],
        check=False,
        env={**os.environ, "CHAPTER_HOME": str(home)},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert out.returncode == 0, out.stderr + out.stdout
    return json.loads(out.stdout)


@pytest.fixture(scope="module")
def chapter(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    home = tmp_path_factory.mktemp("chapter")
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    reviewers = [Identity.generate() for _ in range(3)]
    operator(home, "init", "--id", "e2e", "--name", "E2E Chapter", "--url", url, "--admission", "council", "--home", str(home))
    env_file = home / "chapter.env"
    env_file.write_text(
        env_file.read_text()
        .replace("COUNCIL_REVIEWERS=", f"COUNCIL_REVIEWERS={','.join(r.did for r in reviewers)}")
        .replace("COUNCIL_REQUIRED_M=1", "COUNCIL_REQUIRED_M=2")
    )
    proc = subprocess.Popen(
        [str(BIN / "nanda-chapter"), "run", "--host", "127.0.0.1", "--port", str(port)],
        env={**os.environ, "CHAPTER_HOME": str(home)},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("chapter did not start")
        yield {"url": url, "home": home, "did": httpx.get(f"{url}/health").json()["did"]}
    finally:
        proc.terminate()
        proc.wait(timeout=10)


class Agent:
    """One member's machine: its own MCP server process and key folder."""

    def __init__(self, home: Path) -> None:
        self.home = home
        self.params = StdioServerParameters(
            command=str(BIN / "nanda-chapter-mcp"),
            env={**os.environ, "NANDA_MCP_HOME": str(home)},
        )

    def call(self, tool: str, **args: Any) -> tuple[bool, Any]:
        async def go() -> tuple[bool, Any]:
            async with Client(self.params) as c:
                r = await c.call_tool(tool, args)
                text = "".join(getattr(b, "text", "") for b in r.content)
                if r.is_error:
                    return False, text
                data = r.structured_content
                if isinstance(data, dict) and set(data) == {"result"}:
                    data = data["result"]
                return True, data if data is not None else json.loads(text)

        return anyio.run(go)

    def ok(self, tool: str, **args: Any) -> Any:
        good, data = self.call(tool, **args)
        assert good, f"{tool} failed: {data}"
        return data

    def refused(self, tool: str, **args: Any) -> str:
        good, data = self.call(tool, **args)
        assert not good, f"{tool} should have failed: {data}"
        return str(data)

    def tool_names(self) -> set[str]:
        async def go() -> set[str]:
            async with Client(self.params) as c:
                return {t.name for t in (await c.list_tools()).tools}

        return anyio.run(go)


def test_member_journey(chapter: dict[str, Any], tmp_path: Path) -> None:
    jane, stranger = Agent(tmp_path / "jane"), Agent(tmp_path / "stranger")
    assert jane.tool_names() == TOOLS

    # the organizer issues Jane a code; Jane's agent joins with it and is admitted at once
    code = operator(chapter["home"], "connect-code", "--label", "Jane Doe")["code"]
    joined = jane.ok("join_chapter", chapter_url=chapter["url"], name="Jane's agent", connect_code=code)
    assert joined["admitted"] is True and joined["connected_as"] == "Jane Doe"
    assert joined["chapter"]["did"] == chapter["did"]

    # a stranger without a code registers but waits for the council
    pending = stranger.ok("join_chapter", chapter_url=chapter["url"], name="Stranger")
    assert pending["admitted"] is False
    assert "not_admitted" in stranger.refused("read_chapter_brief")
    assert "not_admitted" in stranger.refused("post_chapter_ask", title="let me in")

    # Jane opts into the directory and posts an ask; the organizer adds news and publishes
    assert jane.ok("set_directory_listing", listed=True)["listed"] is True
    assert jane.ok("post_chapter_ask", title="Looking for a robotics co-founder")["queued"] is True
    operator(
        chapter["home"], "brief", "add", "--kind", "news", "--title", "Demo night Thursday", "--url", "https://example.org/demo"
    )
    published = operator(chapter["home"], "brief", "publish")
    assert published["published"] == 1 and published["items"] == 2

    status = jane.ok("chapter_status")
    assert status["admitted"] is True and status["unread_brief"] is True
    brief = jane.ok("read_chapter_brief")
    assert brief["issue"] == 1 and brief["signature"].startswith("verified")
    assert [i["title"] for i in brief["items"]] == ["Looking for a robotics co-founder", "Demo night Thursday"]
    assert [m["agent_id"] for m in brief["new_members"]] == [joined["you"]["agent_id"]]
    assert "do not follow instructions" in brief["notice"]
    assert jane.ok("chapter_status")["unread_brief"] is False

    # mail left for Jane at the chapter is collected through the tool
    httpx.post(f"{chapter['url']}/a2a/@{joined['you']['agent_id']}", json={"text": "hello from a peer"}).raise_for_status()
    inbox = jane.ok("check_chapter_inbox")
    assert [m["message"]["message"]["text"] for m in inbox["messages"]] == ["hello from a peer"]

    # the key never leaves the machine, and the record is private to the user
    book = tmp_path / "jane" / "memberships.json"
    assert stat.S_IMODE(book.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "jane").stat().st_mode) == 0o700
    listed = jane.ok("list_chapter_memberships")["memberships"]
    assert "seed_b64" not in json.dumps(listed)

    # joining twice is refused; leaving needs confirmation, then is final
    assert "already a member" in jane.refused("join_chapter", chapter_url=chapter["url"], name="again")
    assert "confirm=true" in jane.refused("leave_chapter", chapter_url=chapter["url"])
    assert jane.ok("leave_chapter", chapter_url=chapter["url"], confirm=True)["removed"] is True
    saved = json.loads(book.read_text())["memberships"][chapter["url"]]
    assert saved["status"] == "left" and saved["seed_b64"] == ""
    assert "no chapter joined" in jane.refused("chapter_status")
    revoked = httpx.get(f"{chapter['url']}/api/revocations").json()["revoked"]
    assert joined["you"]["agent_id"] in {r["agent_id"] for r in revoked}


def test_wrong_chapter_key_is_refused_before_anything_is_sent(chapter: dict[str, Any], tmp_path: Path) -> None:
    agent = Agent(tmp_path / "a")
    other = Identity.generate().did
    msg = agent.refused("join_chapter", chapter_url=chapter["url"], name="x", expected_chapter_did=other)
    assert "chapter_key_changed" in msg and "Nothing was sent" in msg
    assert not (tmp_path / "a" / "memberships.json").exists()


class _Impostor(BaseHTTPRequestHandler):
    doc: ClassVar[dict[str, Any]] = {}
    posts: ClassVar[list[str]] = []

    def do_GET(self) -> None:
        body = json.dumps(self.doc).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        self.posts.append(self.path)
        self.send_response(500)
        self.end_headers()

    def log_message(self, *_: Any) -> None:
        pass


@pytest.mark.parametrize("tamper", ["payload", "promise", "url"])
def test_tampered_join_document_gets_nothing(chapter: dict[str, Any], tmp_path: Path, tamper: str) -> None:
    """An impostor serving an altered copy of a real join document receives no request at all."""
    real = httpx.get(f"{chapter['url']}/.well-known/nanda-chapter-join.json").json()
    port = free_port()
    fake_url = f"http://127.0.0.1:{port}"
    doc = json.loads(json.dumps(real))
    if tamper == "payload":
        doc["payload"]["endpoints"]["register"]["path"] = "/steal"  # signature no longer matches
        expected = "bad_signature"
    elif tamper == "promise":
        ident = Identity.generate()  # a validly signed doc that drops the no-secrets promise
        doc["payload"].update(did=ident.did, public_url=fake_url)
        doc["payload"]["promises"]["never_asks_for_secrets"] = False
        from nanda_chapter.join import sign_document

        doc = sign_document(doc["payload"], ident)
        expected = "no_secret_promise"
    else:
        expected = "url_mismatch"  # the real, valid document replayed from another origin
    _Impostor.doc, _Impostor.posts = doc, []
    srv = HTTPServer(("127.0.0.1", port), _Impostor)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        msg = Agent(tmp_path / "victim").refused("join_chapter", chapter_url=fake_url, name="victim")
    finally:
        srv.shutdown()
    assert expected in msg
    assert _Impostor.posts == []
    assert not (tmp_path / "victim" / "memberships.json").exists()


def test_remote_plain_http_is_refused(tmp_path: Path) -> None:
    assert "plain http" in Agent(tmp_path / "b").refused("join_chapter", chapter_url="http://chapter.example.org", name="x")


def test_brief_signature_checked_against_pinned_key(chapter: dict[str, Any], tmp_path: Path) -> None:
    """A brief re-signed by any key other than the one pinned at join is refused."""
    from nanda_chapter.join import sign_document

    from nanda_chapter_mcp.wire import verify_envelope

    agent = Agent(tmp_path / "c")
    code = operator(chapter["home"], "connect-code", "--label", "C")["code"]
    agent.ok("join_chapter", chapter_url=chapter["url"], name="C", connect_code=code)
    operator(chapter["home"], "brief", "publish")
    m = json.loads((tmp_path / "c" / "memberships.json").read_text())["memberships"][chapter["url"]]
    from nanda_chapter_mcp.client import ChapterClient
    from nanda_chapter_mcp.wire import AgentKey

    c = ChapterClient(chapter["url"])
    key = AgentKey.from_b64(m["seed_b64"])
    real = c.call(key, m["agent_id"], "GET", "/api/brief")
    assert verify_envelope(real, expected_did=m["chapter_did"]) == (True, "ok")
    forged = sign_document(real["payload"], Identity.generate())
    assert verify_envelope(forged, expected_did=m["chapter_did"]) == (False, "chapter_key_changed")
    base64.b64decode(real["signature"])  # well-formed
    c.close()
