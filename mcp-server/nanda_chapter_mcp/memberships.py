"""Local, private record of the chapters this agent belongs to.

One file, ``$NANDA_MCP_HOME/memberships.json`` (default ``~/.nanda/mcp``), mode
0600 in a 0700 directory, written atomically. It holds one key per chapter, so
two chapters cannot link a member by key, and the chapter DID pinned at join
time, so a chapter that later swaps keys is refused instead of trusted.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def default_home() -> Path:
    return Path(os.environ.get("NANDA_MCP_HOME", "~/.nanda/mcp")).expanduser()


@dataclass
class Membership:
    chapter_url: str
    chapter_id: str
    chapter_name: str
    chapter_did: str
    agent_id: str
    name: str
    seed_b64: str
    did_key: str
    joined_at: str = field(default_factory=now_iso)
    status: str = "joined"  # joined | left
    last_read_issue: int = 0
    # spec/0.8 naming: the chapter's naming block as verified at join (index pin
    # included), and the member name this agent holds at that index, if any.
    naming: dict[str, str] | None = None
    member_name: str = ""
    name_expires_at: str = ""
    # spec/0.9 town: the town endpoints the verified join document listed (name -> path),
    # refreshed on every town call; and the agent endpoint registered at join.
    town: dict[str, str] | None = None
    endpoint: str = ""

    def public_view(self) -> dict[str, object]:
        """Everything except the key."""
        d = asdict(self)
        d.pop("seed_b64")
        return d


class MembershipBook:
    def __init__(self, home: Path | None = None) -> None:
        self.home = home or default_home()
        self.path = self.home / "memberships.json"

    def load(self) -> dict[str, Membership]:
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text())
        return {url: Membership(**m) for url, m in data.get("memberships", {}).items()}

    def save(self, book: dict[str, Membership]) -> None:
        self.home.mkdir(parents=True, exist_ok=True)
        os.chmod(self.home, 0o700)
        body = json.dumps({"version": 1, "memberships": {u: asdict(m) for u, m in book.items()}}, indent=2)
        fd, tmp = tempfile.mkstemp(dir=self.home, prefix=".memberships.")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(body)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def get(self, url: str) -> Membership | None:
        return self.load().get(url)

    def put(self, m: Membership) -> None:
        book = self.load()
        book[m.chapter_url] = m
        self.save(book)
