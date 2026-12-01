"""The kit's own durable state — what the conformant floor does not persist.

``sm-org-server``'s ``ServerStore`` holds members, nonces, trust events and the
ARP issuer log. The chapter adds three things on top, kept in one SQLite file
under ``CHAPTER_HOME``: admission decisions, council proposals with their
gesture receipts, and the store-and-forward inbox for members with no public
endpoint. Each is a plain table; nothing here is protocol.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROPOSAL_KINDS = ("member_admission", "member_revocation", "chapter_charter", "peer_admission", "role_promotion")
PROPOSAL_STATUSES = ("pending", "approved", "denied", "escalated", "expired")


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Proposal:
    id: str
    kind: str
    subject: str
    proposer_did: str
    summary: str
    receipt_id: str
    status: str
    created_at: str
    decided_at: str | None
    gestures: list[dict[str, Any]]


class ChapterState:
    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._init()

    def _init(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS admissions (
                    agent_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,          -- admitted | pending | denied
                    via TEXT NOT NULL,             -- open | council:<proposal_id> | parc | operator
                    decided_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS proposals (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    proposer_did TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                );
                CREATE TABLE IF NOT EXISTS gestures (
                    receipt_id TEXT PRIMARY KEY,
                    proposal_id TEXT NOT NULL REFERENCES proposals(id),
                    decision TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    received_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    message_json TEXT NOT NULL,
                    received_at TEXT NOT NULL,
                    delivered_at TEXT
                );
                CREATE INDEX IF NOT EXISTS inbox_agent ON inbox(agent_id, delivered_at);
                CREATE TABLE IF NOT EXISTS revoked_members (
                    agent_id TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    via TEXT NOT NULL,
                    revoked_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS revoked_reviewers (
                    did TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    revoked_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS listing (
                    agent_id TEXT PRIMARY KEY,
                    listed INTEGER NOT NULL,
                    set_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS roles (
                    agent_id TEXT PRIMARY KEY,
                    role TEXT NOT NULL,            -- member | leader | admin
                    set_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS brief_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,            -- news | ask | event
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    url TEXT NOT NULL,
                    author TEXT NOT NULL,          -- agent_id, or "operator"
                    created_at TEXT NOT NULL,
                    issue INTEGER                  -- NULL until published
                );
                CREATE TABLE IF NOT EXISTS briefs (
                    issue INTEGER PRIMARY KEY,
                    published_at TEXT NOT NULL,
                    doc_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS brief_announced (
                    agent_id TEXT PRIMARY KEY,     -- each new member is announced in exactly one issue
                    issue INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS connect_codes (
                    code_hash TEXT PRIMARY KEY,    -- sha256(code); the code itself is never stored
                    label TEXT NOT NULL,           -- who the code was issued to (a person, a portal account)
                    issued_by TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used_by TEXT,
                    used_at TEXT
                );
                """
            )

    # ── admissions ────────────────────────────────────────────────────
    def admission(self, agent_id: str) -> tuple[str, str] | None:
        row = self._conn.execute("SELECT status, via FROM admissions WHERE agent_id=?", (agent_id,)).fetchone()
        return (row[0], row[1]) if row else None

    def set_admission(self, agent_id: str, status: str, via: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO admissions(agent_id,status,via,decided_at) VALUES(?,?,?,?) "
                "ON CONFLICT(agent_id) DO UPDATE SET status=excluded.status, via=excluded.via, "
                "decided_at=excluded.decided_at",
                (agent_id, status, via, now_iso()),
            )

    def admitted_ids(self) -> set[str]:
        return {r[0] for r in self._conn.execute("SELECT agent_id FROM admissions WHERE status='admitted'")}

    # ── proposals ─────────────────────────────────────────────────────
    def create_proposal(self, *, id: str, kind: str, subject: str, proposer_did: str, summary: str, receipt_id: str) -> Proposal:
        if kind not in PROPOSAL_KINDS:
            raise ValueError(f"unknown proposal kind {kind!r}")
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO proposals(id,kind,subject,proposer_did,summary,receipt_id,status,created_at) "
                "VALUES(?,?,?,?,?,?,'pending',?)",
                (id, kind, subject, proposer_did, summary, receipt_id, now_iso()),
            )
        p = self.get_proposal(id)
        assert p is not None
        return p

    def get_proposal(self, id: str) -> Proposal | None:
        row = self._conn.execute(
            "SELECT id,kind,subject,proposer_did,summary,receipt_id,status,created_at,decided_at FROM proposals WHERE id=?",
            (id,),
        ).fetchone()
        if not row:
            return None
        gestures = [
            json.loads(g[0])
            for g in self._conn.execute(
                "SELECT receipt_json FROM gestures WHERE proposal_id=? ORDER BY received_at", (id,)
            )
        ]
        return Proposal(*row, gestures=gestures)

    def pending_for_subject(self, kind: str, subject: str) -> Proposal | None:
        row = self._conn.execute(
            "SELECT id FROM proposals WHERE kind=? AND subject=? AND status='pending' ORDER BY created_at DESC LIMIT 1",
            (kind, subject),
        ).fetchone()
        return self.get_proposal(row[0]) if row else None

    def list_proposals(self, status: str | None = None, limit: int = 100) -> list[Proposal]:
        q = "SELECT id FROM proposals"
        args: tuple[Any, ...] = ()
        if status:
            q += " WHERE status=?"
            args = (status,)
        q += " ORDER BY created_at DESC LIMIT ?"
        rows = self._conn.execute(q, (*args, limit)).fetchall()
        return [p for r in rows if (p := self.get_proposal(r[0])) is not None]

    def add_gesture(self, proposal_id: str, receipt: dict[str, Any], decision: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO gestures(receipt_id,proposal_id,decision,receipt_json,received_at) VALUES(?,?,?,?,?)",
                (receipt["receipt_id"], proposal_id, decision, json.dumps(receipt, sort_keys=True), now_iso()),
            )

    def decide(self, proposal_id: str, status: str) -> None:
        if status not in PROPOSAL_STATUSES:
            raise ValueError(status)
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE proposals SET status=?, decided_at=? WHERE id=?", (status, now_iso(), proposal_id)
            )

    # ── inbox ─────────────────────────────────────────────────────────
    def enqueue(self, agent_id: str, sender: str, message: dict[str, Any]) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO inbox(agent_id,sender,message_json,received_at) VALUES(?,?,?,?)",
                (agent_id, sender, json.dumps(message, sort_keys=True), now_iso()),
            )
            return int(cur.lastrowid)

    def drain(self, agent_id: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id,sender,message_json,received_at FROM inbox WHERE agent_id=? AND delivered_at IS NULL "
            "ORDER BY id LIMIT ?",
            (agent_id, limit),
        ).fetchall()
        if rows:
            with self._lock, self._conn:
                self._conn.execute(
                    f"UPDATE inbox SET delivered_at=? WHERE id IN ({','.join('?' * len(rows))})",
                    (now_iso(), *[r[0] for r in rows]),
                )
        return [
            {"id": r[0], "sender": r[1], "message": json.loads(r[2]), "received_at": r[3]} for r in rows
        ]

    def inbox_depth(self, agent_id: str) -> int:
        return int(
            self._conn.execute(
                "SELECT COUNT(*) FROM inbox WHERE agent_id=? AND delivered_at IS NULL", (agent_id,)
            ).fetchone()[0]
        )

    # ── revocation ────────────────────────────────────────────────────
    def revoke_member(self, agent_id: str, reason: str, via: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO revoked_members(agent_id,reason,via,revoked_at) VALUES(?,?,?,?)",
                (agent_id, reason, via, now_iso()),
            )
            self._conn.execute(
                "INSERT INTO admissions(agent_id,status,via,decided_at) VALUES(?,'denied',?,?) "
                "ON CONFLICT(agent_id) DO UPDATE SET status='denied', via=excluded.via, decided_at=excluded.decided_at",
                (agent_id, via, now_iso()),
            )

    def is_revoked(self, agent_id: str) -> bool:
        return self._conn.execute("SELECT 1 FROM revoked_members WHERE agent_id=?", (agent_id,)).fetchone() is not None

    def revoked_members(self) -> list[dict[str, str]]:
        return [
            {"agent_id": r[0], "reason": r[1], "via": r[2], "revoked_at": r[3]}
            for r in self._conn.execute("SELECT agent_id,reason,via,revoked_at FROM revoked_members ORDER BY revoked_at")
        ]

    def revoke_reviewer(self, did: str, reason: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO revoked_reviewers(did,reason,revoked_at) VALUES(?,?,?)", (did, reason, now_iso())
            )

    def revoked_reviewers(self) -> set[str]:
        return {r[0] for r in self._conn.execute("SELECT did FROM revoked_reviewers")}

    # ── listing (enumeration is opt-in) ───────────────────────────────
    def set_listed(self, agent_id: str, listed: bool) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO listing(agent_id,listed,set_at) VALUES(?,?,?) ON CONFLICT(agent_id) DO UPDATE SET listed=excluded.listed, set_at=excluded.set_at",
                (agent_id, 1 if listed else 0, now_iso()),
            )

    def listed(self, agent_id: str) -> bool | None:
        row = self._conn.execute("SELECT listed FROM listing WHERE agent_id=?", (agent_id,)).fetchone()
        return None if row is None else bool(row[0])

    # ── roles ─────────────────────────────────────────────────────────
    def role(self, agent_id: str) -> str:
        row = self._conn.execute("SELECT role FROM roles WHERE agent_id=?", (agent_id,)).fetchone()
        return row[0] if row else "member"

    def set_role(self, agent_id: str, role: str) -> None:
        if role not in ("member", "leader", "admin"):
            raise ValueError(role)
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO roles(agent_id,role,set_at) VALUES(?,?,?) ON CONFLICT(agent_id) DO UPDATE SET role=excluded.role, set_at=excluded.set_at",
                (agent_id, role, now_iso()),
            )

    def unannounced_admitted(self) -> list[str]:
        """Admitted agent ids no brief issue has announced yet, oldest admission first."""
        return [
            r[0]
            for r in self._conn.execute(
                "SELECT a.agent_id FROM admissions a LEFT JOIN brief_announced b ON a.agent_id=b.agent_id "
                "WHERE a.status='admitted' AND b.agent_id IS NULL ORDER BY a.decided_at, a.agent_id"
            )
        ]

    # ── brief ─────────────────────────────────────────────────────────
    def add_brief_item(self, *, kind: str, title: str, body: str, url: str, author: str) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO brief_items(kind,title,body,url,author,created_at) VALUES(?,?,?,?,?,?)",
                (kind, title, body, url, author, now_iso()),
            )
            return int(cur.lastrowid)

    def queued_brief_items(self) -> list[dict[str, Any]]:
        return [
            {"id": r[0], "kind": r[1], "title": r[2], "body": r[3], "url": r[4], "from": r[5], "created_at": r[6]}
            for r in self._conn.execute(
                "SELECT id,kind,title,body,url,author,created_at FROM brief_items WHERE issue IS NULL ORDER BY id"
            )
        ]

    def queued_count_by(self, author: str) -> int:
        return int(
            self._conn.execute(
                "SELECT COUNT(*) FROM brief_items WHERE issue IS NULL AND author=?", (author,)
            ).fetchone()[0]
        )

    def last_brief(self) -> tuple[int, str] | None:
        row = self._conn.execute("SELECT issue, published_at FROM briefs ORDER BY issue DESC LIMIT 1").fetchone()
        return (int(row[0]), row[1]) if row else None

    def save_brief(
        self, issue: int, published_at: str, doc: dict[str, Any], item_ids: list[int], announced: list[str]
    ) -> None:
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT OR IGNORE INTO brief_announced(agent_id,issue) VALUES(?,?)", [(a, issue) for a in announced]
            )
            self._conn.execute(
                "INSERT INTO briefs(issue,published_at,doc_json) VALUES(?,?,?)",
                (issue, published_at, json.dumps(doc, sort_keys=True)),
            )
            if item_ids:
                self._conn.execute(
                    f"UPDATE brief_items SET issue=? WHERE id IN ({','.join('?' * len(item_ids))})",
                    (issue, *item_ids),
                )

    def get_brief(self, issue: int | None = None) -> dict[str, Any] | None:
        if issue is None:
            row = self._conn.execute("SELECT doc_json FROM briefs ORDER BY issue DESC LIMIT 1").fetchone()
        else:
            row = self._conn.execute("SELECT doc_json FROM briefs WHERE issue=?", (issue,)).fetchone()
        return json.loads(row[0]) if row else None

    # ── connect codes ─────────────────────────────────────────────────
    def add_connect_code(self, *, code_hash: str, label: str, issued_by: str, expires_at: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO connect_codes(code_hash,label,issued_by,issued_at,expires_at) VALUES(?,?,?,?,?)",
                (code_hash, label, issued_by, now_iso(), expires_at),
            )

    def redeem_connect_code(self, code_hash: str, agent_id: str, now: str) -> str | None:
        """Atomically mark an unused, unexpired code used. Returns its label, or None."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT label FROM connect_codes WHERE code_hash=? AND used_by IS NULL AND expires_at > ?",
                (code_hash, now),
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE connect_codes SET used_by=?, used_at=? WHERE code_hash=?", (agent_id, now, code_hash)
            )
            return str(row[0])

    def connected_label(self, agent_id: str) -> str | None:
        row = self._conn.execute("SELECT label FROM connect_codes WHERE used_by=?", (agent_id,)).fetchone()
        return row[0] if row else None
