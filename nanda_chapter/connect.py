"""Connect codes: how a known human's agent is admitted without a council vote.

A chapter operator (or a leader the council promoted) issues a one-time code
to a person they know, e.g. from the portal's "connect your agent" page. The
person gives the code to their agent; the agent registers its own key and
redeems the code with a signed request. Redeeming admits that key and binds it
to the label the code was issued under.

* The code is a bearer secret for one admission, nothing more: it never signs
  anything and never leaves the agent's join call.
* Only ``sha256(code)`` is stored. Codes are single-use and expire (max 30 days).
* 60 bits of entropy, and redeeming shares the registration rate-limit bucket.
* Issuing a code is a delegation of the council's admission power, so only the
  operator (CLI) and members with the ``leader`` or ``admin`` role can do it,
  and every redeemed code leaves a signed receipt.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from .state import ChapterState

ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"  # no 0/O, 1/I/L, U
CODE_CHARS = 12  # 12 * log2(30) ≈ 59 bits
MAX_TTL_DAYS = 30
MAX_LABEL = 120


def new_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(CODE_CHARS))
    return "-".join(raw[i : i + 4] for i in range(0, CODE_CHARS, 4))


def normalise(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def code_hash(code: str) -> str:
    return hashlib.sha256(normalise(code).encode()).hexdigest()


def issue_code(state: ChapterState, *, label: str, issued_by: str, ttl_days: int = 7) -> tuple[str, str]:
    """Create a code; returns ``(code, expires_at)``. The plaintext code is returned once and never stored."""
    label = label.strip()
    if not label or len(label) > MAX_LABEL:
        raise ValueError(f"label: 1-{MAX_LABEL} characters")
    if not 1 <= ttl_days <= MAX_TTL_DAYS:
        raise ValueError(f"ttl_days: 1-{MAX_TTL_DAYS}")
    code = new_code()
    expires_at = (datetime.now(UTC) + timedelta(days=ttl_days)).isoformat(timespec="seconds").replace("+00:00", "Z")
    state.add_connect_code(code_hash=code_hash(code), label=label, issued_by=issued_by, expires_at=expires_at)
    return code, expires_at
