"""Who counts as a member, in one place.

Registered is not admitted, and admitted is not listed. The app, the brief and
the CLI all ask these two questions, so they live here rather than in a closure
inside ``create_app``.
"""

from __future__ import annotations

from .config import ChapterConfig
from .state import ChapterState


class Membership:
    def __init__(self, cfg: ChapterConfig, state: ChapterState) -> None:
        self.cfg = cfg
        self.state = state

    def is_admitted(self, agent_id: str) -> bool:
        """Admitted under the chapter's mode and not revoked (or left)."""
        if self.state.is_revoked(agent_id):
            return False
        if self.cfg.admission_mode == "open":
            return True
        a = self.state.admission(agent_id)
        return a is not None and a[0] == "admitted"

    def is_listed(self, agent_id: str) -> bool:
        """Appears in the enumerable catalog: admitted AND opted in (or default-on)."""
        if not self.is_admitted(agent_id):
            return False
        choice = self.state.listed(agent_id)
        return self.cfg.catalog_default_listed if choice is None else choice
