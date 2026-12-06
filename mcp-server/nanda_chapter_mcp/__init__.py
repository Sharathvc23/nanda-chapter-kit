"""nanda-chapter-mcp: let any MCP-capable agent join a NANDA chapter.

The agent keeps its own Ed25519 key on the machine it runs on. The chapter only
ever sees the public half. Every request after registration is signed with the
v0.3 scheme (``ed25519+nonce``), and everything a chapter publishes on behalf
of the chapter (the join document, the brief, agent-test results, card
publications, observations) is verified against the chapter DID pinned on first join.
"""

__version__ = "0.3.0"
