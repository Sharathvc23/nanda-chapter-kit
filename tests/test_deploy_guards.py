"""Deployment guards: a chapter never comes up under a new identity, and it says which commit runs."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sm_arp import Identity

from nanda_chapter import app as app_module
from nanda_chapter.app import build_info

from .conftest import make_cfg, make_client


def test_refuses_to_start_when_the_key_is_not_the_pinned_one(tmp_path: Path) -> None:
    other = Identity.generate().did
    with pytest.raises(RuntimeError, match="chapter key mismatch"):
        make_client(make_cfg(tmp_path, CHAPTER_EXPECT_DID=other))


def test_starts_when_the_key_matches(tmp_path: Path) -> None:
    did = make_client(make_cfg(tmp_path)).get("/health").json()["did"]
    assert make_client(make_cfg(tmp_path, CHAPTER_EXPECT_DID=did)).get("/health").json()["did"] == did


def test_build_info_sources_in_order(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    for k in ("APP_GIT_COMMIT", "APP_BUILD_TIMESTAMP", "RAILWAY_GIT_COMMIT_SHA"):
        monkeypatch.delenv(k, raising=False)
    fake_module_dir = tmp_path / "pkg"
    fake_module_dir.mkdir()
    monkeypatch.setattr(app_module, "__file__", str(fake_module_dir / "app.py"))
    assert build_info() == {"git_commit": "unknown", "built_at": "unknown"}
    monkeypatch.setenv("RAILWAY_GIT_COMMIT_SHA", "railway")
    assert build_info()["git_commit"] == "railway"
    (fake_module_dir / "_build.json").write_text(json.dumps({"git_commit": "baked", "built_at": "t1"}))
    assert build_info() == {"git_commit": "baked", "built_at": "t1"}
    monkeypatch.setenv("APP_GIT_COMMIT", "env")
    assert build_info()["git_commit"] == "env"


def test_health_reports_the_commit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_GIT_COMMIT", "abc123")
    assert make_client(make_cfg(tmp_path)).get("/health").json()["git_commit"] == "abc123"
