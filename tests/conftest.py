"""Shared pytest fixtures for the `session-analysis` repository."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_PARENT = REPO_ROOT / "core"
if str(CORE_PARENT) not in sys.path:
    sys.path.insert(0, str(CORE_PARENT))

CODEX_HELPER_PATH = (
    REPO_ROOT / "skills" / "codex-session-analysis" / "scripts" / "extract_codex_session_evidence.py"
)
CLAUDE_HELPER_PATH = (
    REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "extract_claude_session_evidence.py"
)
CLAUDE_READER_PATH = (
    REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "read_claude_evidence.py"
)
AGY_HELPER_PATH = (
    REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"
)


def _load_script(module_name: str, script_path: Path) -> ModuleType:
    scripts_dir = str(script_path.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def activity_module() -> ModuleType:
    return _load_script("session_analysis_codex_extractor", CODEX_HELPER_PATH)


@pytest.fixture(scope="session")
def claude_module() -> ModuleType:
    return _load_script("session_analysis_claude_extractor", CLAUDE_HELPER_PATH)


@pytest.fixture(scope="session")
def claude_reader_module() -> ModuleType:
    return _load_script("session_analysis_claude_reader", CLAUDE_READER_PATH)


@pytest.fixture(scope="session")
def agy_module() -> ModuleType:
    return _load_script("session_analysis_agy_extractor", AGY_HELPER_PATH)


@pytest.fixture
def jsonl_writer() -> Callable[[Path, list[Any]], Path]:
    def write(path: Path, rows: list[Any]) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        content = "".join(json.dumps(row) + "\n" for row in rows)
        path.write_text(content, encoding="utf-8")
        return path

    return write


@pytest.fixture
def synthetic_layout(tmp_path: Path) -> SimpleNamespace:
    home = tmp_path / "synthetic-home"
    codex_home = home / "codex-data"
    sessions = codex_home / "sessions"
    summaries = codex_home / "memories" / "rollout_summaries"
    notes = home / "synthetic-notes"
    repo_root = tmp_path / "synthetic-repositories"

    for directory in (sessions, summaries, notes, repo_root):
        directory.mkdir(parents=True, exist_ok=True)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    return SimpleNamespace(
        home=home,
        codex_home=codex_home,
        sessions=sessions,
        summaries=summaries,
        notes=notes,
        repo_root=repo_root,
    )


def make_symlink_or_skip(
    link: Path,
    target: Path,
    *,
    target_is_directory: bool | None = None,
) -> None:
    """Create a symlink, or skip cleanly on Windows without Developer Mode / Admin privileges."""
    is_dir = target.is_dir() if target_is_directory is None else target_is_directory
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Symlink creation requires Developer Mode or Administrator privileges on Windows")
        raise


@pytest.fixture
def make_symlink() -> Callable[..., None]:
    return make_symlink_or_skip
