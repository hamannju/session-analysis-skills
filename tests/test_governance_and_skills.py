"""Governance, `quick_validate_skill.py`, and strict read-only (`0o555`/`0o444`) fixture tests."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BUNDLED_VALIDATOR = REPO_ROOT / "scripts" / "quick_validate_skill.py"


def test_sync_shared_core_and_governance_pass() -> None:
    sync_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "sync_shared_core.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert sync_proc.returncode == 0, sync_proc.stderr

    gov_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "verify_governance.py")],
        capture_output=True,
        text=True,
    )
    assert gov_proc.returncode == 0, gov_proc.stderr


def test_all_four_skills_pass_quick_validate_skill() -> None:
    if not BUNDLED_VALIDATOR.is_file():
        pytest.skip("bundled quick_validate_skill.py not present")
    for name in (
        "agy-session-analysis",
        "codex-session-analysis",
        "claude-session-analysis",
        "session-analysis",
    ):
        skill_dir = REPO_ROOT / "skills" / name
        proc = subprocess.run(
            [sys.executable, str(BUNDLED_VALIDATOR), str(skill_dir)],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, f"{name} failed quick_validate_skill: {proc.stdout} {proc.stderr}"




def test_all_three_collectors_succeed_on_strict_readonly_0o555_0o444_stores(tmp_path: Path) -> None:
    """Prove ZERO write attempts against read-only (`0o555`/`0o444`) session stores."""
    if os.name == "nt":
        pytest.skip("POSIX chmod 0o555/0o444 check")

    # 1. Codex RO store (with WAL-mode SQLite!)
    codex_home = tmp_path / "ro_codex"
    (codex_home / "sessions").mkdir(parents=True)
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "rollout-ro-1.jsonl"
    rollout.write_text(
        json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": "ro-codex-1", "timestamp": ts, "cwd": "/tmp"}})
        + "\n"
        + json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "user_message", "message": "ro-check"}})
        + "\n",
        encoding="utf-8",
    )
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")
    con = sqlite3.connect(codex_home / "state_5.sqlite")
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, updated_at INTEGER NOT NULL)")
    con.execute("INSERT INTO threads VALUES ('ro-codex-1', ?, 1796464800)", (str(rollout),))
    con.commit()
    con.close()

    # 2. Claude RO store
    claude_home = tmp_path / "ro_claude"
    sid = "12345678-1234-1234-1234-1234567890ab"
    proj = claude_home / "projects" / "-tmp"
    proj.mkdir(parents=True)
    (proj / f"{sid}.jsonl").write_text(
        json.dumps({"type": "user", "uuid": "u1", "timestamp": ts, "sessionId": sid, "cwd": "/tmp", "message": {"role": "user", "content": "ro-check"}})
        + "\n",
        encoding="utf-8",
    )
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 3. AGY RO store
    agy_home = tmp_path / "ro_agy"
    tr = agy_home / "brain" / "ro-agy-1" / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True)
    tr.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>ro-check</USER_REQUEST>"})
        + "\n",
        encoding="utf-8",
    )
    (agy_home / "history.jsonl").write_text("", encoding="utf-8")
    con2 = sqlite3.connect(agy_home / "conversation_summaries.db")
    con2.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con2.execute(
        "INSERT INTO conversation_summaries VALUES ('ro-agy-1','RO','',1,?, '[]','IDLE','cli','','',0,?,1)",
        (ts, ts),
    )
    con2.commit()
    con2.close()

    # Lock all three stores strictly read-only (files 0o444, dirs 0o555)
    roots = (codex_home, claude_home, agy_home)
    all_dirs: list[Path] = []
    all_files: list[Path] = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dp = Path(dirpath)
            all_dirs.append(dp)
            for fn in filenames:
                all_files.append(dp / fn)
    for f in all_files:
        f.chmod(0o444)
    for d in reversed(all_dirs):
        d.chmod(0o555)

    try:
        # Run all 3 extractors against the locked RO stores
        p_codex = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "skills" / "codex-session-analysis" / "scripts" / "extract_codex_session_evidence.py"),
                "--mode", "locate", "--schema", "3.0", "--scope", "global",
                "--match", "ro-check", "--start", "2026-12-05", "--end", "2026-12-05",
                "--now", "2026-12-06 10:00", "--home", str(tmp_path), "--codex-home", str(codex_home),
                "--sources", "sessions,history", "--format", "json",
            ],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(p_codex.stdout)["locator"]["candidate_count"] == 1

        p_claude = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "extract_claude_session_evidence.py"),
                "--mode", "locate", "--scope", "global",
                "--match", "ro-check", "--start", "2026-12-05", "--end", "2026-12-05",
                "--now", "2026-12-06T10:00:00+01:00", "--home", str(tmp_path), "--claude-home", str(claude_home),
                "--format", "json",
            ],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(p_claude.stdout)["locator"]["candidate_count"] == 1

        p_agy = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"),
                "--mode", "locate", "--scope", "global",
                "--match", "ro-check", "--start", "2026-12-05", "--end", "2026-12-05",
                "--now", "2026-12-06T10:00:00+01:00", "--agy-home", str(agy_home),
                "--format", "json",
            ],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(p_agy.stdout)["locator"]["candidate_count"] == 1
    finally:
        for d in all_dirs:
            d.chmod(0o755)
        for f in all_files:
            f.chmod(0o644)


def test_sync_shared_core_check_tolerates_crlf_line_endings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows checkouts with `core.autocrlf=true` must not trigger false shared-core drift."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("sync_shared_core_under_test", REPO_ROOT / "scripts" / "sync_shared_core.py")
    assert spec is not None and spec.loader is not None
    sync_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync_mod)

    fake_repo = tmp_path / "repo"
    core_dir = fake_repo / "core" / "session_analysis_common"
    core_dir.mkdir(parents=True)
    src_mod = core_dir / "sample.py"
    src_mod.write_bytes(b"VALUE = 1\r\n")

    monkeypatch.setattr(sync_mod, "REPO_ROOT", fake_repo)
    monkeypatch.setattr(sync_mod, "CORE_DIR", core_dir)

    assert sync_mod.sync_or_check(check=False) == 0

    # Simulate `core.autocrlf=true` converting every synced `_common/*.py` copy to CRLF.
    for skill in sync_mod.TARGET_SKILLS:
        dst = fake_repo / "skills" / skill / "scripts" / "_common" / "sample.py"
        lf_bytes = dst.read_bytes()
        assert b"\r\n" not in lf_bytes
        dst.write_bytes(lf_bytes.replace(b"\n", b"\r\n"))

    assert sync_mod.sync_or_check(check=True) == 0

    # Real content drift MUST still fail `--check`.
    tampered = fake_repo / "skills" / sync_mod.TARGET_SKILLS[0] / "scripts" / "_common" / "sample.py"
    tampered.write_bytes(tampered.read_bytes() + b"DRIFT = 2\r\n")
    assert sync_mod.sync_or_check(check=True) == 1
