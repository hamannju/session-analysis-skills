"""End-to-end tests for lossless Zstd cold archiving, transparent reading, and 1:1 restore."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_PARENT = REPO_ROOT / "core"
if str(CORE_PARENT) not in sys.path:
    sys.path.insert(0, str(CORE_PARENT))

from session_analysis_common import (  # noqa: E402
    ARCHIVE_META_FILENAME,
    discover_agy_archives,
    has_zstd_support,
    open_binary_maybe_zst,
    open_zstd_writer,
    read_agy_archive_front,
)

ARCHIVER = REPO_ROOT / "scripts" / "session_archive.py"
CODEX_CLI = REPO_ROOT / "skills" / "codex-session-analysis" / "scripts" / "extract_codex_session_evidence.py"
CLAUDE_CLI = REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "extract_claude_session_evidence.py"
AGY_CLI = REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"
TIMELINE_CLI = REPO_ROOT / "skills" / "session-analysis" / "scripts" / "session_timeline.py"

pytestmark = pytest.mark.skipif(not has_zstd_support(), reason="no zstd backend available")


def _set_age_days(path: Path, days: float) -> None:
    ts = time.time() - days * 86400.0
    os.utime(path, (ts, ts))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def test_codex_cold_archive_read_verify_and_restore(tmp_path: Path) -> None:
    codex_home = tmp_path / ".codex"
    archive_dir = tmp_path / "archive"
    cold_dir = codex_home / "sessions" / "2026" / "02" / "15"
    hot_dir = codex_home / "sessions" / "2026" / "12" / "05"
    cold_dir.mkdir(parents=True)
    hot_dir.mkdir(parents=True)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    cold_sid = "11111111-2222-3333-4444-555555555555"
    hot_sid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    cold_file = cold_dir / f"rollout-2026-02-15T10-00-00-{cold_sid}.jsonl"
    hot_file = hot_dir / f"rollout-2026-12-05T10-00-00-{hot_sid}.jsonl"

    cold_content = (
        json.dumps({"timestamp": "2026-02-15T10:00:00Z", "type": "session_meta", "payload": {"id": cold_sid, "timestamp": "2026-02-15T10:00:00Z", "cwd": "/tmp/demo"}})
        + "\n"
        + json.dumps({"timestamp": "2026-02-15T10:01:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "investigate zstd-codex-needle"}})
        + "\n"
        + json.dumps({"timestamp": "2026-02-15T10:02:00Z", "type": "response_item", "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "confirmed zstd-codex-needle fix"}]}})
        + "\n"
    )
    cold_file.write_text(cold_content, encoding="utf-8")
    hot_file.write_text(
        json.dumps({"timestamp": "2026-12-05T10:00:00Z", "type": "session_meta", "payload": {"id": hot_sid, "timestamp": "2026-12-05T10:00:00Z", "cwd": "/tmp/demo"}})
        + "\n"
        + json.dumps({"timestamp": "2026-12-05T10:01:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "fresh hot session"}})
        + "\n",
        encoding="utf-8",
    )
    _set_age_days(cold_file, 45)
    _set_age_days(hot_file, 1)
    orig_sha = _sha256(cold_file)
    orig_mtime = cold_file.stat().st_mtime

    # 1. Dry-run leaves everything untouched
    dry = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "codex", "--older-than-days", "30", "--format", "json",
        ]
    )
    dry_data = json.loads(dry.stdout)
    assert dry_data["mode"] == "dry_run"
    assert dry_data["candidates_total"] == 1
    assert cold_file.is_file()
    assert not archive_dir.exists()

    # 2. Apply archives ONLY cold session, preserves mtime, leaves hot untouched
    app = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "codex", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    app_data = json.loads(app.stdout)
    assert app_data["archived_count"] == 1
    assert app_data["error_count"] == 0
    assert not cold_file.exists()
    assert hot_file.is_file()
    archived_zst = archive_dir / "codex" / ".codex" / "2026" / "02" / "15" / f"{cold_file.name}.zst"
    assert archived_zst.is_file()
    assert abs(archived_zst.stat().st_mtime - orig_mtime) < 1.0

    # 3. Transparent locate, evidence, and read directly on .jsonl.zst
    loc = _run(
        [
            sys.executable, str(CODEX_CLI),
            "--mode", "locate", "--schema", "3.0", "--scope", "global",
            "--match", "zstd-codex-needle", "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06 10:00", "--home", str(tmp_path), "--codex-home", str(codex_home),
            "--archive-dir", str(archive_dir), "--sources", "sessions,history", "--format", "json",
        ]
    )
    loc_data = json.loads(loc.stdout)
    assert loc_data["locator"]["candidate_count"] == 1
    cand = loc_data["locator"]["candidates"][0]
    assert cand["session_id"] == cold_sid
    assert cand["storage"] == "archived_zst"

    # --no-archive cleanly skips archived sessions
    loc_no = _run(
        [
            sys.executable, str(CODEX_CLI),
            "--mode", "locate", "--schema", "3.0", "--scope", "global",
            "--match", "zstd-codex-needle", "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06 10:00", "--home", str(tmp_path), "--codex-home", str(codex_home),
            "--archive-dir", str(archive_dir), "--no-archive", "--sources", "sessions,history", "--format", "json",
        ]
    )
    assert json.loads(loc_no.stdout)["locator"]["candidate_count"] == 0

    rd = _run(
        [
            sys.executable, str(CODEX_CLI),
            "--mode", "read", "--session-id", cold_sid[:8],
            "--home", str(tmp_path), "--codex-home", str(codex_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    rd_data = json.loads(rd.stdout)
    assert rd_data["session"]["session_id"] == cold_sid
    assert rd_data["session"]["storage"] == "archived_zst"
    assert any("zstd-codex-needle" in r.get("text", "") for r in rd_data["records"])

    # 4. Verify integrity
    ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    assert json.loads(ver.stdout)["checked"] == 1
    assert json.loads(ver.stdout)["errors"] == []

    # 5. Restore 1:1 back to native store (keeps archive by default, byte-identical!)
    rest = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cold_sid[:8],
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--apply", "--format", "json",
        ]
    )
    rest_data = json.loads(rest.stdout)
    assert rest_data["keep_archive"] is True
    assert cold_file.is_file()
    assert archived_zst.is_file()
    assert _sha256(cold_file) == orig_sha

    # 6. Deduplication when both live and archived copies exist prefers live!
    loc_both = _run(
        [
            sys.executable, str(CODEX_CLI),
            "--mode", "locate", "--schema", "3.0", "--scope", "global",
            "--match", "zstd-codex-needle", "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06 10:00", "--home", str(tmp_path), "--codex-home", str(codex_home),
            "--archive-dir", str(archive_dir), "--sources", "sessions,history", "--format", "json",
        ]
    )
    loc_both_data = json.loads(loc_both.stdout)
    assert loc_both_data["locator"]["candidate_count"] == 1
    assert loc_both_data["locator"]["candidates"][0]["storage"] == "live"


def test_claude_cold_archive_read_evidence_and_restore(tmp_path: Path) -> None:
    claude_home = tmp_path / ".claude"
    archive_dir = tmp_path / "archive"
    sid = "12345678-1234-1234-1234-1234567890ab"
    proj = claude_home / "projects" / "-tmp-demo"
    sub_dir = proj / sid / "subagents"
    wf_dir = proj / sid / "workflows" / "wf-alpha"
    tr_dir = proj / sid / "tool-results"
    sub_dir.mkdir(parents=True)
    wf_dir.mkdir(parents=True)
    tr_dir.mkdir(parents=True)
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    ts = "2026-02-15T10:00:00Z"
    main_p = proj / f"{sid}.jsonl"
    sub_p = sub_dir / "agent-sub1.jsonl"
    empty_sub_p = sub_dir / "agent-empty.jsonl"
    meta_p = sub_dir / "agent-sub1.meta.json"
    wf_p = wf_dir / "agent-w1.jsonl"
    journal_p = wf_dir / "journal.jsonl"
    big_txt = tr_dir / "output.txt"

    main_p.write_text(
        json.dumps({"type": "user", "uuid": "u1", "timestamp": ts, "sessionId": sid, "cwd": "/tmp/demo", "message": {"role": "user", "content": "check claude-zstd-needle"}})
        + "\n"
        + json.dumps({"type": "assistant", "uuid": "a1", "parentUuid": "u1", "timestamp": "2026-02-15T10:01:00Z", "sessionId": sid, "cwd": "/tmp/demo", "message": {"role": "assistant", "content": [{"type": "text", "text": "found claude-zstd-needle cleanly"}]}})
        + "\n",
        encoding="utf-8",
    )
    sub_p.write_text(
        json.dumps({"type": "user", "uuid": "su1", "timestamp": ts, "sessionId": sid, "cwd": "/tmp/demo", "message": {"role": "user", "content": "subagent zstd work"}})
        + "\n",
        encoding="utf-8",
    )
    empty_sub_p.write_bytes(b"")
    meta_p.write_text(json.dumps({"agentType": "research", "model": "claude-sonnet"}), encoding="utf-8")
    wf_p.write_text(
        json.dumps({"type": "user", "uuid": "wu1", "timestamp": ts, "sessionId": sid, "cwd": "/tmp/demo", "message": {"role": "user", "content": "workflow agent zstd"}})
        + "\n",
        encoding="utf-8",
    )
    journal_p.write_text(json.dumps({"event": "started", "step": 1}) + "\n", encoding="utf-8")
    big_txt.write_text("X" * 6000, encoding="utf-8")

    all_files = [main_p, sub_p, empty_sub_p, meta_p, wf_p, journal_p, big_txt]
    orig_hashes = {p: _sha256(p) for p in all_files}
    for p in all_files:
        _set_age_days(p, 45)

    # Archive
    app = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app.stdout)["archived_count"] == 1
    assert not main_p.exists()
    assert not (proj / sid).exists()

    # Locate on archived .jsonl.zst
    loc = _run(
        [
            sys.executable, str(CLAUDE_CLI),
            "--mode", "locate", "--scope", "global",
            "--match", "claude-zstd-needle", "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06T10:00:00+01:00", "--home", str(tmp_path), "--claude-home", str(claude_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    loc_data = json.loads(loc.stdout)
    assert loc_data["locator"]["candidate_count"] == 1
    assert loc_data["locator"]["candidates"][0]["storage"] == "archived_zst"

    # Direct read on archived .jsonl.zst
    rd = _run(
        [
            sys.executable, str(CLAUDE_CLI),
            "--mode", "read", "--session-id", sid[:8],
            "--home", str(tmp_path), "--claude-home", str(claude_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    rd_data = json.loads(rd.stdout)
    assert any("claude-zstd-needle" in r.get("text", "") for r in rd_data["records"])

    # Evidence + hash-verified read (`read_claude_evidence.py`) on archived .jsonl.zst!
    ev_out = tmp_path / "claude-ev.json"
    _run(
        [
            sys.executable, str(CLAUDE_CLI),
            "--mode", "evidence", "--scope", "global",
            "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06T10:00:00+01:00", "--home", str(tmp_path), "--claude-home", str(claude_home),
            "--archive-dir", str(archive_dir), "--format", "json", "--output", str(ev_out),
        ]
    )
    ev_data = json.loads(ev_out.read_text(encoding="utf-8"))
    assert len(ev_data["sessions"]) == 1
    assert len(ev_data["harness_extensions"]["workflow_journals"]) == 1
    assert ev_data["harness_extensions"]["workflow_agent_transcripts"] == 1

    rd_ev = _run(
        [
            sys.executable, str(CLAUDE_CLI),
            "--mode", "read", "--evidence", str(ev_out), "--session-id", sid,
            "--format", "json",
        ]
    )
    rd_ev_data = json.loads(rd_ev.stdout)
    assert any("claude-zstd-needle" in r.get("text", "") for r in rd_ev_data["records"])

    # Verify + Restore byte-identical across ALL 6 files
    ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    assert json.loads(ver.stdout)["errors"] == []

    _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid[:8],
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    for p, expected_sha in orig_hashes.items():
        assert p.is_file(), f"missing restored file: {p}"
        assert _sha256(p) == expected_sha


def test_agy_cold_archive_front_loaded_read_verify_and_restore(tmp_path: Path) -> None:
    agy_home = tmp_path / ".gemini" / "antigravity-cli"
    archive_dir = tmp_path / "archive"
    cid = "22222222-3333-4444-5555-666666666666"
    wal_cid = "99999999-3333-4444-5555-666666666666"
    ts = "2026-02-15T10:00:00Z"

    # Summaries DB + history stay live
    agy_home.mkdir(parents=True)
    (agy_home / "history.jsonl").write_text(
        json.dumps({"conversation_id": cid, "timestamp": ts, "workspace": "/tmp/demo"}) + "\n",
        encoding="utf-8",
    )
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,'AGY Cold Test','',2,?,'[\"file:///tmp/demo\"]','IDLE','cli','','',0,?,2)",
        (cid, ts, ts),
    )
    con.commit()
    con.close()

    # Cold conversation DB + brain (transcript + swarm + artifact + big payload)
    conv_dir = agy_home / "conversations"
    conv_dir.mkdir(parents=True)
    db_file = conv_dir / f"{cid}.db"
    db_file.write_bytes(b"SQLite format 3\x00" + b"Z" * 100_000)

    bdir = agy_home / "brain" / cid
    tpath = bdir / ".system_generated" / "logs" / "transcript.jsonl"
    board = bdir / ".system_generated" / "swarm" / "board.jsonl"
    roster = bdir / ".system_generated" / "swarm" / "roster.json"
    artifact = bdir / "report.md"
    tpath.parent.mkdir(parents=True)
    board.parent.mkdir(parents=True)
    tpath.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>find agy-zstd-needle</USER_REQUEST>"})
        + "\n"
        + json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-02-15T10:02:00Z", "model": "gemini-pro", "content": "resolved agy-zstd-needle"})
        + "\n",
        encoding="utf-8",
    )
    board.write_text(
        json.dumps({"author": "worker-1", "timestamp": ts, "body": "swarm note agy-zstd-needle"}) + "\n",
        encoding="utf-8",
    )
    roster.write_text(json.dumps({"members": [{"name": "worker-1"}]}), encoding="utf-8")
    artifact.write_text("# Report\nAll good.\n", encoding="utf-8")

    # Second old conversation with non-empty WAL -> MUST be skipped!
    wal_db = conv_dir / f"{wal_cid}.db"
    wal_wal = conv_dir / f"{wal_cid}.db-wal"
    wal_db.write_bytes(b"SQLite format 3\x00" + b"A" * 4096)
    wal_wal.write_bytes(b"W" * 1024)

    all_cold = [db_file, tpath, board, roster, artifact]
    orig_hashes = {p: _sha256(p) for p in all_cold}
    for p in [*all_cold, bdir, wal_db, wal_wal]:
        _set_age_days(p, 45)

    # Archive AGY
    app = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    app_data = json.loads(app.stdout)
    assert app_data["archived_count"] == 1
    assert app_data["per_harness"]["agy"]["skipped_active"] == 1
    assert not db_file.exists()
    assert not bdir.exists()
    assert wal_db.is_file()  # non-empty WAL conversation untouched!
    assert (agy_home / "conversation_summaries.db").is_file()

    tar_zsts = list((archive_dir / "agy").rglob(f"{cid}.tar.zst"))
    assert len(tar_zsts) == 1
    tar_path = tar_zsts[0]

    # Verify front-loaded member ordering (archive_meta.json + transcript + swarm BEFORE conversations/<cid>.db!)
    with open_binary_maybe_zst(tar_path) as zfh:
        with tarfile.open(fileobj=zfh, mode="r|") as tf:
            names = [m.name for m in tf]
    assert names[0] == ARCHIVE_META_FILENAME
    assert names.index(f"brain/{cid}/.system_generated/logs/transcript.jsonl") < names.index(f"conversations/{cid}.db")

    front = read_agy_archive_front(tar_path, cid)
    assert front.meta.get("front_loaded") is True
    assert front.transcript_bytes and b"agy-zstd-needle" in front.transcript_bytes
    assert any(a["name"] == "report.md" for a in front.brain_artifacts)

    # Locate, evidence, and read directly from .tar.zst
    loc = _run(
        [
            sys.executable, str(AGY_CLI),
            "--mode", "locate", "--scope", "global",
            "--match", "agy-zstd-needle", "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06T10:00:00+01:00", "--agy-home", str(agy_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    loc_data = json.loads(loc.stdout)
    assert loc_data["locator"]["candidate_count"] == 1
    assert loc_data["locator"]["candidates"][0]["storage"] == "archived_zst"

    ev = _run(
        [
            sys.executable, str(AGY_CLI),
            "--mode", "evidence", "--scope", "global",
            "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06T10:00:00+01:00", "--agy-home", str(agy_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    ev_data = json.loads(ev.stdout)
    assert len(ev_data["sessions"]) == 1
    sess = ev_data["sessions"][0]
    assert sess["storage"] == "archived_zst"
    assert sess["swarm"]["board_posts"] == 1
    assert sess["swarm"]["roster_members"] == ["worker-1"]
    assert any(a["name"] == "report.md" for a in sess["artifacts"])

    rd = _run(
        [
            sys.executable, str(AGY_CLI),
            "--mode", "read", "--session-id", cid[:8],
            "--agy-home", str(agy_home), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    rd_data = json.loads(rd.stdout)
    assert rd_data["session"]["storage"] == "archived_zst"
    assert any(r["kind"] == "user" and "agy-zstd-needle" in r.get("text", "") for r in rd_data["records"])
    assert any(r["kind"] == "swarm_post" and "worker-1" == r.get("author") for r in rd_data["records"])

    # Verify + Restore byte-identical
    ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    assert json.loads(ver.stdout)["errors"] == []

    _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid[:8],
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    for p, expected_sha in orig_hashes.items():
        assert p.is_file(), f"missing restored AGY file: {p}"
        assert _sha256(p) == expected_sha


def test_archiver_enforces_privacy_firewall_and_timeline_reads_archives(tmp_path: Path) -> None:
    archive_dir = tmp_path / "archive"
    # Blocked .codex-pii & .no-cloud-analysis MUST NEVER be archived!
    pii_dir = tmp_path / ".codex-pii" / "sessions"
    pii_dir.mkdir(parents=True)
    pii_file = pii_dir / "rollout-pii.jsonl"
    pii_file.write_text('{"type":"session_meta","payload":{"id":"pii-1"}}\n', encoding="utf-8")
    _set_age_days(pii_file, 60)

    sentinel_home = tmp_path / ".codex-local"
    (sentinel_home / "sessions").mkdir(parents=True)
    (sentinel_home / ".no-cloud-analysis").write_text("stop\n", encoding="utf-8")
    sent_file = sentinel_home / "sessions" / "rollout-sent.jsonl"
    sent_file.write_text('{"type":"session_meta","payload":{"id":"sent-1"}}\n', encoding="utf-8")
    _set_age_days(sent_file, 60)

    # One safe Codex session to prove timeline --archive-dir works end-to-end
    safe_home = tmp_path / ".codex"
    (safe_home / "sessions").mkdir(parents=True)
    (safe_home / "history.jsonl").write_text("", encoding="utf-8")
    safe_sid = "77777777-8888-9999-aaaa-bbbbbbbbbbbb"
    safe_file = safe_home / "sessions" / f"rollout-{safe_sid}.jsonl"
    safe_file.write_text(
        json.dumps({"timestamp": "2026-02-15T10:00:00Z", "type": "session_meta", "payload": {"id": safe_sid, "timestamp": "2026-02-15T10:00:00Z", "cwd": "/tmp"}})
        + "\n"
        + json.dumps({"timestamp": "2026-02-15T10:01:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "timeline-archive-needle"}})
        + "\n",
        encoding="utf-8",
    )
    _set_age_days(safe_file, 60)

    app = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "codex", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app.stdout)["archived_count"] == 1
    assert pii_file.is_file()
    assert sent_file.is_file()
    assert not safe_file.exists()

    # Cross-harness timeline runner forwards --archive-dir cleanly
    tl = _run(
        [
            sys.executable, str(TIMELINE_CLI),
            "--mode", "locate", "--scope", "global", "--harnesses", "codex",
            "--start", "2026-02-01", "--end", "2026-03-01",
            "--now", "2026-12-06 10:00", "--match", "timeline-archive-needle",
            "--home", str(tmp_path), "--codex-home", str(safe_home),
            "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    tl_data = json.loads(tl.stdout)
    assert tl_data["summary"]["total_matched"] == 1
    assert tl_data["items"][0]["session_id"] == safe_sid
    assert tl_data["items"][0]["storage"] == "archived_zst"


def _load_archiver_module():
    name = "session_archive_mod"
    spec = importlib.util.spec_from_file_location(name, ARCHIVER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _write_tar_zst(path: Path, members: list[tuple[str, bytes]], *, extra_symlinks: list[tuple[str, str]] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open_zstd_writer(path, level=3, threads=1) as zfh:
        with tarfile.open(fileobj=zfh, mode="w|", format=tarfile.PAX_FORMAT) as tf:
            for name, payload in members:
                ti = tarfile.TarInfo(name=name)
                ti.size = len(payload)
                ti.mtime = 1700000000
                ti.mode = 0o600
                tf.addfile(ti, io.BytesIO(payload))
            for name, linkname in (extra_symlinks or []):
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.SYMTYPE
                ti.linkname = linkname
                tf.addfile(ti)


def test_claude_destination_collision_and_small_zst_artifacts(tmp_path: Path) -> None:
    claude_home = tmp_path / ".claude"
    archive_dir = tmp_path / "archive"
    sid = "33333333-4444-5555-6666-777777777777"
    proj = claude_home / "projects" / "-tmp-collision"
    sub_dir = proj / sid / "subagents"
    tr_dir = proj / sid / "tool-results"
    sub_dir.mkdir(parents=True)
    tr_dir.mkdir(parents=True)

    main_p = proj / f"{sid}.jsonl"
    child_jsonl = sub_dir / "child.jsonl"
    child_zst_raw = sub_dir / "child.jsonl.zst"  # would collide with child.jsonl -> child.jsonl.zst!
    valid_small_zst = tr_dir / "already_valid.zst"
    plain_small = tr_dir / "note.txt"

    main_p.write_text('{"type":"user","sessionId":"' + sid + '","message":{"role":"user","content":"hi"}}\n', encoding="utf-8")
    child_jsonl.write_text('{"type":"user","message":{"role":"user","content":"sub"}}\n', encoding="utf-8")
    child_zst_raw.write_bytes(b"NOT-A-VALID-ZSTD-FRAME-SMALL-RAW-BYTES")
    with open_zstd_writer(valid_small_zst, level=3, threads=1) as fh:
        fh.write(b"already-compressed-small-zst-content")
    plain_small.write_text("tiny plain note\n", encoding="utf-8")

    all_files = [main_p, child_jsonl, child_zst_raw, valid_small_zst, plain_small]
    orig_hashes = {p: _sha256(p) for p in all_files}
    for p in all_files:
        _set_age_days(p, 45)

    app = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app.stdout)["archived_count"] == 1
    assert json.loads(app.stdout)["error_count"] == 0

    meta_path = archive_dir / "claude" / "projects" / "-tmp-collision" / f"{sid}.archive.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    arch_rels = [f["archive_rel"] for f in meta["files"]]
    assert len(arch_rels) == len(set(arch_rels)) == len(all_files)

    ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    assert json.loads(ver.stdout)["errors"] == []

    _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    for p, expected_sha in orig_hashes.items():
        assert p.is_file()
        assert _sha256(p) == expected_sha

    # Legacy manifest with `compressed: false` on a `.zst` filename must also verify & restore verbatim
    legacy_dir = tmp_path / "legacy_archive"
    legacy_claude = tmp_path / ".claude_legacy"
    legacy_sid = "44444444-4444-5555-6666-777777777777"
    legacy_raw_bytes = b"LEGACY-UNCOMPRESSED-DOT-ZST-PAYLOAD"
    legacy_rel = f"claude/projects/-tmp-leg/{legacy_sid}/raw.zst"
    legacy_file = legacy_dir / legacy_rel
    legacy_file.parent.mkdir(parents=True)
    legacy_file.write_bytes(legacy_raw_bytes)
    legacy_meta_rel = f"claude/projects/-tmp-leg/{legacy_sid}.archive.json"
    legacy_meta = {
        "schema_version": 1,
        "harness": "claude",
        "session_id": legacy_sid,
        "project_slug": "-tmp-leg",
        "claude_home": str(legacy_claude),
        "files": [
            {
                "rel_to_project": f"{legacy_sid}/raw.zst",
                "archive_rel": legacy_rel,
                "compressed": False,
                "raw_bytes": len(legacy_raw_bytes),
                "compressed_bytes": len(legacy_raw_bytes),
                "sha256": hashlib.sha256(legacy_raw_bytes).hexdigest(),
                "mtime_ns": int(time.time() * 1e9),
                "mode": 0o600,
            }
        ],
    }
    (legacy_dir / legacy_meta_rel).write_text(json.dumps(legacy_meta), encoding="utf-8")
    (legacy_dir / "manifest.jsonl").write_text(
        json.dumps({"harness": "claude", "session_id": legacy_sid, "archive_rel": legacy_meta_rel}) + "\n",
        encoding="utf-8",
    )
    ver_leg = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(legacy_dir), "--format", "json",
        ]
    )
    assert json.loads(ver_leg.stdout)["errors"] == []
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", legacy_sid,
            "--home", str(tmp_path), "--archive-dir", str(legacy_dir), "--apply",
        ]
    )
    restored_leg = legacy_claude / "projects" / "-tmp-leg" / legacy_sid / "raw.zst"
    assert restored_leg.read_bytes() == legacy_raw_bytes


def test_claude_archive_conflict_and_partial_rerun_preserves_existing(tmp_path: Path) -> None:
    claude_home = tmp_path / ".claude"
    archive_dir = tmp_path / "archive"
    sid = "55555555-1111-2222-3333-444444444444"
    proj = claude_home / "projects" / "-tmp-merge"
    sub_dir = proj / sid / "subagents"
    sub_dir.mkdir(parents=True)

    main_p = proj / f"{sid}.jsonl"
    sub_a = sub_dir / "agent-a.jsonl"
    main_p.write_text('{"type":"user","content":"original-main"}\n', encoding="utf-8")
    sub_a.write_text('{"type":"user","content":"original-sub-a"}\n', encoding="utf-8")
    main_sha = _sha256(main_p)
    sub_a_sha = _sha256(sub_a)
    for p in (main_p, sub_a):
        _set_age_days(p, 45)

    # 1. Initial archive
    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply",
        ]
    )
    meta_path = archive_dir / "claude" / "projects" / "-tmp-merge" / f"{sid}.archive.json"
    assert meta_path.is_file()

    # 2. Simulate post-crash partial source remaining (main already gone, identical sub_a + new sub_b left live)
    sub_dir.mkdir(parents=True, exist_ok=True)
    sub_a.write_text('{"type":"user","content":"original-sub-a"}\n', encoding="utf-8")
    sub_b = sub_dir / "agent-b.jsonl"
    sub_b.write_text('{"type":"user","content":"new-sub-b"}\n', encoding="utf-8")
    sub_b_sha = _sha256(sub_b)
    for p in (sub_a, sub_b):
        _set_age_days(p, 45)

    app_merge = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app_merge.stdout)["error_count"] == 0
    merged_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    rels = {f["rel_to_project"] for f in merged_meta["files"]}
    # MUST NOT have lost main.jsonl!
    assert rels == {f"{sid}.jsonl", f"{sid}/subagents/agent-a.jsonl", f"{sid}/subagents/agent-b.jsonl"}

    # 3. Restore all 3 files and verify idempotent rerun (dedup_verified)
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    assert _sha256(main_p) == main_sha
    assert _sha256(sub_a) == sub_a_sha
    assert _sha256(sub_b) == sub_b_sha
    for p in (main_p, sub_a, sub_b):
        _set_age_days(p, 45)

    app_dedup = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app_dedup.stdout)["error_count"] == 0
    assert not main_p.exists()

    # 4. Conflict check: modified live main.jsonl MUST fail with archive_conflict_exists and keep archive intact
    main_p.write_text('{"type":"user","content":"MODIFIED-CONFLICT"}\n', encoding="utf-8")
    _set_age_days(main_p, 45)
    meta_before = meta_path.read_text(encoding="utf-8")

    conflict_proc = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply", "--format", "json",
        ],
        check=False,
    )
    assert conflict_proc.returncode == 1
    conflict_data = json.loads(conflict_proc.stdout)
    assert conflict_data["error_count"] == 1
    assert "archive_conflict_exists" in conflict_data["errors"][0]["error"]
    assert main_p.is_file()  # modified live file preserved
    assert meta_path.read_text(encoding="utf-8") == meta_before  # archive manifest untouched


def test_late_append_race_prevents_unlink_codex_and_claude(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sa = _load_archiver_module()
    archive_dir = tmp_path / "archive"

    # Codex late append right after manifest write and before unlink
    codex_home = tmp_path / ".codex"
    codex_dir = codex_home / "sessions" / "2026" / "02" / "15"
    codex_dir.mkdir(parents=True)
    codex_sid = "66666666-1111-2222-3333-444444444444"
    codex_src = codex_dir / f"rollout-{codex_sid}.jsonl"
    codex_src.write_text('{"type":"session_meta","payload":{"id":"' + codex_sid + '"}}\n', encoding="utf-8")
    _set_age_days(codex_src, 45)

    real_append = sa._append_manifest_record

    def append_and_mutate_codex(root: Path, rec: dict) -> None:
        real_append(root, rec)
        with codex_src.open("a", encoding="utf-8") as fh:
            fh.write('{"type":"late_append","msg":"must-not-be-lost"}\n')

    monkeypatch.setattr(sa, "_append_manifest_record", append_and_mutate_codex)
    codex_items, _, _ = sa._discover_codex_candidates(
        home=tmp_path,
        codex_home=codex_home,
        all_codex_homes=False,
        archive_root=archive_dir,
        cutoff_ts=time.time() - 30 * 86400,
        open_fds=set(),
    )
    assert len(codex_items) == 1
    with pytest.raises(RuntimeError, match="source_mutated_during_archive"):
        sa._archive_codex_item(codex_items[0], archive_root=archive_dir, level=3, threads=1)
    assert codex_src.is_file()
    assert "must-not-be-lost" in codex_src.read_text(encoding="utf-8")

    # Claude late append right after manifest write and before unlink
    claude_home = tmp_path / ".claude"
    claude_sid = "66666666-aaaa-bbbb-cccc-444444444444"
    proj = claude_home / "projects" / "-tmp-race"
    sub_dir = proj / claude_sid / "subagents"
    sub_dir.mkdir(parents=True)
    claude_main = proj / f"{claude_sid}.jsonl"
    claude_sub = sub_dir / "agent-1.jsonl"
    claude_main.write_text('{"type":"user","content":"initial"}\n', encoding="utf-8")
    claude_sub.write_text('{"type":"user","content":"sub"}\n', encoding="utf-8")
    for p in (claude_main, claude_sub):
        _set_age_days(p, 45)

    def append_and_mutate_claude(root: Path, rec: dict) -> None:
        real_append(root, rec)
        with claude_sub.open("a", encoding="utf-8") as fh:
            fh.write('{"type":"late_append","msg":"claude-must-not-be-lost"}\n')

    monkeypatch.setattr(sa, "_append_manifest_record", append_and_mutate_claude)
    claude_items, _, _ = sa._discover_claude_candidates(
        home=tmp_path,
        claude_home=claude_home,
        archive_root=archive_dir,
        cutoff_ts=time.time() - 30 * 86400,
        open_fds=set(),
    )
    assert len(claude_items) == 1
    with pytest.raises(RuntimeError, match="source_mutated_during_archive"):
        sa._archive_claude_item(claude_items[0], archive_root=archive_dir, level=3, threads=1)
    assert claude_main.is_file()
    assert claude_sub.is_file()
    assert "claude-must-not-be-lost" in claude_sub.read_text(encoding="utf-8")


def test_agy_restore_dry_validation_safety_and_no_archive_delete_on_failure(tmp_path: Path) -> None:
    agy_home = tmp_path / ".gemini" / "antigravity-cli"
    archive_dir = tmp_path / "archive"
    cid = "77777777-1111-2222-3333-444444444444"
    f1_rel = f"brain/{cid}/first.md"
    f2_rel = f"brain/{cid}/second.md"
    f1_data = b"# First file\n"
    f2_data = b"# Second file\n"

    def make_meta(entries: list[tuple[str, bytes, str | None]]) -> bytes:
        return json.dumps(
            {
                "schema_version": 1,
                "harness": "agy",
                "front_loaded": True,
                "session_id": cid,
                "agy_home": str(agy_home),
                "source_mtime_ns": 1700000000 * 10**9,
                "files": [
                    {
                        "arcname": name,
                        "size_bytes": len(data),
                        "sha256": sha_override or hashlib.sha256(data).hexdigest(),
                        "mtime_ns": 1700000000 * 10**9,
                        "mode": 0o600,
                    }
                    for name, data, sha_override in entries
                ],
            }
        ).encode("utf-8")

    # (a) Unexpected tar member outside archive_meta.json MUST fail with zero writes & keep archive
    tar_unexp = archive_dir / "agy" / "2026-02" / f"{cid}.tar.zst"
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None)])),
            (f1_rel, f1_data),
            (f"brain/{cid}/sneaky.md", b"unexpected overwrite"),
        ],
    )
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "unexpected_archive_members" in proc.stderr
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()
    assert not (agy_home / f"brain/{cid}/sneaky.md").exists()

    # (b) Missing declared manifest member MUST fail with zero writes & keep archive
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None), (f2_rel, f2_data, None)])),
            (f1_rel, f1_data),
        ],
    )
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "missing_archive_members" in proc.stderr
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()

    # (c) Corrupted SHA-256 on member #2 MUST NOT write member #1 & keep archive
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None), (f2_rel, f2_data, "0" * 64)])),
            (f1_rel, f1_data),
            (f2_rel, f2_data),
        ],
    )
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "restore_sha256_mismatch" in proc.stderr
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()

    # (d) Truncated trailing Zstd frame after tar zero-blocks MUST fail with zero writes & keep archive
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None)])),
            (f1_rel, f1_data),
        ],
    )
    tar_unexp.write_bytes(tar_unexp.read_bytes() + b"\x28\xb5\x2f\xfd\x00\x00")
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()

    # (e) Live conflict on member #2 without --force MUST NOT write member #1 or overwrite #2 & keep archive
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None), (f2_rel, f2_data, None)])),
            (f1_rel, f1_data),
            (f2_rel, f2_data),
        ],
    )
    existing_f2 = agy_home / f2_rel
    existing_f2.parent.mkdir(parents=True, exist_ok=True)
    existing_f2.write_bytes(b"LIVE-DO-NOT-OVERWRITE")
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "target_already_exists" in proc.stderr
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()
    assert existing_f2.read_bytes() == b"LIVE-DO-NOT-OVERWRITE"

    # (f) Symlink member in tar MUST be rejected with zero writes & keep archive
    existing_f2.unlink()
    _write_tar_zst(
        tar_unexp,
        [
            (ARCHIVE_META_FILENAME, make_meta([(f1_rel, f1_data, None)])),
            (f1_rel, f1_data),
        ],
        extra_symlinks=[(f"brain/{cid}/link", "/etc/passwd")],
    )
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--agy-home", str(agy_home), "--apply", "--remove-archive",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "unsafe_archive_member_type" in proc.stderr
    assert tar_unexp.is_file()
    assert not (agy_home / f1_rel).exists()


def test_claude_restore_rejects_path_traversal_and_symlink_escape(tmp_path: Path, make_symlink) -> None:
    claude_home = tmp_path / ".claude"
    archive_dir = tmp_path / "archive"
    sid = "88888888-1111-2222-3333-444444444444"
    proj = claude_home / "projects" / "-tmp-safe"
    sub_dir = proj / sid / "subagents"
    sub_dir.mkdir(parents=True)
    main_p = proj / f"{sid}.jsonl"
    sub_p = sub_dir / "agent-1.jsonl"
    main_p.write_text('{"type":"user","content":"safe"}\n', encoding="utf-8")
    sub_p.write_text('{"type":"user","content":"sub"}\n', encoding="utf-8")
    for p in (main_p, sub_p):
        _set_age_days(p, 45)

    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "claude", "--older-than-days", "30", "--apply",
        ]
    )
    meta_path = archive_dir / "claude" / "projects" / "-tmp-safe" / f"{sid}.archive.json"
    orig_meta = json.loads(meta_path.read_text(encoding="utf-8"))

    # (a) Relative traversal `..`
    bad_rel = json.loads(json.dumps(orig_meta))
    bad_rel["files"][0]["rel_to_project"] = "../../escaped.jsonl"
    meta_path.write_text(json.dumps(bad_rel), encoding="utf-8")
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "unsafe_restore_path" in proc.stderr
    assert not (claude_home / "escaped.jsonl").exists()
    assert not main_p.exists()

    # (b) Absolute path traversal
    outside_abs = tmp_path / "abs_escape.jsonl"
    bad_abs = json.loads(json.dumps(orig_meta))
    bad_abs["files"][0]["rel_to_project"] = str(outside_abs)
    meta_path.write_text(json.dumps(bad_abs), encoding="utf-8")
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "unsafe_restore_path" in proc.stderr
    assert not outside_abs.exists()

    # (c) Symlink escape inside target project directory
    meta_path.write_text(json.dumps(orig_meta), encoding="utf-8")
    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir()
    proj.mkdir(parents=True, exist_ok=True)
    make_symlink(proj / sid, outside_dir)
    proc = _run(
        [
            sys.executable, str(ARCHIVER), "restore", sid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ],
        check=False,
    )
    assert proc.returncode == 1
    assert "unsafe_restore_path" in proc.stderr
    assert list(outside_dir.iterdir()) == []
    assert not main_p.exists()


def test_agy_restore_continue_rearchive_lifecycle(tmp_path: Path) -> None:
    agy_home = tmp_path / ".gemini" / "antigravity-cli"
    archive_dir = tmp_path / "archive"
    cid = "99999999-aaaa-bbbb-cccc-111111111111"

    conv_dir = agy_home / "conversations"
    bdir = agy_home / "brain" / cid
    tpath = bdir / ".system_generated" / "logs" / "transcript.jsonl"
    conv_dir.mkdir(parents=True)
    tpath.parent.mkdir(parents=True)
    db_file = conv_dir / f"{cid}.db"
    db_file.write_bytes(b"SQLite format 3\x00" + b"X" * 4096)
    tpath.write_text('{"type":"USER_INPUT","content":"feb-turn-1"}\n', encoding="utf-8")

    # Set timestamps in Feb 2026 (>30d ago)
    feb_ts = datetime.datetime(2026, 2, 10, 12, 0, tzinfo=datetime.timezone.utc).timestamp()
    for p in (db_file, tpath, bdir):
        os.utime(p, (feb_ts, feb_ts))

    # 1. Initial archive -> 2026-02/<cid>.tar.zst
    app1 = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app1.stdout)["archived_count"] == 1
    feb_tar = archive_dir / "agy" / "2026-02" / f"{cid}.tar.zst"
    assert feb_tar.is_file()

    # 2. Restore (keeps archive) and re-archive UNCHANGED -> idempotent dedup_verified
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    for p in (db_file, tpath, bdir):
        os.utime(p, (feb_ts, feb_ts))
    app_dedup = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app_dedup.stdout)["error_count"] == 0
    assert feb_tar.is_file()
    assert not db_file.exists()

    # 3. Restore -> continue conversation in Apr 2026 -> re-archive!
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    continued_text = '{"type":"USER_INPUT","content":"feb-turn-1"}\n{"type":"USER_INPUT","content":"apr-turn-2"}\n'
    tpath.write_text(continued_text, encoding="utf-8")
    apr_ts = datetime.datetime(2026, 4, 15, 12, 0, tzinfo=datetime.timezone.utc).timestamp()
    for p in (db_file, tpath, bdir):
        os.utime(p, (apr_ts, apr_ts))

    app2 = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply", "--format", "json",
        ]
    )
    assert json.loads(app2.stdout)["archived_count"] == 1
    assert json.loads(app2.stdout)["error_count"] == 0

    apr_tar = archive_dir / "agy" / "2026-04" / f"{cid}.tar.zst"
    assert apr_tar.is_file()
    assert not feb_tar.exists()  # stale older-month tarball superseded and removed!

    # discover_agy_archives & verify & restore must all see ONLY the 2026-04 archive!
    discovered = discover_agy_archives(archive_dir)
    assert discovered == {cid: apr_tar}

    ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ]
    )
    ver_data = json.loads(ver.stdout)
    assert ver_data["errors"] == []
    assert ver_data["checked"] == 1

    _run(
        [
            sys.executable, str(ARCHIVER), "restore", cid,
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--apply",
        ]
    )
    assert tpath.read_text(encoding="utf-8") == continued_text

    # 4. Archiving an OLDER divergent copy (2026-01) must fail cleanly without clobbering 2026-04
    tpath.write_text('{"type":"USER_INPUT","content":"stale-jan-copy"}\n', encoding="utf-8")
    jan_ts = datetime.datetime(2026, 1, 10, 12, 0, tzinfo=datetime.timezone.utc).timestamp()
    for p in (db_file, tpath, bdir):
        os.utime(p, (jan_ts, jan_ts))
    app_stale = _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply", "--format", "json",
        ],
        check=False,
    )
    assert app_stale.returncode == 1
    assert "archive_conflict_exists" in json.loads(app_stale.stdout)["errors"][0]["error"]
    assert apr_tar.is_file()


def test_verify_detects_missing_files_untracked_files_and_truncated_agy_zst(tmp_path: Path) -> None:
    archive_dir = tmp_path / "archive"

    # Populate 1 Codex, 1 Claude, 1 AGY cold session
    codex_sid = "10101010-2222-3333-4444-555555555555"
    codex_file = tmp_path / ".codex" / "sessions" / "2026" / "02" / "15" / f"rollout-{codex_sid}.jsonl"
    codex_file.parent.mkdir(parents=True)
    codex_file.write_text('{"type":"session_meta","payload":{"id":"' + codex_sid + '"}}\n', encoding="utf-8")
    _set_age_days(codex_file, 45)

    claude_sid = "20202020-2222-3333-4444-555555555555"
    claude_file = tmp_path / ".claude" / "projects" / "-tmp-ver" / f"{claude_sid}.jsonl"
    claude_file.parent.mkdir(parents=True)
    claude_file.write_text('{"type":"user","content":"verify"}\n', encoding="utf-8")
    _set_age_days(claude_file, 45)

    agy_cid = "30303030-2222-3333-4444-555555555555"
    agy_home = tmp_path / ".gemini" / "antigravity-cli"
    agy_t = agy_home / "brain" / agy_cid / ".system_generated" / "logs" / "transcript.jsonl"
    agy_t.parent.mkdir(parents=True)
    agy_t.write_text('{"type":"USER_INPUT","content":"agy-verify"}\n', encoding="utf-8")
    for p in (agy_t, agy_home / "brain" / agy_cid):
        _set_age_days(p, 45)

    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--older-than-days", "30", "--apply",
        ]
    )

    base_ver = json.loads(
        _run(
            [
                sys.executable, str(ARCHIVER), "verify",
                "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
            ]
        ).stdout
    )
    assert base_ver["checked"] == 3
    assert base_ver["errors"] == []
    assert base_ver["untracked"] == []

    # (a) Truncated trailing Zstd frame after AGY tar zero-blocks MUST be caught!
    agy_tar = next((archive_dir / "agy").rglob(f"{agy_cid}.tar.zst"))
    valid_agy_bytes = agy_tar.read_bytes()
    agy_tar.write_bytes(valid_agy_bytes + b"\x28\xb5\x2f\xfd\x00\x00")
    trunc_ver = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ],
        check=False,
    )
    assert trunc_ver.returncode == 1
    assert any(agy_tar.name in e for e in json.loads(trunc_ver.stdout)["errors"])
    agy_tar.write_bytes(valid_agy_bytes)

    # (b) Untracked .jsonl.zst MUST be reported as warning/untracked and NOT counted as hash-verified!
    untracked_zst = archive_dir / "codex" / ".codex" / "2026" / "02" / "15" / "orphan.jsonl.zst"
    with open_zstd_writer(untracked_zst, level=3, threads=1) as fh:
        fh.write(b'{"orphan":true}\n')
    untr_ver = json.loads(
        _run(
            [
                sys.executable, str(ARCHIVER), "verify",
                "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
            ]
        ).stdout
    )
    assert untr_ver["checked"] == 3  # NOT 4!
    assert any("orphan.jsonl.zst" in u for u in untr_ver["untracked"])
    assert any("untracked_archive_file" in w for w in untr_ver["warnings"])
    untracked_zst.unlink()

    # (c) Deleted archive files listed in manifests MUST report missing_archive_file (never checked=0, errors=[])
    codex_zst = next((archive_dir / "codex").rglob("*.jsonl.zst"))
    claude_zst = next((archive_dir / "claude").rglob("*.jsonl.zst"))
    codex_zst.unlink()
    claude_zst.unlink()
    agy_tar.unlink()

    miss_proc = _run(
        [
            sys.executable, str(ARCHIVER), "verify",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir), "--format", "json",
        ],
        check=False,
    )
    assert miss_proc.returncode == 1
    miss_data = json.loads(miss_proc.stdout)
    assert len(miss_data["errors"]) == 3
    assert all("missing_archive_file" in e for e in miss_data["errors"])

    # (d) Legitimate `restore --apply --remove-archive` must NOT leave stale missing_archive_file errors
    clean_arch = tmp_path / "clean_archive"
    clean_codex = tmp_path / ".codex_clean"
    c_sid = "40404040-2222-3333-4444-555555555555"
    c_file = clean_codex / "sessions" / "2026" / "02" / f"rollout-{c_sid}.jsonl"
    c_file.parent.mkdir(parents=True)
    c_file.write_text('{"type":"session_meta","payload":{"id":"' + c_sid + '"}}\n', encoding="utf-8")
    _set_age_days(c_file, 45)
    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--codex-home", str(clean_codex), "--no-all-codex-homes",
            "--archive-dir", str(clean_arch), "--harness", "codex", "--older-than-days", "30", "--apply",
        ]
    )
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", c_sid,
            "--home", str(tmp_path), "--archive-dir", str(clean_arch), "--apply", "--remove-archive",
        ]
    )
    after_rem = json.loads(
        _run(
            [
                sys.executable, str(ARCHIVER), "verify",
                "--home", str(tmp_path), "--archive-dir", str(clean_arch), "--format", "json",
            ]
        ).stdout
    )
    assert after_rem["errors"] == []


def test_cli_flag_validation_and_symlink_archive_dir(tmp_path: Path, make_symlink) -> None:
    # (a) Reject --dry-run combined with --apply (exit 2)
    for cmd in (
        [sys.executable, str(ARCHIVER), "archive", "--dry-run", "--apply"],
        [sys.executable, str(ARCHIVER), "restore", "abc", "--dry-run", "--apply"],
    ):
        proc = _run(cmd, check=False)
        assert proc.returncode == 2

    # (b) Reject NaN, inf, -inf, and negative --older-than-days (exit 2)
    for bad_val in ("nan", "NaN", "inf", "-inf", "-1", "-0.5"):
        for subcmd in ("status", "archive"):
            proc = _run(
                [sys.executable, str(ARCHIVER), subcmd, "--older-than-days", bad_val],
                check=False,
            )
            assert proc.returncode == 2, f"expected rc=2 for {subcmd} --older-than-days {bad_val}"

    # (c) Symlink --archive-dir in `_restore_codex_target` (with file path query & --codex-home override)
    real_arch = tmp_path / "real_archive"
    link_arch = tmp_path / "link_archive"
    real_arch.mkdir()
    make_symlink(link_arch, real_arch)

    codex_home = tmp_path / ".codex"
    sid = "50505050-2222-3333-4444-555555555555"
    src = codex_home / "sessions" / "2026" / "02" / "15" / f"rollout-{sid}.jsonl"
    src.parent.mkdir(parents=True)
    src.write_text('{"type":"session_meta","payload":{"id":"' + sid + '"}}\n', encoding="utf-8")
    _set_age_days(src, 45)
    orig_sha = _sha256(src)

    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(link_arch),
            "--harness", "codex", "--older-than-days", "30", "--apply",
        ]
    )
    archived_via_link = link_arch / "codex" / ".codex" / "2026" / "02" / "15" / f"rollout-{sid}.jsonl.zst"
    assert archived_via_link.is_file()

    alt_codex = tmp_path / "alt_codex"
    _run(
        [
            sys.executable, str(ARCHIVER), "restore", str(archived_via_link),
            "--home", str(tmp_path), "--archive-dir", str(link_arch),
            "--codex-home", str(alt_codex), "--apply",
        ]
    )
    restored_alt = alt_codex / "sessions" / "2026" / "02" / "15" / f"rollout-{sid}.jsonl"
    assert restored_alt.is_file()
    assert _sha256(restored_alt) == orig_sha


def test_fast_status_scandir_accuracy_and_format(tmp_path: Path, make_symlink) -> None:
    archive_dir = tmp_path / "archive"
    agy_home = tmp_path / ".gemini" / "antigravity-cli"
    conv_dir = agy_home / "conversations"
    brain_root = agy_home / "brain"
    conv_dir.mkdir(parents=True)
    brain_root.mkdir(parents=True)

    expected_hot_bytes = 0
    expected_cold_bytes = 0

    # Create 15 hot and 5 cold AGY brain directories with nested files, symlinks, and blocked files
    outside_big = tmp_path / "outside_big.bin"
    outside_big.write_bytes(b"S" * 50_000)

    for idx in range(20):
        cid = f"aaaa0000-0000-0000-0000-{idx:012d}"
        bdir = brain_root / cid / ".system_generated" / "logs"
        bdir.mkdir(parents=True)
        tfile = bdir / "transcript.jsonl"
        payload = f'{{"idx":{idx},"pad":"' + ("x" * 100) + '"}\n'
        tfile.write_text(payload, encoding="utf-8")
        art = brain_root / cid / "notes.md"
        art.write_text(f"# Note {idx}\n", encoding="utf-8")
        # Blocked files & symlinks MUST be excluded from sizing
        (brain_root / cid / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (brain_root / cid / "hr_payroll.txt").write_text("BLOCKED\n", encoding="utf-8")
        make_symlink(brain_root / cid / "linked.bin", outside_big)

        session_bytes = tfile.stat().st_size + art.stat().st_size
        age = 45 if idx < 5 else 2
        for p in (tfile, art, brain_root / cid):
            _set_age_days(p, age)
        if idx < 5:
            expected_cold_bytes += session_bytes
        else:
            expected_hot_bytes += session_bytes

    # Status before archive (JSON + text)
    st_json = json.loads(
        _run(
            [
                sys.executable, str(ARCHIVER), "status",
                "--home", str(tmp_path), "--archive-dir", str(archive_dir),
                "--harness", "agy", "--older-than-days", "30", "--format", "json",
            ]
        ).stdout
    )
    agy_st = st_json["harnesses"]["agy"]
    assert agy_st["hot_count"] == 15
    assert agy_st["hot_bytes"] == expected_hot_bytes
    assert agy_st["cold_count"] == 5
    assert agy_st["cold_bytes"] == expected_cold_bytes
    assert agy_st["archived_sessions"] == 0

    # Archive the 5 cold ones, then verify status reflects archived_sessions + raw_bytes_known
    _run(
        [
            sys.executable, str(ARCHIVER), "archive",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--apply",
        ]
    )
    st_after = json.loads(
        _run(
            [
                sys.executable, str(ARCHIVER), "status",
                "--home", str(tmp_path), "--archive-dir", str(archive_dir),
                "--harness", "agy", "--older-than-days", "30", "--format", "json",
            ]
        ).stdout
    )
    agy_after = st_after["harnesses"]["agy"]
    assert agy_after["hot_count"] == 15
    assert agy_after["hot_bytes"] == expected_hot_bytes
    assert agy_after["cold_count"] == 0
    assert agy_after["archived_sessions"] == 5
    assert agy_after["raw_bytes_known"] == expected_cold_bytes
    assert agy_after["compressed_bytes"] > 0

    st_text = _run(
        [
            sys.executable, str(ARCHIVER), "status",
            "--home", str(tmp_path), "--archive-dir", str(archive_dir),
            "--harness", "agy", "--older-than-days", "30", "--format", "text",
        ]
    ).stdout
    assert "Session Archive Status" in st_text
    assert "agy" in st_text
