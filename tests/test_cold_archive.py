"""End-to-end tests for lossless Zstd cold archiving, transparent reading, and 1:1 restore."""

from __future__ import annotations

import hashlib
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
    has_zstd_support,
    open_binary_maybe_zst,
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
