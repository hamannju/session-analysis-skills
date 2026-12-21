"""Tests for Codex v3.0 hardening: Union-Pre-Filter (SQLite WAL + mtime + history),
`--all-codex-homes` PII firewall, `--exclude-session-id`, `--mode read` (assistant text
+ Shell-Arg-Ban tool outline), `--schema 3.0` slim locate, and clean stdout/stderr split.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CODEX_SCRIPT = (
    REPO_ROOT / "skills" / "codex-session-analysis" / "scripts" / "extract_codex_session_evidence.py"
)


def _write_rollout(
    path: Path,
    session_id: str,
    cwd: str,
    ts_iso: str,
    *,
    user_text: str = "Implement feature alpha",
    assistant_text: str = "Done implementing feature alpha.",
    bash_cmd: str = "git commit -m 'secret AKIAIOSFODNN7EXAMPLE'",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {
            "timestamp": ts_iso,
            "type": "session_meta",
            "payload": {"id": session_id, "timestamp": ts_iso, "cwd": cwd},
        },
        {
            "timestamp": ts_iso,
            "type": "event_msg",
            "payload": {"type": "task_started", "turn_id": "turn-1"},
        },
        {
            "timestamp": ts_iso,
            "type": "event_msg",
            "payload": {"type": "user_message", "message": user_text},
        },
        {
            "timestamp": ts_iso,
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "call-1",
                "name": "exec_command",
                "arguments": json.dumps({"cmd": bash_cmd, "workdir": cwd}),
            },
        },
        {
            "timestamp": ts_iso,
            "type": "response_item",
            "payload": {
                "type": "function_call_output",
                "call_id": "call-1",
                "output": "Process exited with code 0\nExit code: 0",
            },
        },
        {
            "timestamp": ts_iso,
            "type": "event_msg",
            "payload": {"type": "agent_message", "message": assistant_text},
        },
        {
            "timestamp": ts_iso,
            "type": "event_msg",
            "payload": {"type": "task_complete", "turn_id": "turn-1"},
        },
    ]
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_codex_union_prefilter_skips_old_files_and_sees_live_wal(
    activity_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    sessions = codex_home / "sessions" / "2026" / "12" / "06"
    sessions.mkdir(parents=True)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    now = datetime.now(tz=timezone.utc)
    recent_ts = (now - timedelta(minutes=30)).isoformat().replace("+00:00", "Z")
    old_ts = (now - timedelta(days=90)).isoformat().replace("+00:00", "Z")

    old_file = sessions / "rollout-old-0001.jsonl"
    wal_file = sessions / "rollout-wal-0002.jsonl"
    _write_rollout(old_file, "old-session-0001", str(tmp_path / "proj"), old_ts)
    _write_rollout(wal_file, "wal-session-0002", str(tmp_path / "proj"), recent_ts)

    # Set old mtime on BOTH files so wal_file can ONLY be discovered via live SQLite WAL!
    ancient = (now - timedelta(days=90)).timestamp()
    os.utime(old_file, (ancient, ancient))
    os.utime(wal_file, (ancient, ancient))

    db_path = codex_home / "state_5.sqlite"
    writer = sqlite3.connect(db_path)
    writer.execute("PRAGMA journal_mode = WAL")
    writer.execute(
        "CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT NOT NULL, updated_at INTEGER NOT NULL)"
    )
    writer.execute(
        "INSERT INTO threads VALUES (?, ?, ?)",
        ("old-session-0001", str(old_file), int(ancient)),
    )
    writer.commit()
    # Uncheckpointed live WAL insert for wal-session-0002
    writer.execute(
        "INSERT INTO threads VALUES (?, ?, ?)",
        ("wal-session-0002", str(wal_file), int(now.timestamp())),
    )
    writer.commit()

    try:
        start_str = (now - timedelta(hours=2)).strftime("%Y-%m-%d")
        args = activity_module.parse_args(
            [
                "--scope",
                "global",
                "--start",
                start_str,
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        )
        payload = activity_module.build_payload(args)
        assert payload["scope"]["session_scan"]["strategy"] == "union_prefilter"
        assert payload["scope"]["session_scan"]["files_available"] == 2
        assert payload["scope"]["session_scan"]["files_read"] == 1
        assert [s["session_id"] for s in payload["sessions"]] == ["wal-session-0002"]
        assert payload["sessions"][0]["assistant_events"] == 1
    finally:
        writer.close()


def test_codex_all_homes_firewall_and_exclude_session_id(
    activity_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    primary = home / ".codex"
    qwen = home / ".codex-qwen4"
    pii = home / ".codex-pii"
    ts = "2026-12-05T10:00:00Z"

    _write_rollout(primary / "sessions" / "r1.jsonl", "sess-primary-1", "/repo/a", ts, user_text="alpha primary")
    _write_rollout(qwen / "sessions" / "r2.jsonl", "sess-qwen-2", "/repo/b", ts, user_text="swathi qwen work")
    _write_rollout(pii / "sessions" / "r3.jsonl", "sess-pii-3", "/repo/hr", ts, user_text="swathi payroll secret")
    for d in (primary, qwen, pii):
        (d / "history.jsonl").write_text("", encoding="utf-8")

    # Single-home mode reports `.codex-qwen4` in siblings_not_scanned and NEVER mentions `.codex-pii` as runnable.
    args_single = activity_module.parse_args(
        [
            "--scope",
            "global",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06 10:00",
            "--home",
            str(home),
            "--codex-home",
            str(primary),
            "--sources",
            "sessions,history",
            "--format",
            "json",
        ]
    )
    p_single = activity_module.build_payload(args_single)
    assert p_single["diagnostics"]["siblings_not_scanned"] == [".codex-qwen4"]
    assert [s["session_id"] for s in p_single["sessions"]] == ["sess-primary-1"]

    # `--all-codex-homes` finds `sess-qwen-2`, NEVER touches `sess-pii-3`, and honors `--exclude-session-id`.
    args_all = activity_module.parse_args(
        [
            "--scope",
            "global",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06 10:00",
            "--home",
            str(home),
            "--codex-home",
            str(primary),
            "--all-codex-homes",
            "--exclude-session-id",
            "sess-primary-1",
            "--sources",
            "sessions,history",
            "--format",
            "json",
        ]
    )
    p_all = activity_module.build_payload(args_all)
    assert [s["session_id"] for s in p_all["sessions"]] == ["sess-qwen-2"]
    assert p_all["sessions"][0]["codex_home"] == ".codex-qwen4"


def test_codex_mode_read_enforces_shell_arg_ban_and_3tier_redaction_and_stdout_json(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    _write_rollout(
        codex_home / "sessions" / "r1.jsonl",
        "sess-read-0001",
        "/repo/app",
        ts,
        user_text="Please check SMTP_PASSWORD=UltraSecret99 and sha256: " + "a" * 64,
        assistant_text="Checked OAuth token rotation cleanly. No secrets stored.",
        bash_cmd="curl -u admin:TopSecretBasic https://internal.api/v1",
    )
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # Run via real CLI subprocess to verify pure-JSON stdout + 3-line stderr split!
    proc = subprocess.run(
        [
            sys.executable,
            str(CODEX_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            "sess-read-0001",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    assert "[codex|read|" in proc.stderr
    assert payload["mode"] == "read"
    assert payload["session"]["session_id"] == "sess-read-0001"
    kinds = [r["kind"] for r in payload["records"]]
    assert kinds == ["user", "tool", "assistant"]

    # User record: secret masked, benign sha256 preserved!
    user_text = payload["records"][0]["text"]
    assert "UltraSecret99" not in user_text
    assert "[REDACTED:SECRET]" in user_text
    assert "a" * 64 in user_text

    # Tool outline: Shell-Arg-Ban strips credentials and URL!
    tool_entry = payload["records"][1]["tool"]
    assert tool_entry["kind"] == "shell"
    assert tool_entry["cmd"] == "curl"
    assert tool_entry["exit_code"] == 0
    assert "TopSecretBasic" not in json.dumps(tool_entry)
    assert "internal.api" not in json.dumps(tool_entry)

    # Assistant record: benign technical prose preserved!
    assert "OAuth token rotation" in payload["records"][2]["text"]

    # `--text-only` omits tool records cleanly.
    proc_text = subprocess.run(
        [
            sys.executable,
            str(CODEX_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            "sess-read-0001",
            "--text-only",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    payload_text = json.loads(proc_text.stdout)
    assert [r["kind"] for r in payload_text["records"]] == ["user", "assistant"]


def test_codex_schema_30_slim_locate_and_output_header(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    _write_rollout(codex_home / "sessions" / "r1.jsonl", "sess-loc-1", "/repo/app", ts, user_text="target-needle")
    (codex_home / "history.jsonl").write_text(
        json.dumps({"ts": ts, "session_id": "sess-loc-1", "text": "target-needle"}) + "\n",
        encoding="utf-8",
    )
    out_path = tmp_path / "locate.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(CODEX_SCRIPT),
            "--mode",
            "locate",
            "--schema",
            "3.0",
            "--scope",
            "global",
            "--match",
            "target-needle",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06 10:00",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--format",
            "json",
            "--output",
            str(out_path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[codex|locate|" in proc.stdout
    assert "NEXT:" in proc.stdout
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert data["schema_version"] == "3.0"
    assert "sessions" not in data
    assert "history" not in data
    assert data["locator"]["candidate_count"] == 1
    assert data["summary"]["top_session_ids"] == ["sess-loc-1"]
