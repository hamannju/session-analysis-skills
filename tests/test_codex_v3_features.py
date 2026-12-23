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


def _write_zst_rollout(path: Path, rows: list[dict[str, object]], activity_module: ModuleType) -> None:
    del activity_module
    core_dir = str(REPO_ROOT / "core")
    if core_dir not in sys.path:
        sys.path.insert(0, core_dir)
    from session_analysis_common.archive import open_zstd_writer

    path.parent.mkdir(parents=True, exist_ok=True)
    raw = "".join(json.dumps(r) + "\n" for r in rows).encode("utf-8")
    with open_zstd_writer(path) as handle:
        handle.write(raw)


def _run_codex_cli(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CODEX_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=check,
    )


def test_codex_firewall_blocks_sentinel_and_restricted_subdir_in_all_modes(tmp_path: Path, make_symlink) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"

    safe_file = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-safe-1.jsonl"
    _write_rollout(safe_file, "sess-safe-1", "/repo/app", ts, user_text="shared-needle safe")

    sentinel_dir = codex_home / "sessions" / "2026" / "12" / "05" / "private_zone"
    sentinel_dir.mkdir(parents=True)
    (sentinel_dir / ".no-cloud-analysis").write_text("", encoding="utf-8")
    _write_rollout(
        sentinel_dir / "rollout-sess-sentinel-2.jsonl",
        "sess-sentinel-2",
        "/repo/app",
        ts,
        user_text="shared-needle SENTINEL_LEAK_TOKEN",
    )

    restricted_dir = codex_home / "sessions" / "2026" / "12" / "hr"
    _write_rollout(
        restricted_dir / "rollout-sess-restricted-3.jsonl",
        "sess-restricted-3",
        "/repo/app",
        ts,
        user_text="shared-needle RESTRICTED_LEAK_TOKEN",
    )

    ext_sentinel = tmp_path / "external_vault"
    ext_sentinel.mkdir(parents=True)
    (ext_sentinel / ".no-cloud-analysis").write_text("", encoding="utf-8")
    ext_target = ext_sentinel / "rollout-sess-symlink-4.jsonl"
    _write_rollout(
        ext_target,
        "sess-symlink-4",
        "/repo/app",
        ts,
        user_text="shared-needle SYMLINK_LEAK_TOKEN",
    )
    symlink_file = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-symlink-4.jsonl"
    make_symlink(symlink_file, ext_target)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    common = [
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
        str(codex_home),
        "--sources",
        "sessions,history",
        "--format",
        "json",
    ]
    ev = json.loads(_run_codex_cli(["--mode", "evidence", *common]).stdout)
    assert [s["session_id"] for s in ev["sessions"]] == ["sess-safe-1"]
    assert "SENTINEL_LEAK_TOKEN" not in json.dumps(ev)
    assert "RESTRICTED_LEAK_TOKEN" not in json.dumps(ev)
    assert "SYMLINK_LEAK_TOKEN" not in json.dumps(ev)

    loc = json.loads(_run_codex_cli(["--mode", "locate", "--match", "shared-needle", *common]).stdout)
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == ["sess-safe-1"]

    for blocked_sid in ("sess-sentinel-2", "sess-restricted-3", "sess-symlink-4"):
        proc = _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                blocked_sid,
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ],
            check=False,
        )
        assert proc.returncode == 2
        assert "LEAK_TOKEN" not in proc.stdout
        assert "LEAK_TOKEN" not in proc.stderr


def test_codex_cache_preserves_full_time_bounds_stat_sig_and_search_truncated(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    codex_home.mkdir(parents=True, exist_ok=True)
    cache_db = tmp_path / "cache" / "index.sqlite"
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # Day 1 has user_message; Day 2 has ONLY a fast-skipped function_call_output + token_count!
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-twoday-1.jsonl"
    rollout.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        {
            "timestamp": "2026-12-05T10:00:00Z",
            "type": "session_meta",
            "payload": {"id": "sess-twoday-1", "timestamp": "2026-12-05T10:00:00Z", "cwd": "/repo/app"},
        },
        {
            "timestamp": "2026-12-05T10:01:00Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "day1-needle task"},
        },
        {
            "timestamp": "2026-12-06T15:00:00Z",
            "type": "response_item",
            "payload": {"type": "function_call_output", "call_id": "c1", "output": "Exit code: 0"},
        },
    ]
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    st_before = rollout.stat()

    # Second session has a Tier-2 suppressed disclosure line + normal text -> search_truncated=1.
    suppressed_rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-sup-2.jsonl"
    sup_rows = [
        {
            "timestamp": "2026-12-05T10:00:00Z",
            "type": "session_meta",
            "payload": {"id": "sess-sup-2", "timestamp": "2026-12-05T10:00:00Z", "cwd": "/repo/app"},
        },
        {
            "timestamp": "2026-12-05T10:01:00Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "Das Passwort ist GeheimTop99 und day1-needle"},
        },
    ]
    suppressed_rollout.write_text("".join(json.dumps(r) + "\n" for r in sup_rows), encoding="utf-8")

    # 1. Cold locate on Day 1 populates cache.
    loc = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "locate",
                "--scope",
                "global",
                "--match",
                "day1-needle",
                "--start",
                "2026-12-05",
                "--end",
                "2026-12-05",
                "--now",
                "2026-12-07 10:00",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--cache-path",
                str(cache_db),
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert loc["locator"]["candidate_count"] == 2

    con = sqlite3.connect(cache_db)
    try:
        row1 = con.execute(
            "SELECT min_ts_utc, max_ts_utc, mtime_ns, size_bytes, ino, search_truncated "
            "FROM file_index WHERE session_id = 'sess-twoday-1'"
        ).fetchone()
        assert row1 is not None
        assert row1[0] == "2026-12-05T10:00:00Z"
        assert row1[1] == "2026-12-06T15:00:00Z"  # True Day 2 bound NOT narrowed!
        assert (row1[2], row1[3], row1[4]) == (st_before.st_mtime_ns, st_before.st_size, st_before.st_ino)
        assert row1[5] == 0

        row2 = con.execute(
            "SELECT search_text, search_truncated FROM file_index WHERE session_id = 'sess-sup-2'"
        ).fetchone()
        assert row2 is not None
        assert "GeheimTop99" not in row2[0]
        assert row2[1] == 1  # Suppressed line marks search_truncated=1
    finally:
        con.close()

    # 2. Subsequent evidence run on Day 2 MUST NOT miss sess-twoday-1!
    ev_day2 = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "evidence",
                "--scope",
                "global",
                "--start",
                "2026-12-06",
                "--end",
                "2026-12-06",
                "--now",
                "2026-12-07 10:00",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--cache-path",
                str(cache_db),
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert [s["session_id"] for s in ev_day2["sessions"]] == ["sess-twoday-1"]


def test_codex_corrupt_zst_archive_reports_partial_without_crashing(
    activity_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    (codex_home / "sessions").mkdir(parents=True)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    archive_dir = tmp_path / "archive"
    arch_sub = archive_dir / "codex" / ".codex" / "2026" / "02" / "15"
    arch_sub.mkdir(parents=True)

    valid_zst = arch_sub / "rollout-sess-valid-1.jsonl.zst"
    _write_zst_rollout(
        valid_zst,
        [
            {
                "timestamp": "2026-02-15T10:00:00Z",
                "type": "session_meta",
                "payload": {"id": "sess-valid-1", "timestamp": "2026-02-15T10:00:00Z", "cwd": "/repo/ok"},
            },
            {
                "timestamp": "2026-02-15T10:01:00Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "corrupt-sibling-needle"},
            },
        ],
        activity_module,
    )
    corrupt_zst = arch_sub / "rollout-sess-corrupt-2.jsonl.zst"
    corrupt_zst.write_bytes(b"NOT_A_VALID_ZSTD_FRAME_1234567890")

    loc = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "locate",
                "--scope",
                "global",
                "--match",
                "corrupt-sibling-needle",
                "--start",
                "2026-02-01",
                "--end",
                "2026-02-28",
                "--now",
                "2026-12-06 10:00",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--archive-dir",
                str(archive_dir),
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == ["sess-valid-1"]
    assert loc["diagnostics"]["status"] == "partial"
    assert loc["diagnostics"]["sources"]["sessions"]["io_errors"] >= 1

    # Direct `--mode read` on corrupt `.jsonl.zst` returns partial diagnostics, never crashes!
    rd = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-corrupt-2",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--archive-dir",
                str(archive_dir),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert rd["diagnostics"]["status"] == "partial"
    assert rd["diagnostics"]["sources"]["sessions"]["io_errors"] == 1
    assert rd["records"] == []


def test_codex_exclude_session_id_transitively_excludes_children_and_enforced_in_read(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    sessions = codex_home / "sessions" / "2026" / "12" / "05"
    sessions.mkdir(parents=True)
    ts = "2026-12-05T10:00:00Z"

    def _write_custom(name: str, meta_payload: dict[str, object], msg: str) -> None:
        rows = [
            {"timestamp": ts, "type": "session_meta", "payload": meta_payload},
            {"timestamp": ts, "type": "event_msg", "payload": {"type": "user_message", "message": msg}},
        ]
        (sessions / name).write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    _write_custom(
        "rollout-parent-001.jsonl",
        {"id": "parent-001", "timestamp": ts, "cwd": "/repo/keep"},
        "tree-needle parent",
    )
    _write_custom(
        "rollout-child-002.jsonl",
        {
            "id": "child-002",
            "timestamp": ts,
            "cwd": "/repo/keep",
            "source": {"subagent": {"thread_spawn": {"parent_thread_id": "parent-001", "depth": 1}}},
        },
        "tree-needle child",
    )
    _write_custom(
        "rollout-fork-003.jsonl",
        {"id": "fork-003", "timestamp": ts, "cwd": "/repo/keep", "forked_from_id": "child-002"},
        "tree-needle grandchild fork",
    )
    _write_custom(
        "rollout-keep-004.jsonl",
        {"id": "keep-004", "timestamp": ts, "cwd": "/repo/keep"},
        "tree-needle survivor",
    )
    (codex_home / "history.jsonl").write_text(
        "".join(
            json.dumps({"ts": ts, "session_id": sid, "text": f"tree-needle {sid}"}) + "\n"
            for sid in ("parent-001", "child-002", "fork-003", "keep-004")
        ),
        encoding="utf-8",
    )

    common = [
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
        str(codex_home),
        "--exclude-session-id",
        "parent-001",
        "--sources",
        "sessions,history",
        "--format",
        "json",
    ]
    ev = json.loads(_run_codex_cli(["--mode", "evidence", *common]).stdout)
    assert [s["session_id"] for s in ev["sessions"]] == ["keep-004"]
    assert [h["session_id"] for h in ev["history"]] == ["keep-004"]

    loc = json.loads(_run_codex_cli(["--mode", "locate", "--match", "tree-needle", *common]).stdout)
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == ["keep-004"]
    assert loc["locator"]["history_only_session_ids"] == []

    # Direct `--mode read` rejects excluded parent AND excluded child with exit 2.
    for blocked in ("parent-001", "child-002"):
        proc = _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                blocked,
                "--exclude-session-id",
                "parent-001",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ],
            check=False,
        )
        assert proc.returncode == 2
        assert "session_id_excluded" in proc.stderr

    # Direct `--mode read --scope project --project-root` rejects sessions outside project root.
    proc_out = _run_codex_cli(
        [
            "--mode",
            "read",
            "--session-id",
            "keep-004",
            "--scope",
            "project",
            "--project-root",
            "/repo/other",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ],
        check=False,
    )
    assert proc_out.returncode == 2
    assert "session_outside_project_root" in proc_out.stderr

    proc_in = _run_codex_cli(
        [
            "--mode",
            "read",
            "--session-id",
            "keep-004",
            "--scope",
            "project",
            "--project-root",
            "/repo/keep",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ]
    )
    assert json.loads(proc_in.stdout)["session"]["session_id"] == "keep-004"


def test_codex_multiblock_reasoning_plus_output_text_preserved(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-multi-1.jsonl"
    rollout.parent.mkdir(parents=True)
    rows = [
        {
            "timestamp": ts,
            "type": "session_meta",
            "payload": {"id": "sess-multi-1", "timestamp": ts, "cwd": "/repo/app"},
        },
        {
            "timestamp": "2026-12-05T10:01:00Z",
            "type": "response_item",
            "payload": {"type": "reasoning", "summary": [{"type": "summary_text", "text": "standalone"}]},
        },
        {
            "timestamp": "2026-12-05T10:02:00Z",
            "type": "response_item",
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "reasoning", "text": "internal thought " + ("x" * 600)},
                    {"type": "output_text", "text": "multiblock-answer-needle confirmed"},
                ],
            },
        },
    ]
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    loc = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "locate",
                "--scope",
                "global",
                "--match",
                "multiblock-answer-needle",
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
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == ["sess-multi-1"]

    rd = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-multi-1",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert any("multiblock-answer-needle" in r.get("text", "") for r in rd["records"])


def test_codex_warm_archive_locate_avoids_redecompression(
    activity_module: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    (codex_home / "sessions").mkdir(parents=True)
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")
    archive_dir = tmp_path / "archive"
    cache_db = tmp_path / "cache" / "warm.sqlite"

    arch_sub = archive_dir / "codex" / ".codex" / "2026" / "02" / "15"
    _write_zst_rollout(
        arch_sub / "rollout-sess-warm-hit.jsonl.zst",
        [
            {
                "timestamp": "2026-02-15T10:00:00Z",
                "type": "session_meta",
                "payload": {"id": "sess-warm-hit", "timestamp": "2026-02-15T10:00:00Z", "cwd": "/repo/app"},
            },
            {
                "timestamp": "2026-02-15T10:01:00Z",
                "type": "event_msg",
                "payload": {"type": "task_started", "turn_id": "t-warm-1"},
            },
            {
                "timestamp": "2026-02-15T10:02:00Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "warm-archive-needle"},
            },
            {
                "timestamp": "2026-02-15T10:03:00Z",
                "type": "event_msg",
                "payload": {"type": "task_complete", "turn_id": "t-warm-1"},
            },
        ],
        activity_module,
    )
    _write_zst_rollout(
        arch_sub / "rollout-sess-warm-miss.jsonl.zst",
        [
            {
                "timestamp": "2026-02-15T11:00:00Z",
                "type": "session_meta",
                "payload": {"id": "sess-warm-miss", "timestamp": "2026-02-15T11:00:00Z", "cwd": "/repo/app"},
            },
            {
                "timestamp": "2026-02-15T11:01:00Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "totally unrelated content"},
            },
        ],
        activity_module,
    )

    argv = [
        "--mode",
        "locate",
        "--scope",
        "global",
        "--match",
        "warm-archive-needle",
        "--start",
        "2026-02-01",
        "--end",
        "2026-02-28",
        "--now",
        "2026-12-06 10:00",
        "--home",
        str(home),
        "--codex-home",
        str(codex_home),
        "--archive-dir",
        str(archive_dir),
        "--cache-path",
        str(cache_db),
        "--sources",
        "sessions,history",
        "--format",
        "json",
    ]
    cold = activity_module.build_payload(activity_module.parse_args(argv))
    assert [c["session_id"] for c in cold["locator"]["candidates"]] == ["sess-warm-hit"]
    assert cold["summary"]["files_read"] == 2

    # On warm locate, opening ANY `.zst` archive MUST NOT happen!
    real_open = activity_module.open_binary_maybe_zst

    def _forbid_zst_open(path: Path):
        if str(path).endswith(".zst"):
            raise AssertionError(f"Warm locate must not re-decompress {path}")
        return real_open(path)

    monkeypatch.setattr(activity_module, "open_binary_maybe_zst", _forbid_zst_open)
    warm = activity_module.build_payload(activity_module.parse_args(argv))
    assert [c["session_id"] for c in warm["locator"]["candidates"]] == ["sess-warm-hit"]
    assert warm["summary"]["files_read"] == 0
    assert warm["diagnostics"]["cache"]["hits"] >= 2

    # Cache-first exact `--session-id` lookup in `--mode read` MUST NOT rglob archived `.jsonl.zst` files!
    monkeypatch.setattr(activity_module, "open_binary_maybe_zst", real_open)

    def _forbid_archive_rglob(*_args, **_kwargs):
        raise AssertionError("Cache-first exact --session-id read must not rglob archives")

    monkeypatch.setattr(activity_module, "discover_codex_archived_sessions", _forbid_archive_rglob)
    rd_args = activity_module.parse_args(
        [
            "--mode",
            "read",
            "--session-id",
            "sess-warm-hit",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--archive-dir",
            str(archive_dir),
            "--cache-path",
            str(cache_db),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ]
    )
    rd = activity_module.build_payload(rd_args)
    assert rd["session"]["session_id"] == "sess-warm-hit"
    assert any("warm-archive-needle" in r.get("text", "") for r in rd["records"])


def test_codex_no_git_flag_and_zero_git_subprocesses_in_locate(
    activity_module: ModuleType,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    repo = home / "gitlab" / "demo-repo"
    (repo / ".git").mkdir(parents=True)
    ts = "2026-12-05T10:00:00Z"
    _write_rollout(codex_home / "sessions" / "r1.jsonl", "sess-nogit-1", str(repo), ts, user_text="nogit-needle")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    git_calls: list[list[str]] = []
    real_run = subprocess.run

    def _spy_run(cmd, *args, **kwargs):
        if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) == "git":
            git_calls.append(list(cmd))
            raise AssertionError(f"Unexpected git subprocess: {cmd}")
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(activity_module.subprocess, "run", _spy_run)

    loc_args = activity_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "local",
            "--cwd",
            str(repo),
            "--match",
            "nogit-needle",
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
        ]
    )
    loc = activity_module.build_payload(loc_args)
    assert loc["locator"]["candidate_count"] == 1
    assert git_calls == []

    ev_args = activity_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--cwd",
            str(repo),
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
        ]
    )
    ev = activity_module.build_payload(ev_args)
    assert ev["diagnostics"]["sources"]["git"]["skipped_reason"] == "no_git"
    assert ev["git_activity"] == {}
    assert git_calls == []


def test_codex_0179_js_exec_and_response_item_agent_message(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-0179-1.jsonl"
    rollout.parent.mkdir(parents=True)
    rows = [
        {
            "timestamp": ts,
            "type": "session_meta",
            "payload": {"id": "sess-0179-1", "timestamp": ts, "cwd": "/repo/app"},
        },
        {
            "timestamp": "2026-12-05T10:01:00Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "js-1",
                "name": "exec",
                "input": 'store("lab", "const n = 42; console.log(n);");',
            },
        },
        {
            "timestamp": "2026-12-05T10:02:00Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "js-2",
                "name": "exec",
                "input": 'eval(load("lab"));',
            },
        },
        {
            "timestamp": "2026-12-05T10:03:00Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "js-3",
                "name": "exec",
                "input": "const arr = [1, 2, 3].map(v => v * 2); print(JSON.stringify(arr));",
            },
        },
        {
            "timestamp": "2026-12-05T10:04:00Z",
            "type": "response_item",
            "payload": {
                "type": "agent_message",
                "message": "codex-0179-assistant-needle verified cleanly",
            },
        },
    ]
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    common = [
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
        str(codex_home),
        "--sources",
        "sessions,history",
        "--format",
        "json",
    ]
    ev = json.loads(_run_codex_cli(["--mode", "evidence", *common]).stdout)
    sess = ev["sessions"][0]
    assert sess["tool_call_records"] == 3
    assert sess["tool_invocations_estimate"] == 3
    assert sess["unresolved_tool_call_records"] == 0
    assert sess["assistant_events"] == 1

    loc = json.loads(
        _run_codex_cli(["--mode", "locate", "--match", "codex-0179-assistant-needle", *common]).stdout
    )
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == ["sess-0179-1"]
    assert loc["locator"]["candidates"][0]["hit_kinds"] == ["assistant_message"]

    rd = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-0179-1",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    asst_records = [r for r in rd["records"] if r["kind"] == "assistant"]
    assert len(asst_records) == 1
    assert "codex-0179-assistant-needle" in asst_records[0]["text"]


def test_codex_ambiguous_session_id_prefix_exits_2_across_hot_and_archive(
    activity_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    archive_dir = tmp_path / "archive"
    ts = "2026-12-05T10:00:00Z"

    _write_rollout(
        codex_home / "sessions" / "2026" / "12" / "05" / "rollout-ambig-sess-aaaa.jsonl",
        "ambig-sess-aaaa",
        "/repo/app",
        ts,
    )
    _write_zst_rollout(
        archive_dir / "codex" / ".codex" / "2026" / "02" / "15" / "rollout-ambig-sess-bbbb.jsonl.zst",
        [
            {
                "timestamp": "2026-02-15T10:00:00Z",
                "type": "session_meta",
                "payload": {"id": "ambig-sess-bbbb", "timestamp": "2026-02-15T10:00:00Z", "cwd": "/repo/app"},
            },
            {
                "timestamp": "2026-02-15T10:01:00Z",
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "archived twin"},
            },
        ],
        activity_module,
    )
    # Duplicate archived copy of live `ambig-sess-aaaa` MUST NOT trigger false ambiguity!
    _write_zst_rollout(
        archive_dir / "codex" / ".codex" / "2026" / "12" / "05" / "rollout-ambig-sess-aaaa.jsonl.zst",
        [
            {
                "timestamp": ts,
                "type": "session_meta",
                "payload": {"id": "ambig-sess-aaaa", "timestamp": ts, "cwd": "/repo/app"},
            },
            {
                "timestamp": ts,
                "type": "event_msg",
                "payload": {"type": "user_message", "message": "archived copy"},
            },
        ],
        activity_module,
    )
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # Ambiguous prefix across hot + archive MUST exit 2 with `session_id_ambiguous`.
    proc_ambig = _run_codex_cli(
        [
            "--mode",
            "read",
            "--session-id",
            "ambig-sess-",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--archive-dir",
            str(archive_dir),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ],
        check=False,
    )
    assert proc_ambig.returncode == 2
    assert "session_id_ambiguous" in proc_ambig.stderr

    # Exact ID with live + archived copy resolves unambiguously and prefers live!
    proc_exact = _run_codex_cli(
        [
            "--mode",
            "read",
            "--session-id",
            "ambig-sess-aaaa",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--archive-dir",
            str(archive_dir),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "json",
        ]
    )
    rd = json.loads(proc_exact.stdout)
    assert rd["session"]["session_id"] == "ambig-sess-aaaa"
    assert rd["session"]["storage"] == "live"


def test_codex_read_physical_lines_deep_match_next_command_and_validation(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir(parents=True)
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-lines-1.jsonl"
    rollout.parent.mkdir(parents=True)

    deep_text = ("A" * 5200) + " deep-tail-needle " + ("B" * 400)
    lines = [
        json.dumps({"timestamp": ts, "type": "session_meta", "payload": {"id": "sess-lines-1", "timestamp": ts, "cwd": "/repo/app"}}),  # L1
        json.dumps({"timestamp": ts, "type": "response_item", "payload": {"type": "reasoning", "summary": []}}),  # L2 (skipped)
        "",  # L3 (blank)
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "user_message", "message": "rec-0 msg"}}),  # L4
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "token_count", "info": {}}}),  # L5 (skipped)
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "agent_message", "message": deep_text}}),  # L6
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "user_message", "message": "rec-2 msg"}}),  # L7
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "agent_message", "message": "rec-3 msg"}}),  # L8
        json.dumps({"timestamp": ts, "type": "event_msg", "payload": {"type": "user_message", "message": "rec-4 msg"}}),  # L9
    ]
    rollout.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Exact physical line numbers (L4, L6, L7, L8, L9) even with skipped & blank lines.
    rd_all = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-lines-1",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert [r["line"] for r in rd_all["records"]] == [4, 6, 7, 8, 9]

    # 2. `--match` searches FULL redacted text BEFORE truncation & centers snippet around deep match.
    rd_deep = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-lines-1",
                "--match",
                "deep-tail-needle",
                "--max-chars-per-record",
                "200",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert len(rd_deep["records"]) == 1
    rec = rd_deep["records"][0]
    assert rec["line"] == 6
    assert rec["truncated"] is True
    assert len(rec["text"]) <= 200
    assert "deep-tail-needle" in rec["text"]

    # 3. `NEXT:` preserves flags and uses exact `--offset 3 --limit 2` when `--offset 1 --limit 2` was passed.
    rd_off = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-lines-1",
                "--offset",
                "1",
                "--limit",
                "2",
                "--match",
                "msg",
                "--text-only",
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
                "--archive-dir",
                str(archive_dir),
                "--now",
                "2026-12-06 10:00",
                "--format",
                "json",
            ]
        ).stdout
    )
    assert rd_off["pagination"]["next_offset"] == 3
    next_cmd = rd_off["next_commands"][0]
    assert "--offset 3 --limit 2" in next_cmd
    assert "--match msg" in next_cmd
    assert "--text-only" in next_cmd
    assert "--codex-home" in next_cmd
    assert "--home" in next_cmd
    assert "--archive-dir" in next_cmd

    # 4. Reject `--limit 0` and `--offset -1` with exit code 2.
    for bad_args in (["--limit", "0"], ["--offset", "-1"]):
        proc_bad = _run_codex_cli(
            [
                "--mode",
                "read",
                "--session-id",
                "sess-lines-1",
                *bad_args,
                "--home",
                str(home),
                "--codex-home",
                str(codex_home),
            ],
            check=False,
        )
        assert proc_bad.returncode == 2


def test_codex_locate_payload_capped_under_30kb_and_canonical_utc_timestamps(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-200tasks.jsonl"
    rollout.parent.mkdir(parents=True)

    base = datetime(2026, 12, 5, 8, 0, 0, tzinfo=timezone.utc)
    rows: list[dict[str, object]] = [
        {
            "timestamp": base.isoformat().replace("+00:00", "Z"),
            "type": "session_meta",
            "payload": {"id": "sess-200tasks", "timestamp": base.isoformat().replace("+00:00", "Z"), "cwd": "/repo/big"},
        }
    ]
    for i in range(200):
        t0 = (base + timedelta(seconds=i * 10)).isoformat().replace("+00:00", "Z")
        t1 = (base + timedelta(seconds=i * 10 + 1)).isoformat().replace("+00:00", "Z")
        t2 = (base + timedelta(seconds=i * 10 + 2)).isoformat().replace("+00:00", "Z")
        rows.append({"timestamp": t0, "type": "event_msg", "payload": {"type": "task_started", "turn_id": f"turn-{i:03d}"}})
        rows.append({"timestamp": t1, "type": "event_msg", "payload": {"type": "user_message", "message": f"huge-task-needle #{i}"}})
        rows.append({"timestamp": t2, "type": "event_msg", "payload": {"type": "task_complete", "turn_id": f"turn-{i:03d}"}})
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    proc_loc = _run_codex_cli(
        [
            "--mode",
            "locate",
            "--schema",
            "3.0",
            "--scope",
            "global",
            "--timezone",
            "Europe/Berlin",
            "--match",
            "huge-task-needle",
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
            "--sources",
            "sessions,history",
            "--format",
            "json",
        ]
    )
    assert len(proc_loc.stdout.encode("utf-8")) < 30_000
    loc = json.loads(proc_loc.stdout)
    cand = loc["locator"]["candidates"][0]
    assert len(cand["tasks"]) == 8
    assert cand["tasks_total"] == 200
    assert cand["tasks_truncated"] is True
    for ts_field in ("first_event_utc", "last_event_utc", "last_hit_utc"):
        assert cand[ts_field].endswith(("+00:00", "Z")), f"{ts_field}={cand[ts_field]!r} must be UTC"

    ev = json.loads(
        _run_codex_cli(
            [
                "--mode",
                "evidence",
                "--scope",
                "global",
                "--timezone",
                "Europe/Berlin",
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
                "--sources",
                "sessions,history",
                "--format",
                "json",
            ]
        ).stdout
    )
    sess = ev["sessions"][0]
    for ts_field in ("started_utc", "first_event_utc", "last_event_utc"):
        assert sess[ts_field].endswith(("+00:00", "Z")), f"{ts_field}={sess[ts_field]!r} must be UTC"


def test_codex_format_text_read_locate_and_evidence(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    _write_rollout(
        codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-txt-1.jsonl",
        "sess-txt-1",
        "/repo/app",
        ts,
        user_text="Inspect deployment pipeline alpha",
        assistant_text="Verified pipeline alpha cleanly.",
        bash_cmd="curl -u admin:TopSecretBasic https://internal.api/v1",
    )
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. `--mode read --format text` renders compact plain text with tool outline & empty stderr.
    proc_read = _run_codex_cli(
        [
            "--mode",
            "read",
            "--session-id",
            "sess-txt-1",
            "--limit",
            "2",
            "--home",
            str(home),
            "--codex-home",
            str(codex_home),
            "--now",
            "2026-12-06 10:00",
            "--format",
            "text",
        ]
    )
    assert proc_read.stderr == ""
    assert "[codex|read|complete] session=sess-txt-1 records=1-2/3" in proc_read.stdout
    assert "USER: Inspect deployment pipeline alpha" in proc_read.stdout
    assert "TOOL: exec_command:curl(rc=0)" in proc_read.stdout
    assert "TopSecretBasic" not in proc_read.stdout
    assert "NEXT:" in proc_read.stdout

    # 2. `--mode locate --format text` renders compact plain-text candidate list & empty stderr.
    proc_loc = _run_codex_cli(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "pipeline alpha",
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
            "--sources",
            "sessions,history",
            "--format",
            "text",
        ]
    )
    assert proc_loc.stderr == ""
    assert "[codex|locate|complete]" in proc_loc.stdout
    assert "matched=1 shown=1" in proc_loc.stdout
    assert "- [codex] sess-txt-1" in proc_loc.stdout
    assert "hits=" in proc_loc.stdout
    assert "NEXT:" in proc_loc.stdout

    # 3. `--mode evidence --format text` renders compact markdown-free summary lines & empty stderr.
    proc_ev = _run_codex_cli(
        [
            "--mode",
            "evidence",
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
            str(codex_home),
            "--sources",
            "sessions,history",
            "--format",
            "text",
        ]
    )
    assert proc_ev.stderr == ""
    assert "[codex|evidence|complete]" in proc_ev.stdout
    assert "- [codex] sess-txt-1" in proc_ev.stdout
    assert "# Codex Activity Evidence Pack" not in proc_ev.stdout


def test_codex_matchless_locate_slim_newest_first_and_capped_at_25(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    base = datetime(2026, 12, 5, 8, 0, 0, tzinfo=timezone.utc)

    for i in range(30):
        ts = (base + timedelta(minutes=i * 5)).isoformat().replace("+00:00", "Z")
        _write_rollout(
            codex_home / "sessions" / "2026" / "12" / "05" / f"rollout-sess-ml-{i:02d}.jsonl",
            f"sess-ml-{i:02d}",
            f"/repo/proj-{i % 5}",
            ts,
            user_text=f"RAW_TURN_PROMPT_MUST_NOT_LEAK_{i:02d}",
            assistant_text=f"RAW_ASSISTANT_REPLY_{i:02d}",
        )
    # Out-of-window session must NOT appear.
    _write_rollout(
        codex_home / "sessions" / "2026" / "11" / "01" / "rollout-sess-old.jsonl",
        "sess-old-out-of-window",
        "/repo/old",
        "2026-11-01T08:00:00Z",
        user_text="old session",
    )
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    proc_json = _run_codex_cli(
        [
            "--mode",
            "locate",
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
            str(codex_home),
            "--sources",
            "sessions,history",
            "--format",
            "json",
        ]
    )
    assert len(proc_json.stdout.encode("utf-8")) < 18_000
    assert "RAW_TURN_PROMPT_MUST_NOT_LEAK" not in proc_json.stdout
    assert "RAW_ASSISTANT_REPLY" not in proc_json.stdout

    loc = json.loads(proc_json.stdout)
    assert loc["mode"] == "locate"
    assert loc["locator"]["query"]["term_count"] == 0
    assert loc["locator"]["candidate_count"] == 30
    cands = loc["locator"]["candidates"]
    assert 1 <= len(cands) <= 25
    assert loc["locator"]["candidates_truncated"] is True
    assert cands[0]["session_id"] == "sess-ml-29"
    assert cands[1]["session_id"] == "sess-ml-28"
    assert all(c["hit_count"] == 0 for c in cands)
    assert all(c["tasks"] == [] for c in cands)
    assert all(c["session_id"] != "sess-old-out-of-window" for c in cands)

    proc_text = _run_codex_cli(
        [
            "--mode",
            "locate",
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
            str(codex_home),
            "--sources",
            "sessions,history",
            "--format",
            "text",
        ]
    )
    assert proc_text.stderr == ""
    assert "[codex|locate|complete]" in proc_text.stdout
    assert "matched=30" in proc_text.stdout
    assert "- [codex] sess-ml-29" in proc_text.stdout
    assert "hits=0" not in proc_text.stdout


def test_codex_read_tail_kinds_and_regex_with_validation(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-ux-1.jsonl"
    rollout.parent.mkdir(parents=True)

    deep_regex_text = ("X" * 300) + " ERR-503 upstream timeout " + ("Y" * 300)
    rows = [
        {"timestamp": ts, "type": "session_meta", "payload": {"id": "sess-ux-1", "timestamp": ts, "cwd": "/repo/app"}},
        {"timestamp": "2026-12-05T10:01:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "u1 check ERR-404"}},
        {
            "timestamp": "2026-12-05T10:02:00Z",
            "type": "response_item",
            "payload": {"type": "function_call", "call_id": "c1", "name": "exec_command", "arguments": json.dumps({"cmd": "pytest -q"})},
        },
        {
            "timestamp": "2026-12-05T10:02:01Z",
            "type": "response_item",
            "payload": {"type": "function_call_output", "call_id": "c1", "output": "Exit code: 0"},
        },
        {"timestamp": "2026-12-05T10:03:00Z", "type": "event_msg", "payload": {"type": "agent_message", "message": "a1 saw OK-200"}},
        {"timestamp": "2026-12-05T10:04:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "u2 retry request"}},
        {"timestamp": "2026-12-05T10:05:00Z", "type": "event_msg", "payload": {"type": "agent_message", "message": deep_regex_text}},
        {"timestamp": "2026-12-05T10:06:00Z", "type": "event_msg", "payload": {"type": "user_message", "message": "u3 final wrap-up"}},
        {
            "timestamp": "2026-12-05T10:07:00Z",
            "type": "response_item",
            "payload": {"type": "function_call", "call_id": "c2", "name": "exec_command", "arguments": json.dumps({"cmd": "ruff check ."})},
        },
        {
            "timestamp": "2026-12-05T10:07:01Z",
            "type": "response_item",
            "payload": {"type": "function_call_output", "call_id": "c2", "output": "Exit code: 1"},
        },
        {"timestamp": "2026-12-05T10:08:00Z", "type": "event_msg", "payload": {"type": "agent_message", "message": "a3 all done"}},
    ]
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    base_args = [
        "--mode",
        "read",
        "--session-id",
        "sess-ux-1",
        "--home",
        str(home),
        "--codex-home",
        str(codex_home),
        "--now",
        "2026-12-06 10:00",
        "--format",
        "json",
    ]

    # 1. `--tail 2` returns last 2 records (tool c2 with exit_code=1 + assistant a3), has_more=False.
    rd_tail = json.loads(_run_codex_cli([*base_args, "--tail", "2"]).stdout)
    assert rd_tail["pagination"]["total_records"] == 8
    assert rd_tail["pagination"]["offset"] == 6
    assert rd_tail["pagination"]["limit"] == 2
    assert rd_tail["pagination"]["has_more"] is False
    assert rd_tail["next_commands"] == []
    assert [r["kind"] for r in rd_tail["records"]] == ["tool", "assistant"]
    assert rd_tail["records"][0]["tool"]["exit_code"] == 1
    assert rd_tail["records"][1]["text"] == "a3 all done"

    # `--tail` larger than total_records sets offset=0 and returns all records.
    rd_tail_big = json.loads(_run_codex_cli([*base_args, "--tail", "50"]).stdout)
    assert rd_tail_big["pagination"]["offset"] == 0
    assert rd_tail_big["pagination"]["limit"] == 50
    assert rd_tail_big["pagination"]["has_more"] is False
    assert len(rd_tail_big["records"]) == 8

    # 2. `--kinds user` filters BEFORE counting/paginating/tailing and preserves `--kinds` in NEXT:.
    rd_user_page = json.loads(_run_codex_cli([*base_args, "--kinds", "user", "--limit", "1"]).stdout)
    assert rd_user_page["pagination"]["total_records"] == 3
    assert rd_user_page["pagination"]["has_more"] is True
    assert [r["kind"] for r in rd_user_page["records"]] == ["user"]
    assert rd_user_page["records"][0]["text"] == "u1 check ERR-404"
    assert "--kinds user" in rd_user_page["next_commands"][0]

    rd_user_tail = json.loads(_run_codex_cli([*base_args, "--kinds", "user", "--tail", "2"]).stdout)
    assert rd_user_tail["pagination"]["total_records"] == 3
    assert rd_user_tail["pagination"]["offset"] == 1
    assert rd_user_tail["pagination"]["has_more"] is False
    assert [r["text"] for r in rd_user_tail["records"]] == ["u2 retry request", "u3 final wrap-up"]

    rd_multi_kinds = json.loads(_run_codex_cli([*base_args, "--kinds", "user,tool"]).stdout)
    assert rd_multi_kinds["pagination"]["total_records"] == 5
    assert {r["kind"] for r in rd_multi_kinds["records"]} == {"user", "tool"}

    # 3. `--regex` matches regex patterns, centers deep snippets, and preserves `--regex` in NEXT:.
    rd_regex = json.loads(
        _run_codex_cli(
            [
                *base_args,
                "--match",
                r"err-[0-9]{3}",
                "--regex",
                "--max-chars-per-record",
                "120",
                "--limit",
                "1",
            ]
        ).stdout
    )
    assert rd_regex["pagination"]["total_records"] == 2
    assert rd_regex["pagination"]["has_more"] is True
    assert rd_regex["records"][0]["text"] == "u1 check ERR-404"
    assert "--regex" in rd_regex["next_commands"][0]
    assert "--match" in rd_regex["next_commands"][0]

    rd_regex_page2 = json.loads(
        _run_codex_cli(
            [
                *base_args,
                "--match",
                r"err-[0-9]{3}",
                "--regex",
                "--max-chars-per-record",
                "120",
                "--offset",
                "1",
                "--limit",
                "1",
            ]
        ).stdout
    )
    assert len(rd_regex_page2["records"]) == 1
    assert "ERR-503" in rd_regex_page2["records"][0]["text"]
    assert len(rd_regex_page2["records"][0]["text"]) <= 120

    # 4. Exit 2 validation for invalid `--tail`, `--kinds`, and `--regex`.
    for bad_flags in (
        ["--tail", "0"],
        ["--tail", "-2"],
        ["--kinds", "not_a_real_kind"],
        ["--match", "[unclosed", "--regex"],
    ):
        proc_bad = _run_codex_cli([*base_args, *bad_flags], check=False)
        assert proc_bad.returncode == 2, f"Expected exit 2 for {bad_flags}, got {proc_bad.returncode}"


def test_codex_warm_cache_locate_preserves_exact_hit_kinds_parity(tmp_path: Path) -> None:
    home = tmp_path / "home"
    codex_home = home / ".codex"
    cache_db = tmp_path / "cache" / "codex_hit_kinds.sqlite"
    ts = "2026-12-05T10:00:00Z"
    rollout = codex_home / "sessions" / "2026" / "12" / "05" / "rollout-sess-hk-1.jsonl"
    rollout.parent.mkdir(parents=True)
    rows = [
        {
            "timestamp": ts,
            "type": "session_meta",
            "payload": {"id": "sess-hk-1", "timestamp": ts, "cwd": "/repo/meta-needle-dir"},
        },
        {
            "timestamp": "2026-12-05T10:01:00Z",
            "type": "event_msg",
            "payload": {"type": "user_message", "message": "please inspect user-needle-alpha"},
        },
        {
            "timestamp": "2026-12-05T10:02:00Z",
            "type": "response_item",
            "payload": {
                "type": "custom_tool_call",
                "call_id": "js-hk-1",
                "name": "exec",
                "input": 'await tools.exec_command({cmd: "pytest", workdir: "/repo/tool-needle-wd"});',
            },
        },
        {
            "timestamp": "2026-12-05T10:03:00Z",
            "type": "response_item",
            "payload": {
                "type": "agent_message",
                "message": "verified assistant-needle-beta cleanly",
            },
        },
    ]
    rollout.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    common = [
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
        str(codex_home),
        "--sources",
        "sessions,history",
        "--format",
        "json",
    ]
    # 1. Populate warm cache via `--mode evidence` with explicit `--cache-path`.
    ev = json.loads(_run_codex_cli(["--mode", "evidence", "--cache-path", str(cache_db), *common]).stdout)
    assert [s["session_id"] for s in ev["sessions"]] == ["sess-hk-1"]
    assert cache_db.is_file()

    # 2. Warm-cache locate MUST match cold-scan `hit_kinds` across all 4 kinds!
    for needle, expected_kind in (
        ("assistant-needle-beta", "assistant_message"),
        ("user-needle-alpha", "user_message"),
        ("tool-needle-wd", "tool_call"),
        ("meta-needle-dir", "session_metadata"),
    ):
        warm = json.loads(
            _run_codex_cli(
                ["--mode", "locate", "--match", needle, "--cache-path", str(cache_db), *common]
            ).stdout
        )
        cold = json.loads(
            _run_codex_cli(["--mode", "locate", "--match", needle, "--no-cache", *common]).stdout
        )
        assert [c["session_id"] for c in warm["locator"]["candidates"]] == ["sess-hk-1"]
        assert warm["locator"]["candidates"][0]["hit_kinds"] == [expected_kind]
        assert warm["locator"]["candidates"][0]["hit_kinds"] == cold["locator"]["candidates"][0]["hit_kinds"]
