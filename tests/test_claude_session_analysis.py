"""Comprehensive regression tests for hardened `claude-session-analysis`:
- Union-Pre-Filter & Byte-Prefix-Fast-Skip (with SHA-256 integrity intact!)
- Nested `workflows/` agent transcripts (`wf/<wf_id>/<agent_id>`) + dedicated `journal.jsonl` parser
- Btrfs `\x00` null-byte corruption separated from schema drift (stays `status=complete`!)
- >=64-char encoded project path NOT mangled by secret redaction
- Reader: `$HOME`-project-scope, single-record Tier-2 (no benign SHA-256 turn wipe),
  live-append tolerance vs mutation rejection, and `--include-tool-outline` Shell-Arg-Ban
- Slim `--mode locate` (<30 KB) & unified `--mode read`!
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
CLAUDE_SCRIPT = (
    REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "extract_claude_session_evidence.py"
)


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_claude_workflows_journal_null_bytes_long_path_and_reader(
    claude_module: ModuleType,
    claude_reader_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    # Deliberately create a >=64-char encoded project directory name!
    long_proj_slug = "-" + "x" * 72 + "-acme-routing-core-worktree"
    proj_dir = claude_home / "projects" / long_proj_slug
    sid = "11111111-2222-3333-4444-555555555555"
    ts = "2026-12-05T09:00:00.000Z"
    ts2 = "2026-12-05T09:01:00.000Z"
    project_root = str(home / "repos" / "myproj")
    sha64 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    # Main session launched from $HOME working inside `project_root`, containing:
    # - Claude 2.1.296+ fast-skip wire blobs (`api-request-blob`, `data-flow-records`)
    # - benign 64-hex SHA-256 (must NOT wipe the turn!)
    # - real secret + Bash tool call with password arg (must be stripped by Shell-Arg-Ban!)
    main_file = proj_dir / f"{sid}.jsonl"
    _write_jsonl(
        main_file,
        [
            {"type": "api-request-blob", "timestamp": ts, "sessionId": sid, "payload": "x" * 500},
            {"type": "data-flow-records", "timestamp": ts, "sessionId": sid, "records": []},
            {"type": "session-owner", "timestamp": ts, "sessionId": sid},
            {
                "type": "user",
                "uuid": "u-1",
                "timestamp": ts,
                "sessionId": sid,
                "cwd": str(home),
                "message": {
                    "role": "user",
                    "content": f"Verify bundle sha256: {sha64} with SMTP_PASSWORD=LeakMeNot99 in {project_root}/app.py",
                },
            },
            {
                "type": "assistant",
                "uuid": "a-1",
                "parentUuid": "u-1",
                "timestamp": ts2,
                "sessionId": sid,
                "cwd": str(home),
                "requestId": "req-1",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "Edited app.py and ran tests cleanly."},
                        {
                            "type": "tool_use",
                            "id": "tool-edit-1",
                            "name": "Edit",
                            "input": {"file_path": f"{project_root}/app.py"},
                        },
                        {
                            "type": "tool_use",
                            "id": "tool-bash-1",
                            "name": "Bash",
                            "input": {
                                "command": "curl -u admin:SecretPass123 https://internal/api",
                                "cwd": project_root,
                            },
                        },
                    ],
                },
            },
            {
                "type": "user",
                "uuid": "u-tr-1",
                "parentUuid": "a-1",
                "timestamp": ts2,
                "sessionId": sid,
                "cwd": str(home),
                "toolUseResult": {"exitCode": 0},
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tool-bash-1", "content": "ok"}
                    ],
                },
            },
        ],
    )

    # Nested workflow agent transcript + journal.jsonl + Btrfs null-byte corrupted .meta.json
    wf_dir = proj_dir / sid / "subagents" / "workflows" / "wf_abc123"
    wf_agent = wf_dir / "agent-a9999.jsonl"
    _write_jsonl(
        wf_agent,
        [
            {
                "type": "user",
                "uuid": "wf-u1",
                "timestamp": ts,
                "sessionId": sid,
                "cwd": project_root,
                "message": {"role": "user", "content": "Workflow task needle-wf-42"},
            },
            {
                "type": "assistant",
                "uuid": "wf-a1",
                "parentUuid": "wf-u1",
                "timestamp": ts2,
                "sessionId": sid,
                "cwd": project_root,
                "requestId": "req-wf-1",
                "message": {"role": "assistant", "content": [{"type": "text", "text": "Workflow completed."}]},
            },
        ],
    )
    # Btrfs all-\x00 crash metadata file (must NOT force status=partial!)
    (wf_dir / "agent-a9999.meta.json").write_bytes(b"\x00" * 171)
    # Workflow journal.jsonl (must go into harness_extensions.workflow_journals, NOT scan()!)
    _write_jsonl(
        wf_dir / "journal.jsonl",
        [{"type": "launched"}, {"type": "started"}, {"type": "completed"}],
    )
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    ev_path = tmp_path / "evidence.json"
    args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "project",
            "--project-root",
            project_root,
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--sources",
            "history,sessions,subagents",
            "--format",
            "json",
        ]
    )
    payload = claude_module.Collector(args).build()

    # 1. Status is `complete` despite 2.1.296+ wire logs AND Btrfs \x00 meta file!
    assert payload["diagnostics"]["status"] == "complete"
    assert payload["diagnostics"]["sources"]["sessions"]["unknown_records"] == 0
    assert payload["diagnostics"]["sources"]["sessions"]["fast_skipped_records"] == 2
    assert payload["diagnostics"]["sources"]["subagents"]["null_byte_corrupted_files"] == 1

    # 2. Nested workflow agent discovered with namespaced `wf/wf_abc123/a9999` + journal parsed!
    agent_ids = {f["agent_id"] for f in payload["transcript_files"]}
    assert "wf/wf_abc123/a9999" in agent_ids
    assert payload["harness_extensions"]["workflow_agent_transcripts"] == 1
    assert len(payload["harness_extensions"]["workflow_journals"]) == 1
    assert payload["harness_extensions"]["workflow_journals"][0]["event_counts"] == {
        "completed": 1,
        "launched": 1,
        "started": 1,
    }

    # 3. >=64-char project path in source_manifest was NOT mangled to [REDACTED]!
    manifest_files = [m["file"] for m in payload["source_manifest"]]
    assert any(long_proj_slug in f for f in manifest_files)
    assert all("[REDACTED" not in f for f in manifest_files)

    # 4. Write evidence and read via hardened reader:
    #    - $HOME-launched session working inside project_root MUST return records (not 0!)
    #    - benign SHA-256 MUST survive intact (turn NOT wiped!)
    #    - SMTP_PASSWORD masked; Bash tool outline has cmd="curl", exit_code=0, ZERO creds!
    ev_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    page = claude_reader_module.read_page(ev_path, session_id=sid, agent_id="main")
    assert page["suppressed_turn_ids"] == []
    roles = [r["role"] for r in page["records"]]
    assert "user" in roles and "assistant" in roles and "tool" in roles

    user_rec = next(r for r in page["records"] if r["role"] == "user")
    assert sha64 in user_rec["text"]
    assert "LeakMeNot99" not in user_rec["text"]
    assert "[REDACTED:SECRET]" in user_rec["text"]

    bash_tool = next(
        r["tool"] for r in page["records"] if r["role"] == "tool" and r["tool"]["tool"] == "Bash"
    )
    assert bash_tool["cmd"] == "curl"
    assert bash_tool["exit_code"] == 0
    assert "SecretPass123" not in json.dumps(bash_tool)

    # 5. Live-append tolerance: appending a new line after evidence capture MUST still pass!
    with main_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "last-prompt", "timestamp": ts2}) + "\n")
    page_after_append = claude_reader_module.read_page(ev_path, session_id=sid, agent_id="main")
    assert page_after_append["verified_sources"][0]["appended_bytes_ignored"] > 0

    # 6. Slim locate mode omits `turns` and `source_manifest` (zero bloat!) and finds workflow agent!
    loc_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "needle-wf-42",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    loc_payload = claude_module.Collector(loc_args).build()
    assert "turns" not in loc_payload
    assert "source_manifest" not in loc_payload
    assert loc_payload["locator"]["candidate_count"] == 1
    assert loc_payload["locator"]["candidates"][0]["session_id"] == sid


def test_claude_union_prefilter_skips_ancient_files_and_direct_mode_read(tmp_path: Path) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    proj_dir = claude_home / "projects" / "-tmp-proj"
    now = datetime.now(tz=timezone.utc)
    recent_ts = (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
    old_ts = (now - timedelta(days=90)).isoformat().replace("+00:00", "Z")

    old_sid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    new_sid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    old_f = proj_dir / f"{old_sid}.jsonl"
    new_f = proj_dir / f"{new_sid}.jsonl"

    _write_jsonl(
        old_f,
        [{"type": "user", "uuid": "o1", "timestamp": old_ts, "sessionId": old_sid, "cwd": "/tmp/proj", "message": {"role": "user", "content": "ancient"}}],
    )
    _write_jsonl(
        new_f,
        [
            {"type": "user", "uuid": "n1", "timestamp": recent_ts, "sessionId": new_sid, "cwd": "/tmp/proj", "message": {"role": "user", "content": "fresh-needle"}},
            {"type": "assistant", "uuid": "n2", "parentUuid": "n1", "timestamp": recent_ts, "sessionId": new_sid, "cwd": "/tmp/proj", "requestId": "r1", "message": {"role": "assistant", "content": [{"type": "text", "text": "Fresh answer"}]}},
        ],
    )
    ancient_epoch = (now - timedelta(days=90)).timestamp()
    os.utime(old_f, (ancient_epoch, ancient_epoch))
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Union prefilter via live CLI (no --now!) reads ONLY new_f (1/2)
    start_day = (now - timedelta(hours=2)).strftime("%Y-%m-%d")
    proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "fresh-needle",
            "--start",
            start_day,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    loc = json.loads(proc.stdout)
    assert "[claude|locate|" in proc.stderr
    assert loc["scope"]["session_scan"]["mode"] == "union_prefilter"
    assert loc["scope"]["session_scan"]["prefilter"]["candidates_total"] == 2
    assert loc["scope"]["session_scan"]["prefilter"]["candidates_kept"] == 1
    assert loc["locator"]["candidate_count"] == 1

    # 2. Direct `--mode read --session-id` (without prior evidence file) works cleanly!
    proc_read = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            new_sid[:8],
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    read_data = json.loads(proc_read.stdout)
    assert "[claude|read|" in proc_read.stderr
    assert read_data["summary"]["session_id"] == new_sid
    assert [r["role"] for r in read_data["records"]] == ["user", "assistant"]


def test_claude_captures_headless_non_interactive_meta_only_traces(
    claude_module: ModuleType,
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    sid = "998d9774-9dae-45d5-8310-53d622a25a71"
    sub_dir = claude_home / "projects" / "-tmp-review-opus" / sid / "subagents"
    sub_dir.mkdir(parents=True)
    meta_only = sub_dir / "agent-a53fb7a0.meta.json"
    meta_only.write_text(
        json.dumps(
            {
                "agentType": "general-purpose",
                "description": "Opus review of routing-core with SMTP_PASSWORD=SecretHeadless99",
                "model": "claude-opus-5-5",
                "requestNonInteractive": True,
                "finished": True,
                "spawnDepth": 1,
            }
        ),
        encoding="utf-8",
    )
    in_range_epoch = datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc).timestamp()
    os.utime(meta_only, (in_range_epoch, in_range_epoch))
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    args = claude_module.parse_args(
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
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--sources",
            "history,sessions,subagents",
            "--format",
            "json",
        ]
    )
    payload = claude_module.Collector(args).build()
    ext = payload["harness_extensions"]
    assert ext["non_interactive_meta_only_count"] == 1
    item = ext["non_interactive_meta_only"][0]
    assert item["session_id"] == sid
    assert item["agent_id"] == "a53fb7a0"
    assert item["request_non_interactive"] is True
    assert item["finished"] is True
    assert item["model"] == "claude-opus-5-5"
    assert "SecretHeadless99" not in item["description_preview"]
    assert "[REDACTED:SECRET]" in item["description_preview"]

    # Locate mode filters meta-only traces by `--match` term cleanly.
    loc_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "routing-core",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    loc_payload = claude_module.Collector(loc_args).build()
    assert loc_payload["harness_extensions"]["non_interactive_meta_only_count"] == 1
    assert loc_payload["summary"]["non_interactive_meta_only"] == 1


def test_claude_firewall_blocks_lohnbuchhaltung_and_no_cloud_sentinel_across_all_modes(
    claude_module: ModuleType,
    claude_reader_module: ModuleType,
    tmp_path: Path,
) -> None:
    import sqlite3

    import pytest

    home = tmp_path / "home"
    claude_home = home / ".claude"
    cache_db = tmp_path / "cache.sqlite"
    ts = "2026-12-05T10:00:00.000Z"

    sid_lohn = "10000000-1111-2222-3333-444444444444"
    sid_sent = "20000000-1111-2222-3333-444444444444"
    sid_ok = "30000000-1111-2222-3333-444444444444"

    lohn_dir = claude_home / "projects" / "-srv-lohnbuchhaltung-gehaelter"
    sent_dir = claude_home / "projects" / "-tmp-guarded-project"
    ok_dir = claude_home / "projects" / "-tmp-safe-project"

    _write_jsonl(
        lohn_dir / f"{sid_lohn}.jsonl",
        [
            {
                "type": "user",
                "uuid": "l1",
                "timestamp": ts,
                "sessionId": sid_lohn,
                "cwd": "/srv/lohnbuchhaltung",
                "message": {"role": "user", "content": "shared-firewall-needle salary"},
            }
        ],
    )
    _write_jsonl(
        sent_dir / f"{sid_sent}.jsonl",
        [
            {
                "type": "user",
                "uuid": "s1",
                "timestamp": ts,
                "sessionId": sid_sent,
                "cwd": "/tmp/guarded-project",
                "message": {"role": "user", "content": "shared-firewall-needle sentinel"},
            }
        ],
    )
    (sent_dir / ".no-cloud-analysis").write_text("do not scan\n", encoding="utf-8")
    _write_jsonl(
        ok_dir / f"{sid_ok}.jsonl",
        [
            {
                "type": "user",
                "uuid": "o1",
                "timestamp": ts,
                "sessionId": sid_ok,
                "cwd": "/tmp/safe-project",
                "message": {"role": "user", "content": "shared-firewall-needle safe"},
            }
        ],
    )
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Locate mode: only sid_ok is visible; blocked & sentinel dirs are never read or cached.
    loc_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "shared-firewall-needle",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    loc = claude_module.Collector(loc_args).build()
    assert [c["session_id"] for c in loc["locator"]["candidates"]] == [sid_ok]
    assert loc["diagnostics"]["sources"]["sessions"]["transcript_files_read"] == 1

    # Verify SQLite sidecar cache contains ONLY sid_ok (zero blocked/sentinel rows).
    with sqlite3.connect(str(cache_db)) as conn:
        cached_paths = [r[0] for r in conn.execute("SELECT path FROM file_index").fetchall()]
    assert len(cached_paths) == 1
    assert sid_ok in cached_paths[0]
    assert all("lohnbuchhaltung" not in p and "guarded-project" not in p for p in cached_paths)

    # 2. Evidence mode: only sid_ok appears.
    ev_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    ev = claude_module.Collector(ev_args).build()
    assert [s["id"] for s in ev["sessions"]] == [sid_ok]

    # 3. Direct `--mode read` refuses blocked/sentinel sessions (never discovered/opened).
    for blocked_sid in (sid_lohn, sid_sent):
        proc = subprocess.run(
            [
                sys.executable,
                str(CLAUDE_SCRIPT),
                "--mode",
                "read",
                "--session-id",
                blocked_sid,
                "--home",
                str(home),
                "--claude-home",
                str(claude_home),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "shared-firewall-needle" not in proc.stdout

    # 4. `read_claude_evidence.py` blocks reading if `.no-cloud-analysis` is later placed on project dir.
    ev_file = tmp_path / "ev.json"
    ev_file.write_text(json.dumps(ev), encoding="utf-8")
    (ok_dir / ".no-cloud-analysis").write_text("locked\n", encoding="utf-8")
    with pytest.raises(claude_reader_module.ReaderError, match="source_not_authorized"):
        claude_reader_module.read_page(ev_file, session_id=sid_ok)
    (ok_dir / ".no-cloud-analysis").unlink()

    # 5. Sentinel on `claude_home` itself blocks ALL modes (exit 2 / ValueError("blocked_store_path")).
    (claude_home / ".no-cloud-analysis").write_text("stop\n", encoding="utf-8")
    with pytest.raises(ValueError, match="blocked_store_path"):
        claude_module.Collector(ev_args)
    read_args = claude_module.parse_args(
        [
            "--mode",
            "read",
            "--session-id",
            sid_ok,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    with pytest.raises(ValueError, match="blocked_store_path"):
        claude_module.read_session_direct(read_args)
    with pytest.raises(claude_reader_module.ReaderError, match="source_not_authorized"):
        claude_reader_module.read_page(ev_file, session_id=sid_ok)


def test_claude_cache_title_redaction_stat_sig_and_no_window_narrowing(
    claude_module: ModuleType,
    tmp_path: Path,
) -> None:
    import sqlite3

    home = tmp_path / "home"
    claude_home = home / ".claude"
    cache_db = tmp_path / "cache.sqlite"
    sid = "44444444-1111-2222-3333-444444444444"
    proj_dir = claude_home / "projects" / "-tmp-multiday"
    main_file = proj_dir / f"{sid}.jsonl"

    rows = [
        {"type": "custom-title", "customTitle": "Sprint review SMTP_PASSWORD=TitleLeak99", "sessionId": sid},
    ]
    for i in range(5):
        rows.append(
            {
                "type": "user",
                "uuid": f"d1-u-{i}",
                "timestamp": f"2026-12-01T09:0{i}:00.000Z",
                "sessionId": sid,
                "cwd": "/tmp/multiday",
                "message": {"role": "user", "content": f"day1-marker-{i}"},
            }
        )
    # Line 7 (>8 KiB on Day 2!) will be fast-skipped during Day 1 locate for "day1-marker-0".
    rows.append(
        {
            "type": "assistant",
            "uuid": "d2-a-heavy",
            "parentUuid": "d1-u-4",
            "timestamp": "2026-12-02T15:30:00.000Z",
            "sessionId": sid,
            "cwd": "/tmp/multiday",
            "requestId": "req-d2",
            "message": {
                "role": "assistant",
                "content": [
                    {
                        "type": "text",
                        "text": ("padding " * 1400) + "day2-heavy-needle-99",
                    }
                ],
            },
        }
    )
    rows.append(
        {
            "type": "progress",
            "timestamp": "2026-12-02T15:31:00.000Z",
            "sessionId": sid,
            "data": {"step": 1},
        }
    )
    _write_jsonl(main_file, rows)
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")
    st_before = main_file.stat()

    # Step 1: Locate on Day 1 populates cache while fast-skipping the >8 KiB Day 2 line.
    loc_day1_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "day1-marker-0",
            "--start",
            "2026-12-01",
            "--end",
            "2026-12-01",
            "--now",
            "2026-12-03T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    loc1 = claude_module.Collector(loc_day1_args).build()
    assert [c["session_id"] for c in loc1["locator"]["candidates"]] == [sid]

    with sqlite3.connect(str(cache_db)) as conn:
        row = conn.execute(
            "SELECT mtime_ns, size_bytes, ino, min_ts_utc, max_ts_utc, title, search_truncated "
            "FROM file_index WHERE session_id = ?",
            (sid,),
        ).fetchone()
    assert row is not None
    c_mtime, c_size, c_ino, c_min, c_max, c_title, c_trunc = row
    assert (c_mtime, c_size, c_ino) == (st_before.st_mtime_ns, st_before.st_size, st_before.st_ino)
    assert "TitleLeak99" not in c_title
    assert "[REDACTED:SECRET]" in c_title
    assert c_trunc == 1
    assert c_min.startswith("2026-12-01")
    assert c_max.startswith("2026-12-02")

    # Step 2: Subsequent `--mode evidence` on Day 2 MUST NOT miss the session due to cached window narrowing!
    ev_day2_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-02",
            "--end",
            "2026-12-02",
            "--now",
            "2026-12-03T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    ev2 = claude_module.Collector(ev_day2_args).build()
    assert [s["id"] for s in ev2["sessions"]] == [sid]
    assert len(ev2["turns"]) >= 1

    # Step 3: Subsequent `--mode locate` for the Day 2 skipped needle MUST find it via search_truncated fallback!
    loc_day2_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--match",
            "day2-heavy-needle-99",
            "--start",
            "2026-12-01",
            "--end",
            "2026-12-02",
            "--now",
            "2026-12-03T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    loc2 = claude_module.Collector(loc_day2_args).build()
    assert [c["session_id"] for c in loc2["locator"]["candidates"]] == [sid]


def test_claude_corrupt_zstd_archive_is_partial_not_crash(tmp_path: Path) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    archive_dir = tmp_path / "archive"
    proj_slug = "-tmp-corrupt-test"
    good_sid = "55555555-1111-2222-3333-444444444444"
    bad_sid = "66666666-1111-2222-3333-444444444444"
    ts = "2026-12-05T11:00:00.000Z"

    _write_jsonl(
        claude_home / "projects" / proj_slug / f"{good_sid}.jsonl",
        [
            {
                "type": "user",
                "uuid": "g1",
                "timestamp": ts,
                "sessionId": good_sid,
                "cwd": "/tmp/corrupt-test",
                "message": {"role": "user", "content": "valid-session-needle"},
            }
        ],
    )
    bad_zst = archive_dir / "claude" / "projects" / proj_slug / f"{bad_sid}.jsonl.zst"
    bad_zst.parent.mkdir(parents=True, exist_ok=True)
    bad_zst.write_bytes(b"not-a-valid-zstd-frame-payload")
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Evidence scan survives corrupt .zst cleanly (exit 0, status=partial, good session returned).
    ev_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--archive-dir",
            str(archive_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ev_proc.returncode == 0
    ev_data = json.loads(ev_proc.stdout)
    assert ev_data["diagnostics"]["status"] == "partial"
    assert "archive_corrupt" in ev_data["diagnostics"]["sources"]["sessions"]["warnings"]
    assert [s["id"] for s in ev_data["sessions"]] == [good_sid]

    # 2. Direct `--mode read` on the corrupt .zst exits 0 with status=partial and diagnostic warning.
    rd_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            bad_sid,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--archive-dir",
            str(archive_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rd_proc.returncode == 0
    rd_data = json.loads(rd_proc.stdout)
    assert rd_data["summary"]["status"] == "partial"
    assert rd_data["diagnostics"]["status"] == "partial"
    assert "archive_corrupt" in rd_data["diagnostics"]["sources"]["read"]["warnings"]


def test_claude_perf_lazy_read_evidence_cache_no_git_and_bounded_bash_paths(
    claude_module: ModuleType,
    tmp_path: Path,
    monkeypatch,
) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    cache_db = tmp_path / "cache.sqlite"
    repo_dir = tmp_path / "demo-repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo_dir, check=True)
    (repo_dir / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True)
    git_env = {
        **os.environ,
        "GIT_AUTHOR_DATE": "2026-12-05T10:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-05T10:00:00Z",
    }
    subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=repo_dir, env=git_env, check=True)

    sid = "77777777-1111-2222-3333-444444444444"
    proj_dir = claude_home / "projects" / "-tmp-perf"
    ts = "2026-12-05T10:05:00.000Z"
    rows = []
    for i in range(40):
        rows.append(
            {
                "type": "user",
                "uuid": f"u-{i}",
                "timestamp": ts,
                "sessionId": sid,
                "cwd": str(repo_dir),
                "message": {"role": "user", "content": f"Prompt {i} perf-needle"},
            }
        )
        rows.append(
            {
                "type": "assistant",
                "uuid": f"a-{i}",
                "parentUuid": f"u-{i}",
                "timestamp": ts,
                "sessionId": sid,
                "cwd": str(repo_dir),
                "requestId": f"req-{i}",
                "message": {
                    "role": "assistant",
                    "content": [
                        {
                            "type": "tool_use",
                            "id": f"t-{i}",
                            "name": "Bash",
                            "input": {"command": f"echo step-{i}", "cwd": str(repo_dir)},
                        }
                    ],
                },
            }
        )
        rows.append(
            {
                "type": "user",
                "uuid": f"tr-{i}",
                "parentUuid": f"a-{i}",
                "timestamp": ts,
                "sessionId": sid,
                "cwd": str(repo_dir),
                "toolUseResult": {"exitCode": i % 3},
                "message": {
                    "role": "user",
                    "content": [{"type": "tool_result", "tool_use_id": f"t-{i}", "content": "ok"}],
                },
            }
        )
    _write_jsonl(proj_dir / f"{sid}.jsonl", rows)
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Direct `--mode read` without `--match` defers BOTH `summarize_tool_call` AND `redact_record_text`
    #    to the paginated slice only, while still attaching `exit_code`!
    orig_summarize = claude_module.summarize_tool_call
    orig_redact = claude_module.redact_record_text
    call_counts = {"summarize": 0, "redact": 0}

    def _counting_summarize(*a, **kw):
        call_counts["summarize"] += 1
        return orig_summarize(*a, **kw)

    def _counting_redact(*a, **kw):
        call_counts["redact"] += 1
        return orig_redact(*a, **kw)

    monkeypatch.setattr(claude_module, "summarize_tool_call", _counting_summarize)
    monkeypatch.setattr(claude_module, "redact_record_text", _counting_redact)

    rd_args = claude_module.parse_args(
        [
            "--mode",
            "read",
            "--session-id",
            sid,
            "--offset",
            "20",
            "--limit",
            "4",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    rd = claude_module.read_session_direct(rd_args)
    assert len(rd["records"]) == 4
    assert rd["summary"]["total_records"] == 80
    # Only the 2 user + 2 tool records on this 4-item page were processed (not all 40+40!).
    assert call_counts["summarize"] == 2
    assert call_counts["redact"] == 2
    tool_recs = [r for r in rd["records"] if r["role"] == "tool"]
    assert all("exit_code" in r["tool"] for r in tool_recs)

    # 2. `--mode evidence` passes `include_search_text=False` to `cache.get_many()`, and `--no-git` skips git!
    seen_include_search: list[bool] = []
    orig_get_many = claude_module.SidecarIndexCache.get_many

    def _spy_get_many(self, paths, *, include_search_text=True):
        seen_include_search.append(bool(include_search_text))
        return orig_get_many(self, paths, include_search_text=include_search_text)

    monkeypatch.setattr(claude_module.SidecarIndexCache, "get_many", _spy_get_many)

    ev_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "project",
            "--project-root",
            str(repo_dir),
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    ev = claude_module.Collector(ev_args).build()
    assert seen_include_search == [False]
    assert ev["git_activity"] == {}
    assert ev["diagnostics"]["sources"]["git"]["status"] == "skipped"
    assert ev["diagnostics"]["sources"]["git"]["skipped_reason"] == "no_git"

    # Locate mode passes `include_search_text=True` and skips git even if `--sources` includes git.
    seen_include_search.clear()
    loc_args = claude_module.parse_args(
        [
            "--mode",
            "locate",
            "--scope",
            "global",
            "--sources",
            "history,sessions,subagents,git",
            "--match",
            "perf-needle",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ]
    )
    loc = claude_module.Collector(loc_args).build()
    assert seen_include_search == [True]
    assert loc["diagnostics"]["sources"]["git"]["status"] == "skipped"
    assert loc["diagnostics"]["sources"]["git"]["skipped_reason"] == "locate_mode_skips_git"

    # 3. Bounded bash tokenizer extracts quoted `cd` and `git -C` paths without `shlex.shlex`.
    _, workdirs, uncertain = claude_module.tool_paths(
        "Bash",
        {"command": 'cd "/tmp/my repo" && git -C \'/tmp/other repo\' status && echo "cd /fake"'},
        "/tmp",
    )
    assert workdirs == ["/tmp/my repo", "/tmp/other repo"]
    assert uncertain is False
    # Huge command is bounded cleanly without slow full tokenization.
    _, workdirs_big, _ = claude_module.tool_paths(
        "Bash",
        {"command": "cd /tmp/fast-path && python -c '" + ("x" * 50_000) + "'"},
        "/tmp",
    )
    assert "/tmp/fast-path" in workdirs_big


def test_claude_21355_drift_ghost_turns_fast_skip_shadowing_and_duplicate_sid(
    claude_module: ModuleType,
    claude_reader_module: ModuleType,
    tmp_path: Path,
) -> None:
    import pytest
    from session_analysis_common.archive import open_zstd_writer

    home = tmp_path / "home"
    claude_home = home / ".claude"
    archive_dir = tmp_path / "archive"
    ts = "2026-12-05T12:00:00.000Z"
    ts2 = "2026-12-05T12:01:00.000Z"
    old_ts = "2026-09-01T10:00:00.000Z"

    active_sid = "88888888-1111-2222-3333-444444444444"
    ghost_sid = "99999999-1111-2222-3333-444444444444"
    ghost_ts_sid = "99999999-aaaa-2222-3333-444444444444"
    proj_slug = "-tmp-drift"
    proj_dir = claude_home / "projects" / proj_slug

    # Active session with:
    # - Claude 2.1.355 metadata types (`api-request-route`, `session-owner`, `derived-from`, `cost-state`)
    # - Assistant message whose tool `input` contains `{"type": "api-request"}` (MUST NOT be fast-skipped!)
    # - User message containing BOTH `tool_result` AND `text` (MUST NOT be fast-skipped or dropped!)
    _write_jsonl(
        proj_dir / f"{active_sid}.jsonl",
        [
            {"type": "api-request-route", "timestamp": ts, "sessionId": active_sid, "route": "primary"},
            {"type": "session-owner", "timestamp": ts, "sessionId": active_sid, "owner": "cli"},
            {"type": "derived-from", "timestamp": ts, "sessionId": active_sid},
            {"type": "cost-state", "timestamp": ts, "sessionId": active_sid, "usd": 0.01},
            {
                "type": "user",
                "uuid": "u1",
                "timestamp": ts,
                "sessionId": active_sid,
                "cwd": "/tmp/drift",
                "message": {"role": "user", "content": "start drift check"},
            },
            {
                "uuid": "a1",
                "parentUuid": "u1",
                "timestamp": ts,
                "sessionId": active_sid,
                "cwd": "/tmp/drift",
                "requestId": "req-1",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "text", "text": "calling tool with nested api-request payload"},
                        {
                            "type": "tool_use",
                            "id": "tool-api-1",
                            "name": "CustomTool",
                            "input": {"type": "api-request", "endpoint": "/v1/check"},
                        },
                    ],
                },
                "type": "assistant",
            },
            {
                "type": "user",
                "uuid": "u-mixed",
                "parentUuid": "a1",
                "timestamp": ts2,
                "sessionId": active_sid,
                "cwd": "/tmp/drift",
                "toolUseResult": {"exitCode": 0},
                "message": {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "tool_use_id": "tool-api-1", "content": "done"},
                        {"type": "text", "text": "mixed-tool-result-text-needle"},
                    ],
                },
            },
        ],
    )

    # Empty leftover live subagent dir alongside archived subagent `.jsonl.zst` (must NOT shadow!)
    (proj_dir / active_sid / "subagents").mkdir(parents=True, exist_ok=True)
    arch_sub = (
        archive_dir
        / "claude"
        / "projects"
        / proj_slug
        / active_sid
        / "subagents"
        / "agent-arch1.jsonl.zst"
    )
    arch_sub.parent.mkdir(parents=True, exist_ok=True)
    with open_zstd_writer(arch_sub) as zfh:
        zfh.write(
            (
                json.dumps(
                    {
                        "type": "user",
                        "uuid": "sub-u1",
                        "timestamp": ts,
                        "sessionId": active_sid,
                        "cwd": "/tmp/drift",
                        "message": {"role": "user", "content": "archived-subagent-visible-needle"},
                    }
                )
                + "\n"
            ).encode("utf-8")
        )
    (arch_sub.with_name("agent-arch1.meta.json")).write_text(
        json.dumps({"agentType": "research"}), encoding="utf-8"
    )

    # Ghost session 1: old Sept turn + timestamp-less metadata append today (mtime bumped!)
    _write_jsonl(
        proj_dir / f"{ghost_sid}.jsonl",
        [
            {
                "type": "user",
                "uuid": "old-u1",
                "timestamp": old_ts,
                "sessionId": ghost_sid,
                "cwd": "/tmp/drift",
                "message": {"role": "user", "content": "ancient sept task"},
            },
            {"type": "api-request-route", "sessionId": ghost_sid, "route": "fallback"},
            {"type": "session-owner", "sessionId": ghost_sid, "owner": "cli"},
        ],
    )
    # Ghost session 2: old Sept turn + timestamped metadata-only line in today's window
    _write_jsonl(
        proj_dir / f"{ghost_ts_sid}.jsonl",
        [
            {
                "type": "user",
                "uuid": "old-u2",
                "timestamp": old_ts,
                "sessionId": ghost_ts_sid,
                "cwd": "/tmp/drift",
                "message": {"role": "user", "content": "ancient sept task 2"},
            },
            {"type": "cost-state", "timestamp": ts, "sessionId": ghost_ts_sid, "usd": 0.0},
            {"type": "session-owner", "timestamp": ts, "sessionId": ghost_ts_sid},
        ],
    )
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. Evidence mode: status=complete, zero unknown_records, NO ghost sessions, archived subagent visible!
    ev_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--archive-dir",
            str(archive_dir),
            "--format",
            "json",
        ]
    )
    ev = claude_module.Collector(ev_args).build()
    assert ev["diagnostics"]["status"] == "complete"
    assert ev["diagnostics"]["sources"]["sessions"]["unknown_records"] == 0
    assert [s["id"] for s in ev["sessions"]] == [active_sid]
    # Assistant tool_use with nested `{"type":"api-request"}` AND mixed user text turn were both preserved!
    turn_texts = [t["prompt"]["text"] for t in ev["turns"]]
    assert any("mixed-tool-result-text-needle" in txt for txt in turn_texts)
    assert any("archived-subagent-visible-needle" in txt for txt in turn_texts)
    assert any("CustomTool" in t["tool_calls_by_name"] for t in ev["turns"])

    # 2. Locate mode finds BOTH the mixed user text AND the nested api-request assistant text AND archived subagent!
    for needle in (
        "mixed-tool-result-text-needle",
        "nested api-request payload",
        "archived-subagent-visible-needle",
    ):
        loc_args = claude_module.parse_args(
            [
                "--mode",
                "locate",
                "--scope",
                "global",
                "--match",
                needle,
                "--start",
                "2026-12-05",
                "--end",
                "2026-12-05",
                "--now",
                "2026-12-06T10:00:00+01:00",
                "--home",
                str(home),
                "--claude-home",
                str(claude_home),
                "--archive-dir",
                str(archive_dir),
                "--format",
                "json",
            ]
        )
        loc = claude_module.Collector(loc_args).build()
        assert [c["session_id"] for c in loc["locator"]["candidates"]] == [active_sid]

    # 3. Direct read AND evidence reader preserve assistant nested `api-request` AND mixed user text + tool exit code!
    rd_args = claude_module.parse_args(
        [
            "--mode",
            "read",
            "--session-id",
            active_sid,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--archive-dir",
            str(archive_dir),
            "--format",
            "json",
        ]
    )
    rd = claude_module.read_session_direct(rd_args)
    assert any("nested api-request payload" in r.get("text", "") for r in rd["records"])
    assert any("mixed-tool-result-text-needle" in r.get("text", "") for r in rd["records"])
    custom_tool = next(
        r["tool"] for r in rd["records"] if r["role"] == "tool" and r["tool"]["tool"] == "CustomTool"
    )
    assert custom_tool["exit_code"] == 0

    ev_path = tmp_path / "drift-ev.json"
    ev_path.write_text(json.dumps(ev), encoding="utf-8")
    ev_page = claude_reader_module.read_page(ev_path, session_id=active_sid, agent_id="main")
    assert any("mixed-tool-result-text-needle" in r.get("text", "") for r in ev_page["records"])

    # 4. Duplicate session ID in two project dirs raises ambiguity on explicit read/evidence, warns on range scan!
    dup_sid = "dddddddd-1111-2222-3333-444444444444"
    for slug in ("-tmp-proj-alpha", "-tmp-proj-beta"):
        _write_jsonl(
            claude_home / "projects" / slug / f"{dup_sid}.jsonl",
            [
                {
                    "type": "user",
                    "uuid": f"u-{slug}",
                    "timestamp": ts,
                    "sessionId": dup_sid,
                    "cwd": "/tmp/drift",
                    "message": {"role": "user", "content": f"copy in {slug}"},
                }
            ],
        )
    dup_rd_args = claude_module.parse_args(
        [
            "--mode",
            "read",
            "--session-id",
            dup_sid,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    with pytest.raises(ValueError, match="session_id_ambiguous"):
        claude_module.read_session_direct(dup_rd_args)

    dup_ev_sel_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "session",
            "--session-id",
            dup_sid,
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    with pytest.raises(ValueError, match="session_id_ambiguous"):
        claude_module.Collector(dup_ev_sel_args).build()

    dup_range = claude_module.Collector(ev_args).build()
    assert dup_range["diagnostics"]["status"] == "partial"
    assert "duplicate_session_id_across_projects" in dup_range["diagnostics"]["sources"]["sessions"]["warnings"]


def test_claude_reader_bounded_span_honesty_exclude_scope_match_and_pagination(
    claude_module: ModuleType,
    claude_reader_module: ModuleType,
    tmp_path: Path,
    monkeypatch,
) -> None:
    import pytest

    home = tmp_path / "home"
    claude_home = home / ".claude"
    archive_dir = tmp_path / "arch"
    archive_dir.mkdir()
    ts = "2026-12-05T13:00:00.000Z"

    sid_a = "aaaaaaaa-1111-2222-3333-444444444444"
    sid_b = "bbbbbbbb-1111-2222-3333-444444444444"
    proj_a = str(home / "repos" / "proj-a")
    proj_b = str(home / "repos" / "proj-b")

    long_body = ("A" * 6200) + " deep-needle-after-4000 " + ("B" * 1000)
    _write_jsonl(
        claude_home / "projects" / "-tmp-proj-a" / f"{sid_a}.jsonl",
        [
            {
                "type": "user",
                "uuid": "ua1",
                "timestamp": ts,
                "sessionId": sid_a,
                "cwd": proj_a,
                "message": {"role": "user", "content": long_body},
            },
            {
                "type": "assistant",
                "uuid": "aa1",
                "parentUuid": "ua1",
                "timestamp": ts,
                "sessionId": sid_a,
                "cwd": proj_a,
                "requestId": "ra1",
                "message": {
                    "role": "assistant",
                    "content": [{"type": "text", "text": "second record deep-needle-after-4000"}],
                },
            },
        ],
    )
    _write_jsonl(
        claude_home / "projects" / "-tmp-proj-b" / f"{sid_b}.jsonl",
        [
            {
                "type": "user",
                "uuid": "ub1",
                "timestamp": ts,
                "sessionId": sid_b,
                "cwd": proj_b,
                "message": {"role": "user", "content": "project B session"},
            }
        ],
    )
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 1. `read_claude_evidence.py` bounded_span_extent honesty (>16 MiB threshold simulated via monkeypatch)
    ev_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    ev_data = claude_module.Collector(ev_args).build()
    ev_path = tmp_path / "ev-honesty.json"
    ev_path.write_text(json.dumps(ev_data), encoding="utf-8")

    monkeypatch.setattr(claude_reader_module, "LARGE_FILE_PREFIX_THRESHOLD", 10)
    bounded = claude_reader_module.read_page(ev_path, session_id=sid_a, verify_full_prefix=False)
    assert bounded["integrity"] == "unverified_prefix_bounded_span"
    assert bounded["verified_sources"][0]["verification_mode"] == "bounded_span_extent"
    assert bounded["verified_sources"][0]["sha256_read_bytes"] is None
    assert len(bounded["verified_sources"][0]["sha256_span_bytes"]) == 64

    verified = claude_reader_module.read_page(ev_path, session_id=sid_a, verify_full_prefix=True)
    assert verified["integrity"] == "verified_captured_prefix"
    assert verified["verified_sources"][0]["verification_mode"] == "full_prefix_sha256"
    assert len(verified["verified_sources"][0]["sha256_read_bytes"]) == 64

    # 2. `--exclude-session-id` (repeatable) excludes sessions in `evidence` and rejects in direct `read`
    ev_excl_args = claude_module.parse_args(
        [
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--exclude-session-id",
            sid_a,
            "--exclude-session-id",
            sid_b[:8],
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ]
    )
    ev_excl = claude_module.Collector(ev_excl_args).build()
    assert ev_excl["sessions"] == []

    excl_read = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            sid_a,
            "--exclude-session-id",
            sid_a,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert excl_read.returncode == 2
    assert "session_id_excluded" in excl_read.stderr

    # 3. `--scope project --project-root` enforced in direct `--mode read` (exit 2 outside project, 0 inside)
    wrong_proj = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            sid_a,
            "--scope",
            "project",
            "--project-root",
            proj_b,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert wrong_proj.returncode == 2
    assert "session_outside_project_scope" in wrong_proj.stderr

    right_proj = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            sid_a,
            "--scope",
            "project",
            "--project-root",
            proj_a,
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert right_proj.returncode == 0

    # 4. `read --match` runs BEFORE 4,000-char truncation and excerpts around the match + preserves NEXT flags!
    match_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            sid_a,
            "--match",
            "deep-needle-after-4000",
            "--agent-id",
            "main",
            "--text-only",
            "--offset",
            "0",
            "--limit",
            "1",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--archive-dir",
            str(archive_dir),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    match_data = json.loads(match_proc.stdout)
    assert match_data["summary"]["total_records"] == 2
    rec0 = match_data["records"][0]
    assert len(rec0["text"]) <= 4000
    assert "deep-needle-after-4000" in rec0["text"]
    assert rec0["truncated"] is True

    assert match_data["next_commands"]
    next_cmd = match_data["next_commands"][0]
    for expected_flag in (
        "--offset 1",
        "--limit 1",
        "--match deep-needle-after-4000",
        "--agent-id main",
        "--text-only",
        "--claude-home",
        "--home",
        "--archive-dir",
    ):
        assert expected_flag in next_cmd
    assert "NEXT:" in match_proc.stderr
    assert "--text-only" in match_proc.stderr

    # 5. Reject `--limit <= 0` and `--offset < 0` with exit 2 (`invalid_pagination`)
    for bad_args in (["--limit", "0"], ["--limit", "-5"], ["--offset", "-1"]):
        bad_proc = subprocess.run(
            [
                sys.executable,
                str(CLAUDE_SCRIPT),
                "--mode",
                "read",
                "--session-id",
                sid_a,
                *bad_args,
                "--home",
                str(home),
                "--claude-home",
                str(claude_home),
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode == 2
        assert "invalid_pagination" in bad_proc.stderr

    with pytest.raises(claude_reader_module.ReaderError, match="invalid_pagination"):
        claude_reader_module.read_page(ev_path, session_id=sid_a, offset=-1, limit=10)
    with pytest.raises(claude_reader_module.ReaderError, match="invalid_pagination"):
        claude_reader_module.read_page(ev_path, session_id=sid_a, offset=0, limit=0)

    # 6. `--offset 99999` returns an empty page cleanly (JSON, Markdown, and evidence reader — zero crash!)
    for fmt in ("json", "markdown"):
        far_proc = subprocess.run(
            [
                sys.executable,
                str(CLAUDE_SCRIPT),
                "--mode",
                "read",
                "--session-id",
                sid_a,
                "--offset",
                "99999",
                "--limit",
                "10",
                "--home",
                str(home),
                "--claude-home",
                str(claude_home),
                "--format",
                fmt,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        if fmt == "json":
            far_data = json.loads(far_proc.stdout)
            assert far_data["records"] == []
            assert far_data["page"]["next_offset"] is None
            assert far_data["pagination"]["has_more"] is False

    ev_far = claude_reader_module.read_page(ev_path, session_id=sid_a, offset=99999, limit=10)
    assert ev_far["records"] == []
    assert ev_far["page"]["next_offset"] is None


def test_claude_wave3_format_text_and_matchless_locate(tmp_path: Path) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    proj_dir = claude_home / "projects" / "-tmp-wave3"
    claude_home.mkdir(parents=True, exist_ok=True)
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # Create 30 in-window sessions (10:00..10:29 UTC) + 2 out-of-window sessions.
    in_window_sids: list[str] = []
    for idx in range(30):
        sid = f"{idx + 1:08x}-1111-2222-3333-444444444444"
        in_window_sids.append(sid)
        ts = f"2026-12-05T10:{idx:02d}:00.000Z"
        _write_jsonl(
            proj_dir / f"{sid}.jsonl",
            [
                {"type": "custom-title", "customTitle": f"Session {idx:02d} title", "sessionId": sid},
                {
                    "type": "user",
                    "uuid": f"u-{idx}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/wave3",
                    "message": {"role": "user", "content": f"Prompt for session {idx:02d} " + ("pad " * 80)},
                },
                {
                    "type": "assistant",
                    "uuid": f"a-{idx}",
                    "parentUuid": f"u-{idx}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/wave3",
                    "requestId": f"req-{idx}",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": f"Reply for session {idx:02d}"},
                            {
                                "type": "tool_use",
                                "id": f"tool-{idx}",
                                "name": "Bash",
                                "input": {"command": "pytest -q", "cwd": "/tmp/wave3"},
                            },
                        ],
                    },
                },
                {
                    "type": "user",
                    "uuid": f"tr-{idx}",
                    "parentUuid": f"a-{idx}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/wave3",
                    "toolUseResult": {"exitCode": 0},
                    "message": {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": f"tool-{idx}", "content": "ok"}],
                    },
                },
            ],
        )

    for old_idx in range(2):
        old_sid = f"f{old_idx:07x}-1111-2222-3333-444444444444"
        _write_jsonl(
            proj_dir / f"{old_sid}.jsonl",
            [
                {
                    "type": "user",
                    "uuid": f"old-u-{old_idx}",
                    "timestamp": "2026-12-01T08:00:00.000Z",
                    "sessionId": old_sid,
                    "cwd": "/tmp/wave3",
                    "message": {"role": "user", "content": "out of window"},
                }
            ],
        )

    # 1. Matchless `--mode locate --format json`: newest-first, capped at 25, candidate_count=30, <15 KB, no raw turns.
    loc_json_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "locate",
            "--scope",
            "global",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert len(loc_json_proc.stdout.encode("utf-8")) < 15_000
    loc_data = json.loads(loc_json_proc.stdout)
    assert loc_data["locator"]["candidate_count"] == 30
    cands = loc_data["locator"]["candidates"]
    assert len(cands) == 25
    # Newest session (idx=29 -> 10:29) comes first, idx=5 -> 10:05 is 25th.
    assert cands[0]["session_id"] == in_window_sids[-1]
    assert cands[-1]["session_id"] == in_window_sids[5]
    assert all(c["hit_count"] == 0 for c in cands)
    assert all("turns" not in c for c in cands)

    # 2. Matchless `--mode locate --format text`: compact plain text, header + newest session, empty stderr.
    loc_txt_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "locate",
            "--scope",
            "global",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "text",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert loc_txt_proc.stderr == ""
    assert loc_txt_proc.stdout.startswith("[claude|locate|complete]")
    assert "matched=30 shown=25" in loc_txt_proc.stdout
    assert in_window_sids[-1] in loc_txt_proc.stdout
    assert "Session 29 title" in loc_txt_proc.stdout
    assert "NEXT:" in loc_txt_proc.stdout

    # 3. `--mode read --format text`: renders user, assistant, and tool records via format_read_records_text.
    newest_sid = in_window_sids[-1]
    rd_txt_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            newest_sid,
            "--limit",
            "2",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "text",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert rd_txt_proc.stderr == ""
    assert rd_txt_proc.stdout.startswith(f"[claude|read|complete] session={newest_sid} records=1-2/3")
    assert "USER: Prompt for session 29" in rd_txt_proc.stdout
    assert "ASSISTANT: Reply for session 29" in rd_txt_proc.stdout
    assert "NEXT:" in rd_txt_proc.stdout
    assert "--format text" in rd_txt_proc.stdout

    # Page 2 renders the Bash tool outline with exit code cleanly in plain text.
    rd_txt_p2 = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            newest_sid,
            "--offset",
            "2",
            "--limit",
            "2",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "text",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "TOOL: Bash:pytest(rc=0)" in rd_txt_p2.stdout
    assert "NEXT:" not in rd_txt_p2.stdout

    # 4. `--mode evidence --format text`: compact session summary lines.
    ev_txt_proc = subprocess.run(
        [
            sys.executable,
            str(CLAUDE_SCRIPT),
            "--mode",
            "evidence",
            "--scope",
            "global",
            "--no-git",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--home",
            str(home),
            "--claude-home",
            str(claude_home),
            "--format",
            "text",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert ev_txt_proc.stderr == ""
    assert ev_txt_proc.stdout.startswith("[claude|evidence|complete]")
    assert "sessions=30" in ev_txt_proc.stdout
    assert f"- [claude] {in_window_sids[0]}" in ev_txt_proc.stdout


def test_claude_wave3_read_tail_kinds_and_regex(tmp_path: Path) -> None:
    home = tmp_path / "home"
    claude_home = home / ".claude"
    sid = "cccccccc-1111-2222-3333-444444444444"
    proj_dir = claude_home / "projects" / "-tmp-ergo"
    claude_home.mkdir(parents=True, exist_ok=True)
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # Build 5 turns -> 15 records total (5 user, 5 assistant, 5 tool).
    rows: list[dict] = []
    for i in range(1, 6):
        ts = f"2026-12-05T11:0{i}:00.000Z"
        user_text = (
            ("Z" * 5200) + f" code ERR-40{i} deep-regex-target " + ("Q" * 500)
            if i == 4
            else f"User turn {i} code ERR-20{i}"
        )
        rows.extend(
            [
                {
                    "type": "user",
                    "uuid": f"u-{i}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/ergo",
                    "message": {"role": "user", "content": user_text},
                },
                {
                    "type": "assistant",
                    "uuid": f"a-{i}",
                    "parentUuid": f"u-{i}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/ergo",
                    "requestId": f"req-{i}",
                    "message": {
                        "role": "assistant",
                        "content": [
                            {"type": "text", "text": f"Assistant reply {i} status OK-{i}"},
                            {
                                "type": "tool_use",
                                "id": f"tool-{i}",
                                "name": "Bash",
                                "input": {"command": "git status" if i % 2 else "cargo test", "cwd": "/tmp/ergo"},
                            },
                        ],
                    },
                },
                {
                    "type": "user",
                    "uuid": f"tr-{i}",
                    "parentUuid": f"a-{i}",
                    "timestamp": ts,
                    "sessionId": sid,
                    "cwd": "/tmp/ergo",
                    "toolUseResult": {"exitCode": 0 if i < 5 else 1},
                    "message": {
                        "role": "user",
                        "content": [{"type": "tool_result", "tool_use_id": f"tool-{i}", "content": "done"}],
                    },
                },
            ]
        )
    _write_jsonl(proj_dir / f"{sid}.jsonl", rows)

    def _run_read(*extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(CLAUDE_SCRIPT),
                "--mode",
                "read",
                "--session-id",
                sid,
                "--home",
                str(home),
                "--claude-home",
                str(claude_home),
                "--format",
                "json",
                *extra,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. `--tail 4`: returns exact last 4 of 15 records with offset=11, limit=4, has_more=False.
    tail_proc = _run_read("--tail", "4")
    assert tail_proc.returncode == 0
    tail_data = json.loads(tail_proc.stdout)
    assert tail_data["summary"]["total_records"] == 15
    assert tail_data["summary"]["offset"] == 11
    assert tail_data["summary"]["limit"] == 4
    assert tail_data["pagination"]["offset"] == 11
    assert tail_data["pagination"]["limit"] == 4
    assert tail_data["pagination"]["has_more"] is False
    assert tail_data["page"]["next_offset"] is None
    assert tail_data["next_commands"] == []
    assert [r["role"] for r in tail_data["records"]] == ["tool", "user", "assistant", "tool"]
    assert tail_data["records"][-1]["tool"]["exit_code"] == 1

    # `--tail` larger than total clamps offset to 0 cleanly.
    tail_big = json.loads(_run_read("--tail", "50", "--kinds", "user").stdout)
    assert tail_big["summary"]["total_records"] == 5
    assert tail_big["summary"]["offset"] == 0
    assert tail_big["summary"]["limit"] == 50
    assert tail_big["pagination"]["has_more"] is False
    assert len(tail_big["records"]) == 5

    # 2. `--kinds user`: filters BEFORE counting & paginating, and preserves `--kinds` in NEXT.
    kinds_proc = _run_read("--kinds", "user", "--limit", "2")
    assert kinds_proc.returncode == 0
    kinds_data = json.loads(kinds_proc.stdout)
    assert kinds_data["summary"]["total_records"] == 5
    assert [r["role"] for r in kinds_data["records"]] == ["user", "user"]
    assert kinds_data["pagination"]["has_more"] is True
    assert "--kinds user" in kinds_data["next_commands"][0]

    # Comma-separated & repeatable `--kinds` + `--tail` compose cleanly.
    kinds_tail = json.loads(_run_read("--kinds", "user,assistant", "--tail", "2").stdout)
    assert kinds_tail["summary"]["total_records"] == 10
    assert kinds_tail["summary"]["offset"] == 8
    assert [r["role"] for r in kinds_tail["records"]] == ["user", "assistant"]
    assert "User turn 5" in kinds_tail["records"][0]["text"]

    # 3. `--regex`: matches regex patterns case-insensitively (including >4000-char excerpt centering)
    #    and preserves `--regex` in NEXT.
    regex_proc = _run_read("--regex", "--match", r"err-[24]0[24]", "--limit", "1")
    assert regex_proc.returncode == 0
    regex_data = json.loads(regex_proc.stdout)
    assert regex_data["summary"]["total_records"] == 2
    assert "ERR-202" in regex_data["records"][0]["text"]
    assert "--regex" in regex_data["next_commands"][0]
    assert "--match" in regex_data["next_commands"][0]

    # Page 2 verifies >4000-char regex excerpt centering hits ERR-404 after offset 5200.
    regex_p2 = json.loads(_run_read("--regex", "--match", r"err-[24]0[24]", "--offset", "1", "--limit", "1").stdout)
    assert "ERR-404" in regex_p2["records"][0]["text"]
    assert regex_p2["records"][0]["truncated"] is True

    # `--regex` + `--tail` with tool outlines preserves exit_code matching and bounded tail.
    regex_tail_tools = json.loads(_run_read("--kinds", "tool", "--regex", "--match", r"cargo\s+test", "--tail", "1").stdout)
    assert regex_tail_tools["summary"]["total_records"] == 2
    assert regex_tail_tools["summary"]["offset"] == 1
    assert len(regex_tail_tools["records"]) == 1
    assert regex_tail_tools["records"][0]["tool"]["cmd"] == "cargo test"

    # 4. Validation exit-2 checks: `--tail <= 0`, invalid `--kinds`, invalid `--regex`.
    for bad_flags in (
        ["--tail", "0"],
        ["--tail", "-3"],
        ["--kinds", "invalid_kind"],
        ["--regex", "--match", "[unclosed"],
    ):
        bad_proc = _run_read(*bad_flags)
        assert bad_proc.returncode == 2, f"Expected exit 2 for {bad_flags}, got {bad_proc.returncode}"
