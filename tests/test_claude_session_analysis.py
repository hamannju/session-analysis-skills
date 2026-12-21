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
