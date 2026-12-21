"""Comprehensive tests for hardened `agy-session-analysis`:
- 4-class taxonomy (`interactive_tui`, `top_level_non_tui`, `subagent` depth>=2, `headless_batch`)
- `$HOME` leak fix in `--scope project` + strictly scoped history entries
- Hard exit-2 rejection of unknown `--sources` (e.g. `sessions`)
- Zero-TS / 0-step IDLE stubs filtered out of `missing_transcript_count` (status=`complete`)
- `ERROR_MESSAGE` + `.system_generated/swarm/board.jsonl` parsing
- Generic batch clustering (no hardcoded private strings!) + 3-sample clustering (no L813 break bug)
- Slim `--mode locate` (<30 KB) & unified `--mode read` (Shell-Arg-Ban + 3-Tier privacy)
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGY_SCRIPT = (
    REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"
)


def _create_agy_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    home = tmp_path / "home"
    proj_a = home / "gitlab" / "proj-a"
    proj_b = home / "gitlab" / "proj-b"
    proj_a.mkdir(parents=True)
    proj_b.mkdir(parents=True)

    agy_home = home / ".gemini" / "antigravity-cli"
    agy_home.mkdir(parents=True)
    db_path = agy_home / "conversation_summaries.db"

    ts = "2026-12-05T10:00:00+00:00"
    ts_ms = int(datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc).timestamp() * 1000)

    con = sqlite3.connect(db_path)
    con.execute(
        """CREATE TABLE conversation_summaries (
            conversation_id TEXT PRIMARY KEY,
            title TEXT,
            preview TEXT,
            step_count INTEGER,
            last_modified_time TEXT,
            workspace_uris TEXT,
            status TEXT,
            source TEXT,
            agent_name TEXT,
            parent_conversation_id TEXT,
            nesting_depth INTEGER,
            last_user_input_time TEXT,
            last_user_input_step_index INTEGER
        )"""
    )
    rows = [
        # 1. Interactive TUI in $HOME that DOES touch proj-a -> MUST appear in project=proj-a!
        ("conv-home-touches-a", "Work on A from HOME", "", 10, ts, json.dumps([f"file://{home}"]), "IDLE", "cli", "", "", 0, ts, 1),
        # 2. Interactive TUI in $HOME that ONLY touches proj-b -> MUST NOT leak into project=proj-a!
        ("conv-home-only-b", "Work on B from HOME", "", 10, ts, json.dumps([f"file://{home}"]), "IDLE", "cli", "", "", 0, ts, 1),
        # 3. Zero-TS / 0-step IDLE tab stub in history without transcript -> filtered as zero_ts_stub!
        ("conv-zero-stub", "", "", 0, "0001-01-01T00:00:00Z", json.dumps([f"file://{proj_a}"]), "IDLE", "cli", "", "", 0, "0001-01-01T00:00:00Z", 0),
        # 4. Top-level non-TUI programmatic run (not in history, agent_name='') -> top_level_non_tui!
        ("conv-top-non-tui", "Programmatic Run", "", 12, ts, json.dumps([f"file://{proj_a}"]), "IDLE", "api", "", "", 0, ts, 1),
        # 5. Depth-1 subagent & Depth-2 nested subagent of conv-home-touches-a
        ("conv-sub-d1", "Sub D1", "", 5, ts, json.dumps([f"file://{proj_a}"]), "IDLE", "cli", "research", "conv-home-touches-a", 1, ts, 1),
        ("conv-sub-d2", "Sub D2", "", 3, ts, json.dumps([f"file://{proj_a}"]), "IDLE", "cli", "self", "conv-sub-d1", 2, ts, 1),
        # 6. Headless batch runs (not in history, agent_name='worker')
        ("conv-batch-1", "Batch 1", "", 4, ts, json.dumps([f"file://{proj_a}"]), "IDLE", "cli", "worker", "", 0, ts, 1),
        ("conv-batch-2", "Batch 2", "", 4, ts, json.dumps([f"file://{proj_a}"]), "IDLE", "cli", "worker", "", 0, ts, 1),
    ]
    con.executemany(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    con.commit()
    con.close()

    # history.jsonl contains interactive sessions + an unrelated workspace entry for proj-b
    hist_rows = [
        {"conversationId": "conv-home-touches-a", "timestamp": ts_ms, "workspace": str(home), "display": "Inspect proj-a"},
        {"conversationId": "conv-home-only-b", "timestamp": ts_ms, "workspace": str(proj_b), "display": "Unrelated proj-b history"},
        {"conversationId": "conv-zero-stub", "timestamp": ts_ms, "workspace": str(proj_a), "display": ""},
    ]
    (agy_home / "history.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in hist_rows), encoding="utf-8"
    )

    def _write_tr(cid: str, entries: list[dict]) -> None:
        p = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")

    _write_tr(
        "conv-home-touches-a",
        [
            {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Fix needle-agy-99 with SMTP_PASSWORD=Hidden99!</USER_REQUEST>"},
            {
                "type": "PLANNER_RESPONSE",
                "created_at": ts,
                "model": "gemini-test",
                "content": "Updated proj-a cleanly.",
                "tool_calls": [
                    {"name": "edit_file", "arguments": {"Path": f"{proj_a}/main.py"}},
                    {"name": "run_command", "arguments": {"CommandLine": "curl -u bob:TopSecret https://api.local"}},
                ],
            },
            {"type": "ERROR_MESSAGE", "created_at": ts, "content": "Transient timeout during probe"},
        ],
    )
    # Swarm board inside conv-home-touches-a
    swarm_board = agy_home / "brain" / "conv-home-touches-a" / ".system_generated" / "swarm" / "board.jsonl"
    swarm_board.parent.mkdir(parents=True, exist_ok=True)
    swarm_board.write_text(
        json.dumps({"author": "worker-1", "timestamp": ts, "body": "Swarm checkpoint verified."}) + "\n",
        encoding="utf-8",
    )

    _write_tr(
        "conv-home-only-b",
        [
            {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Only touch proj-b</USER_REQUEST>"},
            {
                "type": "PLANNER_RESPONSE",
                "created_at": ts,
                "content": "Touched proj-b.",
                "tool_calls": [{"name": "edit_file", "arguments": {"Path": f"{proj_b}/other.py"}}],
            },
        ],
    )
    _write_tr(
        "conv-top-non-tui",
        [
            {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Automated verification for needle-agy-99</USER_REQUEST>"},
            {"type": "PLANNER_RESPONSE", "created_at": ts, "content": "All checks green."},
        ],
    )
    _write_tr(
        "conv-batch-1",
        [{"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Batch task alpha</USER_REQUEST>"}],
    )
    _write_tr(
        "conv-batch-2",
        [{"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Batch task beta</USER_REQUEST>"}],
    )
    return agy_home, proj_a, proj_b


def test_agy_strict_sources_rejects_unknown_with_exit_2(tmp_path: Path) -> None:
    agy_home, _, _ = _create_agy_fixture(tmp_path)
    proc = subprocess.run(
        [
            sys.executable,
            str(AGY_SCRIPT),
            "--agy-home",
            str(agy_home),
            "--sources",
            "history,sessions,transcripts",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 2
    assert "sessions" in proc.stderr


def test_agy_project_scope_stops_home_leak_and_4class_taxonomy_and_swarm(tmp_path: Path) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)
    proc = subprocess.run(
        [
            sys.executable,
            str(AGY_SCRIPT),
            "--mode",
            "evidence",
            "--scope",
            "project",
            "--project-root",
            str(proj_a),
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--agy-home",
            str(agy_home),
            "--sources",
            "history,summaries,transcripts,subagents,batch,swarm",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert "[agy|evidence|complete]" in proc.stderr

    # 1. Zero-TS stub filtered -> status stays `complete`, missing_transcript_count == 0!
    assert data["diagnostics"]["status"] == "complete"
    assert data["coverage"]["missing_transcript_count"] == 0
    assert data["coverage"]["zero_ts_stubs_filtered"] == 1

    # 2. $HOME-leak prevented: `conv-home-only-b` MUST NOT appear, `conv-home-touches-a` + `conv-top-non-tui` MUST appear!
    by_id = {s["conversation_id"]: s for s in data["sessions"]}
    assert "conv-home-only-b" not in by_id
    assert set(by_id) == {"conv-home-touches-a", "conv-top-non-tui"}
    assert by_id["conv-home-touches-a"]["classification"] == "interactive_tui"
    assert by_id["conv-top-non-tui"]["classification"] == "top_level_non_tui"

    # 3. History strictly scoped: proj-b history entry MUST NOT leak!
    hist_cids = {h["conversation_id"] for h in data["history"]["entries"]}
    assert "conv-home-only-b" not in hist_cids

    # 4. Depth-2 descendant subagent, ERROR_MESSAGE, and swarm board captured!
    sub_ids = {s["conversation_id"] for s in by_id["conv-home-touches-a"]["subagents"]}
    assert sub_ids == {"conv-sub-d1", "conv-sub-d2"}
    assert by_id["conv-home-touches-a"]["error_count"] == 1
    assert by_id["conv-home-touches-a"]["swarm"]["board_posts"] == 1
    assert by_id["conv-home-touches-a"]["swarm"]["board_authors"] == ["worker-1"]

    # 5. Generic batch clustering (2 distinct samples captured, no private strings!)
    assert data["coverage"]["headless_batch_in_range"] == 2
    assert len(data["batch_clusters"]) == 2
    assert all(c["cluster_key"].startswith("batch:worker:proj-a:") for c in data["batch_clusters"])


def test_agy_slim_locate_and_mode_read_with_shell_arg_ban(tmp_path: Path) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)

    # 1. Slim locate (<30 KB, omits full sessions & source_manifest)
    proc_loc = subprocess.run(
        [
            sys.executable,
            str(AGY_SCRIPT),
            "--mode",
            "locate",
            "--scope",
            "project",
            "--project-root",
            str(proj_a),
            "--match",
            "needle-agy-99",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--agy-home",
            str(agy_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    loc = json.loads(proc_loc.stdout)
    assert "sessions" not in loc
    assert "source_manifest" not in loc
    assert loc["locator"]["candidate_count"] == 2

    # 2. Unified `--mode read` reads transcript + swarm board + enforces Shell-Arg-Ban + 3-Tier privacy!
    proc_read = subprocess.run(
        [
            sys.executable,
            str(AGY_SCRIPT),
            "--mode",
            "read",
            "--session-id",
            "conv-home-touches",
            "--agy-home",
            str(agy_home),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    rd = json.loads(proc_read.stdout)
    assert "[agy|read|complete]" in proc_read.stderr
    kinds = [r["kind"] for r in rd["records"]]
    assert kinds == ["user", "assistant", "tool", "tool", "error", "swarm_post"]
    assert "Hidden99!" not in rd["records"][0]["text"]
    assert "[REDACTED:SECRET]" in rd["records"][0]["text"]
    shell_tool = next(r["tool"] for r in rd["records"] if r["kind"] == "tool" and r["tool"]["kind"] == "shell")
    assert shell_tool["cmd"] == "curl"
    assert "TopSecret" not in json.dumps(shell_tool)
    assert "Swarm checkpoint verified." in rd["records"][-1]["text"]
