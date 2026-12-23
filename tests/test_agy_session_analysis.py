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

import importlib.util
import io
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AGY_SCRIPT = (
    REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"
)
CORE_PARENT = REPO_ROOT / "core"
if str(CORE_PARENT) not in sys.path:
    sys.path.insert(0, str(CORE_PARENT))

from session_analysis_common import (
    ARCHIVE_META_FILENAME,
    has_zstd_support,
    open_zstd_writer,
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
        ("conv-home-touches-a", "Work on A from HOME", "", 10, ts, json.dumps([home.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
        # 2. Interactive TUI in $HOME that ONLY touches proj-b -> MUST NOT leak into project=proj-a!
        ("conv-home-only-b", "Work on B from HOME", "", 10, ts, json.dumps([home.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
        # 3. Zero-TS / 0-step IDLE tab stub in history without transcript -> filtered as zero_ts_stub!
        ("conv-zero-stub", "", "", 0, "0001-01-01T00:00:00Z", json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, "0001-01-01T00:00:00Z", 0),
        # 4. Top-level non-TUI programmatic run (not in history, agent_name='') -> top_level_non_tui!
        ("conv-top-non-tui", "Programmatic Run", "", 12, ts, json.dumps([proj_a.as_uri()]), "IDLE", "api", "", "", 0, ts, 1),
        # 5. Depth-1 subagent & Depth-2 nested subagent of conv-home-touches-a
        ("conv-sub-d1", "Sub D1", "", 5, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "research", "conv-home-touches-a", 1, ts, 1),
        ("conv-sub-d2", "Sub D2", "", 3, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "self", "conv-sub-d1", 2, ts, 1),
        # 6. Headless batch runs (not in history, agent_name='worker')
        ("conv-batch-1", "Batch 1", "", 4, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "worker", "", 0, ts, 1),
        ("conv-batch-2", "Batch 2", "", 4, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "worker", "", 0, ts, 1),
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


def _load_agy_module() -> Any:
    name = "extract_agy_session_evidence_mod"
    spec = importlib.util.spec_from_file_location(name, AGY_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run_agy(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [sys.executable, str(AGY_SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"AGY CLI failed (rc={proc.returncode}): {args}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _write_agy_tar_zst(
    path: Path,
    cid: str,
    *,
    transcript_bytes: bytes | None,
    swarm_board_bytes: bytes | None = None,
    swarm_roster_bytes: bytes | None = None,
    extra_brain_files: dict[str, bytes] | None = None,
    front_loaded: bool = True,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "schema_version": 1,
        "harness": "agy",
        "session_id": cid,
        "front_loaded": front_loaded,
        "brain_artifacts": [],
    }
    members: list[tuple[str, bytes]] = [
        (ARCHIVE_META_FILENAME, json.dumps(meta).encode("utf-8")),
    ]
    if transcript_bytes is not None:
        members.append((f"brain/{cid}/.system_generated/logs/transcript.jsonl", transcript_bytes))
    if swarm_board_bytes is not None:
        members.append((f"brain/{cid}/.system_generated/swarm/board.jsonl", swarm_board_bytes))
    if swarm_roster_bytes is not None:
        members.append((f"brain/{cid}/.system_generated/swarm/roster.json", swarm_roster_bytes))
    members.append((f"conversations/{cid}.db", b"SQLite format 3\x00" + b"X" * 4096))
    for rel_name, payload in (extra_brain_files or {}).items():
        members.append((f"brain/{cid}/{rel_name}", payload))

    with (
        open_zstd_writer(path, level=3, threads=1) as zfh,
        tarfile.open(fileobj=zfh, mode="w|", format=tarfile.PAX_FORMAT) as tf,
    ):
        for mname, payload in members:
            ti = tarfile.TarInfo(name=mname)
            ti.size = len(payload)
            ti.mtime = 1700000000
            ti.mode = 0o600
            tf.addfile(ti, io.BytesIO(payload))


def test_agy_firewall_sentinel_and_blocked_paths_all_modes(tmp_path: Path, make_symlink) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)

    # 1. `.no-cloud-analysis` inside one brain/<cid> blocks ONLY that conversation in locate/evidence/read.
    sentinel_brain = agy_home / "brain" / "conv-top-non-tui"
    (sentinel_brain / ".no-cloud-analysis").write_text("deny\n", encoding="utf-8")

    # Add a symlinked transcript pointing to a blocked store token (`lohn`) on a new conversation.
    ts = "2026-12-05T10:00:00+00:00"
    blocked_target = tmp_path / "lohn" / "secret_transcript.jsonl"
    blocked_target.parent.mkdir(parents=True)
    blocked_target.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "Confidential needle-agy-99"}) + "\n",
        encoding="utf-8",
    )
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("conv-sym-blocked", "Symlink Blocked", "", 5, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
    )
    con.commit()
    con.close()
    sym_tr = agy_home / "brain" / "conv-sym-blocked" / ".system_generated" / "logs" / "transcript.jsonl"
    sym_tr.parent.mkdir(parents=True)
    make_symlink(sym_tr, blocked_target)

    # Sentinel inside swarm subdir of conv-home-touches-a blocks ONLY swarm board (not transcript).
    (agy_home / "brain" / "conv-home-touches-a" / ".system_generated" / "swarm" / ".no-cloud-analysis").write_text(
        "no swarm\n", encoding="utf-8"
    )

    # Locate & evidence skip conv-top-non-tui and conv-sym-blocked cleanly while returning conv-home-touches-a.
    loc = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--format", "json",
            ]
        ).stdout
    )
    cand_ids = {c["conversation_id"] for c in loc["locator"]["candidates"]}
    assert cand_ids == {"conv-home-touches-a"}
    assert loc["diagnostics"]["transcripts"]["blocked_filtered"] == 2

    ev = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(proj_a),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--format", "json",
            ]
        ).stdout
    )
    assert {s["conversation_id"] for s in ev["sessions"]} == {"conv-home-touches-a"}
    assert ev["sessions"][0]["swarm"] is None

    # Direct `--mode read` rejects sentinel brain dir AND blocked symlink transcript with exit 2!
    rd_sent = _run_agy(
        ["--mode", "read", "--session-id", "conv-top-non-tui", "--agy-home", str(agy_home)],
        check=False,
    )
    assert rd_sent.returncode == 2
    assert "blocked" in rd_sent.stderr.lower()

    rd_sym = _run_agy(
        ["--mode", "read", "--session-id", "conv-sym-blocked", "--agy-home", str(agy_home)],
        check=False,
    )
    assert rd_sym.returncode == 2

    # Direct `--mode read` on conv-home-touches-a succeeds without leaking blocked swarm board!
    rd_ok = json.loads(
        _run_agy(
            ["--mode", "read", "--session-id", "conv-home-touches-a", "--agy-home", str(agy_home)]
        ).stdout
    )
    assert all(r["kind"] != "swarm_post" for r in rd_ok["records"])
    assert rd_ok["session"]["swarm"] is None

    # Blocked archive `.tar.zst` (sentinel in archive subdir) is skipped in locate/evidence and rejected in read!
    if has_zstd_support():
        arch_dir = tmp_path / "arch_fw"
        arch_cid = "conv-arch-sentinel"
        con = sqlite3.connect(agy_home / "conversation_summaries.db")
        con.execute(
            "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (arch_cid, "Archived Sentinel", "", 5, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
        )
        con.commit()
        con.close()
        arch_tar = arch_dir / "agy" / "2026" / "12" / f"{arch_cid}.tar.zst"
        _write_agy_tar_zst(
            arch_tar,
            arch_cid,
            transcript_bytes=(
                json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "Hidden archive needle"}) + "\n"
            ).encode("utf-8"),
        )
        (arch_tar.parent / ".no-cloud-analysis").write_text("deny\n", encoding="utf-8")
        rd_arch_sent = _run_agy(
            ["--mode", "read", "--session-id", arch_cid, "--agy-home", str(agy_home), "--archive-dir", str(arch_dir)],
            check=False,
        )
        assert rd_arch_sent.returncode == 2
        mod = _load_agy_module()
        with pytest.raises(ValueError, match="blocked"):
            mod.read_agy_session(
                agy_home,
                arch_cid,
                include_tool_outline=True,
                match_terms=[],
                page=1,
                page_size=10,
                max_chars_per_record=4000,
                archived_convs={arch_cid: arch_tar},
                archive_root=arch_dir,
            )

    # 2. `.no-cloud-analysis` inside `agy_home` itself blocks ALL modes (`locate`, `evidence`, `read`) with exit 2!
    (agy_home / ".no-cloud-analysis").write_text("stop\n", encoding="utf-8")
    for mode_args in (
        ["--mode", "locate", "--scope", "global", "--start", "2026-12-05", "--end", "2026-12-05"],
        ["--mode", "evidence", "--scope", "global", "--start", "2026-12-05", "--end", "2026-12-05"],
        ["--mode", "read", "--session-id", "conv-home-touches-a"],
    ):
        res = _run_agy([*mode_args, "--agy-home", str(agy_home)], check=False)
        assert res.returncode == 2


def test_agy_title_redaction_touched_paths_sanitization_and_cache_stat_sig(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)
    cache_db = tmp_path / "cache" / "agy.sqlite"
    ts = "2026-12-05T10:00:00+00:00"

    # Put a secret in title and blocked paths in tool calls.
    secret_title = "Fix SMTP_PASSWORD=TitleLeak77! for deploy"
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "UPDATE conversation_summaries SET title = ? WHERE conversation_id = ?",
        (secret_title, "conv-top-non-tui"),
    )
    con.commit()
    con.close()

    tr_path = agy_home / "brain" / "conv-top-non-tui" / ".system_generated" / "logs" / "transcript.jsonl"
    tr_path.write_text(
        "".join(
            json.dumps(e) + "\n"
            for e in [
                {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Check safe-token-42</USER_REQUEST>"},
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": ts,
                    "content": "Checked paths.",
                    "tool_calls": [
                        {"name": "read_file", "arguments": {"Path": f"{proj_a}/safe.py"}},
                        {"name": "read_file", "arguments": {"Path": f"{proj_a}/.env"}},
                        {"name": "read_file", "arguments": {"Path": "/srv/lohn/payroll.csv"}},
                    ],
                },
            ]
        ),
        encoding="utf-8",
    )
    st_tr = tr_path.stat()

    # 1. Locate redacts title, does NOT match the secret in title, and populates cache with stat_sig & sanitized meta!
    loc_secret = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                "--match", "TitleLeak77!",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
            ]
        ).stdout
    )
    assert loc_secret["locator"]["candidate_count"] == 0

    loc_ok = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                "--match", "safe-token-42",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
            ]
        ).stdout
    )
    assert loc_ok["locator"]["candidate_count"] == 1
    assert "TitleLeak77!" not in loc_ok["locator"]["candidates"][0]["title"]
    assert "[REDACTED:SECRET]" in loc_ok["locator"]["candidates"][0]["title"]

    # 2. Evidence & read also redact title!
    ev = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(proj_a),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
            ]
        ).stdout
    )
    ev_row = next(s for s in ev["sessions"] if s["conversation_id"] == "conv-top-non-tui")
    assert "TitleLeak77!" not in ev_row["title"]
    assert "[REDACTED:SECRET]" in ev_row["title"]

    rd = json.loads(
        _run_agy(["--mode", "read", "--session-id", "conv-top-non-tui", "--agy-home", str(agy_home)]).stdout
    )
    assert "TitleLeak77!" not in rd["session"]["title"]
    assert "TitleLeak77!" not in rd["summary"]["title"]

    # 3. Inspect SQLite sidecar cache directly: title redacted, blocked paths dropped, stat_sig (mtime_ns, size, ino) exact!
    con_c = sqlite3.connect(cache_db)
    row_c = con_c.execute(
        "SELECT mtime_ns, size_bytes, ino, title, meta_json, search_text FROM file_index WHERE session_id = ?",
        ("conv-top-non-tui",),
    ).fetchone()
    con_c.close()
    assert row_c is not None
    c_mtime, c_size, c_ino, c_title, c_meta_json, c_search = row_c
    assert (c_mtime, c_size, c_ino) == (st_tr.st_mtime_ns, st_tr.st_size, st_tr.st_ino)
    assert "TitleLeak77!" not in c_title
    assert "TitleLeak77!" not in c_search
    c_meta = json.loads(c_meta_json)
    assert f"{proj_a}/safe.py" in c_meta["touched_paths"]
    assert all(".env" not in p and "lohn" not in p for p in c_meta["touched_paths"])
    assert ".env" not in c_search and "payroll.csv" not in c_search

    # 4. Verify `--mode evidence` passes `include_search_text=False` to `SidecarIndexCache.get_many()`.
    mod = _load_agy_module()
    seen_flags: list[bool] = []
    orig_get_many = mod.SidecarIndexCache.get_many

    def _spy_get_many(self: Any, paths: list[Path], *, include_search_text: bool = True) -> dict[str, Any]:
        seen_flags.append(include_search_text)
        return orig_get_many(self, paths, include_search_text=include_search_text)

    monkeypatch.setattr(mod.SidecarIndexCache, "get_many", _spy_get_many)
    out_file = tmp_path / "ev_spy.json"
    rc = mod.main(
        [
            "--mode", "evidence", "--scope", "project", "--project-root", str(proj_a),
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_home), "--cache-path", str(cache_db),
            "--no-git", "--format", "json", "--output", str(out_file),
        ]
    )
    assert rc == 0
    assert seen_flags == [False]


@pytest.mark.skipif(not has_zstd_support(), reason="no zstd backend available")
def test_agy_corrupt_archive_handled_gracefully_per_conversation(tmp_path: Path) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)
    archive_dir = tmp_path / "archive"
    ts = "2026-12-05T10:00:00+00:00"

    corrupt_cid = "conv-corrupt-arch"
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (corrupt_cid, "Corrupt Archive Session", "", 6, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
    )
    con.commit()
    con.close()

    bad_tar = archive_dir / "agy" / "2026" / "12" / f"{corrupt_cid}.tar.zst"
    bad_tar.parent.mkdir(parents=True)
    bad_tar.write_bytes(b"\x28\xb5\x2f\xfdGARBAGE-CORRUPT-FRAME")

    # Both locate and evidence MUST survive, mark status=partial with diagnostics, and return healthy sessions!
    for mode in ("locate", "evidence"):
        data = json.loads(
            _run_agy(
                [
                    "--mode", mode, "--scope", "project", "--project-root", str(proj_a),
                    "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                    "--agy-home", str(agy_home), "--archive-dir", str(archive_dir),
                    "--no-git", "--format", "json",
                ]
            ).stdout
        )
        assert data["diagnostics"]["status"] == "partial"
        assert data["diagnostics"]["transcripts"]["status"] == "partial"
        assert data["diagnostics"]["transcripts"]["corrupt_or_unreadable"] >= 1
        assert any(corrupt_cid in w for w in data["diagnostics"]["transcripts"]["warnings"])
        if mode == "locate":
            ids = {c["conversation_id"] for c in data["locator"]["candidates"]}
        else:
            ids = {s["conversation_id"] for s in data["sessions"]}
        assert "conv-home-touches-a" in ids

    # Direct `--mode read` on corrupt archive fails cleanly with exit 2 (no Python traceback).
    rd_bad = _run_agy(
        [
            "--mode", "read", "--session-id", corrupt_cid,
            "--agy-home", str(agy_home), "--archive-dir", str(archive_dir),
        ],
        check=False,
    )
    assert rd_bad.returncode == 2
    assert "ERROR:" in rd_bad.stderr
    assert "Traceback" not in rd_bad.stderr


def test_agy_exclude_session_id_and_project_scope_enforcement(tmp_path: Path) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)

    # 1. `--exclude-session-id` filters out sessions, candidates, AND history previews (even in --scope global!).
    ev_global = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "global",
                "--exclude-session-id", "conv-home-touches-a",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--no-git", "--format", "json",
            ]
        ).stdout
    )
    assert "conv-home-touches-a" not in {s["conversation_id"] for s in ev_global["sessions"]}
    assert "conv-home-touches-a" not in {h["conversation_id"] for h in ev_global["history"]["entries"]}
    assert "conv-home-only-b" in {h["conversation_id"] for h in ev_global["history"]["entries"]}

    # 2. `--scope project --project-root <proj_a> --session-id conv-home-only-b` MUST NOT bypass project boundary!
    ev_bypass = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(proj_a),
                "--session-id", "conv-home-only-b",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--no-git", "--format", "json",
            ]
        ).stdout
    )
    assert ev_bypass["sessions"] == []

    loc_bypass = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                "--session-id", "conv-home-only-b",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--format", "json",
            ]
        ).stdout
    )
    assert loc_bypass["locator"]["candidate_count"] == 0

    # 3. Direct `--mode read` enforces `--scope project` AND `--exclude-session-id` (including transitive descendants)!
    rd_oob = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-home-only-b",
            "--scope", "project", "--project-root", str(proj_a),
            "--agy-home", str(agy_home),
        ],
        check=False,
    )
    assert rd_oob.returncode == 2
    assert "outside project scope" in rd_oob.stderr.lower()

    rd_in = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-home-touches-a",
            "--scope", "project", "--project-root", str(proj_a),
            "--agy-home", str(agy_home),
        ]
    )
    assert json.loads(rd_in.stdout)["session"]["conversation_id"] == "conv-home-touches-a"

    rd_ex = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-home-touches-a",
            "--exclude-session-id", "conv-home-touches-a",
            "--agy-home", str(agy_home),
        ],
        check=False,
    )
    assert rd_ex.returncode == 2

    # Transitive descendant of excluded parent is also blocked in direct `--mode read`!
    sub_tr = agy_home / "brain" / "conv-sub-d2" / ".system_generated" / "logs" / "transcript.jsonl"
    sub_tr.parent.mkdir(parents=True)
    sub_tr.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": "2026-12-05T10:00:00Z", "content": "sub work"}) + "\n",
        encoding="utf-8",
    )
    rd_ex_desc = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-sub-d2",
            "--exclude-session-id", "conv-home-touches-a",
            "--agy-home", str(agy_home),
        ],
        check=False,
    )
    assert rd_ex_desc.returncode == 2


@pytest.mark.skipif(not has_zstd_support(), reason="no zstd backend available")
def test_agy_archive_single_decompression_and_swarm_locate_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)
    archive_dir = tmp_path / "archive"
    cache_db = tmp_path / "cache" / "swarm.sqlite"
    ts = "2026-12-05T10:00:00+00:00"

    # 1. Live swarm-only needle is discoverable via cold AND warm locate (and updates invalidate cache!).
    live_board = agy_home / "brain" / "conv-home-touches-a" / ".system_generated" / "swarm" / "board.jsonl"
    live_board.write_text(
        json.dumps({"author": "worker-1", "timestamp": ts, "body": "Live discussion swarm-live-needle-55"}) + "\n",
        encoding="utf-8",
    )
    for _ in range(2):
        loc_live = json.loads(
            _run_agy(
                [
                    "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                    "--match", "swarm-live-needle-55",
                    "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                    "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
                ]
            ).stdout
        )
        assert [c["conversation_id"] for c in loc_live["locator"]["candidates"]] == ["conv-home-touches-a"]

    # Append a new swarm post without modifying transcript.jsonl -> cache must notice board change!
    with live_board.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({"author": "worker-2", "timestamp": ts, "body": "Follow-up swarm-fresh-needle-66"}) + "\n"
        )
    loc_fresh = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
                "--match", "swarm-fresh-needle-66",
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
            ]
        ).stdout
    )
    assert [c["conversation_id"] for c in loc_fresh["locator"]["candidates"]] == ["conv-home-touches-a"]

    # 2. Archived .tar.zst with swarm-only needle is found with ONLY ONE decompression on cold locate!
    arch_cid = "conv-archived-swarm"
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (arch_cid, "Archived Swarm Conv", "", 5, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
    )
    con.commit()
    con.close()

    arch_tar = archive_dir / "agy" / "2026" / "12" / f"{arch_cid}.tar.zst"
    _write_agy_tar_zst(
        arch_tar,
        arch_cid,
        transcript_bytes=(
            json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Regular archived turn</USER_REQUEST>"}) + "\n"
        ).encode("utf-8"),
        swarm_board_bytes=(
            json.dumps({"author": "worker-9", "timestamp": ts, "body": "Archived board swarm-archive-needle-77"}) + "\n"
        ).encode("utf-8"),
    )

    mod = _load_agy_module()
    decompress_calls: list[str] = []
    orig_read_front = mod.read_agy_archive_front

    def _counting_read_front(path: Path, session_id: str, **kwargs: Any) -> Any:
        decompress_calls.append(session_id)
        return orig_read_front(path, session_id, **kwargs)

    monkeypatch.setattr(mod, "read_agy_archive_front", _counting_read_front)

    out_match = tmp_path / "loc_arch_match.json"
    rc = mod.main(
        [
            "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
            "--match", "swarm-archive-needle-77",
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_home), "--archive-dir", str(archive_dir),
            "--no-cache", "--format", "json", "--output", str(out_match),
        ]
    )
    assert rc == 0
    loc_arch = json.loads(out_match.read_text(encoding="utf-8"))
    assert [c["conversation_id"] for c in loc_arch["locator"]["candidates"]] == [arch_cid]
    assert decompress_calls == [arch_cid]

    # Non-matching term also decompresses the archive at most ONCE!
    decompress_calls.clear()
    out_miss = tmp_path / "loc_arch_miss.json"
    rc2 = mod.main(
        [
            "--mode", "locate", "--scope", "project", "--project-root", str(proj_a),
            "--match", "totally-absent-term-999",
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_home), "--archive-dir", str(archive_dir),
            "--no-cache", "--format", "json", "--output", str(out_miss),
        ]
    )
    assert rc2 == 0
    assert json.loads(out_miss.read_text(encoding="utf-8"))["locator"]["candidate_count"] == 0
    assert decompress_calls == [arch_cid]


def test_agy_read_lazy_tools_pre_truncation_match_and_pagination_next(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    agy_home = home / ".gemini" / "antigravity-cli"
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir(parents=True)
    agy_home.mkdir(parents=True)
    ts = "2026-12-05T10:00:00+00:00"
    cid = "conv-read-perf"

    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,55,?,?, 'IDLE','cli','','',0,?,1)",
        (cid, "Read Perf Test", "", ts, json.dumps([home.as_uri()]), ts),
    )
    con.commit()
    con.close()

    # Record 0: 4,600-char user turn with a Tier-1 secret early and benign needle past char 4,200.
    long_prompt = (
        "Start API_KEY=SecretMid999 "
        + ("alpha " * 720)
        + "DEEP-NEEDLE-4500-FOUND "
        + ("omega " * 60)
    )
    assert len(long_prompt) > 4500

    tool_calls = [
        {"name": "run_command", "arguments": {"CommandLine": f"curl -u u:p{i} https://example.local/{i}"}}
        for i in range(40)
    ]
    rows = [
        {"type": "USER_INPUT", "created_at": ts, "content": f"<USER_REQUEST>{long_prompt}</USER_REQUEST>"},
        {"type": "PLANNER_RESPONSE", "created_at": ts, "content": "Reply one", "tool_calls": tool_calls},
        {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Second user turn</USER_REQUEST>"},
        {"type": "PLANNER_RESPONSE", "created_at": ts, "content": "Reply two"},
        {"type": "ERROR_MESSAGE", "created_at": ts, "content": "Final error record"},
    ]
    tr = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True)
    tr.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    # 1. `--mode read --match` matches BEFORE truncation and excerpts around the deep needle!
    rd_deep = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--match", "DEEP-NEEDLE-4500-FOUND",
                "--max-chars-per-record", "300",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_deep["pagination"]["total_records"] == 1
    rec0 = rd_deep["records"][0]
    assert rec0["truncated"] is True
    assert len(rec0["text"]) <= 300
    assert "DEEP-NEEDLE-4500-FOUND" in rec0["text"]
    assert "SecretMid999" not in rec0["text"]

    # Searching for the redacted Tier-1 secret returns 0 records!
    rd_sec = json.loads(
        _run_agy(["--mode", "read", "--session-id", cid, "--match", "SecretMid999", "--agy-home", str(agy_home)]).stdout
    )
    assert rd_sec["pagination"]["total_records"] == 0

    # 2. Invalid pagination values MUST exit 2!
    for bad_args in (
        ["--limit", "0"],
        ["--limit", "-3"],
        ["--offset", "-1"],
        ["--page", "0"],
        ["--page-size", "0"],
    ):
        res = _run_agy(["--mode", "read", "--session-id", cid, "--agy-home", str(agy_home), *bad_args], check=False)
        assert res.returncode == 2, f"Expected exit 2 for {bad_args}"

    # 3. `--offset 1 --limit 2` advances with exact `--offset 3 --limit 2` (ZERO duplicate record!)
    #    and preserves `--text-only`, `--match`, `--agy-home`, `--home`, `--archive-dir`!
    rd_o1 = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--offset", "1", "--limit", "2",
                "--text-only",
                "--home", str(home), "--agy-home", str(agy_home), "--archive-dir", str(archive_dir),
            ]
        ).stdout
    )
    assert rd_o1["pagination"]["offset"] == 1
    assert rd_o1["pagination"]["next_offset"] == 3
    assert [r["text"] for r in rd_o1["records"]] == ["Reply one", "Second user turn"]
    next_cmd = rd_o1["next_commands"][0]
    assert "--offset 3 --limit 2" in next_cmd
    assert "--page 2" not in next_cmd
    assert "--text-only" in next_cmd
    assert f"--agy-home {shlex.quote(str(agy_home))}" in next_cmd
    assert f"--home {shlex.quote(str(home))}" in next_cmd
    assert f"--archive-dir {shlex.quote(str(archive_dir))}" in next_cmd

    # Follow the offset-3 slice: gets ["Reply two", "Final error record"] with ZERO overlap!
    rd_o3 = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--offset", "3", "--limit", "2",
                "--text-only", "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert [r["text"] for r in rd_o3["records"]] == ["Reply two", "Final error record"]
    assert rd_o3["pagination"]["has_more"] is False

    # Also verify `--match` is preserved in NEXT when multiple matching records span pages.
    rd_match_p1 = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--match", "Reply", "--text-only", "--offset", "0", "--limit", "1",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_match_p1["pagination"]["total_records"] == 2
    assert "--offset 1 --limit 1" in rd_match_p1["next_commands"][0]
    assert "--match Reply" in rd_match_p1["next_commands"][0]

    # 4. Lazy `summarize_tool_call`: with 40 tool calls and `--offset 0 --limit 4`, ONLY the slice's tool calls are summarized!
    mod = _load_agy_module()
    tool_sum_calls = 0
    orig_sum = mod.summarize_tool_call

    def _counting_sum(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal tool_sum_calls
        tool_sum_calls += 1
        return orig_sum(*args, **kwargs)

    monkeypatch.setattr(mod, "summarize_tool_call", _counting_sum)
    payload = mod.read_agy_session(
        agy_home,
        cid,
        include_tool_outline=True,
        match_terms=[],
        page=1,
        page_size=4,
        max_chars_per_record=4000,
        offset=0,
    )
    assert payload["pagination"]["total_records"] == 45
    assert len(payload["records"]) == 4
    # Records [0..3] are: user, assistant, tool#0, tool#1 -> ONLY 2 tool calls summarized (not 40)!
    assert tool_sum_calls == 2


def test_agy_uncapped_touched_paths_home_flag_and_no_git(tmp_path: Path) -> None:
    home = tmp_path / "home"
    target_proj = home / "gitlab" / "zzz-target"
    other_proj = home / "gitlab" / "aaa-other"
    target_proj.mkdir(parents=True)
    other_proj.mkdir(parents=True)

    # Create a real git commit inside target_proj to verify `--no-git` and `locate` skip git.
    subprocess.run(["git", "init", "-q"], cwd=target_proj, check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=target_proj, check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=target_proj, check=True)
    (target_proj / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=target_proj, check=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": "2026-12-05T10:30:00+00:00",
        "GIT_COMMITTER_DATE": "2026-12-05T10:30:00+00:00",
    }
    subprocess.run(["git", "commit", "-q", "-m", "target commit"], cwd=target_proj, env=env, check=True)

    agy_home = home / ".gemini" / "antigravity-cli"
    agy_home.mkdir(parents=True)
    ts = "2026-12-05T10:00:00+00:00"
    cid = "conv-many-paths"

    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,160,?,?, 'IDLE','cli','','',0,?,1)",
        (cid, "Many Touched Paths", "", ts, json.dumps([home.as_uri()]), ts),
    )
    con.commit()
    con.close()
    (agy_home / "history.jsonl").write_text("", encoding="utf-8")

    # Touch 150 files alphabetically BEFORE zzz-target/app.py (would have been dropped by old [:100] cap!).
    tcalls = [
        {"name": "read_file", "arguments": {"Path": f"{other_proj}/f_{i:03d}.py"}}
        for i in range(150)
    ]
    tcalls.append({"name": "edit_file", "arguments": {"Path": f"{target_proj}/app.py"}})
    tr = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True)
    tr.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Touch many files</USER_REQUEST>"})
        + "\n"
        + json.dumps({"type": "PLANNER_RESPONSE", "created_at": ts, "content": "Done.", "tool_calls": tcalls})
        + "\n",
        encoding="utf-8",
    )

    # Pass ONLY `--home` (no `--agy-home`!) + `--scope project --project-root <target_proj>` + `--no-git`.
    ev_no_git = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(target_proj),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--home", str(home), "--no-git", "--format", "json",
            ]
        ).stdout
    )
    assert [s["conversation_id"] for s in ev_no_git["sessions"]] == [cid]
    assert ev_no_git["diagnostics"]["git"]["status"] == "skipped"
    assert ev_no_git["git_activity"] == []

    # Without `--no-git`, evidence collects git activity; locate ALWAYS skips git.
    ev_with_git = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(target_proj),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--home", str(home), "--format", "json",
            ]
        ).stdout
    )
    assert ev_with_git["diagnostics"]["git"]["status"] == "ok"
    assert len(ev_with_git["git_activity"]) == 1

    loc = json.loads(
        _run_agy(
            [
                "--mode", "locate", "--scope", "project", "--project-root", str(target_proj),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--home", str(home), "--format", "json",
            ]
        ).stdout
    )
    assert [c["conversation_id"] for c in loc["locator"]["candidates"]] == [cid]
    assert loc["diagnostics"]["git"]["status"] == "skipped"


def test_agy_tier2_suppressed_locate_consistency_and_aborted_empty_stubs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    proj = home / "gitlab" / "demo"
    proj.mkdir(parents=True)
    agy_home = home / ".gemini" / "antigravity-cli"
    agy_home.mkdir(parents=True)
    cache_db = tmp_path / "cache" / "tier2.sqlite"
    ts = "2026-12-05T10:00:00+00:00"

    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    rows = [
        ("conv-tier2", "Tier2 Mixed Record", "", 4, ts, json.dumps([proj.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
        ("conv-aborted-1", "Aborted Click 1", "", 1, ts, json.dumps([proj.as_uri()]), "IDLE", "cli", "", "", 0, ts, 0),
        ("conv-aborted-2", "Aborted Click 2", "", 2, ts, json.dumps([proj.as_uri()]), "IDLE", "cli", "", "", 0, ts, 0),
    ]
    con.executemany("INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()
    (agy_home / "history.jsonl").write_text("", encoding="utf-8")

    tr = agy_home / "brain" / "conv-tier2" / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True)
    tr.write_text(
        "".join(
            json.dumps(e) + "\n"
            for e in [
                {
                    "type": "USER_INPUT",
                    "created_at": ts,
                    "content": "<USER_REQUEST>Ticket benign-coexist-77: Das Passwort ist GeheimesPasswort99</USER_REQUEST>",
                },
                {
                    "type": "USER_INPUT",
                    "created_at": ts,
                    "content": "<USER_REQUEST>Deploy benign-env-88\nSMTP_PASSWORD_PROD=ProdSecret1\nAPI_TOKEN_V2=ProdSecret2</USER_REQUEST>",
                },
            ]
        ),
        encoding="utf-8",
    )

    # 1. Cold AND warm locate match benign terms in Tier-2 suppressed records, NEVER secrets!
    for term in ("benign-coexist-77", "benign-env-88"):
        for _ in range(2):
            loc = json.loads(
                _run_agy(
                    [
                        "--mode", "locate", "--scope", "project", "--project-root", str(proj),
                        "--match", term,
                        "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                        "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
                    ]
                ).stdout
            )
            assert [c["conversation_id"] for c in loc["locator"]["candidates"]] == ["conv-tier2"]

    for secret in ("GeheimesPasswort99", "ProdSecret1", "ProdSecret2"):
        loc_s = json.loads(
            _run_agy(
                [
                    "--mode", "locate", "--scope", "project", "--project-root", str(proj),
                    "--match", secret,
                    "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                    "--agy-home", str(agy_home), "--cache-path", str(cache_db), "--format", "json",
                ]
            ).stdout
        )
        assert loc_s["locator"]["candidate_count"] == 0

    # Cache entry MUST flag `search_truncated=1` and contain zero secrets!
    con_c = sqlite3.connect(cache_db)
    s_text, s_trunc = con_c.execute(
        "SELECT search_text, search_truncated FROM file_index WHERE session_id = ?",
        ("conv-tier2",),
    ).fetchone()
    con_c.close()
    assert s_trunc == 1
    assert "GeheimesPasswort99" not in s_text
    assert "ProdSecret1" not in s_text
    assert "ProdSecret2" not in s_text

    # 2. Aborted empty stubs (`step_count <= 2`, no transcript) go to `aborted_empty_stubs_filtered` (info), status=`complete`!
    ev_aborted = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(proj),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--no-git", "--format", "json",
            ]
        ).stdout
    )
    assert ev_aborted["diagnostics"]["status"] == "complete"
    assert ev_aborted["diagnostics"]["transcripts"]["status"] == "ok"
    assert ev_aborted["diagnostics"]["transcripts"]["aborted_empty_stubs_filtered"] == 2
    assert ev_aborted["coverage"]["aborted_empty_stubs_filtered"] == 2
    assert ev_aborted["coverage"]["missing_transcript_count"] == 0
    assert any(
        item["code"] == "aborted_empty_stubs_filtered" and item["severity"] == "info" and item["count"] == 2
        for item in ev_aborted["diagnostics"]["transcripts"]["info"]
    )

    # 3. Adding a real missing transcript (`step_count > 2`) MUST mark `transcripts.status = "partial"`!
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("conv-real-missing", "Lost Transcript", "", 8, ts, json.dumps([proj.as_uri()]), "IDLE", "cli", "", "", 0, ts, 2),
    )
    con.commit()
    con.close()

    ev_partial = json.loads(
        _run_agy(
            [
                "--mode", "evidence", "--scope", "project", "--project-root", str(proj),
                "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
                "--agy-home", str(agy_home), "--no-git", "--format", "json",
            ]
        ).stdout
    )
    assert ev_partial["diagnostics"]["status"] == "partial"
    assert ev_partial["diagnostics"]["transcripts"]["status"] == "partial"
    assert ev_partial["diagnostics"]["transcripts"]["missing"] == 1
    assert ev_partial["diagnostics"]["transcripts"]["aborted_empty_stubs_filtered"] == 2
    assert ev_partial["coverage"]["missing_transcript_count"] == 1


def test_agy_format_text_all_modes_and_matchless_locate(tmp_path: Path) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)

    # 1. `--format text` in `--mode read` (uses format_read_records_text, no JSON stderr summary)
    rd_txt = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-home-touches-a",
            "--agy-home", str(agy_home), "--format", "text",
        ]
    )
    assert rd_txt.stderr == ""
    assert "[agy|read|complete] session=conv-home-touches-a records=1-6/6" in rd_txt.stdout
    assert "USER:" in rd_txt.stdout
    assert "ASSISTANT:" in rd_txt.stdout
    assert "TOOL:" in rd_txt.stdout
    assert "run_command:curl" in rd_txt.stdout
    assert "TopSecret" not in rd_txt.stdout
    assert "Hidden99!" not in rd_txt.stdout
    assert "SWARM_POST:" in rd_txt.stdout

    # 2. `--format text` in `--mode evidence` (compact session summary lines, no JSON stderr summary)
    ev_txt = _run_agy(
        [
            "--mode", "evidence", "--scope", "project", "--project-root", str(proj_a),
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_home), "--no-git", "--format", "text",
        ]
    )
    assert ev_txt.stderr == ""
    assert "[agy|evidence|complete]" in ev_txt.stdout
    assert "conv-home-touches-a" in ev_txt.stdout
    assert "conv-top-non-tui" in ev_txt.stdout
    assert "NEXT:" in ev_txt.stdout

    # 3. Matchless `--mode locate` with >25 top-level sessions: newest-first, capped at 25, slim (<15 KB)!
    home2 = tmp_path / "bulk_home"
    proj_bulk = home2 / "gitlab" / "bulk-proj"
    proj_bulk.mkdir(parents=True)
    agy_bulk = home2 / ".gemini" / "antigravity-cli"
    agy_bulk.mkdir(parents=True)
    con = sqlite3.connect(agy_bulk / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    hist_lines: list[str] = []
    for i in range(28):
        cid = f"conv-bulk-{i:02d}"
        ts_iso = f"2026-12-05T10:{i:02d}:00+00:00"
        ts_ms = int(datetime(2026, 12, 5, 10, i, tzinfo=timezone.utc).timestamp() * 1000)
        con.execute(
            "INSERT INTO conversation_summaries VALUES (?,?,?,6,?,?, 'IDLE','cli','','',0,?,1)",
            (cid, f"Bulk Session {i:02d}", "", ts_iso, json.dumps([proj_bulk.as_uri()]), ts_iso),
        )
        if i % 2 == 0:
            hist_lines.append(
                json.dumps({"conversationId": cid, "timestamp": ts_ms, "workspace": str(proj_bulk), "display": f"Run {i}"})
            )
        tr = agy_bulk / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
        tr.parent.mkdir(parents=True)
        tr.write_text(
            json.dumps({"type": "USER_INPUT", "created_at": ts_iso, "content": f"<USER_REQUEST>Task {i}</USER_REQUEST>"}) + "\n",
            encoding="utf-8",
        )
    # Add a subagent and headless batch to ensure matchless locate only lists top-level classes.
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,4,?,?, 'IDLE','cli','research','conv-bulk-27',1,?,1)",
        ("conv-bulk-sub", "Subagent", "", "2026-12-05T10:59:00+00:00", json.dumps([proj_bulk.as_uri()]), "2026-12-05T10:59:00+00:00"),
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,4,?,?, 'IDLE','cli','worker','',0,?,1)",
        ("conv-bulk-batch", "Batch", "", "2026-12-05T10:58:00+00:00", json.dumps([proj_bulk.as_uri()]), "2026-12-05T10:58:00+00:00"),
    )
    con.commit()
    con.close()
    (agy_bulk / "history.jsonl").write_text("\n".join(hist_lines) + "\n", encoding="utf-8")

    loc_json_proc = _run_agy(
        [
            "--mode", "locate", "--scope", "project", "--project-root", str(proj_bulk),
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_bulk), "--format", "json",
        ]
    )
    assert len(loc_json_proc.stdout.encode("utf-8")) < 15 * 1024
    loc_data = json.loads(loc_json_proc.stdout)
    assert loc_data["locator"]["candidate_count"] == 28
    cands = loc_data["locator"]["candidates"]
    assert len(cands) == 25
    assert cands[0]["conversation_id"] == "conv-bulk-27"
    assert cands[-1]["conversation_id"] == "conv-bulk-03"
    assert all(c["match_hits"] == 0 for c in cands)
    assert all(c["classification"] in {"interactive_tui", "top_level_non_tui"} for c in cands)

    loc_txt = _run_agy(
        [
            "--mode", "locate", "--scope", "project", "--project-root", str(proj_bulk),
            "--start", "2026-12-05", "--end", "2026-12-05", "--now", "2026-12-06T10:00:00+01:00",
            "--agy-home", str(agy_bulk), "--format", "text",
        ]
    )
    assert loc_txt.stderr == ""
    assert "[agy|locate|complete]" in loc_txt.stdout
    assert "matched=28 shown=25" in loc_txt.stdout
    assert loc_txt.stdout.index("conv-bulk-27") < loc_txt.stdout.index("conv-bulk-26")
    assert "NEXT:" in loc_txt.stdout


def test_agy_read_tail_kinds_and_regex(tmp_path: Path) -> None:
    home = tmp_path / "home"
    agy_home = home / ".gemini" / "antigravity-cli"
    agy_home.mkdir(parents=True)
    cid = "conv-ux-read"
    ts = "2026-12-05T10:00:00+00:00"

    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,20,?,?, 'IDLE','cli','','',0,?,1)",
        (cid, "UX Read Session", "", ts, json.dumps([home.as_uri()]), ts),
    )
    con.commit()
    con.close()

    long_regex_msg = ("filler " * 120) + "Incident ERR-404 detected in module-alpha" + (" trailing" * 80)
    rows = [
        {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>First turn-001 with API_KEY=SecretRx999</USER_REQUEST>"},
        {
            "type": "PLANNER_RESPONSE",
            "created_at": ts,
            "content": "Assistant reply turn-002",
            "tool_calls": [
                {"name": "read_file", "arguments": {"Path": f"{home}/foo.py"}},
                {"name": "run_command", "arguments": {"CommandLine": "pytest -q"}},
            ],
        },
        {"type": "USER_INPUT", "created_at": ts, "content": f"<USER_REQUEST>{long_regex_msg}</USER_REQUEST>"},
        {"type": "PLANNER_RESPONSE", "created_at": ts, "content": "Assistant reply ERR-abc non-numeric"},
        {"type": "ERROR_MESSAGE", "created_at": ts, "content": "Fatal ERR-503 upstream"},
        {"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Closing turn-003</USER_REQUEST>"},
    ]
    tr = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    tr.parent.mkdir(parents=True)
    tr.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")

    board = agy_home / "brain" / cid / ".system_generated" / "swarm" / "board.jsonl"
    board.parent.mkdir(parents=True)
    board.write_text(
        json.dumps({"author": "w1", "timestamp": ts, "body": "Swarm post one"}) + "\n"
        + json.dumps({"author": "w2", "timestamp": ts, "body": "Swarm post final"}) + "\n",
        encoding="utf-8",
    )
    # Total records: 3 user + 2 assistant + 2 tool + 1 error + 2 swarm_post = 10

    # 1. `--tail 3` returns exact last 3 records with offset=total-3, limit=3, has_more=False.
    rd_tail = json.loads(
        _run_agy(["--mode", "read", "--session-id", cid, "--tail", "3", "--agy-home", str(agy_home)]).stdout
    )
    assert rd_tail["pagination"]["total_records"] == 10
    assert rd_tail["pagination"]["offset"] == 7
    assert rd_tail["pagination"]["limit"] == 3
    assert rd_tail["pagination"]["has_more"] is False
    assert rd_tail["next_commands"] == []
    assert [r["kind"] for r in rd_tail["records"]] == ["user", "swarm_post", "swarm_post"]
    assert rd_tail["records"][-1]["text"] == "Swarm post final"

    # Reject `--tail <= 0` with exit 2.
    for bad_tail in ("0", "-5"):
        res = _run_agy(
            ["--mode", "read", "--session-id", cid, "--tail", bad_tail, "--agy-home", str(agy_home)],
            check=False,
        )
        assert res.returncode == 2

    # 2. `--kinds` filters BEFORE counting/paginating/tailing and preserves `--kinds` in NEXT!
    rd_kinds = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--kinds", "error,swarm",
                "--offset", "0", "--limit", "2",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_kinds["pagination"]["total_records"] == 3
    assert [r["kind"] for r in rd_kinds["records"]] == ["error", "swarm_post"]
    assert rd_kinds["pagination"]["has_more"] is True
    assert "--kinds error,swarm" in rd_kinds["next_commands"][0]

    # Repeatable `--kinds` combined with `--tail`
    rd_kinds_tail = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--kinds", "user", "--kinds", "assistant",
                "--tail", "2",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_kinds_tail["pagination"]["total_records"] == 5
    assert rd_kinds_tail["pagination"]["offset"] == 3
    assert [r["kind"] for r in rd_kinds_tail["records"]] == ["assistant", "user"]

    # Invalid `--kinds` exits 2!
    bad_kinds = _run_agy(
        ["--mode", "read", "--session-id", cid, "--kinds", "user,bogus", "--agy-home", str(agy_home)],
        check=False,
    )
    assert bad_kinds.returncode == 2

    # 3. `--regex` matches regex patterns, centers excerpts, preserves `--regex` in NEXT, rejects invalid regex!
    rd_rx = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--match", r"ERR-[0-9]{3}", "--regex",
                "--max-chars-per-record", "200",
                "--offset", "0", "--limit", "1",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_rx["pagination"]["total_records"] == 2
    assert "ERR-404" in rd_rx["records"][0]["text"]
    assert rd_rx["records"][0]["truncated"] is True
    assert len(rd_rx["records"][0]["text"]) <= 200
    assert "--regex" in rd_rx["next_commands"][0]
    assert "--match" in rd_rx["next_commands"][0]

    # Redacted Tier-1 secret is NEVER matched by `--regex`!
    rd_rx_sec = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--match", "SecretRx[0-9]+", "--regex",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert rd_rx_sec["pagination"]["total_records"] == 0

    # Invalid regex exits 2!
    bad_rx = _run_agy(
        [
            "--mode", "read", "--session-id", cid,
            "--match", "[unclosed", "--regex",
            "--agy-home", str(agy_home),
        ],
        check=False,
    )
    assert bad_rx.returncode == 2


def test_agy_read_artifact_live_archived_security_and_redaction(tmp_path: Path, make_symlink) -> None:
    agy_home, proj_a, _ = _create_agy_fixture(tmp_path)
    cid = "conv-home-touches-a"
    brain_dir = agy_home / "brain" / cid

    # Live top-level & nested artifacts with Tier-1 secret and Tier-2 disclosure.
    (brain_dir / "audit-report.md").write_text(
        "# Audit\nFound issue with SMTP_PASSWORD=ArtSecret99! in config.\n" + ("details " * 20),
        encoding="utf-8",
    )
    scratch = brain_dir / "scratch"
    scratch.mkdir(parents=True)
    (scratch / "notes.md").write_text("Nested scratch notes: OK.\n", encoding="utf-8")
    (brain_dir / "disclosure.txt").write_text(
        "Das Passwort ist GeheimArt88 fuer den Zugang.\n", encoding="utf-8"
    )
    (brain_dir / "binary.db").write_bytes(b"SQLite format 3\x00\x00\x00")
    (brain_dir / "credentials.json").write_text('{"secret":"nope"}\n', encoding="utf-8")
    guarded = brain_dir / "guarded"
    guarded.mkdir()
    (guarded / ".no-cloud-analysis").write_text("deny\n", encoding="utf-8")
    (guarded / "notes.md").write_text("Should never be readable.\n", encoding="utf-8")

    # Symlink escaping brain_dir AND symlink pointing to disallowed .db inside brain_dir.
    outside_md = tmp_path / "outside-secret.md"
    outside_md.write_text("OUTSIDE SECRET\n", encoding="utf-8")
    make_symlink(brain_dir / "escape.md", outside_md)
    make_symlink(brain_dir / "sneaky.md", brain_dir / "binary.db")

    # 1. Read live top-level artifact in JSON: secret redacted, truncation works with --max-chars!
    art_json = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--read-artifact", "audit-report.md",
                "--agy-home", str(agy_home), "--format", "json",
            ]
        ).stdout
    )
    assert art_json["mode"] == "read"
    art = art_json["artifact"]
    assert art["name"] == "audit-report.md"
    assert art["storage"] == "live"
    assert art["bytes"] > 0
    assert art["truncated"] is False
    assert "ArtSecret99!" not in art["content"]
    assert "[REDACTED:SECRET]" in art["content"]

    art_trunc = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--read-artifact", "audit-report.md",
                "--max-chars", "40",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert art_trunc["artifact"]["truncated"] is True
    assert len(art_trunc["artifact"]["content"]) == 40
    assert art_trunc["artifact"]["total_chars"] > 40

    # 2. Tier-2 suppression on explicit credential disclosure.
    art_t2 = json.loads(
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--read-artifact", "disclosure.txt",
                "--agy-home", str(agy_home),
            ]
        ).stdout
    )
    assert "GeheimArt88" not in art_t2["artifact"]["content"]
    assert "[REDACTED:SENSITIVE_RECORD]" in art_t2["artifact"]["content"]

    # 3. Nested artifact in `--format text` and `--format markdown` (clean output, empty stderr).
    art_txt = _run_agy(
        [
            "--mode", "read", "--session-id", cid,
            "--read-artifact", "scratch/notes.md",
            "--agy-home", str(agy_home), "--format", "text",
        ]
    )
    assert art_txt.stderr == ""
    assert "artifact=scratch/notes.md" in art_txt.stdout
    assert "Nested scratch notes: OK." in art_txt.stdout

    art_md = _run_agy(
        [
            "--mode", "read", "--session-id", cid,
            "--read-artifact", "scratch/notes.md",
            "--agy-home", str(agy_home), "--format", "markdown",
        ]
    )
    assert art_md.stderr == ""
    assert "# AGY Artifact Read:" in art_md.stdout
    assert "Nested scratch notes: OK." in art_md.stdout

    # 4. Strict security rejections (ALL MUST exit 2 and leak zero content!).
    for bad_name in (
        "../outside-secret.md",
        "scratch/../../outside-secret.md",
        "/etc/passwd",
        r"scratch\notes.md",
        "escape.md",
        "sneaky.md",
        "binary.db",
        ".env",
        ".system_generated/logs/transcript.jsonl",
        "credentials.json",
        "lohn/report.md",
        "guarded/notes.md",
        "nonexistent.md",
    ):
        res = _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--read-artifact", bad_name,
                "--agy-home", str(agy_home),
            ],
            check=False,
        )
        assert res.returncode == 2, f"Expected exit 2 for artifact {bad_name!r}, got {res.returncode}"
        assert "OUTSIDE SECRET" not in res.stdout
        assert "Should never be readable" not in res.stdout

    # Enforce project scope on `--read-artifact` too!
    (agy_home / "brain" / "conv-home-only-b" / "report.md").write_text("Proj B report\n", encoding="utf-8")
    oob_art = _run_agy(
        [
            "--mode", "read", "--session-id", "conv-home-only-b",
            "--read-artifact", "report.md",
            "--scope", "project", "--project-root", str(proj_a),
            "--agy-home", str(agy_home),
        ],
        check=False,
    )
    assert oob_art.returncode == 2

    # `--read-artifact` rejected outside `--mode read` and `--max-chars <= 0` rejected!
    assert (
        _run_agy(
            ["--mode", "locate", "--read-artifact", "audit-report.md", "--agy-home", str(agy_home)],
            check=False,
        ).returncode
        == 2
    )
    assert (
        _run_agy(
            [
                "--mode", "read", "--session-id", cid,
                "--read-artifact", "audit-report.md", "--max-chars", "0",
                "--agy-home", str(agy_home),
            ],
            check=False,
        ).returncode
        == 2
    )

    # 5. Archived `.tar.zst` brain artifact reading + redaction!
    if has_zstd_support():
        arch_dir = tmp_path / "arch_artifacts"
        arch_cid = "conv-arch-artifact"
        ts = "2026-12-05T10:00:00+00:00"
        con = sqlite3.connect(agy_home / "conversation_summaries.db")
        con.execute(
            "INSERT INTO conversation_summaries VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (arch_cid, "Archived Artifact Conv", "", 5, ts, json.dumps([proj_a.as_uri()]), "IDLE", "cli", "", "", 0, ts, 1),
        )
        con.commit()
        con.close()

        arch_tar = arch_dir / "agy" / "2026" / "12" / f"{arch_cid}.tar.zst"
        _write_agy_tar_zst(
            arch_tar,
            arch_cid,
            transcript_bytes=(
                json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Archived run</USER_REQUEST>"}) + "\n"
            ).encode("utf-8"),
            extra_brain_files={
                "audit-report.md": b"# Archived Audit\nToken API_KEY=ArchLeak777 redacted.\n",
                "scratch/notes.md": b"Archived scratch notes.\n",
            },
        )
        arch_art = json.loads(
            _run_agy(
                [
                    "--mode", "read", "--session-id", arch_cid,
                    "--read-artifact", "audit-report.md",
                    "--agy-home", str(agy_home), "--archive-dir", str(arch_dir),
                ]
            ).stdout
        )
        assert arch_art["artifact"]["storage"] == "archived_zst"
        assert arch_art["artifact"]["name"] == "audit-report.md"
        assert "ArchLeak777" not in arch_art["artifact"]["content"]
        assert "[REDACTED:SECRET]" in arch_art["artifact"]["content"]

        arch_nested_txt = _run_agy(
            [
                "--mode", "read", "--session-id", arch_cid,
                "--read-artifact", "scratch/notes.md",
                "--agy-home", str(agy_home), "--archive-dir", str(arch_dir),
                "--format", "text",
            ]
        )
        assert arch_nested_txt.stderr == ""
        assert "storage=archived_zst" in arch_nested_txt.stdout
        assert "Archived scratch notes." in arch_nested_txt.stdout


def test_agy_windows_uri_paths_case_insensitive_scope_and_touched_paths(
    agy_module,
    tmp_path: Path,
) -> None:
    # 1. `uri_to_path` handles Windows `file:///C:/...`, percent-encoded drive, localhost, malformed `file://C:\...`, UNC & POSIX.
    assert agy_module.uri_to_path("file:///C:/Users/Alice/repo") == "C:/Users/Alice/repo"
    assert agy_module.uri_to_path("file:///C%3A/Users/Alice/My%20Repo") == "C:/Users/Alice/My Repo"
    assert agy_module.uri_to_path("file://localhost/C:/Users/Alice/repo") == "C:/Users/Alice/repo"
    assert agy_module.uri_to_path(r"file://C:\Users\Alice\repo") == "C:/Users/Alice/repo"
    assert agy_module.uri_to_path("file://fileserver/share/repo") == "//fileserver/share/repo"
    assert agy_module.uri_to_path("file:///home/alice/repo") == "/home/alice/repo"

    # 2. `path_is_under` normalizes slashes and compares Windows drive/UNC paths case-insensitively.
    assert agy_module.path_is_under("C:/Users/Alice/repo/src/main.py", r"c:\users\alice\repo") is True
    assert agy_module.path_is_under(r"C:\Users\Alice\repo", "c:/users/alice/repo/") is True
    assert agy_module.path_is_under(r"C:\Users\Alice\repo-other", r"C:\Users\Alice\repo") is False
    assert agy_module.path_is_under(r"\\FileServer\Share\Proj\a.py", "//fileserver/share/proj") is True
    assert agy_module.path_is_under("C:/Users/Alice", "C:/") is True
    assert agy_module.path_is_under("/home/alice/repo/a.py", "/home/alice/repo") is True
    assert agy_module.path_is_under("/home/alice/repo-2/a.py", "/home/alice/repo") is False

    # 3. `_extract_tool_touched_paths` accepts POSIX, Windows drive, and UNC paths (rejects relative).
    tc = {
        "arguments": {
            "Path": r"C:\Users\Alice\repo\app.py",
            "DirectoryPath": r"\\fileserver\share\docs",
            "Cwd": "C:/Users/Alice/repo",
            "SearchPath": "/opt/tools/bin",
            "TargetFile": "relative/path.py",
            "file_path": "C:drive_relative.py",
        }
    }
    extracted = agy_module._extract_tool_touched_paths(tc)
    assert r"C:\Users\Alice\repo\app.py" in extracted
    assert r"\\fileserver\share\docs" in extracted
    assert "C:/Users/Alice/repo" in extracted
    assert "/opt/tools/bin" in extracted
    assert "relative/path.py" not in extracted
    assert "C:drive_relative.py" not in extracted

    # 4. Transcript project-root check recognizes Windows touched paths under `$HOME` ancestor sessions.
    # Use a non-other-user Windows path (`C:\Work\...`) so Layer-0 other-user home firewall does not filter it.
    ts = "2026-12-05T10:00:00+00:00"
    tr = tmp_path / "win_transcript.jsonl"
    tr.write_text(
        json.dumps({"type": "USER_INPUT", "created_at": ts, "content": "<USER_REQUEST>Fix win path</USER_REQUEST>"})
        + "\n"
        + json.dumps(
            {
                "type": "PLANNER_RESPONSE",
                "created_at": ts,
                "content": "Edited file.",
                "tool_calls": [
                    {"name": "edit_file", "arguments": {"Path": r"C:\Work\Repos\demo\src\lib.py"}},
                    {"name": "read_file", "arguments": {"Path": r"C:\Users\other_user_account\Repos\demo\secret.py"}},
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    start_utc = datetime(2026, 12, 5, 0, 0, tzinfo=timezone.utc)
    end_utc = datetime(2026, 12, 6, 0, 0, tzinfo=timezone.utc)
    parsed_match = agy_module.parse_transcript(
        tr, start_utc, end_utc, None, [], project_root_str="c:/work/repos/demo"
    )
    assert parsed_match["touches_project_root"] is True
    assert "C:/Work/Repos/demo/src/lib.py" in parsed_match["touched_paths"]
    assert all("other_user_account" not in p for p in parsed_match["touched_paths"])

    parsed_other = agy_module.parse_transcript(
        tr, start_utc, end_utc, None, [], project_root_str=r"C:\Work\Repos\other"
    )
    assert parsed_other["touches_project_root"] is False
