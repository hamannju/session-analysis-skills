"""Parametrized cross-harness contract, sidecar-cache parity, and multi-harness timeline tests."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CODEX_SCRIPT = REPO_ROOT / "skills" / "codex-session-analysis" / "scripts" / "extract_codex_session_evidence.py"
CLAUDE_SCRIPT = REPO_ROOT / "skills" / "claude-session-analysis" / "scripts" / "extract_claude_session_evidence.py"
AGY_SCRIPT = REPO_ROOT / "skills" / "agy-session-analysis" / "scripts" / "extract_agy_session_evidence.py"
TIMELINE_SCRIPT = REPO_ROOT / "skills" / "session-analysis" / "scripts" / "session_timeline.py"

BENIGN_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
TS = "2026-12-05T10:00:00Z"


def _build_hermetic_stores(tmp_path: Path) -> dict[str, Any]:
    home = tmp_path / "home"
    proj = home / "gitlab" / "demo-repo"
    proj.mkdir(parents=True)

    # 1. Codex store
    codex_home = home / ".codex"
    codex_sid = "019d9999-1111-7222-8333-444444444444"
    codex_rollout = codex_home / "sessions" / "2026" / "12" / "05" / f"rollout-2026-12-05-{codex_sid}.jsonl"
    codex_rollout.parent.mkdir(parents=True)
    codex_rows = [
        {"timestamp": TS, "type": "session_meta", "payload": {"id": codex_sid, "timestamp": TS, "cwd": str(proj)}},
        {"timestamp": TS, "type": "event_msg", "payload": {"type": "task_started", "turn_id": "t-1"}},
        {
            "timestamp": TS,
            "type": "event_msg",
            "payload": {
                "type": "user_message",
                "message": f"Check needle-cross-42 sha256={BENIGN_SHA256} SMTP_PASSWORD=ContractSecret99",
            },
        },
        {
            "timestamp": TS,
            "type": "response_item",
            "payload": {
                "type": "function_call",
                "call_id": "c-1",
                "name": "exec_command",
                "arguments": json.dumps({"cmd": "cd /repo && curl -u admin:Pass99 https://secret.local", "workdir": str(proj)}),
            },
        },
        {
            "timestamp": TS,
            "type": "response_item",
            "payload": {"type": "function_call_output", "call_id": "c-1", "output": "Exit code: 0"},
        },
        {"timestamp": TS, "type": "event_msg", "payload": {"type": "agent_message", "message": "Verified needle-cross-42."}},
        {"timestamp": TS, "type": "event_msg", "payload": {"type": "task_complete", "turn_id": "t-1"}},
    ]
    codex_rollout.write_text("".join(json.dumps(r) + "\n" for r in codex_rows), encoding="utf-8")
    (codex_home / "history.jsonl").write_text("", encoding="utf-8")

    # 2. Claude store
    claude_home = home / ".claude"
    claude_sid = "22222222-3333-4444-5555-666666666666"
    claude_file = claude_home / "projects" / "-demo-repo" / f"{claude_sid}.jsonl"
    claude_file.parent.mkdir(parents=True)
    claude_rows = [
        {
            "type": "user",
            "uuid": "u-1",
            "timestamp": TS,
            "sessionId": claude_sid,
            "cwd": str(proj),
            "message": {
                "role": "user",
                "content": f"Check needle-cross-42 sha256={BENIGN_SHA256} SMTP_PASSWORD=ContractSecret99",
            },
        },
        {
            "type": "assistant",
            "uuid": "a-1",
            "parentUuid": "u-1",
            "timestamp": TS,
            "sessionId": claude_sid,
            "cwd": str(proj),
            "requestId": "req-1",
            "message": {
                "role": "assistant",
                "content": [
                    {"type": "text", "text": "Verified needle-cross-42."},
                    {
                        "type": "tool_use",
                        "id": "tu-1",
                        "name": "Bash",
                        "input": {"command": "cd /repo && curl -u admin:Pass99 https://secret.local", "cwd": str(proj)},
                    },
                ],
            },
        },
        {
            "type": "user",
            "uuid": "u-2",
            "parentUuid": "a-1",
            "timestamp": TS,
            "sessionId": claude_sid,
            "cwd": str(proj),
            "toolUseResult": {"exitCode": 0},
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu-1", "content": "ok"}]},
        },
    ]
    claude_file.write_text("".join(json.dumps(r) + "\n" for r in claude_rows), encoding="utf-8")
    (claude_home / "history.jsonl").write_text("", encoding="utf-8")

    # 3. AGY store
    agy_home = home / ".gemini" / "antigravity-cli"
    agy_sid = "33333333-4444-5555-6666-777777777777"
    agy_tr = agy_home / "brain" / agy_sid / ".system_generated" / "logs" / "transcript.jsonl"
    agy_tr.parent.mkdir(parents=True)
    agy_rows = [
        {
            "type": "USER_INPUT",
            "created_at": TS,
            "content": f"<USER_REQUEST>Check needle-cross-42 sha256={BENIGN_SHA256} SMTP_PASSWORD=ContractSecret99</USER_REQUEST>",
        },
        {
            "type": "PLANNER_RESPONSE",
            "created_at": TS,
            "content": "Verified needle-cross-42.",
            "tool_calls": [
                {"name": "run_command", "arguments": {"CommandLine": "cd /repo && curl -u admin:Pass99 https://secret.local"}},
            ],
        },
    ]
    agy_tr.write_text("".join(json.dumps(r) + "\n" for r in agy_rows), encoding="utf-8")
    (agy_home / "history.jsonl").write_text(
        json.dumps({"conversationId": agy_sid, "timestamp": 1764928800000, "workspace": str(proj), "display": "Check needle-cross-42"})
        + "\n",
        encoding="utf-8",
    )
    con = sqlite3.connect(agy_home / "conversation_summaries.db")
    con.execute(
        "CREATE TABLE conversation_summaries (conversation_id TEXT PRIMARY KEY, title TEXT, preview TEXT, step_count INT, last_modified_time TEXT, workspace_uris TEXT, status TEXT, source TEXT, agent_name TEXT, parent_conversation_id TEXT, nesting_depth INT, last_user_input_time TEXT, last_user_input_step_index INT)"
    )
    con.execute(
        "INSERT INTO conversation_summaries VALUES (?,?,?,2,?,?, 'IDLE','cli','','',0,?,1)",
        (agy_sid, "Cross Contract", "", TS, json.dumps([f"file://{proj}"]), TS),
    )
    con.commit()
    con.close()

    return {
        "home": home,
        "proj": proj,
        "codex_home": codex_home,
        "claude_home": claude_home,
        "agy_home": agy_home,
        "codex_sid": codex_sid,
        "claude_sid": claude_sid,
        "agy_sid": agy_sid,
        "codex_file": codex_rollout,
        "claude_file": claude_file,
        "agy_file": agy_tr,
    }


def _harness_cmd(harness: str, mode: str, stores: dict[str, Any], *, cache_path: Path, extra: list[str]) -> list[str]:
    base_common = ["--mode", mode, "--format", "json"]
    if mode != "read":
        base_common += ["--scope", "global", "--start", "2026-12-05", "--end", "2026-12-05", "--cache-path", str(cache_path)]
    if harness == "codex":
        cmd = [sys.executable, str(CODEX_SCRIPT), *base_common, "--home", str(stores["home"]), "--codex-home", str(stores["codex_home"])]
        if mode != "read":
            cmd += ["--now", "2026-12-06 10:00", "--sources", "sessions,history"]
        else:
            cmd += ["--now", "2026-12-06 10:00"]
        return cmd + extra
    if harness == "claude":
        cmd = [sys.executable, str(CLAUDE_SCRIPT), *base_common, "--home", str(stores["home"]), "--claude-home", str(stores["claude_home"])]
        if mode != "read":
            cmd += ["--now", "2026-12-06T10:00:00+01:00"]
        return cmd + extra
    cmd = [sys.executable, str(AGY_SCRIPT), *base_common, "--agy-home", str(stores["agy_home"])]
    if mode != "read":
        cmd += ["--now", "2026-12-06T10:00:00+01:00"]
    return cmd + extra


@pytest.mark.parametrize("harness", ["codex", "claude", "agy"])
def test_cross_harness_locate_and_read_contract(harness: str, tmp_path: Path) -> None:
    stores = _build_hermetic_stores(tmp_path)
    cache_db = tmp_path / "cache" / "index.sqlite"
    expected_sid = stores[f"{harness}_sid"]

    # 1. Cold locate -> populates sidecar cache + obeys unified contract
    proc_cold = subprocess.run(
        _harness_cmd(harness, "locate", stores, cache_path=cache_db, extra=["--match", "needle-cross-42"]),
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"[{harness}|locate|" in proc_cold.stderr
    assert "NEXT:" in proc_cold.stderr
    assert len(proc_cold.stdout.encode("utf-8")) < 30_000

    loc_cold = json.loads(proc_cold.stdout)
    assert loc_cold["mode"] == "locate"
    assert loc_cold["summary"]["harness"] == harness
    assert loc_cold["summary"]["top_session_ids"] == [expected_sid]
    assert loc_cold["collector"]["collector_bundle_sha256"]
    assert loc_cold["locator"]["candidate_count"] == 1
    assert loc_cold["locator"]["candidates"][0]["session_id"] == expected_sid
    assert loc_cold["next_commands"]
    assert loc_cold["diagnostics"]["cache"]["enabled"] is True
    assert loc_cold["diagnostics"]["cache"]["writes"] >= 1

    # 2. Warm locate -> cache hit + 100% identical candidate parity
    proc_warm = subprocess.run(
        _harness_cmd(harness, "locate", stores, cache_path=cache_db, extra=["--match", "needle-cross-42"]),
        capture_output=True,
        text=True,
        check=True,
    )
    loc_warm = json.loads(proc_warm.stdout)
    assert loc_warm["diagnostics"]["cache"]["hits"] >= 1
    assert loc_warm["locator"]["candidate_count"] == 1
    assert loc_warm["locator"]["candidates"][0]["session_id"] == expected_sid

    # 3. Warm non-matching term -> skipped via cache cleanly with 0 candidates
    proc_miss = subprocess.run(
        _harness_cmd(harness, "locate", stores, cache_path=cache_db, extra=["--match", "never-existed-999"]),
        capture_output=True,
        text=True,
        check=True,
    )
    loc_miss = json.loads(proc_miss.stdout)
    assert loc_miss["diagnostics"]["cache"]["hits"] >= 1
    assert loc_miss["locator"]["candidate_count"] == 0

    # 4. Unified `--mode read` contract across all 3 harnesses
    proc_read = subprocess.run(
        _harness_cmd(harness, "read", stores, cache_path=cache_db, extra=["--session-id", expected_sid[:8], "--page", "1", "--page-size", "10"]),
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"[{harness}|read|" in proc_read.stderr
    rd = json.loads(proc_read.stdout)
    assert rd["mode"] == "read"
    assert rd["summary"]["harness"] == harness
    assert rd["session"]["session_id"] == expected_sid
    assert set(rd["pagination"]) >= {"page", "page_size", "offset", "limit", "total_records", "total_pages", "has_more"}
    assert rd["pagination"]["page"] == 1
    assert rd["pagination"]["page_size"] == 10

    kinds = [r["kind"] for r in rd["records"]]
    assert "user" in kinds and "assistant" in kinds and "tool" in kinds

    user_rec = next(r for r in rd["records"] if r["kind"] == "user")
    assert BENIGN_SHA256 in user_rec["text"]
    assert "ContractSecret99" not in user_rec["text"]
    assert "[REDACTED:SECRET]" in user_rec["text"]

    shell_tool = next(r["tool"] for r in rd["records"] if r["kind"] == "tool" and r["tool"]["kind"] == "shell")
    # `cd /repo && curl -u admin:Pass99 https://secret.local` MUST skip `cd` and emit `curl` with zero creds!
    assert shell_tool["cmd"] == "curl"
    assert "Pass99" not in json.dumps(shell_tool)
    assert "secret.local" not in json.dumps(shell_tool)


def test_cross_harness_timeline_runner_parallel_locate_and_evidence(tmp_path: Path) -> None:
    stores = _build_hermetic_stores(tmp_path)
    cache_db = tmp_path / "cache" / "timeline.sqlite"

    proc = subprocess.run(
        [
            sys.executable,
            str(TIMELINE_SCRIPT),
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
            "--match",
            "needle-cross-42",
            "--home",
            str(stores["home"]),
            "--codex-home",
            str(stores["codex_home"]),
            "--claude-home",
            str(stores["claude_home"]),
            "--agy-home",
            str(stores["agy_home"]),
            "--no-all-codex-homes",
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "[multi|locate|complete]" in proc.stderr
    data = json.loads(proc.stdout)
    assert data["summary"]["harness"] == "multi"
    assert data["summary"]["total_matched"] == 3
    by_harness = {item["harness"]: item for item in data["items"]}
    assert set(by_harness) == {"codex", "claude", "agy"}
    assert by_harness["codex"]["session_id"] == stores["codex_sid"]
    assert by_harness["claude"]["session_id"] == stores["claude_sid"]
    assert by_harness["agy"]["session_id"] == stores["agy_sid"]
    assert all("--mode read --session-id" in item["next_read_command"] for item in data["items"])
    assert all("--with orjson" in item["next_read_command"] for item in data["items"])

    # End-to-end evidence mode across all 3 hermetic stores
    proc_ev = subprocess.run(
        [
            sys.executable,
            str(TIMELINE_SCRIPT),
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
            str(stores["home"]),
            "--codex-home",
            str(stores["codex_home"]),
            "--claude-home",
            str(stores["claude_home"]),
            "--agy-home",
            str(stores["agy_home"]),
            "--no-all-codex-homes",
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    ev_data = json.loads(proc_ev.stdout)
    assert ev_data["summary"]["harness"] == "multi"
    assert ev_data["summary"]["total_matched"] == 3
    assert ev_data["summary"]["items_collected"] == 3
    assert ev_data["summary"]["items_returned"] == 3
    assert ev_data["summary"]["items_truncated"] is False
    ev_by_harness = {item["harness"]: item for item in ev_data["items"]}
    assert set(ev_by_harness) == {"codex", "claude", "agy"}
    for h_name, item in ev_by_harness.items():
        assert item["first_ts_utc"].endswith("Z"), f"{h_name} missing canonical UTC first_ts_utc: {item}"
        assert item["last_ts_utc"].endswith("Z"), f"{h_name} missing canonical UTC last_ts_utc: {item}"
        assert item["cwd"], f"{h_name} missing cwd: {item}"
        assert "--with orjson" in item["next_read_command"]
    assert ev_by_harness["claude"]["title"]


def test_timeline_git_dedup_collapses_short_long_hashes_worktrees_and_agy_summaries(tmp_path: Path) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("session_timeline_mod", TIMELINE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Create a real git repo + sibling worktree sharing one `--git-common-dir`.
    repo = tmp_path / "demo-monorepo"
    wt = tmp_path / "demo-monorepo-wt"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "initial commit"], cwd=repo, check=True)
    full_hash = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    short_hash = full_hash[:7]
    subprocess.run(["git", "worktree", "add", "-q", "-b", "feat/wt", str(wt)], cwd=repo, check=True)

    fake_results = [
        {
            "harness": "codex",
            "payload": {
                "git_activity": {
                    str(repo): [
                        {"hash": short_hash, "date": "2026-12-05T10:00:00+01:00", "subject": "initial commit"}
                    ],
                    str(wt): [
                        {"hash": short_hash, "date": "2026-12-05T10:00:00+01:00", "subject": "initial commit"}
                    ],
                }
            },
        },
        {
            "harness": "claude",
            "payload": {
                "git_activity": {
                    str(repo): [
                        {"hash": full_hash, "date": "2026-12-05T10:00:00+01:00", "subject": "initial commit"}
                    ]
                }
            },
        },
        {
            "harness": "agy",
            "payload": {
                "git_activity": [
                    {
                        "repo": str(wt),
                        "commit_count_sampled": 1,
                        "latest_commit_date": "2026-12-05T10:00:00+01:00",
                        "latest_subject": "initial commit",
                    },
                    {
                        "repo": str(tmp_path / "agy-only-repo"),
                        "commit_count_sampled": 2,
                        "latest_commit_date": "2026-12-05T11:00:00+01:00",
                        "latest_subject": "agy only commit",
                    },
                ]
            },
        },
    ]

    dedup = mod._deduplicate_git_activity(fake_results)
    assert len(dedup) == 2
    by_repo = {row["repo_name"]: row for row in dedup}
    # Main repo + worktree + Codex short hash + Claude 40-char hash + AGY summary all collapse into ONE entry!
    assert by_repo["demo-monorepo"]["hash"] == full_hash
    assert set(by_repo["demo-monorepo"]["reported_by_harnesses"]) == {"codex", "claude", "agy"}
    # AGY-only repo summary is preserved cleanly when no full commits exist for it.
    assert by_repo["agy-only-repo"]["reported_by_harnesses"] == ["agy"]


def _load_timeline_module():
    import importlib.util

    spec = importlib.util.spec_from_file_location("session_timeline_mod", TIMELINE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_timeline_evidence_claude_schema_and_utc_ranking(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_timeline_module()

    fake_by_harness = {
        "codex": {
            "harness": "codex",
            "ok": True,
            "elapsed_ms": 12,
            "error": None,
            "script_path": str(CODEX_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"sessions_matched": 1, "top_session_ids": ["codex-older"]},
                "sessions": [
                    {
                        "session_id": "codex-older",
                        # 11:35+01:00 == 10:35:00Z (older than 10:45Z and 11:00Z, despite higher string prefix!)
                        "first_event": "2026-12-05T11:00+01:00",
                        "last_event": "2026-12-05T11:35+01:00",
                        "cwd": "/repo/codex",
                        "thread_source": "cli",
                    }
                ],
            },
        },
        "claude": {
            "harness": "claude",
            "ok": True,
            "elapsed_ms": 15,
            "error": None,
            "script_path": str(CLAUDE_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"session_ids": 2, "top_session_ids": ["claude-newest", "claude-fallback"]},
                "sessions": [
                    {
                        "id": "claude-newest",
                        "first_selected_event_utc": "2026-12-05T10:50:00+00:00",
                        "last_selected_event_utc": "2026-12-05T11:00:00+00:00",
                        "cwds": ["/repo/claude-direct"],
                        "titles": ["First title", "Final Claude Title"],
                    },
                    {
                        "id": "claude-fallback",
                        "first_selected_event_utc": "2026-12-05T09:00:00Z",
                        "last_selected_event_utc": "2026-12-05T09:30:00Z",
                    },
                ],
                "turns": [
                    {
                        "session_id": "claude-fallback",
                        "prompt": {"cwd": "/repo/claude-from-turn", "text": "Fallback turn prompt\nline 2"},
                    }
                ],
            },
        },
        "agy": {
            "harness": "agy",
            "ok": True,
            "elapsed_ms": 11,
            "error": None,
            "script_path": str(AGY_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"sessions_matched": 1, "top_session_ids": ["agy-mid"]},
                "sessions": [
                    {
                        "conversation_id": "agy-mid",
                        "event_time_min": "2026-12-05T10:40:00.123456Z",
                        "event_time_max": "2026-12-05T10:45:00.500Z",
                        "workspace_paths": ["/repo/agy"],
                        "title": "AGY Mid Session",
                        "classification": "interactive_tui",
                    }
                ],
            },
        },
    }
    monkeypatch.setattr(mod, "_run_one_harness", lambda h, _args: fake_by_harness[h])

    args = mod.parse_args(["--mode", "evidence", "--harnesses", "codex,claude,agy"])
    out = mod.run_timeline(args)

    assert out["summary"]["status"] == "complete"
    assert out["summary"]["total_matched"] == 4
    assert [item["session_id"] for item in out["items"]] == [
        "claude-newest",
        "agy-mid",
        "codex-older",
        "claude-fallback",
    ]
    by_id = {item["session_id"]: item for item in out["items"]}
    assert by_id["claude-newest"]["first_ts_utc"] == "2026-12-05T10:50:00Z"
    assert by_id["claude-newest"]["last_ts_utc"] == "2026-12-05T11:00:00Z"
    assert by_id["claude-newest"]["cwd"] == "/repo/claude-direct"
    assert by_id["claude-newest"]["title"] == "Final Claude Title"
    assert by_id["claude-fallback"]["cwd"] == "/repo/claude-from-turn"
    assert by_id["claude-fallback"]["title"] == "Fallback turn prompt"
    assert by_id["codex-older"]["last_ts_utc"] == "2026-12-05T10:35:00Z"
    assert by_id["agy-mid"]["last_ts_utc"] == "2026-12-05T10:45:00Z"
    assert all("--with orjson" in item["next_read_command"] for item in out["items"])


def test_timeline_codex_locate_last_hit_utc_fallback_and_ranking(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_timeline_module()

    fake_codex = {
        "harness": "codex",
        "ok": True,
        "elapsed_ms": 10,
        "error": None,
        "script_path": str(CODEX_SCRIPT),
        "payload": {
            "diagnostics": {"status": "complete"},
            "summary": {"candidate_count": 3, "top_session_ids": ["no-tasks-newer", "with-tasks-older", "event-fallback"]},
            "locator": {
                "candidate_count": 3,
                "candidates": [
                    {
                        "session_id": "with-tasks-older",
                        "hit_count": 2,
                        "tasks": [{"start_utc": "2026-12-05T09:00:00Z", "end_utc": "2026-12-05T09:15:00Z"}],
                    },
                    {
                        "session_id": "no-tasks-newer",
                        "hit_count": 2,
                        "tasks": [],
                        "last_hit_utc": "2026-12-05T12:00:00Z",
                    },
                    {
                        "session_id": "event-fallback",
                        "hit_count": 2,
                        "tasks": [],
                        "last_event_utc": "2026-12-05T12:30:00+01:00",  # 11:30:00Z
                    },
                ],
            },
        },
    }
    monkeypatch.setattr(mod, "_run_one_harness", lambda _h, _args: fake_codex)

    args = mod.parse_args(["--mode", "locate", "--match", "needle", "--harnesses", "codex"])
    out = mod.run_timeline(args)

    assert [item["session_id"] for item in out["items"]] == [
        "no-tasks-newer",
        "event-fallback",
        "with-tasks-older",
    ]
    assert out["items"][0]["last_ts_utc"] == "2026-12-05T12:00:00Z"
    assert out["items"][1]["last_ts_utc"] == "2026-12-05T11:30:00Z"
    assert all("--with orjson" in item["next_read_command"] for item in out["items"])


def test_timeline_home_derives_agy_home_without_live_leak_and_claude_exclude(tmp_path: Path) -> None:
    mod = _load_timeline_module()

    # 1. --home without --agy-home MUST derive <home>/.gemini/antigravity-cli for AGY.
    args_home_only = mod.parse_args(["--mode", "evidence", "--home", str(tmp_path / "custom-home")])
    agy_cmd = mod._build_harness_cmd("agy", AGY_SCRIPT, args_home_only)
    assert "--agy-home" in agy_cmd
    idx = agy_cmd.index("--agy-home")
    assert agy_cmd[idx + 1] == str((tmp_path / "custom-home") / ".gemini" / "antigravity-cli")

    # 2. Explicit --agy-home takes precedence over --home.
    explicit_agy = tmp_path / "explicit-agy"
    args_explicit = mod.parse_args(
        ["--mode", "evidence", "--home", str(tmp_path / "custom-home"), "--agy-home", str(explicit_agy)]
    )
    agy_cmd_explicit = mod._build_harness_cmd("agy", AGY_SCRIPT, args_explicit)
    assert agy_cmd_explicit[agy_cmd_explicit.index("--agy-home") + 1] == str(explicit_agy)

    # 3. --exclude-claude-session-id forwards --exclude-session-id ONLY when provided.
    claude_cmd_default = mod._build_harness_cmd("claude", CLAUDE_SCRIPT, args_home_only)
    assert "--exclude-session-id" not in claude_cmd_default

    args_excl = mod.parse_args(
        ["--mode", "evidence", "--exclude-claude-session-id", "sid-a", "--exclude-claude-session-id", "sid-b"]
    )
    claude_cmd_excl = mod._build_harness_cmd("claude", CLAUDE_SCRIPT, args_excl)
    assert claude_cmd_excl.count("--exclude-session-id") == 2
    assert "sid-a" in claude_cmd_excl and "sid-b" in claude_cmd_excl

    # 4. End-to-end CLI with ONLY --home (no --agy-home) stays hermetic and finds only the hermetic AGY store.
    stores = _build_hermetic_stores(tmp_path)
    cache_db = tmp_path / "cache" / "hermetic-home-only.sqlite"
    proc = subprocess.run(
        [
            sys.executable,
            str(TIMELINE_SCRIPT),
            "--mode",
            "locate",
            "--harnesses",
            "agy",
            "--scope",
            "global",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--now",
            "2026-12-06T10:00:00+01:00",
            "--match",
            "needle-cross-42",
            "--home",
            str(stores["home"]),
            "--cache-path",
            str(cache_db),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert data["summary"]["total_matched"] == 1
    assert data["items"][0]["session_id"] == stores["agy_sid"]


def test_timeline_total_matched_and_truncation_reporting(monkeypatch: pytest.MonkeyPatch) -> None:
    mod = _load_timeline_module()

    claude_25 = [
        {
            "session_id": f"claude-{i:02d}",
            "hit_count": 1,
            "turns": [{"start_utc": f"2026-12-05T10:{i:02d}:00Z"}],
        }
        for i in range(25)
    ]
    codex_2 = [
        {
            "session_id": f"codex-{i:02d}",
            "hit_count": 3,
            "tasks": [],
            "last_hit_utc": f"2026-12-05T11:{i:02d}:00Z",
        }
        for i in range(2)
    ]
    fake_map = {
        "claude": {
            "harness": "claude",
            "ok": True,
            "elapsed_ms": 10,
            "error": None,
            "script_path": str(CLAUDE_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"candidate_count": 28, "top_session_ids": ["claude-00"]},
                "locator": {"candidate_count": 28, "candidates": claude_25},
            },
        },
        "codex": {
            "harness": "codex",
            "ok": True,
            "elapsed_ms": 8,
            "error": None,
            "script_path": str(CODEX_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"candidate_count": 2, "top_session_ids": ["codex-01"]},
                "locator": {"candidate_count": 2, "candidates": codex_2},
            },
        },
    }
    monkeypatch.setattr(mod, "_run_one_harness", lambda h, _args: fake_map[h])

    # Case 1: max_items slices below collected AND below true total_matched (28 + 2 = 30).
    args_sliced = mod.parse_args(
        ["--mode", "locate", "--match", "foo", "--harnesses", "codex,claude", "--max-items", "10"]
    )
    out_sliced = mod.run_timeline(args_sliced)
    assert out_sliced["summary"]["total_matched"] == 30
    assert out_sliced["summary"]["items_collected"] == 27
    assert out_sliced["summary"]["items_returned"] == 10
    assert out_sliced["summary"]["items_truncated"] is True
    assert out_sliced["items_collected"] == 27
    assert out_sliced["items_returned"] == 10
    assert out_sliced["items_truncated"] is True
    assert len(out_sliced["items"]) == 10

    # Case 2: max_items=50 keeps all 27 collected items, but Claude capped 25 of 28 -> STILL truncated!
    args_capped = mod.parse_args(
        ["--mode", "locate", "--match", "foo", "--harnesses", "codex,claude", "--max-items", "50"]
    )
    out_capped = mod.run_timeline(args_capped)
    assert out_capped["summary"]["total_matched"] == 30
    assert out_capped["summary"]["items_collected"] == 27
    assert out_capped["summary"]["items_returned"] == 27
    assert out_capped["summary"]["items_truncated"] is True

    # Case 3: Codex only (2 of 2) with max_items=50 -> NOT truncated.
    args_exact = mod.parse_args(
        ["--mode", "locate", "--match", "foo", "--harnesses", "codex", "--max-items", "50"]
    )
    out_exact = mod.run_timeline(args_exact)
    assert out_exact["summary"]["total_matched"] == 2
    assert out_exact["summary"]["items_collected"] == 2
    assert out_exact["summary"]["items_returned"] == 2
    assert out_exact["summary"]["items_truncated"] is False


def test_timeline_git_dedup_preserves_full_hash_prefix_collisions_and_merges_only_unique_short(tmp_path: Path) -> None:
    mod = _load_timeline_module()

    repo_str = str(tmp_path / "repo-a")
    full_1 = "abcdef1" + "0" * 33
    full_2 = "abcdef1" + "9" * 33
    unique_full = "1234567" + "a" * 33

    fake_results = [
        {
            "harness": "codex",
            "payload": {
                "git_activity": {
                    repo_str: [
                        # Ambiguous 7-char short hash matching BOTH full_1 and full_2!
                        {"hash": "abcdef1", "date": "2026-12-05T11:30:00+01:00", "subject": "ambiguous short"},
                        # Unambiguous 7-char short hash matching ONLY unique_full (arrives BEFORE full hash!).
                        {"hash": "1234567", "date": "2026-12-05T11:00:00+01:00", "subject": "unique commit"},
                    ]
                }
            },
        },
        {
            "harness": "claude",
            "payload": {
                "git_activity": {
                    repo_str: [
                        {"hash": full_1, "date": "2026-12-05T10:10:00+00:00", "subject": "first collision commit"},
                        {"hash": full_2, "date": "2026-12-05T10:20:00+00:00", "subject": "second collision commit"},
                        {"hash": unique_full, "date": "2026-12-05T10:00:00+00:00", "subject": "unique commit"},
                    ]
                }
            },
        },
    ]

    dedup = mod._deduplicate_git_activity(fake_results)
    hashes = {row["hash"]: row for row in dedup}

    # Both distinct 40-char hashes sharing prefix `abcdef1` MUST remain separate!
    assert full_1 in hashes
    assert full_2 in hashes
    assert hashes[full_1]["reported_by_harnesses"] == ["claude"]
    assert hashes[full_2]["reported_by_harnesses"] == ["claude"]

    # Ambiguous short hash `abcdef1` MUST NOT merge into either full_1 or full_2!
    assert "abcdef1" in hashes
    assert hashes["abcdef1"]["reported_by_harnesses"] == ["codex"]

    # Unambiguous short hash `1234567` MUST merge cleanly into unique_full!
    assert unique_full in hashes
    assert "1234567" not in hashes
    assert set(hashes[unique_full]["reported_by_harnesses"]) == {"codex", "claude"}
    assert len(dedup) == 4

    # Dates sorted chronologically in UTC (10:30Z > 10:20Z > 10:10Z > 10:00Z).
    assert [row["hash"] for row in dedup] == ["abcdef1", full_2, full_1, unique_full]


def test_timeline_invalid_timeout_and_all_harnesses_failed_exit_codes(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_timeline_module()

    # 1. --timeout-seconds <= 0 MUST fail fast with exit code 2.
    for bad_timeout in ("0", "-5"):
        proc = subprocess.run(
            [sys.executable, str(TIMELINE_SCRIPT), "--mode", "evidence", "--timeout-seconds", bad_timeout],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2
        assert "timeout-seconds" in proc.stderr

    # 2. All requested harnesses failing -> overall_status == "error", payload emitted, exit code == 1.
    monkeypatch.setattr(
        mod,
        "_run_one_harness",
        lambda h, _args: {
            "harness": h,
            "ok": False,
            "elapsed_ms": 5,
            "error": f"{h} boom",
            "payload": None,
            "script_path": None,
        },
    )
    rc_all_fail = mod.main(["--mode", "evidence", "--harnesses", "codex,claude", "--format", "json"])
    captured = capsys.readouterr()
    assert rc_all_fail == 1
    data = json.loads(captured.out)
    assert data["summary"]["status"] == "error"
    assert data["diagnostics"]["status"] == "error"
    assert data["harnesses"]["codex"]["error"] == "codex boom"
    assert data["harnesses"]["claude"]["error"] == "claude boom"
    assert "[multi|evidence|error]" in captured.err

    # 3. Partial failure (1 ok, 1 error) -> status == "partial", exit code == 0.
    def _partial_runner(h: str, _args: Any) -> dict[str, Any]:
        if h == "codex":
            return {
                "harness": "codex",
                "ok": True,
                "elapsed_ms": 5,
                "error": None,
                "script_path": str(CODEX_SCRIPT),
                "payload": {"diagnostics": {"status": "complete"}, "summary": {"sessions_matched": 0}, "sessions": []},
            }
        return {
            "harness": h,
            "ok": False,
            "elapsed_ms": 5,
            "error": "claude boom",
            "payload": None,
            "script_path": None,
        }

    monkeypatch.setattr(mod, "_run_one_harness", _partial_runner)
    rc_partial = mod.main(["--mode", "evidence", "--harnesses", "codex,claude", "--format", "json"])
    captured_partial = capsys.readouterr()
    assert rc_partial == 0
    partial_data = json.loads(captured_partial.out)
    assert partial_data["summary"]["status"] == "partial"


def test_timeline_agy_headless_batch_ranked_after_interactive_without_dropping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_timeline_module()

    fake_map = {
        "claude": {
            "harness": "claude",
            "ok": True,
            "elapsed_ms": 10,
            "error": None,
            "script_path": str(CLAUDE_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"session_ids": 1, "top_session_ids": ["claude-real"]},
                "sessions": [
                    {
                        "id": "claude-real",
                        "first_selected_event_utc": "2026-12-05T10:30:00Z",
                        "last_selected_event_utc": "2026-12-05T11:00:00Z",
                        "cwds": ["/repo/main"],
                        "titles": ["Interactive Claude work"],
                    }
                ],
            },
        },
        "agy": {
            "harness": "agy",
            "ok": True,
            "elapsed_ms": 12,
            "error": None,
            "script_path": str(AGY_SCRIPT),
            "payload": {
                "diagnostics": {"status": "complete"},
                "summary": {"sessions_matched": 4, "top_session_ids": ["batch-3"]},
                "sessions": [
                    {
                        "conversation_id": "agy-interactive",
                        "event_time_min": "2026-12-05T09:00:00Z",
                        "event_time_max": "2026-12-05T10:00:00Z",
                        "workspace_paths": ["/repo/main"],
                        "title": "Real Interactive AGY Session",
                        "classification": "interactive_tui",
                    },
                    {
                        "conversation_id": "batch-1",
                        "event_time_min": "2026-12-05T14:00:00Z",
                        "event_time_max": "2026-12-05T14:00:00Z",
                        "workspace_paths": ["/repo/main"],
                        "title": "Batch Stub 1",
                        "classification": "headless_batch",
                    },
                    {
                        "conversation_id": "batch-2",
                        "event_time_min": "2026-12-05T14:01:00Z",
                        "event_time_max": "2026-12-05T14:01:00Z",
                        "workspace_paths": ["/repo/main"],
                        "title": "Batch Stub 2",
                        "classification": "headless_batch",
                    },
                    {
                        "conversation_id": "batch-3",
                        "event_time_min": "2026-12-05T14:02:00Z",
                        "event_time_max": "2026-12-05T14:02:00Z",
                        "workspace_paths": ["/repo/main"],
                        "title": "Batch Stub 3",
                        "classification": "headless_batch",
                    },
                ],
            },
        },
    }
    monkeypatch.setattr(mod, "_run_one_harness", lambda h, _args: fake_map[h])

    args = mod.parse_args(["--mode", "evidence", "--harnesses", "claude,agy", "--max-items", "50"])
    out = mod.run_timeline(args)

    # Zero silent drops: all 5 items preserved.
    assert out["summary"]["total_matched"] == 5
    assert out["summary"]["items_collected"] == 5
    assert out["summary"]["items_returned"] == 5
    # Non-batch interactive sessions ranked cleanly ahead of newer headless_batch stubs!
    assert [item["session_id"] for item in out["items"]] == [
        "claude-real",
        "agy-interactive",
        "batch-3",
        "batch-2",
        "batch-1",
    ]
    assert out["harnesses"]["agy"]["classification_counts"] == {
        "interactive_tui": 1,
        "headless_batch": 3,
    }


def test_timeline_format_text_locate_evidence_and_output_file(tmp_path: Path) -> None:
    stores = _build_hermetic_stores(tmp_path)
    cache_db = tmp_path / "cache" / "timeline-text.sqlite"
    common_args = [
        sys.executable,
        str(TIMELINE_SCRIPT),
        "--scope",
        "global",
        "--start",
        "2026-12-05",
        "--end",
        "2026-12-05",
        "--now",
        "2026-12-06T10:00:00+01:00",
        "--home",
        str(stores["home"]),
        "--codex-home",
        str(stores["codex_home"]),
        "--claude-home",
        str(stores["claude_home"]),
        "--agy-home",
        str(stores["agy_home"]),
        "--no-all-codex-homes",
        "--cache-path",
        str(cache_db),
        "--format",
        "text",
    ]

    # 1. Locate mode `--format text` -> compact plain text on stdout, empty stderr (mode_is_json_stdout=False)
    proc_loc = subprocess.run(
        [*common_args, "--mode", "locate", "--match", "needle-cross-42"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_loc.stderr == ""
    loc_lines = proc_loc.stdout.splitlines()
    assert loc_lines[0].startswith("[multi|locate|complete] window=2026-12-05..2026-12-05 matched=3 shown=3")
    loc_harnesses = next((ln for ln in loc_lines if ln.startswith("harnesses: ")), "")
    assert "codex=complete(1)" in loc_harnesses
    assert "claude=complete(1)" in loc_harnesses
    assert "agy=complete(1)" in loc_harnesses
    assert any(f"- [codex] {stores['codex_sid']}" in ln for ln in loc_lines)
    assert any(f"- [claude] {stores['claude_sid']}" in ln for ln in loc_lines)
    assert any(f"- [agy] {stores['agy_sid']}" in ln for ln in loc_lines)
    assert loc_lines[-1].startswith("NEXT: ")
    assert "--mode read --session-id" in loc_lines[-1]

    # 2. Evidence mode `--format text` with `--no-git` -> evidence header, all 3 harnesses, empty stderr
    proc_ev = subprocess.run(
        [*common_args, "--mode", "evidence", "--no-git"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc_ev.stderr == ""
    ev_lines = proc_ev.stdout.splitlines()
    assert ev_lines[0].startswith("[multi|evidence|complete] window=2026-12-05..2026-12-05 matched=3 shown=3")
    assert any(f"- [codex] {stores['codex_sid']}" in ln for ln in ev_lines)
    assert any(f"- [claude] {stores['claude_sid']}" in ln for ln in ev_lines)
    assert any(f"- [agy] {stores['agy_sid']}" in ln for ln in ev_lines)
    assert ev_lines[-1].startswith("NEXT: ")

    # 3. `--format text --output <path>` writes plain text to file and prints 3-line summary to stdout
    out_file = tmp_path / "timeline.txt"
    proc_out = subprocess.run(
        [*common_args, "--mode", "locate", "--match", "needle-cross-42", "--output", str(out_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert out_file.is_file()
    file_text = out_file.read_text(encoding="utf-8")
    assert file_text.startswith("[multi|locate|complete] ")
    assert f"- [codex] {stores['codex_sid']}" in file_text
    assert "[multi|locate|complete]" in proc_out.stdout
    assert str(out_file) in proc_out.stdout


def test_timeline_matchless_locate_and_no_git_forwarding(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    mod = _load_timeline_module()

    recorded_cmds: dict[str, list[str]] = {}

    def _fake_subprocess_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        script = Path(cmd[1]).name
        if "codex" in script:
            harness = "codex"
            payload: dict[str, Any] = {
                "diagnostics": {"status": "complete"},
                "summary": {"candidate_count": 1, "sessions_matched": 1, "top_session_ids": ["codex-mid"]},
                "locator": {
                    "candidate_count": 1,
                    "candidates": [
                        {
                            "session_id": "codex-mid",
                            "hit_count": 5,  # higher hit_count MUST NOT beat newer last_ts_utc in matchless locate!
                            "last_event_utc": "2026-12-05T10:30:00Z",
                            "cwd": "/repo/codex",
                            "title": "Codex mid session",
                        }
                    ],
                },
                "sessions": [
                    {
                        "session_id": "codex-mid",
                        "first_event_utc": "2026-12-05T10:00:00Z",
                        "last_event_utc": "2026-12-05T10:30:00Z",
                        "cwd": "/repo/codex",
                    }
                ],
                "git_activity": {"/repo/codex": [{"hash": "a" * 40, "date": "2026-12-05T10:30:00Z", "subject": "x"}]},
            }
        elif "claude" in script:
            harness = "claude"
            payload = {
                "diagnostics": {"status": "complete"},
                "summary": {"candidate_count": 1, "session_ids": 1, "top_session_ids": ["claude-newest"]},
                "locator": {
                    "candidate_count": 1,
                    "candidates": [
                        {
                            "session_id": "claude-newest",
                            "hit_count": 0,
                            "last_selected_event_utc": "2026-12-05T11:45:00+00:00",
                            "cwd": "/repo/claude",
                            "title": "Claude newest session",
                        }
                    ],
                },
                "sessions": [
                    {
                        "id": "claude-newest",
                        "first_selected_event_utc": "2026-12-05T11:00:00Z",
                        "last_selected_event_utc": "2026-12-05T11:45:00Z",
                        "cwds": ["/repo/claude"],
                        "titles": ["Claude newest session"],
                    }
                ],
            }
        else:
            harness = "agy"
            payload = {
                "diagnostics": {"status": "complete"},
                "summary": {"candidate_count": 1, "sessions_matched": 1, "top_session_ids": ["agy-oldest"]},
                "locator": {
                    "candidate_count": 1,
                    "candidates": [
                        {
                            "conversation_id": "agy-oldest",
                            "hit_count": 0,
                            "event_time_max": "2026-12-05T09:15:00Z",
                            "workspace_paths": ["/repo/agy"],
                            "title": "AGY oldest session",
                        }
                    ],
                },
                "sessions": [
                    {
                        "conversation_id": "agy-oldest",
                        "event_time_min": "2026-12-05T09:00:00Z",
                        "event_time_max": "2026-12-05T09:15:00Z",
                        "workspace_paths": ["/repo/agy"],
                        "title": "AGY oldest session",
                    }
                ],
            }
        recorded_cmds[harness] = list(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(mod.subprocess, "run", _fake_subprocess_run)

    # 1. Explicit matchless `--mode locate` -> succeeds, forwards `--mode locate` + `--no-git` without `--match`,
    #    and sorts newest-first strictly by `last_ts_utc`.
    rc = mod.main(
        [
            "--mode",
            "locate",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--harnesses",
            "codex,claude,agy",
            "--format",
            "json",
        ]
    )
    out_loc = capsys.readouterr()
    assert rc == 0
    assert set(recorded_cmds) == {"codex", "claude", "agy"}
    for harness, cmd in recorded_cmds.items():
        assert cmd[cmd.index("--mode") + 1] == "locate", f"{harness} did not receive --mode locate"
        assert "--match" not in cmd, f"{harness} unexpectedly received --match in matchless locate"
        assert "--no-git" in cmd, f"{harness} missing --no-git in locate mode"

    data_loc = json.loads(out_loc.out)
    assert data_loc["mode"] == "locate"
    assert [item["session_id"] for item in data_loc["items"]] == [
        "claude-newest",
        "codex-mid",
        "agy-oldest",
    ]

    # 2. Matchless `--mode locate --format text` -> compact plain text newest-first, empty stderr
    rc_txt = mod.main(
        [
            "--mode",
            "locate",
            "--start",
            "2026-12-05",
            "--end",
            "2026-12-05",
            "--harnesses",
            "codex,claude,agy",
            "--format",
            "text",
        ]
    )
    out_txt = capsys.readouterr()
    assert rc_txt == 0
    assert out_txt.err == ""
    bullet_lines = [ln for ln in out_txt.out.splitlines() if ln.startswith("- [")]
    assert [ln.split()[2] for ln in bullet_lines] == ["claude-newest", "codex-mid", "agy-oldest"]
    assert "hits=0" not in out_txt.out

    # 3. Omitted `--mode` with no `--match` keeps smart default -> `evidence` WITHOUT `--no-git`
    recorded_cmds.clear()
    rc_default_ev = mod.main(["--harnesses", "codex,claude,agy", "--format", "json"])
    out_default_ev = capsys.readouterr()
    assert rc_default_ev == 0
    assert json.loads(out_default_ev.out)["mode"] == "evidence"
    for harness, cmd in recorded_cmds.items():
        assert cmd[cmd.index("--mode") + 1] == "evidence"
        assert "--no-git" not in cmd, f"{harness} should not get --no-git by default in evidence mode"

    # 4. Omitted `--mode` WITH `--match` keeps smart default -> `locate` WITH `--no-git` and `--match`
    recorded_cmds.clear()
    rc_default_loc = mod.main(["--match", "needle", "--harnesses", "codex,claude,agy", "--format", "json"])
    out_default_loc = capsys.readouterr()
    assert rc_default_loc == 0
    assert json.loads(out_default_loc.out)["mode"] == "locate"
    for harness, cmd in recorded_cmds.items():
        assert cmd[cmd.index("--mode") + 1] == "locate"
        assert "--match" in cmd
        assert "--no-git" in cmd

    # 5. `--mode evidence --no-git` forwards `--no-git` to all harnesses and returns empty `git_activity_deduplicated`
    recorded_cmds.clear()
    rc_ev_nogit = mod.main(["--mode", "evidence", "--no-git", "--harnesses", "codex,claude,agy", "--format", "json"])
    out_ev_nogit = capsys.readouterr()
    assert rc_ev_nogit == 0
    ev_nogit_data = json.loads(out_ev_nogit.out)
    assert ev_nogit_data["git_activity_deduplicated"] == []
    for harness, cmd in recorded_cmds.items():
        assert cmd[cmd.index("--mode") + 1] == "evidence"
        assert "--no-git" in cmd, f"{harness} missing --no-git when --no-git was passed in evidence mode"
