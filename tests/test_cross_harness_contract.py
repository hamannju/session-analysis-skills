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
