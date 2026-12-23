#!/usr/bin/env python3
"""Parallel deterministic cross-harness session locator & timeline aggregator.

Fans out across Codex CLI, Claude Code, and Antigravity CLI (AGY) in parallel
(`max_workers <= 3`), normalizes candidate/session records onto a single schema
(`harness`, `session_id`, `hit_count`, `last_ts_utc`, `next_read_command`), and
deduplicates shared Git repository commits so commits are never double-counted.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _common import (
    bounded_map,
    build_summary_lines,
    compute_bundle_sha256,
    emit_cli_output,
    format_iso_utc,
    format_locate_text,
    loads_json,
    parse_iso_timestamp,
)

COLLECTOR_NAME = "session-analysis"
COLLECTOR_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0"
SCRIPT_PATH = Path(__file__).resolve()
VALID_HARNESSES = ("codex", "claude", "agy")

_SKILL_SCRIPT_MAP = {
    "codex": ("codex-session-analysis", "extract_codex_session_evidence.py"),
    "claude": ("claude-session-analysis", "extract_claude_session_evidence.py"),
    "agy": ("agy-session-analysis", "extract_agy_session_evidence.py"),
}


def resolve_sibling_script(harness: str) -> Path:
    """Resolve the sibling harness collector script (works in repo checkout and symlink installs)."""
    skill_dir_name, script_name = _SKILL_SCRIPT_MAP[harness]
    # Primary: sibling under the same `skills/` parent directory (works via resolved repo path too).
    skills_root = SCRIPT_PATH.parent.parent.parent
    cand = skills_root / skill_dir_name / "scripts" / script_name
    if cand.is_file():
        return cand
    # Secondary: unresolved symlink parent (`~/.agents/skills/<skill>/scripts/...`).
    unresolved_root = Path(__file__).parent.parent.parent
    cand2 = unresolved_root / skill_dir_name / "scripts" / script_name
    if cand2.is_file():
        return cand2
    raise FileNotFoundError(f"Could not locate {harness} collector script at {cand}")


def _build_harness_cmd(harness: str, script_path: Path, args: argparse.Namespace) -> list[str]:
    cmd = [sys.executable, str(script_path), "--mode", args.mode, "--scope", args.scope, "--format", "json"]
    if args.start:
        cmd.extend(["--start", args.start])
    if args.end:
        cmd.extend(["--end", args.end])
    if args.timezone:
        cmd.extend(["--timezone", args.timezone])
    if args.now:
        cmd.extend(["--now", args.now])
    if args.project_root:
        cmd.extend(["--project-root", args.project_root])
    for term in args.match:
        if term.strip():
            cmd.extend(["--match", term])
    if args.no_cache:
        cmd.append("--no-cache")
    if args.cache_path:
        cmd.extend(["--cache-path", args.cache_path])
    if getattr(args, "archive_dir", None):
        cmd.extend(["--archive-dir", args.archive_dir])
    if getattr(args, "no_archive", False):
        cmd.append("--no-archive")
    if args.mode == "locate" or getattr(args, "no_git", False):
        cmd.append("--no-git")

    if harness == "codex":
        if args.mode == "locate":
            cmd.extend(["--schema", "3.0"])
        if args.all_codex_homes:
            cmd.append("--all-codex-homes")
        if args.home:
            cmd.extend(["--home", args.home])
        if args.codex_home:
            cmd.extend(["--codex-home", args.codex_home])
        for ex in args.exclude_codex_session_id:
            if ex.strip():
                cmd.extend(["--exclude-session-id", ex.strip()])
    elif harness == "claude":
        if args.home:
            cmd.extend(["--home", args.home])
        if args.claude_home:
            cmd.extend(["--claude-home", args.claude_home])
        for ex in getattr(args, "exclude_claude_session_id", []):
            if ex.strip():
                cmd.extend(["--exclude-session-id", ex.strip()])
    elif harness == "agy":
        if args.agy_home:
            cmd.extend(["--agy-home", args.agy_home])
        elif args.home:
            derived_agy_home = Path(args.home).expanduser() / ".gemini" / "antigravity-cli"
            cmd.extend(["--agy-home", str(derived_agy_home)])
        for ex in args.exclude_agy_session_id:
            if ex.strip():
                cmd.extend(["--exclude-session-id", ex.strip()])
    return cmd


def _to_canonical_utc(raw: Any) -> str:
    """Normalize ISO-8601 / epoch timestamps into canonical `YYYY-MM-DDTHH:MM:SSZ`."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, str):
        text = raw.strip()
        if not text or text.startswith("0001-01-01"):
            return ""
        dt = parse_iso_timestamp(text)
        if dt is None:
            return text
        return format_iso_utc(dt, timespec="seconds")
    dt = parse_iso_timestamp(raw)
    return format_iso_utc(dt, timespec="seconds") if dt is not None else ""


def _run_one_harness(
    harness: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        script_path = resolve_sibling_script(harness)
    except FileNotFoundError as exc:
        return {
            "harness": harness,
            "ok": False,
            "elapsed_ms": int((time.perf_counter() - t0) * 1000),
            "error": str(exc),
            "payload": None,
            "script_path": None,
        }

    cmd = _build_harness_cmd(harness, script_path, args)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=args.timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "harness": harness,
            "ok": False,
            "elapsed_ms": int((time.perf_counter() - t0) * 1000),
            "error": f"timeout after {args.timeout_seconds}s",
            "payload": None,
            "script_path": str(script_path),
        }
    except OSError as exc:
        return {
            "harness": harness,
            "ok": False,
            "elapsed_ms": int((time.perf_counter() - t0) * 1000),
            "error": f"os_error: {exc}",
            "payload": None,
            "script_path": str(script_path),
        }

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    if proc.returncode != 0:
        return {
            "harness": harness,
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "error": (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:400],
            "payload": None,
            "script_path": str(script_path),
        }

    try:
        payload = loads_json(proc.stdout)
    except (ValueError, UnicodeError) as exc:
        return {
            "harness": harness,
            "ok": False,
            "elapsed_ms": elapsed_ms,
            "error": f"invalid_json: {exc}",
            "payload": None,
            "script_path": str(script_path),
        }

    return {
        "harness": harness,
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "error": None,
        "payload": payload,
        "script_path": str(script_path),
    }


def _normalize_locate_candidates(
    harness: str,
    payload: dict[str, Any],
    script_path: str,
    *,
    all_codex_homes: bool,
) -> list[dict[str, Any]]:
    cands = (payload.get("locator") or {}).get("candidates") or []
    out: list[dict[str, Any]] = []
    extra = " --all-codex-homes" if (harness == "codex" and all_codex_homes) else ""
    for cand in cands:
        sid = str(cand.get("session_id") or cand.get("conversation_id") or "")
        if not sid:
            continue
        hit_count = int(cand.get("hit_count") or cand.get("match_hits") or 0)
        last_ts = ""
        first_ts = ""
        if harness == "codex":
            tasks = cand.get("tasks") or []
            starts = [
                ts
                for ts in (_to_canonical_utc(t.get("start_utc")) for t in tasks if t.get("start_utc"))
                if ts
            ]
            ends = [
                ts
                for ts in (
                    _to_canonical_utc(t.get("end_utc") or t.get("start_utc"))
                    for t in tasks
                    if t.get("end_utc") or t.get("start_utc")
                )
                if ts
            ]
            first_hit = _to_canonical_utc(cand.get("first_hit_utc"))
            last_hit = _to_canonical_utc(cand.get("last_hit_utc"))
            if first_hit:
                starts.append(first_hit)
            if last_hit:
                ends.append(last_hit)
            first_ts = (
                min(starts)
                if starts
                else _to_canonical_utc(
                    cand.get("first_event_utc")
                    or cand.get("first_event")
                    or cand.get("last_hit_utc")
                    or cand.get("last_event_utc")
                    or cand.get("last_event")
                )
            )
            last_ts = (
                max(ends)
                if ends
                else _to_canonical_utc(
                    cand.get("last_hit_utc")
                    or cand.get("first_hit_utc")
                    or cand.get("last_event_utc")
                    or cand.get("last_event")
                )
            )
        elif harness == "claude":
            turns = cand.get("turns") or []
            starts = [
                ts
                for ts in (_to_canonical_utc(t.get("start_utc")) for t in turns if t.get("start_utc"))
                if ts
            ]
            ends = [
                ts
                for ts in (
                    _to_canonical_utc(t.get("end_utc") or t.get("start_utc"))
                    for t in turns
                    if t.get("end_utc") or t.get("start_utc")
                )
                if ts
            ]
            first_ts = (
                min(starts)
                if starts
                else _to_canonical_utc(
                    cand.get("first_hit_utc")
                    or cand.get("first_selected_event_utc")
                    or cand.get("first_event_utc")
                    or cand.get("last_hit_utc")
                )
            )
            last_ts = (
                max(ends)
                if ends
                else _to_canonical_utc(
                    cand.get("last_hit_utc")
                    or cand.get("last_selected_event_utc")
                    or cand.get("last_event_utc")
                    or cand.get("first_hit_utc")
                )
            )
        elif harness == "agy":
            first_ts = _to_canonical_utc(cand.get("event_time_min") or cand.get("first_hit_utc"))
            last_ts = _to_canonical_utc(
                cand.get("event_time_max") or cand.get("last_modified_time") or cand.get("last_hit_utc")
            )

        cwds = [str(c) for c in (cand.get("cwds") or []) if c]
        titles = [str(t) for t in (cand.get("titles") or []) if t]
        out.append(
            {
                "harness": harness,
                "session_id": sid,
                "hit_count": hit_count,
                "first_ts_utc": first_ts,
                "last_ts_utc": last_ts,
                "title": str(cand.get("title") or (titles[-1] if titles else "")),
                "cwd": str(cand.get("cwd") or (cwds[0] if cwds else "") or ((cand.get("workspace_paths") or [""])[0])),
                "classification": str(cand.get("classification") or ""),
                "storage": str(cand.get("storage") or "live"),
                "codex_home": str(cand.get("codex_home") or ""),
                "next_read_command": (
                    f'uv run --no-project --with tzdata --with orjson -- python "{script_path}" '
                    f"--mode read --session-id {sid}{extra}"
                ),
            }
        )
    return out


def _normalize_evidence_sessions(
    harness: str,
    payload: dict[str, Any],
    script_path: str,
    *,
    all_codex_homes: bool,
) -> list[dict[str, Any]]:
    sessions = payload.get("sessions") or []
    out: list[dict[str, Any]] = []
    extra = " --all-codex-homes" if (harness == "codex" and all_codex_homes) else ""

    claude_cwd_fallback: dict[str, str] = {}
    claude_title_fallback: dict[str, str] = {}
    if harness == "claude":
        for turn in payload.get("turns") or []:
            tsid = str(turn.get("session_id") or "")
            if not tsid:
                continue
            if tsid not in claude_cwd_fallback:
                prompt = turn.get("prompt") or {}
                asst = turn.get("latest_assistant_text") or {}
                locs = turn.get("locations") or []
                cand_cwd = str(prompt.get("cwd") or asst.get("cwd") or (locs[0] if locs else "") or "").strip()
                if cand_cwd:
                    claude_cwd_fallback[tsid] = cand_cwd
            if tsid not in claude_title_fallback:
                prompt = turn.get("prompt") or {}
                raw_text = str(prompt.get("text") or "").strip()
                if raw_text:
                    first_line = raw_text.splitlines()[0].strip()
                    if first_line:
                        claude_title_fallback[tsid] = first_line[:160]
        for hrow in payload.get("history") or []:
            hsid = str(hrow.get("session_id") or "")
            if not hsid:
                continue
            if hsid not in claude_cwd_fallback:
                proj = str(hrow.get("project") or "").strip()
                if proj:
                    claude_cwd_fallback[hsid] = proj
            if hsid not in claude_title_fallback:
                disp = str(hrow.get("display") or "").strip()
                if disp:
                    first_line = disp.splitlines()[0].strip()
                    if first_line:
                        claude_title_fallback[hsid] = first_line[:160]

    for s in sessions:
        sid = str(s.get("session_id") or s.get("conversation_id") or s.get("id") or "")
        if not sid:
            continue
        if harness == "codex":
            first_ts = _to_canonical_utc(s.get("first_event_utc") or s.get("first_event") or "")
            last_ts = _to_canonical_utc(s.get("last_event_utc") or s.get("last_event") or "")
            cwd = str(s.get("cwd") or "")
            title = str(s.get("title") or "")
            cls = str(s.get("thread_source") or "")
        elif harness == "claude":
            first_ts = _to_canonical_utc(
                s.get("first_selected_event_utc") or s.get("first_event_utc") or ""
            )
            last_ts = _to_canonical_utc(
                s.get("last_selected_event_utc") or s.get("last_event_utc") or ""
            )
            cwds = [str(c) for c in (s.get("cwds") or []) if c]
            cwd = cwds[0] if cwds else str(s.get("cwd") or "") or claude_cwd_fallback.get(sid, "")
            titles = [str(t) for t in (s.get("titles") or []) if t]
            title = titles[-1] if titles else str(s.get("title") or "") or claude_title_fallback.get(sid, "")
            cls = "claude_session"
        else:
            first_ts = _to_canonical_utc(s.get("event_time_min") or "")
            last_ts = _to_canonical_utc(s.get("event_time_max") or s.get("last_modified_time") or "")
            wps = s.get("workspace_paths") or []
            cwd = str(wps[0]) if wps else ""
            title = str(s.get("title") or "")
            cls = str(s.get("classification") or "")

        out.append(
            {
                "harness": harness,
                "session_id": sid,
                "first_ts_utc": first_ts,
                "last_ts_utc": last_ts,
                "title": title,
                "cwd": cwd,
                "classification": cls,
                "storage": str(s.get("storage") or "live"),
                "codex_home": str(s.get("codex_home") or ""),
                "next_read_command": (
                    f'uv run --no-project --with tzdata --with orjson -- python "{script_path}" '
                    f"--mode read --session-id {sid}{extra}"
                ),
            }
        )
    return out


def _canonical_git_repo_key(
    repo_path: str,
    cache: dict[str, tuple[str, str]],
) -> tuple[str, str]:
    """Resolve worktrees & paths to `(canonical_git_common_dir, canonical_repo_name)`."""
    if repo_path in cache:
        return cache[repo_path]
    p = Path(repo_path)
    fallback_name = p.name or repo_path
    if p.is_dir():
        try:
            cp = subprocess.run(
                ["git", "-C", str(p), "rev-parse", "--git-common-dir"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if cp.returncode == 0 and cp.stdout.strip():
                common = Path(cp.stdout.strip())
                if not common.is_absolute():
                    common = (p / common).resolve()
                else:
                    common = common.resolve()
                canon_name = common.parent.name if common.name == ".git" else common.name
                res = (str(common), canon_name or fallback_name)
                cache[repo_path] = res
                return res
        except (OSError, subprocess.SubprocessError):
            # Fall back to the resolved directory path when git rev-parse is unavailable.
            res = (str(p.resolve(strict=False)), fallback_name)
            cache[repo_path] = res
            return res
    res = (str(p.resolve(strict=False)) if p.exists() else repo_path, fallback_name)
    cache[repo_path] = res
    return res


def _deduplicate_git_activity(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate git commits across harnesses & worktrees without unsafe prefix collisions.

    - Full hashes (>= 40 chars) deduplicate strictly by `(git_common_dir, full_hash.lower())`,
      so two distinct full hashes sharing the same 7-char prefix remain separate commits.
    - Short hashes (< 40 chars, e.g. Codex `%h`) merge into a full hash ONLY when they match
      EXACTLY ONE full hash prefix in that canonical repo; ambiguous or unmatched short hashes
      remain separate entries deduplicated by exact `(git_common_dir, short_hash.lower())`.
    - Collapses Git worktrees sharing the same `--git-common-dir` onto one canonical repo.
    - Suppresses hashless AGY repo-summary rows whenever Codex/Claude already reported
      per-commit records for that canonical repository.
    """
    repo_key_cache: dict[str, tuple[str, str]] = {}
    full_seen: dict[tuple[str, str], dict[str, Any]] = {}
    full_hashes_by_repo: dict[str, set[str]] = {}
    short_pending: list[tuple[str, str, str, str, str, str, str, str]] = []
    short_seen: dict[tuple[str, str], dict[str, Any]] = {}
    hashless_seen: dict[tuple[str, str], dict[str, Any]] = {}
    repos_with_commits: set[str] = set()
    agy_summary_rows: list[tuple[str, str, str, dict[str, Any]]] = []

    for res in results:
        payload = res.get("payload")
        if not isinstance(payload, dict):
            continue
        harness = res["harness"]
        ga = payload.get("git_activity")
        if isinstance(ga, dict):
            for repo_path, commits in ga.items():
                canon_key, repo_name = _canonical_git_repo_key(str(repo_path), repo_key_cache)
                for c in commits or []:
                    h = str(c.get("hash") or "").strip()
                    h_low = h.lower()
                    date_str = str(c.get("date") or (c.get("committer") or {}).get("date") or "")
                    subject_str = str(c.get("subject") or "")
                    if len(h_low) >= 40:
                        repos_with_commits.add(canon_key)
                        full_hashes_by_repo.setdefault(canon_key, set()).add(h_low)
                        key = (canon_key, h_low)
                        if key not in full_seen:
                            full_seen[key] = {
                                "repo": str(repo_path),
                                "repo_name": repo_name,
                                "canonical_repo_key": canon_key,
                                "hash": h,
                                "date": date_str,
                                "subject": subject_str,
                                "reported_by_harnesses": [harness],
                                "authorship_inferred": False,
                            }
                        else:
                            existing = full_seen[key]
                            if not existing["date"] and date_str:
                                existing["date"] = date_str
                            if not existing["subject"] and subject_str:
                                existing["subject"] = subject_str
                            if harness not in existing["reported_by_harnesses"]:
                                existing["reported_by_harnesses"].append(harness)
                    elif h_low:
                        repos_with_commits.add(canon_key)
                        short_pending.append(
                            (canon_key, repo_name, str(repo_path), h, h_low, date_str, subject_str, harness)
                        )
                    else:
                        key = (canon_key, f"subject:{date_str}:{subject_str[:60]}")
                        if key not in hashless_seen:
                            hashless_seen[key] = {
                                "repo": str(repo_path),
                                "repo_name": repo_name,
                                "canonical_repo_key": canon_key,
                                "hash": "",
                                "date": date_str,
                                "subject": subject_str,
                                "reported_by_harnesses": [harness],
                                "authorship_inferred": False,
                            }
                        elif harness not in hashless_seen[key]["reported_by_harnesses"]:
                            hashless_seen[key]["reported_by_harnesses"].append(harness)
        elif isinstance(ga, list):
            for entry in ga:
                repo_path = str(entry.get("repo") or "")
                canon_key, repo_name = _canonical_git_repo_key(repo_path, repo_key_cache)
                agy_summary_rows.append((harness, canon_key, repo_name, entry))

    for canon_key, repo_name, repo_path, h, h_low, date_str, subject_str, harness in short_pending:
        matches = [fh for fh in full_hashes_by_repo.get(canon_key, ()) if fh.startswith(h_low)]
        if len(matches) == 1:
            existing = full_seen[(canon_key, matches[0])]
            if not existing["date"] and date_str:
                existing["date"] = date_str
            if not existing["subject"] and subject_str:
                existing["subject"] = subject_str
            if harness not in existing["reported_by_harnesses"]:
                existing["reported_by_harnesses"].append(harness)
        else:
            key = (canon_key, h_low)
            if key not in short_seen:
                short_seen[key] = {
                    "repo": repo_path,
                    "repo_name": repo_name,
                    "canonical_repo_key": canon_key,
                    "hash": h,
                    "date": date_str,
                    "subject": subject_str,
                    "reported_by_harnesses": [harness],
                    "authorship_inferred": False,
                }
            else:
                existing = short_seen[key]
                if not existing["date"] and date_str:
                    existing["date"] = date_str
                if not existing["subject"] and subject_str:
                    existing["subject"] = subject_str
                if harness not in existing["reported_by_harnesses"]:
                    existing["reported_by_harnesses"].append(harness)

    all_items: list[dict[str, Any]] = [
        *full_seen.values(),
        *short_seen.values(),
        *hashless_seen.values(),
    ]

    summary_seen: dict[tuple[str, str], dict[str, Any]] = {}
    for harness, canon_key, repo_name, entry in agy_summary_rows:
        if canon_key in repos_with_commits:
            for item in all_items:
                if item["canonical_repo_key"] == canon_key and harness not in item["reported_by_harnesses"]:
                    item["reported_by_harnesses"].append(harness)
            continue
        key = (canon_key, f"summary:{entry.get('latest_commit_date', '')}")
        if key not in summary_seen:
            summary_seen[key] = {
                "repo": str(entry.get("repo") or ""),
                "repo_name": repo_name,
                "canonical_repo_key": canon_key,
                "hash": "",
                "date": str(entry.get("latest_commit_date") or ""),
                "subject": str(entry.get("latest_subject") or ""),
                "commit_count_sampled": int(entry.get("commit_count_sampled") or 0),
                "reported_by_harnesses": [harness],
                "authorship_inferred": False,
            }
        elif harness not in summary_seen[key]["reported_by_harnesses"]:
            summary_seen[key]["reported_by_harnesses"].append(harness)

    all_items.extend(summary_seen.values())
    out = []
    for item in all_items:
        cleaned = dict(item)
        cleaned.pop("canonical_repo_key", None)
        out.append(cleaned)
    return sorted(
        out,
        key=lambda x: _to_canonical_utc(x.get("date")) or str(x.get("date") or ""),
        reverse=True,
    )


def run_timeline(args: argparse.Namespace) -> dict[str, Any]:
    harnesses = [h.strip().lower() for h in args.harnesses.split(",") if h.strip()]
    if not harnesses:
        raise ValueError(f"At least one harness must be specified. Allowed: {', '.join(VALID_HARNESSES)}")
    invalid = [h for h in harnesses if h not in VALID_HARNESSES]
    if invalid:
        raise ValueError(f"Unknown harness(es): {', '.join(invalid)}. Allowed: {', '.join(VALID_HARNESSES)}")

    t0 = time.perf_counter()
    results = bounded_map(lambda h: _run_one_harness(h, args), harnesses, max_workers=min(3, len(harnesses)))
    wall_ms = int((time.perf_counter() - t0) * 1000)

    harness_status: dict[str, Any] = {}
    items: list[dict[str, Any]] = []
    any_error = False
    any_partial = False
    ok_count = 0

    for res in results:
        h = res["harness"]
        payload = res.get("payload")
        if not res["ok"] or not isinstance(payload, dict):
            any_error = True
            harness_status[h] = {
                "status": "error",
                "elapsed_ms": res["elapsed_ms"],
                "error": res["error"],
            }
            continue
        ok_count += 1
        diag = payload.get("diagnostics") or {}
        h_stat = str(diag.get("status") or "complete")
        if h_stat not in {"complete", "ok"}:
            any_partial = True
        summary = payload.get("summary") or {}
        if args.mode == "locate":
            norm = _normalize_locate_candidates(
                h, payload, str(res["script_path"]), all_codex_homes=args.all_codex_homes
            )
            items.extend(norm)
            count = int(
                (payload.get("locator") or {}).get(
                    "candidate_count",
                    summary.get("candidate_count", len(norm)),
                )
            )
        else:
            norm = _normalize_evidence_sessions(
                h, payload, str(res["script_path"]), all_codex_homes=args.all_codex_homes
            )
            items.extend(norm)
            raw_summary_count = summary.get("sessions_matched")
            if raw_summary_count is None:
                raw_summary_count = summary.get("session_ids")
            count = (
                max(len(norm), int(raw_summary_count))
                if raw_summary_count is not None
                else len(norm)
            )
        cls_counts: dict[str, int] = {}
        for rec in norm:
            c_name = rec.get("classification") or ""
            if c_name:
                cls_counts[c_name] = cls_counts.get(c_name, 0) + 1
        h_entry: dict[str, Any] = {
            "status": h_stat,
            "elapsed_ms": res["elapsed_ms"],
            "matched_count": count,
            "top_session_ids": list(summary.get("top_session_ids") or []),
            "siblings_not_scanned": list(diag.get("siblings_not_scanned") or []),
            "cache": diag.get("cache"),
        }
        if cls_counts:
            h_entry["classification_counts"] = cls_counts
        harness_status[h] = h_entry

    has_match = any(t.strip() for t in args.match)
    if args.mode == "locate":
        if has_match:
            items.sort(key=lambda x: (x.get("hit_count", 0), x.get("last_ts_utc", "")), reverse=True)
        else:
            items.sort(key=lambda x: x.get("last_ts_utc", ""), reverse=True)
    else:
        # Rank interactive / non-batch sessions ahead of AGY `headless_batch` stubs so noisy batch
        # clusters never bury real sessions out of top_session_ids or `max_items`, while still
        # retaining every session without silent drops.
        items.sort(
            key=lambda x: (
                0 if x.get("classification") == "headless_batch" else 1,
                x.get("last_ts_utc", ""),
            ),
            reverse=True,
        )

    all_failed = ok_count == 0
    if all_failed:
        overall_status = "error"
    elif any_error or any_partial:
        overall_status = "partial"
    else:
        overall_status = "complete"

    total_matched = sum(int(h_info.get("matched_count", 0)) for h_info in harness_status.values())
    sliced_items = items[: args.max_items]
    items_collected = len(items)
    items_returned = len(sliced_items)
    items_truncated = items_returned < total_matched

    top_ids = [f"{item['harness']}:{item['session_id'][:8]}" for item in sliced_items[:3]]
    next_commands = [item["next_read_command"] for item in sliced_items[:3] if item.get("next_read_command")]

    payload_out: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": args.mode,
        "summary": {
            "harness": "multi",
            "harnesses_requested": harnesses,
            "status": overall_status,
            "total_matched": total_matched,
            "items_collected": items_collected,
            "items_returned": items_returned,
            "items_truncated": items_truncated,
            "top_session_ids": top_ids,
            "wall_elapsed_ms": wall_ms,
        },
        "next_commands": next_commands,
        "collector": {
            "name": COLLECTOR_NAME,
            "version": COLLECTOR_VERSION,
            "script_sha256": hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest(),
            "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
            "generated_at_utc": format_iso_utc(datetime.datetime.now(datetime.timezone.utc)),
        },
        "machine": {"hostname": platform.node(), "platform": platform.system()},
        "range": {
            "start": args.start,
            "end": args.end,
            "timezone": args.timezone,
        },
        "scope": {"name": args.scope, "project_root": args.project_root},
        "harnesses": harness_status,
        "items": sliced_items,
        "items_total": items_collected,
        "items_collected": items_collected,
        "items_returned": items_returned,
        "items_truncated": items_truncated,
        "diagnostics": {
            "status": overall_status,
            "non_additive_hours_notice": "Never sum activity hours across harnesses; sessions overlap across tools.",
        },
    }
    if args.mode == "evidence":
        payload_out["git_activity_deduplicated"] = (
            [] if getattr(args, "no_git", False) else _deduplicate_git_activity(results)
        )
    return payload_out


def render_markdown(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    trunc_note = (
        f" (showing `{s['items_returned']}` of `{s['total_matched']}`, truncated)"
        if s.get("items_truncated")
        else ""
    )
    lines = [
        f"# Multi-Harness Session Timeline (`{payload['mode']}` · scope `{payload['scope']['name']}`)",
        f"- **Status:** `{s['status']}` · **Wall time:** `{s['wall_elapsed_ms']} ms` · **Matched:** `{s['total_matched']}`{trunc_note}",
        "",
        "## Per-Harness Status",
        "| Harness | Status | Matched | Elapsed (ms) | Cache Hits/Misses |",
        "|---|---|---:|---:|---|",
    ]
    for h, info in payload["harnesses"].items():
        c = info.get("cache") or {}
        c_str = f"{c.get('hits', 0)}/{c.get('misses', 0)}" if c.get("enabled") else "off"
        lines.append(
            f"| `{h}` | `{info['status']}` | {info.get('matched_count', 0)} | {info['elapsed_ms']} | {c_str} |"
        )
    lines.extend(["", "## Ranked Timeline Items", ""])
    for item in payload["items"]:
        hits = f" hits={item['hit_count']}" if item.get("hit_count") else ""
        cls_tag = f" `{item['classification']}`" if item.get("classification") else ""
        title = f" — {item['title']}" if item.get("title") else ""
        lines.append(
            f"- **[{item['harness']}]** `{item['session_id']}` ({item.get('last_ts_utc') or '-'}){cls_tag}{hits}{title}"
        )
    if payload.get("next_commands"):
        lines.extend(["", f"Next: `{payload['next_commands'][0]}`"])
    return "\n".join(lines) + "\n"


def render_text(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    mode = str(payload.get("mode") or "locate")
    rng = payload.get("range") or {}
    window_label = f"{rng.get('start') or 'default'}..{rng.get('end') or 'now'}"
    base = format_locate_text(
        harness="multi",
        items=payload.get("items") or [],
        total_matched=int(s.get("total_matched", 0)),
        status=str(s.get("status") or "complete"),
        window_label=window_label,
        next_command=(payload.get("next_commands") or [None])[0],
    )
    lines = base.splitlines()
    if lines and mode != "locate":
        lines[0] = lines[0].replace("[multi|locate|", f"[multi|{mode}|", 1)
    harness_parts: list[str] = []
    for h, info in (payload.get("harnesses") or {}).items():
        h_stat = info.get("status", "unknown")
        if h_stat == "error":
            err_lines = str(info.get("error") or "").strip().splitlines()
            err = err_lines[0][:80] if err_lines else ""
            harness_parts.append(f"{h}=error({err})" if err else f"{h}=error")
        else:
            harness_parts.append(f"{h}={h_stat}({info.get('matched_count', 0)})")
    if harness_parts:
        lines.insert(1, "harnesses: " + " ".join(harness_parts))
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("locate", "evidence"), default=None)
    parser.add_argument("--scope", choices=("local", "project", "global"), default="global")
    parser.add_argument("--project-root", default=None)
    parser.add_argument("--start", default=None)
    parser.add_argument("--end", default=None)
    parser.add_argument("--timezone", default="Europe/Berlin")
    parser.add_argument("--now", default=None)
    parser.add_argument("--match", action="append", default=[])
    parser.add_argument("--harnesses", default="codex,claude,agy")
    parser.add_argument(
        "--all-codex-homes",
        dest="all_codex_homes",
        action="store_true",
        default=True,
        help="Include allowlisted sibling Codex homes (default: enabled)",
    )
    parser.add_argument(
        "--no-all-codex-homes",
        dest="all_codex_homes",
        action="store_false",
    )
    parser.add_argument("--exclude-codex-session-id", action="append", default=[])
    parser.add_argument("--exclude-claude-session-id", action="append", default=[])
    parser.add_argument("--exclude-agy-session-id", action="append", default=[])
    parser.add_argument("--home", default=None)
    parser.add_argument("--codex-home", default=None)
    parser.add_argument("--claude-home", default=None)
    parser.add_argument("--agy-home", default=None)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--cache-path", default=None)
    parser.add_argument("--archive-dir", default=None)
    parser.add_argument("--no-archive", action="store_true")
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Skip Git repository activity scanning in child collectors (always enabled in --mode locate)",
    )
    parser.add_argument("--max-items", type=int, default=50)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--format", choices=("json", "markdown", "text"), default="json")
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be a positive integer (> 0)")
    if args.max_items < 0:
        parser.error("--max-items must be >= 0")
    if args.mode is None:
        args.mode = "locate" if any(t.strip() for t in args.match) else "evidence"
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        payload = run_timeline(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "text":
        rendered = render_text(payload)
    else:
        rendered = render_markdown(payload)
    s = payload["summary"]
    warnings_count = sum(1 for h in payload["harnesses"].values() if h.get("status") not in {"complete", "ok"})
    summary_lines = build_summary_lines(
        harness="multi",
        mode=args.mode,
        status=s["status"],
        window_label=f"{args.start or 'default'}..{args.end or 'now'}",
        matched_count=s["total_matched"],
        top_ids=s["top_session_ids"],
        warnings_count=warnings_count,
        output_path=Path(args.output).expanduser() if args.output else None,
        bytes_written=len(rendered.encode("utf-8")),
        next_command=(payload.get("next_commands") or [None])[0],
    )
    emit_cli_output(
        payload_text=rendered,
        output_path=Path(args.output).expanduser() if args.output else None,
        summary_lines=summary_lines,
        mode_is_json_stdout=(args.format == "json"),
    )
    return 1 if s["status"] == "error" else 0


if __name__ == "__main__":
    raise SystemExit(main())
