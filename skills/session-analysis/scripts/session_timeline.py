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

from _common import (  # noqa: E402
    bounded_map,
    build_summary_lines,
    compute_bundle_sha256,
    emit_cli_output,
    format_iso_utc,
    loads_json,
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
    elif harness == "agy":
        if args.agy_home:
            cmd.extend(["--agy-home", args.agy_home])
        for ex in args.exclude_agy_session_id:
            if ex.strip():
                cmd.extend(["--exclude-session-id", ex.strip()])
    return cmd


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
            starts = [str(t.get("start_utc") or "") for t in tasks if t.get("start_utc")]
            ends = [str(t.get("end_utc") or t.get("start_utc") or "") for t in tasks if t.get("end_utc") or t.get("start_utc")]
            first_ts = min(starts) if starts else ""
            last_ts = max(ends) if ends else ""
        elif harness == "claude":
            turns = cand.get("turns") or []
            starts = [str(t.get("start_utc") or "") for t in turns if t.get("start_utc")]
            first_ts = min(starts) if starts else ""
            last_ts = max(starts) if starts else ""
        elif harness == "agy":
            first_ts = str(cand.get("event_time_min") or "")
            last_ts = str(cand.get("event_time_max") or "")

        out.append(
            {
                "harness": harness,
                "session_id": sid,
                "hit_count": hit_count,
                "first_ts_utc": first_ts,
                "last_ts_utc": last_ts,
                "title": str(cand.get("title") or ""),
                "cwd": str(cand.get("cwd") or ((cand.get("workspace_paths") or [""])[0])),
                "classification": str(cand.get("classification") or ""),
                "storage": str(cand.get("storage") or "live"),
                "codex_home": str(cand.get("codex_home") or ""),
                "next_read_command": (
                    f'uv run --no-project --with tzdata -- python "{script_path}" '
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
    for s in sessions:
        sid = str(s.get("session_id") or s.get("conversation_id") or s.get("id") or "")
        if not sid:
            continue
        if harness == "codex":
            first_ts = str(s.get("first_event_utc") or s.get("first_event") or "")
            last_ts = str(s.get("last_event_utc") or s.get("last_event") or "")
            cwd = str(s.get("cwd") or "")
            title = ""
            cls = str(s.get("thread_source") or "")
        elif harness == "claude":
            first_ts = str(s.get("first_event_utc") or "")
            last_ts = str(s.get("last_event_utc") or "")
            cwds = s.get("cwds") or []
            cwd = str(cwds[0]) if cwds else ""
            titles = s.get("titles") or []
            title = str(titles[-1]) if titles else ""
            cls = "claude_session"
        else:
            first_ts = str(s.get("event_time_min") or "")
            last_ts = str(s.get("event_time_max") or s.get("last_modified_time") or "")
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
                    f'uv run --no-project --with tzdata -- python "{script_path}" '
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
        except Exception:
            pass
    res = (str(p.resolve(strict=False)) if p.exists() else repo_path, fallback_name)
    cache[repo_path] = res
    return res


def _deduplicate_git_activity(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate git commits across harnesses & worktrees by `(git_common_dir, hash[:7])`.

    - Collapses Codex short hashes (`%h`, 7-8 chars) and Claude full hashes (`%H`, 40 chars)
      onto one entry, preferring the longest hash available.
    - Collapses Git worktrees sharing the same `--git-common-dir` onto one canonical repo.
    - Suppresses hashless AGY repo-summary rows whenever Codex/Claude already reported
      per-commit records for that canonical repository.
    """
    repo_key_cache: dict[str, tuple[str, str]] = {}
    seen: dict[tuple[str, str], dict[str, Any]] = {}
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
                    short_h = h[:7].lower() if h else ""
                    key = (canon_key, short_h or f"subject:{c.get('date', '')}:{str(c.get('subject', ''))[:60]}")
                    if short_h:
                        repos_with_commits.add(canon_key)
                    if key not in seen:
                        seen[key] = {
                            "repo": str(repo_path),
                            "repo_name": repo_name,
                            "canonical_repo_key": canon_key,
                            "hash": h,
                            "date": str(c.get("date") or (c.get("committer") or {}).get("date") or ""),
                            "subject": str(c.get("subject") or ""),
                            "reported_by_harnesses": [harness],
                            "authorship_inferred": False,
                        }
                    else:
                        existing = seen[key]
                        if len(h) > len(existing["hash"]):
                            existing["hash"] = h
                        if harness not in existing["reported_by_harnesses"]:
                            existing["reported_by_harnesses"].append(harness)
        elif isinstance(ga, list):
            for entry in ga:
                repo_path = str(entry.get("repo") or "")
                canon_key, repo_name = _canonical_git_repo_key(repo_path, repo_key_cache)
                agy_summary_rows.append((harness, canon_key, repo_name, entry))

    for harness, canon_key, repo_name, entry in agy_summary_rows:
        if canon_key in repos_with_commits:
            # Repo already has full deduplicated commits from Codex/Claude; tag harness coverage only.
            for item in seen.values():
                if item["canonical_repo_key"] == canon_key and harness not in item["reported_by_harnesses"]:
                    item["reported_by_harnesses"].append(harness)
            continue
        key = (canon_key, f"summary:{entry.get('latest_commit_date', '')}")
        if key not in seen:
            seen[key] = {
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
        elif harness not in seen[key]["reported_by_harnesses"]:
            seen[key]["reported_by_harnesses"].append(harness)

    out = []
    for item in seen.values():
        cleaned = dict(item)
        cleaned.pop("canonical_repo_key", None)
        out.append(cleaned)
    return sorted(out, key=lambda x: x.get("date") or "", reverse=True)


def run_timeline(args: argparse.Namespace) -> dict[str, Any]:
    harnesses = [h.strip().lower() for h in args.harnesses.split(",") if h.strip()]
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
            count = int((payload.get("locator") or {}).get("candidate_count", len(norm)))
        else:
            norm = _normalize_evidence_sessions(
                h, payload, str(res["script_path"]), all_codex_homes=args.all_codex_homes
            )
            items.extend(norm)
            count = len(norm)
        harness_status[h] = {
            "status": h_stat,
            "elapsed_ms": res["elapsed_ms"],
            "matched_count": count,
            "top_session_ids": list(summary.get("top_session_ids") or []),
            "siblings_not_scanned": list(diag.get("siblings_not_scanned") or []),
            "cache": diag.get("cache"),
        }

    if args.mode == "locate":
        items.sort(key=lambda x: (x.get("hit_count", 0), x.get("last_ts_utc", "")), reverse=True)
    else:
        items.sort(key=lambda x: x.get("last_ts_utc", ""), reverse=True)

    overall_status = "partial" if (any_error or any_partial) else "complete"
    top_ids = [f"{item['harness']}:{item['session_id'][:8]}" for item in items[:3]]
    next_commands = [item["next_read_command"] for item in items[:3] if item.get("next_read_command")]

    payload_out: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "mode": args.mode,
        "summary": {
            "harness": "multi",
            "harnesses_requested": harnesses,
            "status": overall_status,
            "total_matched": len(items),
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
        "items": items[: args.max_items],
        "items_total": len(items),
        "diagnostics": {
            "status": overall_status,
            "non_additive_hours_notice": "Never sum activity hours across harnesses; sessions overlap across tools.",
        },
    }
    if args.mode == "evidence":
        payload_out["git_activity_deduplicated"] = _deduplicate_git_activity(results)
    return payload_out


def render_markdown(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    lines = [
        f"# Multi-Harness Session Timeline (`{payload['mode']}` · scope `{payload['scope']['name']}`)",
        f"- **Status:** `{s['status']}` · **Wall time:** `{s['wall_elapsed_ms']} ms` · **Matched:** `{s['total_matched']}`",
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
        hits = f" hits={item['hit_count']}" if "hit_count" in item else ""
        title = f" — {item['title']}" if item.get("title") else ""
        lines.append(
            f"- **[{item['harness']}]** `{item['session_id']}` ({item.get('last_ts_utc') or '-'}){hits}{title}"
        )
    if payload.get("next_commands"):
        lines.extend(["", f"Next: `{payload['next_commands'][0]}`"])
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
    parser.add_argument("--exclude-agy-session-id", action="append", default=[])
    parser.add_argument("--home", default=None)
    parser.add_argument("--codex-home", default=None)
    parser.add_argument("--claude-home", default=None)
    parser.add_argument("--agy-home", default=None)
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--cache-path", default=None)
    parser.add_argument("--archive-dir", default=None)
    parser.add_argument("--no-archive", action="store_true")
    parser.add_argument("--max-items", type=int, default=50)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", default=None)
    args = parser.parse_args(argv)
    if args.mode is None:
        args.mode = "locate" if any(t.strip() for t in args.match) else "evidence"
    if args.mode == "locate" and not any(t.strip() for t in args.match):
        parser.error("--mode locate requires at least one non-empty --match term")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        payload = run_timeline(args)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    rendered = (
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        if args.format == "json"
        else render_markdown(payload)
    )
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
