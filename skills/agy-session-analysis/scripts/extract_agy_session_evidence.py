#!/usr/bin/env python3
"""Deterministic, read-only evidence collector & reader for local Antigravity CLI (agy) sessions.

Version 2.0.0 — aligned with `codex-session-analysis` and `claude-session-analysis`:
- 3 unified modes: `locate` (slim <30 KB ranked candidates), `evidence`, and `read` (paginated
  transcript + swarm board reader with default-on shell-arg-free `--include-tool-outline`).
- 4-class taxonomy: `interactive_tui`, `top_level_non_tui`, `subagent` (all nesting depths),
  and `headless_batch` (generic clustering, zero hardcoded private keywords).
- Read-only SQLite access via `_common.open_sqlite_readonly` (live WAL visible + RO dir fallback).
- Layer-0 + 3-Tier privacy redaction via `_common.redaction`.
- Strict `--sources` validation (exit 2), `$HOME`-leak-free project scoping, zero-TS IDLE stub
  filtering, `ERROR_MESSAGE` + `.system_generated/swarm/` parsing, atomic `0600` output.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from zoneinfo import ZoneInfo

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _common import (  # noqa: E402
    SidecarIndexCache,
    agy_archive_contains_any_ascii_term,
    bounded_map,
    build_pagination,
    build_summary_lines,
    compute_bundle_sha256,
    discover_agy_archives,
    emit_cli_output,
    file_contains_any_ascii_term,
    format_iso_utc,
    is_blocked_store_path,
    is_null_byte_corrupted,
    loads_json,
    open_sqlite_readonly,
    parse_iso_timestamp,
    read_agy_archive_front,
    redact_record_text,
    redact_text,
    resolve_archive_root,
    resolve_strict_local_datetime,
    resolve_timezone,
    sanitize_display_path,
    should_suppress_record,
    summarize_tool_call,
)

COLLECTOR_NAME = "agy-session-analysis"
COLLECTOR_VERSION = "2.1.0"
SCHEMA_VERSION = "2.0"
SCRIPT_PATH = Path(__file__).resolve()

VALID_SOURCES = (
    "history",
    "summaries",
    "transcripts",
    "subagents",
    "batch",
    "artifacts",
    "swarm",
    "git",
)

USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)


def script_sha256() -> str:
    return hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest()


def redact_preview(text: str, max_len: int = 280) -> tuple[str, bool]:
    if not text:
        return "", False
    suppressed, _ = should_suppress_record(text)
    if suppressed:
        return "", True
    cleaned, _ = redact_text(text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1] + "…"
    return cleaned, False


def parse_dt_bound(
    raw: str | None,
    tz: ZoneInfo,
    *,
    is_end: bool,
    default_date: datetime.date,
) -> datetime.datetime:
    if raw is None:
        d = default_date + (datetime.timedelta(days=1) if is_end else datetime.timedelta(days=0))
        return datetime.datetime(d.year, d.month, d.day, tzinfo=tz)
    s = raw.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        d = datetime.date.fromisoformat(s)
        if is_end:
            d = d + datetime.timedelta(days=1)
        return datetime.datetime(d.year, d.month, d.day, tzinfo=tz)
    return resolve_strict_local_datetime(s, tz).astimezone(tz)


def parse_iso_utc(raw: str | None) -> datetime.datetime | None:
    return parse_iso_timestamp(raw, allow_naive_utc=True, epoch_unit="auto")


def uri_to_path(uri: str) -> str:
    if uri.startswith("file://"):
        return unquote(urlparse(uri).path)
    return uri


def path_is_under(candidate: str, root: str) -> bool:
    c = candidate.rstrip("/")
    r = root.rstrip("/")
    if not c or not r:
        return False
    return c == r or c.startswith(r + "/")


def open_ro_summaries(db_path: Path) -> tuple[list[dict[str, Any]], str, list[str]]:
    if not db_path.is_file():
        return [], "unavailable", ["conversation_summaries.db missing"]
    conn, snap_dir, warns = open_sqlite_readonly(db_path, timeout=5.0)
    warn_msgs = [str(w.get("message") or w.get("code")) for w in warns]
    if conn is None:
        return [], "partial", warn_msgs or ["sqlite_open_failed"]
    try:
        conn.row_factory = _dict_row_factory
        rows = conn.execute(
            "SELECT conversation_id, title, preview, step_count, last_modified_time, "
            "workspace_uris, status, source, agent_name, parent_conversation_id, "
            "nesting_depth, last_user_input_time, last_user_input_step_index "
            "FROM conversation_summaries"
        ).fetchall()
        return list(rows), "ok", warn_msgs
    except Exception as exc:
        warn_msgs.append(f"sqlite_query_error:{type(exc).__name__}")
        return [], "partial", warn_msgs
    finally:
        conn.close()
        if snap_dir is not None:
            shutil.rmtree(snap_dir, ignore_errors=True)


def _dict_row_factory(cursor: Any, row: tuple[Any, ...]) -> dict[str, Any]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


def read_history(
    hist_path: Path,
    start_utc: datetime.datetime,
    end_utc: datetime.datetime,
    max_bytes: int | None,
    *,
    need_hash: bool = True,
) -> tuple[set[str], list[dict[str, Any]], dict[str, Any], str, list[str]]:
    all_conv_ids: set[str] = set()
    in_range_entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    if not hist_path.is_file():
        return all_conv_ids, in_range_entries, {}, "unavailable", ["history.jsonl missing"]

    raw = hist_path.read_bytes()
    if max_bytes is not None and len(raw) > max_bytes:
        raw = raw[:max_bytes]
    manifest = {
        "path": sanitize_display_path(str(hist_path)),
        "read_bytes": len(raw),
        "sha256_read_bytes": hashlib.sha256(raw).hexdigest() if need_hash else "",
    }
    if is_null_byte_corrupted(raw):
        return all_conv_ids, in_range_entries, manifest, "ok", ["history_null_byte_corrupted"]

    malformed = 0
    for idx, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            obj = loads_json(line)
        except (ValueError, UnicodeError):
            malformed += 1
            continue
        if not isinstance(obj, dict):
            continue
        cid = obj.get("conversationId") or ""
        if cid:
            all_conv_ids.add(cid)
        ts_ms = obj.get("timestamp")
        if not isinstance(ts_ms, (int, float)):
            continue
        dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=datetime.timezone.utc)
        if start_utc <= dt < end_utc:
            preview, suppressed = redact_preview(str(obj.get("display") or ""), max_len=240)
            in_range_entries.append(
                {
                    "line": idx,
                    "timestamp_utc": dt.isoformat(),
                    "conversation_id": cid or None,
                    "workspace": sanitize_display_path(str(obj["workspace"]))
                    if obj.get("workspace")
                    else None,
                    "input_kind": obj.get("type") or "prompt",
                    "preview": preview,
                    "suppressed": suppressed,
                }
            )
    if malformed:
        warnings.append(f"history_malformed_lines:{malformed}")
    return all_conv_ids, in_range_entries, manifest, ("partial" if malformed else "ok"), warnings


def _extract_tool_touched_paths(tc: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    args_obj = tc.get("arguments") or tc.get("input") or tc.get("args")
    if isinstance(args_obj, str):
        try:
            args_obj = loads_json(args_obj)
        except (ValueError, UnicodeError):
            args_obj = None
    if isinstance(args_obj, dict):
        for key in (
            "Path",
            "path",
            "file_path",
            "TargetFile",
            "AbsolutePath",
            "DirectoryPath",
            "SearchPath",
            "Cwd",
            "cwd",
            "workdir",
        ):
            val = args_obj.get(key)
            if isinstance(val, str) and val.startswith("/"):
                paths.append(val)
    return paths


def parse_transcript(
    tpath: Path,
    start_utc: datetime.datetime,
    end_utc: datetime.datetime,
    max_bytes: int | None,
    match_terms: list[str],
    extract_full_prompts: bool = True,
    *,
    need_hash: bool = True,
    cache_out: dict[str, Any] | None = None,
    raw_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Stream an AGY `transcript.jsonl` line-by-line (supports raw file or archived bytes)."""
    digest = hashlib.sha256() if need_hash else None
    read_bytes = 0
    user_turns = 0
    assistant_turns = 0
    error_count = 0
    error_previews: list[dict[str, Any]] = []
    tool_counts: collections.Counter[str] = collections.Counter()
    models: collections.Counter[str] = collections.Counter()
    touched_paths: set[str] = set()
    prompts: list[dict[str, Any]] = []
    latest_assistant: dict[str, Any] | None = None
    timestamps: list[datetime.datetime] = []
    in_range_lines: list[int] = []
    malformed = 0
    match_hits = 0
    first_prompt_raw = ""
    lowered_terms = [t.lower() for t in match_terms]
    all_min_dt: datetime.datetime | None = None
    all_max_dt: datetime.datetime | None = None
    collect_cache = cache_out is not None
    cache_search_parts: list[str] = []

    stream_ctx: Any = io.BytesIO(raw_bytes) if raw_bytes is not None else tpath.open("rb")
    with stream_ctx as fh:
        remaining = max_bytes
        for lineno, line in enumerate(fh, 1):
            if remaining is not None:
                if remaining <= 0:
                    break
                if len(line) > remaining:
                    line = line[:remaining]
                remaining -= len(line)
            read_bytes += len(line)
            if digest is not None:
                digest.update(line)
            if lineno == 1 and is_null_byte_corrupted(line):
                if digest is not None:
                    while True:
                        chunk_limit = 65536 if remaining is None else min(65536, remaining)
                        if chunk_limit <= 0:
                            break
                        chunk = fh.read(chunk_limit)
                        if not chunk:
                            break
                        read_bytes += len(chunk)
                        if remaining is not None:
                            remaining -= len(chunk)
                        digest.update(chunk)
                return {
                    "read_bytes": read_bytes,
                    "sha256_read_bytes": digest.hexdigest() if digest is not None else "",
                    "malformed_lines": 0,
                    "null_byte_corrupted": True,
                    "user_turns": 0,
                    "assistant_turns": 0,
                    "error_count": 0,
                    "error_previews": [],
                    "tool_call_counts": {},
                    "total_tool_calls": 0,
                    "models_used": {},
                    "touched_paths": [],
                    "event_time_min": None,
                    "event_time_max": None,
                    "event_timestamps": [],
                    "prompts": [],
                    "prompts_capped": False,
                    "latest_assistant_preview": None,
                    "first_prompt_preview": "",
                    "first_prompt_suppressed": False,
                    "match_hits": 0,
                    "reader_records": {"file": sanitize_display_path(str(tpath)), "line_ranges": []},
                }
            if not line.strip():
                continue
            try:
                obj = loads_json(line)
            except (ValueError, UnicodeError):
                malformed += 1
                continue
            if not isinstance(obj, dict):
                continue

            dt = parse_iso_utc(obj.get("created_at") or obj.get("timestamp"))
            if dt is not None:
                if all_min_dt is None or dt < all_min_dt:
                    all_min_dt = dt
                if all_max_dt is None or dt > all_max_dt:
                    all_max_dt = dt
            in_window = dt is not None and (start_utc <= dt < end_utc)
            rtype = str(obj.get("type") or "")

            if rtype == "USER_INPUT":
                content = str(obj.get("content") or "")
                m = USER_REQ_RE.search(content)
                if m:
                    content = m.group(1)
                if collect_cache and content.strip():
                    cache_search_parts.append(content.strip())
                if not first_prompt_raw and content.strip():
                    first_prompt_raw = content.strip()
                if in_window and dt is not None:
                    user_turns += 1
                    timestamps.append(dt)
                    in_range_lines.append(lineno)
                    preview, suppressed = redact_preview(content, max_len=300)
                    if lowered_terms and not suppressed:
                        low = content.lower()
                        if any(t in low for t in lowered_terms):
                            match_hits += 1
                    if extract_full_prompts and len(prompts) < 60:
                        prompts.append(
                            {
                                "line": lineno,
                                "step_index": obj.get("step_index"),
                                "timestamp_utc": dt.isoformat(),
                                "source": obj.get("source") or "",
                                "preview": preview,
                                "suppressed": suppressed,
                            }
                        )
            elif rtype == "PLANNER_RESPONSE":
                tcalls = obj.get("tool_calls") or []
                for tc in tcalls:
                    if isinstance(tc, dict):
                        for tp in _extract_tool_touched_paths(tc):
                            touched_paths.add(tp)
                content = str(obj.get("content") or "")
                if collect_cache and content.strip():
                    cache_search_parts.append(content.strip())
                if in_window and dt is not None:
                    model = obj.get("model")
                    if model:
                        models[str(model)] += 1
                    for tc in tcalls:
                        if isinstance(tc, dict):
                            tname = (
                                tc.get("name")
                                or tc.get("tool")
                                or (tc.get("function") or {}).get("name")
                                or "unknown"
                            )
                            tool_counts[str(tname)] += 1
                    if content.strip():
                        assistant_turns += 1
                        timestamps.append(dt)
                        in_range_lines.append(lineno)
                        preview, suppressed = redact_preview(content, max_len=360)
                        if lowered_terms and not suppressed:
                            low = content.lower()
                            if any(t in low for t in lowered_terms):
                                match_hits += 1
                        latest_assistant = {
                            "line": lineno,
                            "step_index": obj.get("step_index"),
                            "timestamp_utc": dt.isoformat(),
                            "model": model,
                            "preview": preview,
                            "suppressed": suppressed,
                        }
                    elif tcalls:
                        timestamps.append(dt)
                        in_range_lines.append(lineno)
            elif rtype == "ERROR_MESSAGE":
                err_txt = str(obj.get("content") or obj.get("error") or obj.get("message") or "")
                if collect_cache and err_txt.strip():
                    cache_search_parts.append(err_txt.strip())
                if in_window and dt is not None:
                    error_count += 1
                    timestamps.append(dt)
                    in_range_lines.append(lineno)
                    eprev, esup = redact_preview(err_txt, max_len=240)
                    if lowered_terms and not esup and any(t in err_txt.lower() for t in lowered_terms):
                        match_hits += 1
                    if len(error_previews) < 10:
                        error_previews.append(
                            {
                                "line": lineno,
                                "timestamp_utc": dt.isoformat(),
                                "preview": eprev,
                                "suppressed": esup,
                            }
                        )

    ranges: list[list[int]] = []
    for ln in in_range_lines:
        if not ranges or ln > ranges[-1][1] + 1:
            ranges.append([ln, ln])
        else:
            ranges[-1][1] = ln

    first_preview, first_suppressed = redact_preview(first_prompt_raw, max_len=200)
    if collect_cache and cache_out is not None:
        cache_out["min_ts_utc"] = format_iso_utc(all_min_dt) if all_min_dt else ""
        cache_out["max_ts_utc"] = format_iso_utc(all_max_dt) if all_max_dt else ""
        cache_out["meta"] = {"touched_paths": sorted(touched_paths)[:100]}
        cache_out["search_parts"] = cache_search_parts + sorted(touched_paths)[:100]
    return {
        "read_bytes": read_bytes,
        "sha256_read_bytes": digest.hexdigest() if digest is not None else "",
        "malformed_lines": malformed,
        "null_byte_corrupted": False,
        "user_turns": user_turns,
        "assistant_turns": assistant_turns,
        "error_count": error_count,
        "error_previews": error_previews,
        "tool_call_counts": dict(tool_counts.most_common(25)),
        "total_tool_calls": sum(tool_counts.values()),
        "models_used": dict(models.most_common(10)),
        "touched_paths": sorted(touched_paths)[:100],
        "event_time_min": min(timestamps).isoformat() if timestamps else None,
        "event_time_max": max(timestamps).isoformat() if timestamps else None,
        "event_timestamps": timestamps,
        "prompts": prompts,
        "prompts_capped": user_turns > len(prompts),
        "latest_assistant_preview": latest_assistant,
        "first_prompt_preview": first_preview,
        "first_prompt_suppressed": first_suppressed,
        "match_hits": match_hits,
        "reader_records": {"file": sanitize_display_path(str(tpath)), "line_ranges": ranges},
    }


def _inspect_swarm_bytes(
    board_bytes: bytes | None,
    roster_bytes: bytes | None,
    board_display_path: str | None = None,
) -> dict[str, Any] | None:
    if board_bytes is None and roster_bytes is None:
        return None
    posts = 0
    authors: set[str] = set()
    if board_bytes:
        for line in board_bytes.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                posts += 1
                author = obj.get("author") or obj.get("sender") or obj.get("from")
                if isinstance(author, str) and author:
                    authors.add(author)
    roster_members: list[str] = []
    if roster_bytes:
        try:
            rdata = json.loads(roster_bytes.decode("utf-8", errors="replace"))
            if isinstance(rdata, dict):
                members = rdata.get("members") or rdata.get("workers") or []
                if isinstance(members, list):
                    roster_members = [
                        str(m.get("name") if isinstance(m, dict) else m) for m in members
                    ]
        except json.JSONDecodeError:
            pass
    return {
        "has_swarm": True,
        "board_file": board_display_path if board_bytes is not None else None,
        "board_posts": posts,
        "board_authors": sorted(authors),
        "roster_members": sorted(set(roster_members)),
    }


def inspect_swarm_dir(brain_dir: Path) -> dict[str, Any] | None:
    """Inspect `.system_generated/swarm/` (`board.jsonl`, `roster.json`) if present."""
    swarm_dir = brain_dir / ".system_generated" / "swarm"
    if not swarm_dir.is_dir():
        return None
    board_path = swarm_dir / "board.jsonl"
    roster_path = swarm_dir / "roster.json"
    posts = 0
    authors: set[str] = set()
    if board_path.is_file():
        try:
            for line in board_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    posts += 1
                    author = obj.get("author") or obj.get("sender") or obj.get("from")
                    if isinstance(author, str) and author:
                        authors.add(author)
        except OSError:
            pass
    roster_members: list[str] = []
    if roster_path.is_file():
        try:
            rdata = json.loads(roster_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(rdata, dict):
                members = rdata.get("members") or rdata.get("workers") or []
                if isinstance(members, list):
                    roster_members = [
                        str(m.get("name") if isinstance(m, dict) else m) for m in members
                    ]
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "has_swarm": True,
        "board_file": sanitize_display_path(str(board_path)) if board_path.is_file() else None,
        "board_posts": posts,
        "board_authors": sorted(authors),
        "roster_members": sorted(set(roster_members)),
    }


def list_brain_artifacts(brain_dir: Path) -> list[dict[str, Any]]:
    if not brain_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(brain_dir.iterdir()):
        if (
            p.is_file()
            and p.suffix.lower() in {".md", ".json", ".html", ".csv", ".txt"}
            and not p.name.startswith(".")
        ):
            st = p.stat()
            out.append(
                {
                    "name": p.name,
                    "bytes": st.st_size,
                    "mtime_utc": datetime.datetime.fromtimestamp(
                        st.st_mtime, tz=datetime.timezone.utc
                    ).isoformat(),
                }
            )
    return out[:40]


def compute_active_hours(timestamps: list[datetime.datetime], gap_minutes: int) -> float:
    if not timestamps:
        return 0.0
    ts = sorted(set(timestamps))
    if len(ts) == 1:
        return round(min(5.0, gap_minutes) / 60.0, 2)
    cap = datetime.timedelta(minutes=gap_minutes)
    total = datetime.timedelta(0)
    for a, b in zip(ts, ts[1:]):
        diff = b - a
        total += diff if diff <= cap else datetime.timedelta(minutes=min(5, gap_minutes))
    return round(total.total_seconds() / 3600.0, 2)


def classify_batch_prefix(prompt_preview: str, agent_name: str, workspace_path: str) -> str:
    """Generic deterministic batch clustering without any hardcoded private keywords."""
    ws_base = Path(workspace_path).name if workspace_path else "no-workspace"
    ws_slug = re.sub(r"[^a-z0-9._-]+", "-", ws_base.lower()).strip("-")[:32] or "workspace"
    norm_prompt = re.sub(r"\s+", " ", prompt_preview.lower()).strip()[:96]
    prefix_hash = hashlib.sha256(norm_prompt.encode("utf-8")).hexdigest()[:8] if norm_prompt else "empty"
    agent_slug = re.sub(r"[^a-z0-9._-]+", "-", (agent_name or "headless").lower()).strip("-")[:32] or "headless"
    return f"batch:{agent_slug}:{ws_slug}:{prefix_hash}"


def collect_git_activity(
    repo_roots: list[Path],
    start_utc: datetime.datetime,
    end_utc: datetime.datetime,
) -> tuple[list[dict[str, Any]], str]:
    candidate_dirs: list[Path] = []
    for root in repo_roots:
        if not root.is_dir():
            continue
        candidates = [root] if (root / ".git").exists() else sorted(root.iterdir())
        for cand in candidates:
            if cand.is_dir() and (cand / ".git").exists():
                candidate_dirs.append(cand)

    def _inspect_repo(cand: Path) -> tuple[Path | None, dict[str, Any] | None]:
        try:
            cp = subprocess.run(
                ["git", "-C", str(cand), "rev-parse", "--git-common-dir"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if cp.returncode != 0:
                return None, None
            common = (cand / cp.stdout.strip()).resolve()
            logp = subprocess.run(
                [
                    "git",
                    "-C",
                    str(cand),
                    "log",
                    "--all",
                    f"--since={start_utc.isoformat()}",
                    f"--until={end_utc.isoformat()}",
                    "--format=%H|%cI|%an|%s",
                    "-n",
                    "50",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            lines = [ln for ln in logp.stdout.splitlines() if ln.strip()]
            if not lines:
                return common, None
            return common, {
                "repo": sanitize_display_path(str(cand)),
                "commit_count_sampled": len(lines),
                "latest_commit_date": lines[0].split("|", 3)[1],
                "latest_subject": redact_preview(lines[0].split("|", 3)[3], max_len=120)[0],
                "authorship_attributed_to_agy": False,
            }
        except Exception:
            return None, None

    repos_seen: set[Path] = set()
    entries: list[dict[str, Any]] = []
    for common, entry in bounded_map(_inspect_repo, candidate_dirs):
        if common is None or common in repos_seen:
            continue
        repos_seen.add(common)
        if entry is not None:
            entries.append(entry)
    entries.sort(key=lambda r: r["latest_commit_date"], reverse=True)
    return entries, "ok"


def read_agy_session(
    agy_home: Path,
    session_id_prefix: str,
    *,
    include_tool_outline: bool,
    match_terms: list[str],
    page: int,
    page_size: int,
    max_chars_per_record: int,
    offset: int | None = None,
    archived_convs: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Unified `--mode read` over `transcript.jsonl` + optional `swarm/board.jsonl` (live or archived)."""
    arch_map = archived_convs or {}
    summary_rows, _, _ = open_ro_summaries(agy_home / "conversation_summaries.db")
    matches = [
        r["conversation_id"]
        for r in summary_rows
        if r["conversation_id"].startswith(session_id_prefix)
    ]
    if not matches:
        brain_root = agy_home / "brain"
        if brain_root.is_dir():
            matches = [
                p.name
                for p in sorted(brain_root.iterdir())
                if p.is_dir() and p.name.startswith(session_id_prefix)
            ]
    if not matches and arch_map:
        matches = sorted(cid for cid in arch_map if cid.startswith(session_id_prefix))
    if len(matches) != 1:
        raise ValueError(
            f"Ambiguous or missing session prefix '{session_id_prefix}' (matches={len(matches)})"
        )
    cid = matches[0]
    row_meta = next((r for r in summary_rows if r["conversation_id"] == cid), {})
    brain_dir = agy_home / "brain" / cid
    tpath = brain_dir / ".system_generated" / "logs" / "transcript.jsonl"
    arch_path = arch_map.get(cid)
    front = None
    storage_kind = "live"
    if tpath.is_file():
        transcript_ctx: Any = tpath.open("rb")
        display_source = sanitize_display_path(str(tpath))
    elif arch_path is not None:
        front = read_agy_archive_front(arch_path, cid, need_transcript=True, need_swarm=True)
        if front.transcript_bytes is None:
            raise ValueError(f"Transcript missing inside archive for conversation '{cid}'")
        transcript_ctx = io.BytesIO(front.transcript_bytes)
        display_source = sanitize_display_path(str(arch_path))
        storage_kind = "archived_zst"
    else:
        raise ValueError(f"Transcript missing for conversation '{cid}'")

    records: list[dict[str, Any]] = []
    redactions = 0
    suppressed = 0
    lowered_terms = [t.casefold() for t in match_terms if t.strip()]
    lazy_redact = not lowered_terms

    def _add_text_record(
        base: dict[str, Any],
        raw_text: str,
    ) -> None:
        nonlocal redactions, suppressed
        if lazy_redact:
            base["_raw_text"] = raw_text
            records.append(base)
            return
        clean, r_cnt, sup_r = redact_record_text(raw_text)
        redactions += r_cnt
        if sup_r:
            suppressed += 1
        base["text"] = clean[:max_chars_per_record]
        base["truncated"] = len(clean) > max_chars_per_record
        base["suppression_reason"] = sup_r
        records.append(base)

    with transcript_ctx as fh:
        for lineno, line in enumerate(fh, 1):
            if lineno == 1 and is_null_byte_corrupted(line):
                break
            if not line.strip():
                continue
            try:
                obj = loads_json(line)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(obj, dict):
                continue
            rtype = str(obj.get("type") or "")
            dt = parse_iso_utc(obj.get("created_at") or obj.get("timestamp"))
            ts_iso = dt.isoformat() if dt else ""

            if rtype == "USER_INPUT":
                content = str(obj.get("content") or "")
                m = USER_REQ_RE.search(content)
                if m:
                    content = m.group(1)
                if content.strip():
                    _add_text_record(
                        {
                            "source": "transcript",
                            "line": lineno,
                            "kind": "user",
                            "timestamp_utc": ts_iso,
                        },
                        content.strip(),
                    )
            elif rtype == "PLANNER_RESPONSE":
                content = str(obj.get("content") or "").strip()
                if content:
                    _add_text_record(
                        {
                            "source": "transcript",
                            "line": lineno,
                            "kind": "assistant",
                            "model": obj.get("model"),
                            "timestamp_utc": ts_iso,
                        },
                        content,
                    )
                if include_tool_outline:
                    for tc in obj.get("tool_calls") or []:
                        if not isinstance(tc, dict):
                            continue
                        tname = str(
                            tc.get("name")
                            or tc.get("tool")
                            or (tc.get("function") or {}).get("name")
                            or "unknown"
                        )
                        raw_args = tc.get("arguments") or tc.get("input") or tc.get("args")
                        tool_input: Any = raw_args
                        if isinstance(raw_args, str):
                            try:
                                tool_input = loads_json(raw_args)
                            except (ValueError, UnicodeError):
                                tool_input = raw_args
                        outline = summarize_tool_call(tname, tool_input)
                        records.append(
                            {
                                "source": "transcript",
                                "line": lineno,
                                "kind": "tool",
                                "timestamp_utc": ts_iso,
                                "tool": outline,
                            }
                        )
            elif rtype == "ERROR_MESSAGE":
                err_txt = str(obj.get("content") or obj.get("error") or obj.get("message") or "").strip()
                if err_txt:
                    _add_text_record(
                        {
                            "source": "transcript",
                            "line": lineno,
                            "kind": "error",
                            "timestamp_utc": ts_iso,
                        },
                        err_txt,
                    )

    # Also include swarm board posts if `.system_generated/swarm/board.jsonl` exists (live or archived)!
    board_path = brain_dir / ".system_generated" / "swarm" / "board.jsonl"
    board_ctx: Any = None
    if front is not None and front.swarm_board_bytes is not None:
        board_ctx = io.BytesIO(front.swarm_board_bytes)
    elif board_path.is_file():
        board_ctx = board_path.open("rb")
    if board_ctx is not None:
        try:
            with board_ctx as bfh:
                for lineno, line in enumerate(bfh, 1):
                    if not line.strip():
                        continue
                    try:
                        obj = loads_json(line)
                    except (ValueError, UnicodeError):
                        continue
                    if not isinstance(obj, dict):
                        continue
                    body = str(obj.get("body") or obj.get("message") or obj.get("content") or "").strip()
                    if not body:
                        continue
                    dt = parse_iso_utc(obj.get("timestamp") or obj.get("created_at"))
                    _add_text_record(
                        {
                            "source": "swarm_board",
                            "line": lineno,
                            "kind": "swarm_post",
                            "author": str(obj.get("author") or obj.get("sender") or ""),
                            "timestamp_utc": dt.isoformat() if dt else "",
                        },
                        body,
                    )
        except OSError:
            pass

    if lowered_terms:
        records = [
            r
            for r in records
            if any(
                term in (str(r.get("text") or "") + " " + json.dumps(r.get("tool") or {})).casefold()
                for term in lowered_terms
            )
        ]

    total_records = len(records)
    pagination = build_pagination(
        total_records=total_records,
        page=page if offset is None else None,
        page_size=page_size,
        offset=offset,
        limit=page_size,
    )
    eff_offset = pagination["offset"]
    eff_page = pagination["page"]
    total_pages = pagination["total_pages"]
    page_records = records[eff_offset : eff_offset + page_size]

    if lazy_redact:
        finalized: list[dict[str, Any]] = []
        for rec in page_records:
            if "_raw_text" in rec:
                clean, r_cnt, sup_r = redact_record_text(rec.pop("_raw_text"))
                redactions += r_cnt
                if sup_r:
                    suppressed += 1
                rec["text"] = clean[:max_chars_per_record]
                rec["truncated"] = len(clean) > max_chars_per_record
                rec["suppression_reason"] = sup_r
            finalized.append(rec)
        page_records = finalized

    next_commands: list[str] = []
    if pagination["has_more"]:
        next_commands.append(
            f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
            f"--mode read --session-id {cid} --page {eff_page + 1} --page-size {page_size}"
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "source_agent": "antigravity-cli",
        "mode": "read",
        "summary": {
            "harness": "agy",
            "status": "complete",
            "session_id": cid,
            "conversation_id": cid,
            "title": str(row_meta.get("title") or ""),
            "total_records": total_records,
            "page": eff_page,
            "total_pages": total_pages,
            "include_tool_outline": include_tool_outline,
            "redactions": redactions,
            "records_suppressed": suppressed,
        },
        "next_commands": next_commands,
        "collector": {
            "name": COLLECTOR_NAME,
            "version": COLLECTOR_VERSION,
            "script_sha256": script_sha256(),
            "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        },
        "session": {
            "session_id": cid,
            "conversation_id": cid,
            "title": str(row_meta.get("title") or ""),
            "storage": storage_kind,
            "file": display_source,
            "swarm": (
                _inspect_swarm_bytes(
                    front.swarm_board_bytes,
                    front.swarm_roster_bytes,
                    display_source,
                )
                if front is not None
                else inspect_swarm_dir(brain_dir)
            ),
        },
        "pagination": pagination,
        "records": page_records,
        "diagnostics": {"status": "complete"},
    }


def render_markdown(payload: dict[str, Any]) -> str:
    if payload.get("mode") == "read":
        s = payload["session"]
        pag = payload["pagination"]
        lines = [
            f"# AGY Session Read: `{s['conversation_id']}`",
            f"- Title: {s.get('title') or '(untitled)'} · page {pag['page']}/{pag['total_pages']} ({pag['total_records']} records)",
            "",
        ]
        for rec in payload["records"]:
            kind = rec["kind"]
            ts = rec.get("timestamp_utc") or ""
            if kind == "tool":
                t = rec["tool"]
                detail = t.get("cmd") or t.get("path") or ""
                lines.append(f"- [{ts}] **tool:{t['tool']}** ({t['kind']}) `{detail}`")
            else:
                lines.append(f"### [{ts}] {kind.upper()} ({rec['source']}:L{rec['line']})")
                lines.append("")
                lines.append(str(rec.get("text") or ""))
                lines.append("")
        return "\n".join(lines) + "\n"

    r = payload["range"]
    if payload.get("mode") == "locate":
        loc = payload["locator"]
        lines = [
            f"# AGY Session Locator (scope `{payload['scope']['name']}`)",
            f"- **Range (`{r['timezone']}`):** `{r['start_local']}` → `{r['end_local_exclusive']}`",
            f"- **Candidates:** {loc['candidate_count']} · Diagnostics: `{payload['diagnostics']['status']}`",
            "",
        ]
        for c in loc["candidates"]:
            lines.append(
                f"- `{c['conversation_id']}` [{c['classification']}] hits={c['match_hits']} "
                f"title={c['title'] or '(untitled)'} ({c['event_time_max'] or '-'})"
            )
        if payload.get("next_commands"):
            lines.append(f"\nNext: `{payload['next_commands'][0]}`")
        return "\n".join(lines) + "\n"

    cov = payload["coverage"]
    lines = [
        f"# AGY Session Analysis ({payload['mode']} · scope `{payload['scope']['name']}`)",
        f"- **Range (`{r['timezone']}`):** `{r['start_local']}` → `{r['end_local_exclusive']}` (end exclusive)",
        f"- **Collector:** `{payload['collector']['name']} {payload['collector']['version']}` (`sha256:{payload['collector']['script_sha256'][:12]}`)",
        f"- **Diagnostics:** `{payload['diagnostics']['status']}` · Sources: `{', '.join(payload['sources_enabled'])}`",
        f"- **Coverage:** Interactive TUI `{cov['interactive_tui_in_range']}/{cov['interactive_tui_total']}` · "
        f"Top-Level Non-TUI `{cov['top_level_non_tui_in_range']}/{cov['top_level_non_tui_total']}` · "
        f"Subagents `{cov['subagent_in_range']}/{cov['subagent_total']}` · "
        f"Headless Batch `{cov['headless_batch_in_range']}/{cov['headless_batch_total']}` (`{cov['batch_cluster_count']}` clusters) · "
        f"Zero-TS Stubs Filtered `{cov['zero_ts_stubs_filtered']}` · Self-excluded `{cov['self_excluded_count']}`",
        f"- **Activity Coverage (non-additive, `is_time_tracking=false`):** `{payload['activity_coverage']['interactive_active_hours']} h`",
        "",
        "## Sessions (Interactive TUI + Top-Level Non-TUI)",
        "| Date Range (UTC) | Class | Title | Conv ID | User/Asst | Tools | Errors | Subagents | Workspaces |",
        "|---|---|---|---|---:|---:|---:|---:|---|",
    ]
    for s in payload["sessions"]:
        dmin = (s.get("event_time_min") or s.get("last_modified_time") or "-")[:10]
        dmax = (s.get("event_time_max") or s.get("last_modified_time") or "-")[:10]
        ws = ", ".join(Path(u).name or u for u in s.get("workspace_paths", [])[:2])
        lines.append(
            f"| {dmin}..{dmax} | `{s['classification']}` | {s.get('title') or '(untitled)'} | `{s['conversation_id'][:8]}` | "
            f"{s['user_turns']}/{s['assistant_turns']} | {s['total_tool_calls']} | {s.get('error_count', 0)} | {s['subagent_count']} | {ws} |"
        )
    if payload["batch_clusters"]:
        lines.extend(
            [
                "",
                "## Headless Batch Clusters (Aggregated)",
                "| Cluster | Agent | Count | Date Range | Sample Prompt |",
                "|---|---|---:|---|---|",
            ]
        )
        for c in payload["batch_clusters"]:
            lines.append(
                f"| `{c['cluster_key']}` | `{c['agent_name'] or '-'}` | {c['count']} | "
                f"{c['date_min']}..{c['date_max']} | {c['sample_prompt_preview'][:100]} |"
            )
    return "\n".join(lines) + "\n"


def _parse_sources(raw: str | None, mode: str) -> list[str]:
    if not raw:
        return (
            ["history", "summaries", "transcripts", "subagents", "batch", "swarm"]
            if mode == "locate"
            else ["history", "summaries", "transcripts", "subagents", "batch", "artifacts", "swarm", "git"]
        )
    requested = [s.strip().lower() for s in raw.split(",") if s.strip()]
    unknown = sorted({s for s in requested if s not in VALID_SOURCES})
    if unknown:
        raise ValueError(
            f"Unknown --sources value(s): {', '.join(unknown)}. Allowed: {', '.join(VALID_SOURCES)}"
        )
    if not requested:
        raise ValueError(f"--sources must include at least one of: {', '.join(VALID_SOURCES)}")
    return list(dict.fromkeys(requested))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Antigravity CLI (agy) session evidence collector and reader"
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="Print collector version & hash without scanning data",
    )
    parser.add_argument("--mode", choices=["locate", "evidence", "read"], default="evidence")
    parser.add_argument("--scope", choices=["local", "session", "project", "global"], default="local")
    parser.add_argument("--session-id", default=None, help="Conversation UUID or unambiguous prefix")
    parser.add_argument("--project-root", default=None, help="Project path for project/local scope")
    parser.add_argument("--start", default=None, help="Start date (YYYY-MM-DD) or ISO timestamp (inclusive)")
    parser.add_argument("--end", default=None, help="End date (YYYY-MM-DD, inclusive) or ISO timestamp (exclusive)")
    parser.add_argument("--now", default=None, help="Override current time for deterministic tests")
    parser.add_argument("--timezone", default="Europe/Berlin")
    parser.add_argument("--match", action="append", default=[], help="Repeatable OR search term for locate/read mode")
    parser.add_argument(
        "--sources",
        default=None,
        help=f"Comma-separated sources ({','.join(VALID_SOURCES)})",
    )
    parser.add_argument("--repo-root", action="append", default=[], help="Repo root(s) for git context")
    parser.add_argument("--agy-home", default=str(Path.home() / ".gemini" / "antigravity-cli"))
    parser.add_argument("--t0-manifest", default=None, help="Optional T0 manifest JSON freezing conversation set & byte limits")
    parser.add_argument("--exclude-session-id", action="append", default=[], help="Conversation ID(s) to exclude (self-reference)")
    parser.add_argument("--activity-gap-minutes", type=int, default=30)
    parser.add_argument("--page", type=int, default=1, help="Page number for --mode read (1-based)")
    parser.add_argument("--page-size", type=int, default=25, help="Records per page for --mode read")
    parser.add_argument("--offset", type=int, default=None, help="0-based record offset alias for --mode read")
    parser.add_argument("--limit", type=int, default=None, help="Record limit alias for --mode read")
    parser.add_argument("--no-cache", action="store_true", help="Disable the read-only sidecar metadata index cache")
    parser.add_argument("--cache-path", default=None, help="Override path to the read-only sidecar SQLite index")
    parser.add_argument("--archive-dir", default=None, help="Override cold-archive directory (default ~/.local/share/session-archive)")
    parser.add_argument("--no-archive", action="store_true", help="Disable reading compressed cold-archive (.tar.zst) sessions")
    parser.add_argument(
        "--include-tool-outline",
        dest="include_tool_outline",
        action="store_true",
        default=True,
        help="Include shell-arg-free tool outlines in --mode read (default: enabled)",
    )
    parser.add_argument(
        "--text-only",
        dest="include_tool_outline",
        action="store_false",
        help="Omit tool outlines in --mode read",
    )
    parser.add_argument("--max-chars-per-record", type=int, default=4000)
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    parser.add_argument("--output", default=None, help="Output file path (atomic 0600); stdout if omitted")
    args = parser.parse_args(argv)

    if args.version:
        print(
            json.dumps(
                {
                    "name": COLLECTOR_NAME,
                    "version": COLLECTOR_VERSION,
                    "schema_version": SCHEMA_VERSION,
                    "script_sha256": script_sha256(),
                    "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
                }
            )
        )
        return 0

    agy_home = Path(args.agy_home).expanduser().resolve()
    if is_blocked_store_path(agy_home):
        print(f"ERROR: agy_home blocked by Layer-0 PII policy: {agy_home}", file=sys.stderr)
        return 2

    archive_root = resolve_archive_root(
        store_root=agy_home,
        archive_dir=getattr(args, "archive_dir", None),
        no_archive=bool(getattr(args, "no_archive", False)),
    )
    archived_convs = discover_agy_archives(archive_root)

    if args.mode == "read":
        if not args.session_id:
            print("ERROR: --mode read requires --session-id", file=sys.stderr)
            return 2
        try:
            eff_page_size = max(1, args.limit if args.limit is not None else args.page_size)
            payload = read_agy_session(
                agy_home,
                args.session_id,
                include_tool_outline=args.include_tool_outline,
                match_terms=args.match,
                page=max(1, args.page),
                page_size=eff_page_size,
                max_chars_per_record=max(200, args.max_chars_per_record),
                offset=args.offset,
                archived_convs=archived_convs,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        rendered = (
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
            if args.format == "json"
            else render_markdown(payload)
        )
        pag = payload["pagination"]
        next_cmds = payload.get("next_commands") or []
        summary_lines = build_summary_lines(
            harness="agy",
            mode="read",
            status="complete",
            window_label=f"page={pag['page']}/{pag['total_pages']}",
            matched_count=pag["total_records"],
            top_ids=[payload["session"]["conversation_id"]],
            warnings_count=0,
            output_path=Path(args.output).expanduser() if args.output else None,
            bytes_written=len(rendered.encode("utf-8")),
            next_command=next_cmds[0] if next_cmds else None,
        )
        emit_cli_output(
            payload_text=rendered,
            output_path=Path(args.output).expanduser() if args.output else None,
            summary_lines=summary_lines,
            mode_is_json_stdout=(args.format == "json"),
        )
        return 0

    try:
        sources = _parse_sources(args.sources, args.mode)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    try:
        tz = resolve_timezone(args.timezone)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.now:
        now_dt = resolve_strict_local_datetime(args.now, tz).astimezone(tz)
        today_local = now_dt.date()
    else:
        today_local = datetime.datetime.now(tz).date()

    start_local = parse_dt_bound(
        args.start, tz, is_end=False, default_date=today_local - datetime.timedelta(days=1)
    )
    end_local = parse_dt_bound(args.end, tz, is_end=True, default_date=today_local)
    start_utc = start_local.astimezone(datetime.timezone.utc)
    end_utc = end_local.astimezone(datetime.timezone.utc)
    if end_utc <= start_utc:
        print("ERROR: empty or inverted time window", file=sys.stderr)
        return 2

    project_root = (
        Path(args.project_root).expanduser().resolve()
        if args.project_root
        else Path.cwd().resolve()
    )

    t0_agy_convs: dict[str, Any] | None = None
    t0_hist_bytes: int | None = None
    excluded_ids: set[str] = set(args.exclude_session_id or [])
    if args.t0_manifest:
        t0_data = json.loads(Path(args.t0_manifest).read_text(encoding="utf-8"))
        agy_t0 = (t0_data.get("stores") or {}).get("agy") or {}
        t0_agy_convs = agy_t0.get("conversations")
        t0_hist_bytes = (agy_t0.get("history") or {}).get("bytes")
        excluded_ids.update(agy_t0.get("self_reference_excluded_ids") or [])

    if args.scope == "session" and not args.session_id:
        print("ERROR: --scope session requires --session-id", file=sys.stderr)
        return 2

    # 1. History
    hist_path = agy_home / "history.jsonl"
    hist_conv_ids, hist_entries, hist_manifest, hist_status, hist_warnings = (
        read_history(hist_path, start_utc, end_utc, t0_hist_bytes, need_hash=(args.mode != "locate"))
        if "history" in sources
        else (set(), [], {}, "skipped", [])
    )

    # 2. Summaries DB (strict RO SQLite via _common)
    sum_path = agy_home / "conversation_summaries.db"
    summary_rows, sum_status, sum_warnings = (
        open_ro_summaries(sum_path) if "summaries" in sources else ([], "skipped", [])
    )

    # Expand self-reference exclusions transitively across all nesting depths!
    if excluded_ids:
        changed = True
        while changed:
            changed = False
            for row in summary_rows:
                parent_id = (row.get("parent_conversation_id") or "").strip()
                cid = row["conversation_id"]
                if parent_id in excluded_ids and cid not in excluded_ids:
                    excluded_ids.add(cid)
                    changed = True

    # Resolve session prefix if --session-id passed
    target_session_id: str | None = None
    if args.session_id:
        matches = [
            r["conversation_id"]
            for r in summary_rows
            if r["conversation_id"].startswith(args.session_id)
        ]
        if len(matches) == 1:
            target_session_id = matches[0]
        elif len(matches) > 1:
            print(
                f"ERROR: Ambiguous --session-id prefix '{args.session_id}': {matches[:5]}",
                file=sys.stderr,
            )
            return 2
        else:
            target_session_id = args.session_id

    # 3. 4-Class Partitioning:
    #    (1) interactive_tui    (in history.jsonl)
    #    (2) subagent           (parent != "" or nesting_depth > 0)
    #    (3) top_level_non_tui  (not in history, depth == 0, parent == "", agent_name == "")
    #    (4) headless_batch     (not in history, depth == 0, parent == "", agent_name != "")
    interactive_rows: list[dict[str, Any]] = []
    top_level_non_tui_rows: list[dict[str, Any]] = []
    subagent_rows: list[dict[str, Any]] = []
    batch_rows: list[dict[str, Any]] = []
    self_excluded_count = 0

    for row in summary_rows:
        cid = row["conversation_id"]
        if t0_agy_convs is not None and cid not in t0_agy_convs:
            continue
        if cid in excluded_ids:
            self_excluded_count += 1
            continue
        parent = (row.get("parent_conversation_id") or "").strip()
        nd = int(row.get("nesting_depth") or 0)
        aname = (row.get("agent_name") or "").strip()
        if cid in hist_conv_ids:
            interactive_rows.append(row)
        elif parent or nd > 0:
            subagent_rows.append(row)
        elif not aname:
            top_level_non_tui_rows.append(row)
        else:
            batch_rows.append(row)

    # Index subagents by parent (supporting arbitrary nesting_depth >= 2 via BFS!)
    sub_by_parent: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for sr in subagent_rows:
        sub_by_parent[(sr.get("parent_conversation_id") or "").strip()].append(sr)

    def collect_descendant_subagents(root_cid: str) -> list[dict[str, Any]]:
        descendants: list[dict[str, Any]] = []
        queue = collections.deque(sub_by_parent.get(root_cid, []))
        seen: set[str] = set()
        while queue:
            sr = queue.popleft()
            scid = sr["conversation_id"]
            if scid in seen:
                continue
            seen.add(scid)
            descendants.append(sr)
            for child in sub_by_parent.get(scid, []):
                queue.append(child)
        return descendants

    def row_workspace_paths(row: dict[str, Any]) -> list[str]:
        try:
            uris = json.loads(row.get("workspace_uris") or "[]")
        except json.JSONDecodeError:
            uris = []
        return [sanitize_display_path(uri_to_path(u)) for u in uris if isinstance(u, str)]

    def workspace_scope_status(row: dict[str, Any]) -> str:
        """Return 'direct', 'ancestor_needs_transcript_check', or 'excluded'.

        Fixes the 100% $HOME leak: NEVER blindly accept `pstr.startswith(wp + '/')`!
        Sessions launched in an ancestor dir (e.g. `/home/user`) are only admitted
        to `--scope project` if their transcript actually touches files under `project_root`.
        """
        cid = row["conversation_id"]
        if args.scope == "global":
            return "direct"
        if args.scope == "session":
            return (
                "direct"
                if cid == target_session_id or row.get("parent_conversation_id") == target_session_id
                else "excluded"
            )
        if target_session_id and (
            cid == target_session_id or row.get("parent_conversation_id") == target_session_id
        ):
            return "direct"
        pstr = str(project_root)
        saw_ancestor = False
        for wp in row_workspace_paths(row):
            if path_is_under(wp, pstr):
                return "direct"
            if path_is_under(pstr, wp):
                saw_ancestor = True
        return "ancestor_needs_transcript_check" if saw_ancestor else "excluded"

    # 4. Inspect selected interactive_tui + top_level_non_tui sessions + linked descendants
    sessions_out: list[dict[str, Any]] = []
    source_manifest: list[dict[str, Any]] = [hist_manifest] if hist_manifest else []
    missing_transcripts = 0
    zero_ts_stubs_filtered = 0
    all_interactive_ts: list[datetime.datetime] = []
    subagent_in_range_count = 0

    candidate_rows: list[tuple[dict[str, Any], str]] = [
        (r, "interactive_tui") for r in interactive_rows
    ] + [(r, "top_level_non_tui") for r in top_level_non_tui_rows]

    if args.scope == "session" and target_session_id and all(
        r["conversation_id"] != target_session_id for r, _ in candidate_rows
    ):
        for r in subagent_rows:
            if r["conversation_id"] == target_session_id:
                candidate_rows.append((r, "subagent"))
        for r in batch_rows:
            if r["conversation_id"] == target_session_id:
                candidate_rows.append((r, "headless_batch"))

    hist_in_range_cids = {h["conversation_id"] for h in hist_entries if h.get("conversation_id")}
    need_transcript_hash = args.mode != "locate"

    # Batch-lookup sidecar cache entries across all candidate transcripts (live + archived .tar.zst).
    eligible_rows: list[tuple[dict[str, Any], str, str, Path, Path | None, datetime.datetime | None, int]] = []
    tpaths_to_check: list[Path] = []
    for row, row_class in candidate_rows:
        scope_status = workspace_scope_status(row)
        if scope_status == "excluded":
            continue
        cid = row["conversation_id"]
        lmt_raw = str(row.get("last_modified_time") or "")
        lmt = parse_iso_utc(lmt_raw)
        step_count = int(row.get("step_count") or 0)
        brain_dir = agy_home / "brain" / cid
        tpath = brain_dir / ".system_generated" / "logs" / "transcript.jsonl"
        arch_path = None if tpath.is_file() else archived_convs.get(cid)

        # Filter out 0-step / 0001-01-01 IDLE stubs BEFORE counting missing transcripts!
        if not tpath.is_file() and arch_path is None and step_count == 0 and (lmt is None or lmt_raw.startswith("0001-01-01")):
            zero_ts_stubs_filtered += 1
            continue

        if lmt is not None and lmt < start_utc:
            continue

        eligible_rows.append((row, row_class, scope_status, tpath, arch_path, lmt, step_count))
        if tpath.is_file():
            tpaths_to_check.append(tpath)
        elif arch_path is not None:
            tpaths_to_check.append(arch_path)

    cache_stats: dict[str, Any] = {"enabled": False, "hits": 0, "misses": 0, "writes": 0}
    with SidecarIndexCache(
        harness="agy",
        store_root=agy_home,
        cache_path=Path(args.cache_path) if args.cache_path else None,
        disabled=bool(args.no_cache),
    ) as idx_cache:
        cached_map = idx_cache.get_many(tpaths_to_check) if idx_cache.active else {}
        for row, row_class, scope_status, tpath, arch_path, lmt, step_count in eligible_rows:
            cid = row["conversation_id"]
            brain_dir = agy_home / "brain" / cid
            title = str(row.get("title") or "")
            title_hit = any(t.lower() in title.lower() for t in args.match) if args.match else False
            t_max = (t0_agy_convs.get(cid) or {}).get("transcript_bytes") if t0_agy_convs else None
            has_live = tpath.is_file()
            source_path = tpath if has_live else arch_path

            norm_tpath = (
                str(source_path.expanduser().resolve(strict=False))
                if source_path is not None
                else ""
            )
            cached = cached_map.get(norm_tpath) if (norm_tpath and t_max is None) else None
            if cached is not None and args.mode == "locate":
                if cached.min_ts_utc and cached.max_ts_utc and cid not in hist_in_range_cids:
                    c_min = parse_iso_utc(cached.min_ts_utc)
                    c_max = parse_iso_utc(cached.max_ts_utc)
                    if c_min is not None and c_max is not None and (c_max < start_utc or c_min >= end_utc):
                        continue
                if args.match and not title_hit:
                    m_res = cached.matches_all_or_any(args.match)
                    if m_res is False:
                        continue
                    if m_res is None:
                        if has_live and not file_contains_any_ascii_term(tpath, args.match):
                            continue
                        if (
                            not has_live
                            and arch_path is not None
                            and not agy_archive_contains_any_ascii_term(arch_path, cid, args.match)
                        ):
                            continue
            elif cached is None and args.mode == "locate" and args.match and not title_hit:
                if has_live and not file_contains_any_ascii_term(tpath, args.match):
                    continue
                if (
                    not has_live
                    and arch_path is not None
                    and not agy_archive_contains_any_ascii_term(arch_path, cid, args.match)
                ):
                    continue

            arch_front = None
            has_transcript_payload = has_live
            if not has_live and arch_path is not None and (
                "transcripts" in sources or "swarm" in sources or "artifacts" in sources
            ):
                try:
                    arch_front = read_agy_archive_front(
                        arch_path,
                        cid,
                        need_transcript=("transcripts" in sources),
                        need_swarm=("swarm" in sources),
                    )
                    has_transcript_payload = arch_front.transcript_bytes is not None
                except OSError:
                    arch_front = None
                    has_transcript_payload = False

            if "transcripts" in sources and has_transcript_payload and source_path is not None:
                cache_out: dict[str, Any] | None = (
                    {} if (idx_cache.active and cached is None and t_max is None) else None
                )
                td = parse_transcript(
                    source_path,
                    start_utc,
                    end_utc,
                    t_max,
                    args.match,
                    extract_full_prompts=(args.mode != "locate"),
                    need_hash=need_transcript_hash,
                    cache_out=cache_out,
                    raw_bytes=(arch_front.transcript_bytes if arch_front is not None else None),
                )
                if cache_out is not None:
                    idx_cache.put(
                        source_path,
                        session_id=cid,
                        min_ts_utc=str(cache_out.get("min_ts_utc") or ""),
                        max_ts_utc=str(cache_out.get("max_ts_utc") or ""),
                        title=title,
                        meta=cache_out.get("meta") if isinstance(cache_out.get("meta"), dict) else {},
                        search_parts=[title, *(cache_out.get("search_parts") or [])],
                    )
                if need_transcript_hash:
                    source_manifest.append(
                        {
                            "path": sanitize_display_path(str(source_path)),
                            "read_bytes": td["read_bytes"],
                            "sha256_read_bytes": td["sha256_read_bytes"],
                        }
                    )
            else:
                missing_transcripts += 1
                td = {
                    "user_turns": 0,
                    "assistant_turns": 0,
                    "error_count": 0,
                    "error_previews": [],
                    "tool_call_counts": {},
                    "total_tool_calls": 0,
                    "models_used": {},
                    "touched_paths": [],
                    "event_time_min": None,
                    "event_time_max": None,
                    "event_timestamps": [],
                    "prompts": [],
                    "prompts_capped": False,
                    "latest_assistant_preview": None,
                    "first_prompt_preview": "",
                    "match_hits": 0,
                    "reader_records": None,
                    "malformed_lines": 0,
                }

            # Enforce strict $HOME-leak prevention for ancestor-workspace sessions!
            if scope_status == "ancestor_needs_transcript_check":
                pstr = str(project_root)
                if not any(path_is_under(tp, pstr) for tp in td["touched_paths"]):
                    continue

            has_hist_in_range = cid in hist_in_range_cids
            has_events_in_range = bool(td["event_timestamps"])
            lmt_in_range = lmt is not None and (start_utc <= lmt < end_utc)
            if not (has_events_in_range or has_hist_in_range or (not has_transcript_payload and lmt_in_range)):
                continue

            if row_class == "interactive_tui":
                all_interactive_ts.extend(td["event_timestamps"])

            # Linked subagents (all nesting depths, NO silent [:30] truncation cap!)
            linked_subs: list[dict[str, Any]] = []
            if "subagents" in sources:
                for sr in collect_descendant_subagents(cid):
                    slmt = parse_iso_utc(sr.get("last_modified_time"))
                    if slmt is not None and not (start_utc <= slmt < end_utc):
                        continue
                    subagent_in_range_count += 1
                    linked_subs.append(
                        {
                            "session_id": sr["conversation_id"],
                            "conversation_id": sr["conversation_id"],
                            "parent_conversation_id": sr.get("parent_conversation_id") or "",
                            "agent_name": sr.get("agent_name") or "",
                            "nesting_depth": int(sr.get("nesting_depth") or 1),
                            "step_count": int(sr.get("step_count") or 0),
                            "last_modified_time": sr.get("last_modified_time"),
                        }
                    )

            if "artifacts" in sources and args.mode != "locate":
                artifacts = (
                    list_brain_artifacts(brain_dir)
                    if has_live
                    else (list(arch_front.brain_artifacts) if arch_front is not None else [])
                )
            else:
                artifacts = []
            if "swarm" in sources:
                swarm_info = (
                    inspect_swarm_dir(brain_dir)
                    if has_live
                    else (
                        _inspect_swarm_bytes(
                            arch_front.swarm_board_bytes,
                            arch_front.swarm_roster_bytes,
                            sanitize_display_path(str(arch_path)),
                        )
                        if arch_front is not None and arch_path is not None
                        else None
                    )
                )
            else:
                swarm_info = None

            sessions_out.append(
                {
                    "session_id": cid,
                    "conversation_id": cid,
                    "classification": row_class,
                    "storage": "live" if has_live else ("archived_zst" if arch_path is not None else "missing"),
                    "title": title,
                    "workspace_paths": row_workspace_paths(row),
                    "step_count": step_count,
                    "last_modified_time": row.get("last_modified_time"),
                    "event_time_min": td["event_time_min"],
                    "event_time_max": td["event_time_max"],
                    "models_used": td["models_used"],
                    "user_turns": td["user_turns"],
                    "assistant_turns": td["assistant_turns"],
                    "error_count": td["error_count"],
                    "error_previews": td["error_previews"],
                    "total_tool_calls": td["total_tool_calls"],
                    "tool_call_counts": td["tool_call_counts"],
                    "prompts": td["prompts"],
                    "prompts_capped": td["prompts_capped"],
                    "latest_assistant_preview": td["latest_assistant_preview"],
                    "artifacts": artifacts,
                    "swarm": swarm_info,
                    "subagent_count": len(linked_subs),
                    "subagents": linked_subs,
                    "subagents_capped": False,
                    "match_hits": td["match_hits"] + (1 if title_hit else 0),
                    "reader_records": td["reader_records"],
                }
            )
        idx_cache.flush()
        cache_stats = idx_cache.stats()

    sessions_out.sort(
        key=lambda s: s.get("event_time_max") or s.get("last_modified_time") or "",
        reverse=True,
    )
    selected_cids = {s["conversation_id"] for s in sessions_out}

    # Strictly scope `hist_entries` when scope is project/local/session (eliminates 700-row leak!)
    if args.scope != "global":
        pstr = str(project_root)
        scoped_hist: list[dict[str, Any]] = []
        for h in hist_entries:
            hcid = h.get("conversation_id")
            hws = h.get("workspace") or ""
            if (hcid and hcid in selected_cids) or (
                args.scope in ("project", "local") and hws and path_is_under(hws, pstr)
            ):
                scoped_hist.append(h)
        hist_entries = scoped_hist

    # 5. Aggregate headless_batch rows into generic batch_clusters (skip transcript sampling in locate!)
    batch_in_range = 0
    cluster_buckets: dict[tuple[str, str], dict[str, Any]] = {}
    if "batch" in sources:
        pre_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = collections.defaultdict(list)
        for br in batch_rows:
            if workspace_scope_status(br) != "direct":
                continue
            blmt = parse_iso_utc(br.get("last_modified_time"))
            if blmt is None or not (start_utc <= blmt < end_utc):
                continue
            batch_in_range += 1
            if args.mode == "locate":
                continue
            aname = (br.get("agent_name") or "").strip()
            wps = row_workspace_paths(br)
            wkey = wps[0] if wps else ""
            pre_groups[(aname, wkey, blmt.date().isoformat())].append(br)

        for (aname, wkey, day_str), grp in sorted(pre_groups.items()):
            # Sample up to 3 representatives (first, middle, last) cleanly — NO premature `break`!
            sample_indices = sorted({0, len(grp) // 2, len(grp) - 1})
            counted = False
            for si in sample_indices:
                rep = grp[si]
                tpath = (
                    agy_home
                    / "brain"
                    / rep["conversation_id"]
                    / ".system_generated"
                    / "logs"
                    / "transcript.jsonl"
                )
                sample_prompt = ""
                rep_cid = rep["conversation_id"]
                sample_stream: Any = None
                if tpath.is_file():
                    sample_stream = tpath.open("rb")
                elif rep_cid in archived_convs:
                    try:
                        rep_front = read_agy_archive_front(
                            archived_convs[rep_cid],
                            rep_cid,
                            need_transcript=True,
                            need_swarm=False,
                        )
                        if rep_front.transcript_bytes is not None:
                            sample_stream = io.BytesIO(rep_front.transcript_bytes)
                    except Exception:
                        sample_stream = None
                if sample_stream is not None:
                    try:
                        with sample_stream as fh:
                            for line in fh:
                                obj = loads_json(line)
                                if isinstance(obj, dict) and obj.get("type") == "USER_INPUT":
                                    c = str(obj.get("content") or "")
                                    m = USER_REQ_RE.search(c)
                                    sample_prompt, _ = redact_preview(
                                        m.group(1) if m else c, max_len=180
                                    )
                                    break
                    except Exception:
                        pass
                ckey = classify_batch_prefix(sample_prompt, aname, wkey)
                bkey = (ckey, aname)
                bucket = cluster_buckets.setdefault(
                    bkey,
                    {
                        "cluster_key": ckey,
                        "agent_name": aname,
                        "workspaces": set(),
                        "count": 0,
                        "date_min": day_str,
                        "date_max": day_str,
                        "sample_prompt_preview": sample_prompt,
                        "sample_conversation_ids": [],
                    },
                )
                if not counted:
                    bucket["count"] += len(grp)
                    counted = True
                if wkey:
                    bucket["workspaces"].add(wkey)
                if day_str < bucket["date_min"]:
                    bucket["date_min"] = day_str
                if day_str > bucket["date_max"]:
                    bucket["date_max"] = day_str
                if not bucket["sample_prompt_preview"] and sample_prompt:
                    bucket["sample_prompt_preview"] = sample_prompt
                if (
                    len(bucket["sample_conversation_ids"]) < 5
                    and rep["conversation_id"] not in bucket["sample_conversation_ids"]
                ):
                    bucket["sample_conversation_ids"].append(rep["conversation_id"])

    batch_clusters = sorted(
        [
            {
                "cluster_key": b["cluster_key"],
                "agent_name": b["agent_name"],
                "workspaces": sorted(b["workspaces"])[:5],
                "count": b["count"],
                "date_min": b["date_min"],
                "date_max": b["date_max"],
                "sample_prompt_preview": b["sample_prompt_preview"],
                "sample_conversation_ids": b["sample_conversation_ids"],
            }
            for b in cluster_buckets.values()
        ],
        key=lambda x: x["count"],
        reverse=True,
    )

    known_summary_ids = {r["conversation_id"] for r in summary_rows}
    hist_only_ids = sorted(
        {
            h["conversation_id"]
            for h in hist_entries
            if h["conversation_id"] and h["conversation_id"] not in known_summary_ids
        }
    )

    # 7. Strictly scoped Git context
    if args.repo_root:
        repo_roots = [Path(p).expanduser().resolve() for p in args.repo_root]
    elif args.scope in ("project", "local", "session"):
        repo_roots = [project_root]
    else:
        repo_roots = [Path.home() / "gitlab", Path.home() / "github"]

    git_entries, git_status = (
        collect_git_activity(repo_roots, start_utc, end_utc)
        if ("git" in sources and args.mode != "locate")
        else ([], "skipped")
    )

    overall_status = "complete"
    if any(st in ("partial", "unavailable") for st in (hist_status, sum_status)) or missing_transcripts > 0:
        overall_status = "partial"

    interactive_in_range = sum(1 for s in sessions_out if s["classification"] == "interactive_tui")
    top_non_tui_in_range = sum(1 for s in sessions_out if s["classification"] == "top_level_non_tui")

    collector_block = {
        "name": COLLECTOR_NAME,
        "version": COLLECTOR_VERSION,
        "script_sha256": script_sha256(),
        "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    range_block = {
        "timezone": args.timezone,
        "start_local": start_local.isoformat(),
        "end_local_exclusive": end_local.isoformat(),
        "start_utc": start_utc.isoformat(),
        "end_utc_exclusive": end_utc.isoformat(),
        "t0_manifest": args.t0_manifest,
    }
    scope_block = {
        "name": args.scope,
        "project_root": sanitize_display_path(str(project_root))
        if args.scope in ("local", "project")
        else None,
        "session_id": target_session_id,
        "excluded_session_ids": sorted(excluded_ids),
    }
    diagnostics_block = {
        "status": overall_status,
        "history": {"status": hist_status, "in_range_entries": len(hist_entries), "warnings": hist_warnings},
        "summaries": {"status": sum_status, "total_rows": len(summary_rows), "warnings": sum_warnings},
        "transcripts": {
            "status": "partial" if missing_transcripts else "ok",
            "missing": missing_transcripts,
            "zero_ts_stubs_filtered": zero_ts_stubs_filtered,
        },
        "git": {"status": git_status, "repos_with_commits": len(git_entries)},
        "cache": cache_stats,
    }
    coverage_block = {
        "interactive_tui_total": len(interactive_rows),
        "interactive_tui_in_range": interactive_in_range,
        "top_level_non_tui_total": len(top_level_non_tui_rows),
        "top_level_non_tui_in_range": top_non_tui_in_range,
        "subagent_total": len(subagent_rows),
        "subagent_in_range": subagent_in_range_count,
        "headless_batch_total": len(batch_rows),
        "headless_batch_in_range": batch_in_range,
        "batch_cluster_count": len(batch_clusters),
        "zero_ts_stubs_filtered": zero_ts_stubs_filtered,
        "self_excluded_count": self_excluded_count,
        "missing_transcript_count": missing_transcripts,
        "history_only_ids": hist_only_ids,
        "is_lifetime_complete": False,
    }

    if args.mode == "locate":
        ranked = [s for s in sessions_out if not args.match or s["match_hits"] > 0]
        ranked.sort(
            key=lambda s: (s["match_hits"], s.get("event_time_max") or s.get("last_modified_time") or ""),
            reverse=True,
        )
        top_cands = [
            {
                "session_id": s["conversation_id"],
                "conversation_id": s["conversation_id"],
                "classification": s["classification"],
                "storage": s["storage"],
                "title": s["title"],
                "match_hits": s["match_hits"],
                "event_time_min": s["event_time_min"],
                "event_time_max": s["event_time_max"],
                "user_turns": s["user_turns"],
                "assistant_turns": s["assistant_turns"],
                "error_count": s["error_count"],
                "subagent_count": s["subagent_count"],
                "workspace_paths": s["workspace_paths"],
            }
            for s in ranked[:25]
        ]
        top_ids = [c["conversation_id"] for c in top_cands[:3]]
        next_commands = (
            [
                f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
                f"--mode read --session-id {top_ids[0]}"
            ]
            if top_ids
            else []
        )
        # Slim locate payload (<30 KB): NO full sessions/prompts/source_manifest bloat!
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "source_agent": "antigravity-cli",
            "mode": "locate",
            "summary": {
                "harness": "agy",
                "status": overall_status,
                "candidate_count": len(ranked),
                "top_session_ids": top_ids,
                "interactive_tui_in_range": interactive_in_range,
                "top_level_non_tui_in_range": top_non_tui_in_range,
                "zero_ts_stubs_filtered": zero_ts_stubs_filtered,
            },
            "next_commands": next_commands,
            "collector": collector_block,
            "machine": {"hostname": platform.node(), "platform": platform.system()},
            "range": range_block,
            "scope": scope_block,
            "sources_enabled": sources,
            "paths": {"agy_home": sanitize_display_path(str(agy_home))},
            "locator": {
                "query": {"term_count": len(args.match), "terms_included": False},
                "candidate_count": len(ranked),
                "candidates": top_cands,
            },
            "coverage": coverage_block,
            "diagnostics": diagnostics_block,
        }
    else:
        top_ids = [s["conversation_id"] for s in sessions_out[:3]]
        next_commands = (
            [
                f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
                f"--mode read --session-id {top_ids[0]}"
            ]
            if top_ids
            else []
        )
        payload = {
            "schema_version": SCHEMA_VERSION,
            "source_agent": "antigravity-cli",
            "mode": "evidence",
            "summary": {
                "harness": "agy",
                "status": overall_status,
                "sessions_matched": len(sessions_out),
                "top_session_ids": top_ids,
                "interactive_tui_in_range": interactive_in_range,
                "top_level_non_tui_in_range": top_non_tui_in_range,
                "zero_ts_stubs_filtered": zero_ts_stubs_filtered,
            },
            "next_commands": next_commands,
            "collector": collector_block,
            "machine": {"hostname": platform.node(), "platform": platform.system()},
            "range": range_block,
            "scope": scope_block,
            "sources_enabled": sources,
            "paths": {"agy_home": sanitize_display_path(str(agy_home))},
            "source_manifest": source_manifest,
            "diagnostics": diagnostics_block,
            "coverage": coverage_block,
            "history": {
                "in_range_count": len(hist_entries),
                "entries": hist_entries[:200],
                "entries_capped": len(hist_entries) > 200,
            },
            "sessions": sessions_out,
            "batch_clusters": batch_clusters,
            "git_activity": git_entries,
            "activity_coverage": {
                "gap_minutes": args.activity_gap_minutes,
                "interactive_active_hours": compute_active_hours(
                    all_interactive_ts, args.activity_gap_minutes
                ),
                "is_time_tracking": False,
            },
            "locator": None,
        }

    rendered = (
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        if args.format == "json"
        else render_markdown(payload)
    )
    warnings_count = len(hist_warnings) + len(sum_warnings) + (1 if missing_transcripts else 0)
    matched_count = (
        payload["locator"]["candidate_count"]
        if args.mode == "locate"
        else len(sessions_out)
    )
    summary_lines = build_summary_lines(
        harness="agy",
        mode=args.mode,
        status=overall_status,
        window_label=f"{start_local.isoformat(timespec='minutes')}..{end_local.isoformat(timespec='minutes')}",
        matched_count=matched_count,
        top_ids=top_ids,
        warnings_count=warnings_count,
        output_path=Path(args.output).expanduser() if args.output else None,
        bytes_written=len(rendered.encode("utf-8")),
        next_command=next_commands[0] if next_commands else None,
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
