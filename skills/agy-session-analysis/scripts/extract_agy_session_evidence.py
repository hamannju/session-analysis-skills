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
import shlex
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from zoneinfo import ZoneInfo

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _common import (  # noqa: E402
    ArchiveCorruptError,
    SidecarIndexCache,
    bounded_map,
    build_pagination,
    build_summary_lines,
    compile_match_predicate,
    compute_bundle_sha256,
    discover_agy_archives,
    emit_cli_output,
    file_contains_any_ascii_term,
    format_iso_utc,
    format_locate_text,
    format_read_records_text,
    is_blocked_file_path,
    is_blocked_or_sentinel_path,
    is_blocked_store_path,
    is_null_byte_corrupted,
    loads_json,
    normalize_record_kind,
    open_binary_maybe_zst,
    open_sqlite_readonly,
    parse_iso_timestamp,
    parse_kinds_filter,
    read_agy_archive_front,
    redact_record_text,
    redact_text,
    resolve_archive_root,
    resolve_strict_local_datetime,
    resolve_timezone,
    sanitize_display_path,
    sanitize_title,
    should_suppress_record,
    summarize_tool_call,
)
from _common.archive import _prepare_ascii_prefilter_needles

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

ALLOWED_ARTIFACT_SUFFIXES = frozenset(
    {".md", ".txt", ".json", ".csv", ".html", ".yaml", ".yml", ".log"}
)
DEFAULT_ARTIFACT_MAX_CHARS = 32000
_MAX_ARTIFACT_RAW_BYTES = 10 * 1024 * 1024

USER_REQ_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
_DISCLOSURE_LINE_RE = re.compile(
    r"(?i)\b(?:passwort|password|kennwort|zugangsdaten|passphrase|"
    r"device[\s_-]?code|einmalpasswort|recovery[\s_-]?key)\s+"
    r"(?:ist|lautet|war|sind|is|was)\b[^\r\n]*"
)
_CONVERT_SECURE_LINE_RE = re.compile(r"(?i)[^\r\n]*\bConvertTo-SecureString\b[^\r\n]*")
_ENV_ASSIGN_LINE_RE = re.compile(
    r"(?im)^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]{0,96}\s*=\s*)[^\r\n]+"
)


def _bytes_contain_any_ascii_term(
    blobs: Sequence[bytes | None],
    terms: Sequence[str],
) -> bool:
    """In-memory lossless ASCII byte prefilter across one or more buffers."""
    needles = _prepare_ascii_prefilter_needles(terms)
    if needles is None:
        return True
    for blob in blobs:
        if not blob:
            continue
        hay = blob.lower()
        if b"\\u" in hay:
            return True
        if any(needle in hay for needle in needles):
            return True
    return False


def _redact_for_locate_search(text: str) -> tuple[str, bool]:
    """Return `(safe_searchable_text, tier2_suppressed)` for consistent locate matching.

    Tier-1 secrets are always masked so secret values never match search terms.
    When a record triggers Tier-2 suppression, sensitive disclosure clauses,
    `ConvertTo-SecureString` lines, and pasted `.env` values are scrubbed while
    preserving surrounding benign prose so benign terms in the same record stay
    discoverable consistently across cold and warm (cache-fallback) scans.
    """
    if not text:
        return "", False
    suppressed, reason = should_suppress_record(text)
    safe, _ = redact_text(text)
    if not suppressed:
        return safe, False
    safe = _DISCLOSURE_LINE_RE.sub("[REDACTED:DISCLOSURE]", safe)
    safe = _CONVERT_SECURE_LINE_RE.sub("[REDACTED:SECURE_STRING]", safe)
    if reason == "pasted_env_block":
        safe = _ENV_ASSIGN_LINE_RE.sub(r"\1[REDACTED:SECRET]", safe)
    return safe, True


def _canonical_record_kind(raw_kind: str) -> str:
    low = (raw_kind or "").strip().lower()
    if low == "swarm_post":
        return "swarm"
    return normalize_record_kind(low)


def _norm_tar_member_name(name: str) -> str:
    clean = name.replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.lstrip("/")


def _validate_artifact_name(raw_name: str) -> str:
    """Strictly validate a brain artifact relative name against traversal, dotfiles, and binary/blocked files."""
    if not raw_name or not raw_name.strip():
        raise ValueError("Invalid --read-artifact name: must be non-empty")
    if "\x00" in raw_name or "\\" in raw_name:
        raise ValueError(f"Invalid --read-artifact name (forbidden separator/NUL): {raw_name!r}")
    if raw_name.startswith("/") or raw_name.endswith("/"):
        raise ValueError(f"Invalid --read-artifact name (absolute or trailing slash): {raw_name!r}")
    parts = raw_name.split("/")
    if not parts or ":" in parts[0]:
        raise ValueError(f"Invalid --read-artifact name: {raw_name!r}")
    for part in parts:
        if not part or part in {".", ".."} or part.startswith("."):
            raise ValueError(f"Invalid --read-artifact name (traversal or hidden segment): {raw_name!r}")
    norm = "/".join(parts)
    suffix = Path(norm).suffix.lower()
    if suffix not in ALLOWED_ARTIFACT_SUFFIXES:
        allowed = ", ".join(sorted(ALLOWED_ARTIFACT_SUFFIXES))
        raise ValueError(
            f"Unsupported --read-artifact suffix '{suffix or '(none)'}' for '{norm}'. Allowed: {allowed}"
        )
    if is_blocked_file_path(norm):
        raise ValueError(f"Artifact '{norm}' is blocked by Layer-0 privacy policy")
    return norm


def _excerpt_around_match(
    clean: str,
    terms: Sequence[str],
    max_chars: int,
    *,
    use_regex: bool = False,
) -> tuple[str, bool]:
    """Truncate `clean` to `max_chars`, centering an excerpt around the first match when needed."""
    if len(clean) <= max_chars:
        return clean, False
    best_pos = -1
    best_len = 0
    for term in terms:
        if not term:
            continue
        if use_regex:
            try:
                m = re.search(term, clean, re.IGNORECASE)
            except re.error:
                m = None
        else:
            m = re.search(re.escape(term), clean, re.IGNORECASE)
        if m is not None:
            idx = m.start()
            mlen = max(1, m.end() - m.start())
        elif not use_regex:
            idx = clean.casefold().find(term.casefold())
            mlen = len(term)
        else:
            idx = -1
            mlen = 0
        if idx != -1 and (best_pos == -1 or idx < best_pos):
            best_pos = min(idx, len(clean) - 1)
            best_len = mlen
    if best_pos == -1 or best_pos + best_len <= max_chars:
        return clean[:max_chars], True

    lead_budget = max(0, (max_chars - best_len) // 3)
    start = max(0, best_pos - lead_budget)
    has_prefix = start > 0
    avail = max(1, max_chars - (1 if has_prefix else 0))
    end = min(len(clean), start + avail)
    has_suffix = end < len(clean)
    if has_suffix and avail > 1:
        end -= 1
    if not has_suffix and has_prefix:
        start = max(0, end - avail)
        has_prefix = start > 0
        if not has_prefix:
            end = min(len(clean), max_chars)
    prefix = "…" if has_prefix else ""
    suffix = "…" if has_suffix else ""
    return f"{prefix}{clean[start:end]}{suffix}", True


def _summarize_raw_tool_call(tc: dict[str, Any]) -> dict[str, Any]:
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
    return summarize_tool_call(tname, tool_input)


def _resolve_excluded_ids(
    raw_excludes: set[str],
    summary_rows: list[dict[str, Any]],
    extra_cids: set[str] | None = None,
) -> set[str]:
    """Expand excluded IDs via unambiguous prefix resolution and transitive subagent descendants."""
    cleaned = {ex.strip() for ex in raw_excludes if ex and ex.strip()}
    if not cleaned:
        return set()
    known_cids = {str(r["conversation_id"]) for r in summary_rows if r.get("conversation_id")}
    if extra_cids:
        known_cids.update(extra_cids)
    excluded = set(cleaned)
    for ex in cleaned:
        if ex in known_cids:
            continue
        pref = [cid for cid in known_cids if cid.startswith(ex)]
        if len(pref) == 1:
            excluded.add(pref[0])
    changed = True
    while changed:
        changed = False
        for row in summary_rows:
            parent_id = (row.get("parent_conversation_id") or "").strip()
            cid = str(row.get("conversation_id") or "")
            if parent_id in excluded and cid and cid not in excluded:
                excluded.add(cid)
                changed = True
    return excluded


def _build_read_next_command(
    cid: str,
    *,
    pagination: dict[str, Any],
    used_offset: bool,
    match_terms: Sequence[str] = (),
    use_regex: bool = False,
    kinds_filter: frozenset[str] | None = None,
    include_tool_outline: bool = True,
    output_format: str = "json",
    agy_home_arg: str | None = None,
    home_arg: str | None = None,
    archive_dir_arg: str | None = None,
    no_archive: bool = False,
) -> str:
    parts = [
        f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}"',
        "--mode read",
        f"--session-id {shlex.quote(cid)}",
    ]
    if used_offset:
        parts.append(f"--offset {pagination['next_offset']} --limit {pagination['limit']}")
    else:
        parts.append(f"--page {pagination['page'] + 1} --page-size {pagination['page_size']}")
    for term in match_terms:
        if term and term.strip():
            parts.append(f"--match {shlex.quote(term)}")
    if use_regex:
        parts.append("--regex")
    if kinds_filter:
        parts.append(f"--kinds {','.join(sorted(kinds_filter))}")
    if not include_tool_outline:
        parts.append("--text-only")
    if output_format and output_format != "json":
        parts.append(f"--format {shlex.quote(output_format)}")
    if agy_home_arg:
        parts.append(f"--agy-home {shlex.quote(agy_home_arg)}")
    if home_arg:
        parts.append(f"--home {shlex.quote(home_arg)}")
    if archive_dir_arg:
        parts.append(f"--archive-dir {shlex.quote(archive_dir_arg)}")
    if no_archive:
        parts.append("--no-archive")
    return " ".join(parts)


def _build_followup_read_command(
    cid: str,
    *,
    agy_home_arg: str | None = None,
    home_arg: str | None = None,
    archive_dir_arg: str | None = None,
    no_archive: bool = False,
) -> str:
    parts = [
        f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}"',
        "--mode read",
        f"--session-id {shlex.quote(cid)}",
    ]
    if agy_home_arg:
        parts.append(f"--agy-home {shlex.quote(agy_home_arg)}")
    if home_arg:
        parts.append(f"--home {shlex.quote(home_arg)}")
    if archive_dir_arg:
        parts.append(f"--archive-dir {shlex.quote(archive_dir_arg)}")
    if no_archive:
        parts.append("--no-archive")
    return " ".join(parts)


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


_WIN_DRIVE_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:(?:[\\/]|$)")
_WIN_UNC_RE = re.compile(r"^(?:\\\\|//)[^\\/]+[\\/][^\\/]+")


def _is_windows_style_path(raw: str) -> bool:
    return bool(_WIN_DRIVE_ROOT_RE.match(raw) or _WIN_UNC_RE.match(raw))


def _is_absolute_path_like(raw: str) -> bool:
    return (
        raw.startswith("/")
        or bool(_WIN_DRIVE_ABS_RE.match(raw))
        or bool(_WIN_UNC_RE.match(raw))
    )


def _normalize_compare_path(raw: str) -> str:
    s = raw.strip().replace("\\", "/")
    if len(s) >= 3 and s[0] == "/" and s[1].isalpha() and s[2] == ":" and (len(s) == 3 or s[3] == "/"):
        s = s[1:]
    if len(s) == 2 and s[0].isalpha() and s[1] == ":":
        return s + "/"
    if s.startswith("//"):
        prefix = "//"
        rest = re.sub(r"/+", "/", s[2:])
        s = prefix + rest
    else:
        s = re.sub(r"/+", "/", s)
    if s == "/":
        return "/"
    if len(s) == 3 and s[0].isalpha() and s[1:] == ":/":
        return s
    return s.rstrip("/")


def uri_to_path(uri: str) -> str:
    if not uri.startswith("file://"):
        return uri
    parsed = urlparse(uri)
    netloc = unquote(parsed.netloc or "")
    path = unquote(parsed.path or "")
    # Malformed Windows URI where drive landed in netloc: file://C:\Users\... or file://C:/Users/...
    if len(netloc) >= 2 and netloc[0].isalpha() and netloc[1] == ":":
        combined = f"{netloc}{path}".replace("\\", "/")
        return combined + "/" if len(combined) == 2 else combined
    # UNC URI: file://server/share/path (ignore localhost)
    if netloc and netloc.lower() != "localhost":
        return f"//{netloc}{path}".replace("\\", "/")
    norm = path.replace("\\", "/")
    if len(norm) >= 3 and norm[0] == "/" and norm[1].isalpha() and norm[2] == ":" and (len(norm) == 3 or norm[3] == "/"):
        return norm[1:]
    return norm


def path_is_under(candidate: str, root: str) -> bool:
    c = _normalize_compare_path(candidate)
    r = _normalize_compare_path(root)
    if not c or not r:
        return False
    if os.name == "nt" or _is_windows_style_path(c) or _is_windows_style_path(r):
        c = c.casefold()
        r = r.casefold()
    if c == r:
        return True
    if r.endswith("/"):
        return c.startswith(r)
    return c.startswith(r + "/")


def open_ro_summaries(
    db_path: Path,
    *,
    stop_at: Path | None = None,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    if not db_path.is_file():
        return [], "unavailable", ["conversation_summaries.db missing"]
    if is_blocked_or_sentinel_path(db_path, stop_at=stop_at):
        return [], "unavailable", ["conversation_summaries_blocked"]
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
    stop_at: Path | None = None,
) -> tuple[set[str], list[dict[str, Any]], dict[str, Any], str, list[str]]:
    all_conv_ids: set[str] = set()
    in_range_entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    if not hist_path.is_file():
        return all_conv_ids, in_range_entries, {}, "unavailable", ["history.jsonl missing"]
    if is_blocked_or_sentinel_path(hist_path, stop_at=stop_at):
        return all_conv_ids, in_range_entries, {}, "unavailable", ["history_blocked"]

    try:
        raw = hist_path.read_bytes()
    except OSError as exc:
        return (
            all_conv_ids,
            in_range_entries,
            {},
            "partial",
            [f"history_read_error:{type(exc).__name__}"],
        )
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
            if isinstance(val, str) and _is_absolute_path_like(val):
                paths.append(val)
    return paths


def _extract_safe_touched_paths(tc: dict[str, Any]) -> list[str]:
    safe_paths: list[str] = []
    for raw_p in _extract_tool_touched_paths(tc):
        if is_blocked_file_path(raw_p) or is_blocked_store_path(raw_p):
            continue
        safe_paths.append(sanitize_display_path(raw_p))
    return safe_paths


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
    project_root_str: str | None = None,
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
    touches_project_root = False
    prompts: list[dict[str, Any]] = []
    latest_assistant: dict[str, Any] | None = None
    timestamps: list[datetime.datetime] = []
    in_range_lines: list[int] = []
    malformed = 0
    match_hits = 0
    first_prompt_raw = ""
    lowered_terms = [t.casefold() for t in match_terms if t and t.strip()]
    all_min_dt: datetime.datetime | None = None
    all_max_dt: datetime.datetime | None = None
    collect_cache = cache_out is not None
    cache_search_parts: list[str] = []
    had_tier2_suppressed = False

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
                    "touches_project_root": False,
                    "event_time_min": None,
                    "event_time_max": None,
                    "event_timestamps": [],
                    "prompts": [],
                    "prompts_capped": False,
                    "latest_assistant_preview": None,
                    "first_prompt_preview": "",
                    "first_prompt_suppressed": False,
                    "match_hits": 0,
                    "had_tier2_suppressed": False,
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
                    if suppressed:
                        had_tier2_suppressed = True
                    if lowered_terms:
                        safe_hay, was_t2 = _redact_for_locate_search(content)
                        if was_t2:
                            had_tier2_suppressed = True
                        low = safe_hay.casefold()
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
                        for tp in _extract_safe_touched_paths(tc):
                            touched_paths.add(tp)
                            if (
                                not touches_project_root
                                and project_root_str
                                and path_is_under(tp, project_root_str)
                            ):
                                touches_project_root = True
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
                        if suppressed:
                            had_tier2_suppressed = True
                        if lowered_terms:
                            safe_hay, was_t2 = _redact_for_locate_search(content)
                            if was_t2:
                                had_tier2_suppressed = True
                            low = safe_hay.casefold()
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
                    if esup:
                        had_tier2_suppressed = True
                    if lowered_terms:
                        safe_hay, was_t2 = _redact_for_locate_search(err_txt)
                        if was_t2:
                            had_tier2_suppressed = True
                        if any(t in safe_hay.casefold() for t in lowered_terms):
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

    sorted_touched = sorted(touched_paths)
    first_preview, first_suppressed = redact_preview(first_prompt_raw, max_len=200)
    if collect_cache and cache_out is not None:
        cache_out["min_ts_utc"] = format_iso_utc(all_min_dt) if all_min_dt else ""
        cache_out["max_ts_utc"] = format_iso_utc(all_max_dt) if all_max_dt else ""
        cache_out["meta"] = {"touched_paths": sorted_touched}
        cache_out["search_parts"] = cache_search_parts + sorted_touched
        cache_out["search_truncated"] = had_tier2_suppressed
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
        "touched_paths": sorted_touched,
        "touches_project_root": touches_project_root,
        "event_time_min": min(timestamps).isoformat() if timestamps else None,
        "event_time_max": max(timestamps).isoformat() if timestamps else None,
        "event_timestamps": timestamps,
        "prompts": prompts,
        "prompts_capped": user_turns > len(prompts),
        "latest_assistant_preview": latest_assistant,
        "first_prompt_preview": first_preview,
        "first_prompt_suppressed": first_suppressed,
        "match_hits": match_hits,
        "had_tier2_suppressed": had_tier2_suppressed,
        "reader_records": {"file": sanitize_display_path(str(tpath)), "line_ranges": ranges},
    }


def _scan_swarm_board_bytes(
    board_bytes: bytes | None,
    match_terms: Sequence[str],
    start_utc: datetime.datetime | None = None,
    end_utc: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Scan swarm `board.jsonl` bytes for locate matches, cache search parts, and timestamps."""
    lowered_terms = [t.casefold() for t in match_terms if t and t.strip()]
    match_hits = 0
    search_parts: list[str] = []
    had_suppressed = False
    timestamps: list[datetime.datetime] = []
    if not board_bytes:
        return {
            "match_hits": 0,
            "search_parts": [],
            "had_suppressed": False,
            "timestamps": [],
        }
    for line in board_bytes.decode("utf-8", errors="replace").splitlines():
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
        search_parts.append(body)
        dt = parse_iso_utc(obj.get("timestamp") or obj.get("created_at"))
        in_window = (
            dt is None
            or start_utc is None
            or end_utc is None
            or (start_utc <= dt < end_utc)
        )
        if dt is not None and start_utc is not None and end_utc is not None and (start_utc <= dt < end_utc):
            timestamps.append(dt)
        safe_hay, was_t2 = _redact_for_locate_search(body)
        if was_t2:
            had_suppressed = True
        if lowered_terms and in_window and any(t in safe_hay.casefold() for t in lowered_terms):
            match_hits += 1
    return {
        "match_hits": match_hits,
        "search_parts": search_parts,
        "had_suppressed": had_suppressed,
        "timestamps": timestamps,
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


def inspect_swarm_dir(brain_dir: Path, *, stop_at: Path | None = None) -> dict[str, Any] | None:
    """Inspect `.system_generated/swarm/` (`board.jsonl`, `roster.json`) if present and allowed."""
    swarm_dir = brain_dir / ".system_generated" / "swarm"
    if not swarm_dir.is_dir():
        return None
    if is_blocked_or_sentinel_path(swarm_dir, stop_at=stop_at):
        return None
    board_path = swarm_dir / "board.jsonl"
    roster_path = swarm_dir / "roster.json"
    board_bytes: bytes | None = None
    roster_bytes: bytes | None = None
    if board_path.is_file() and not is_blocked_or_sentinel_path(board_path, stop_at=stop_at):
        try:
            board_bytes = board_path.read_bytes()
        except OSError:
            board_bytes = None
    if roster_path.is_file() and not is_blocked_or_sentinel_path(roster_path, stop_at=stop_at):
        try:
            roster_bytes = roster_path.read_bytes()
        except OSError:
            roster_bytes = None
    if board_bytes is None and roster_bytes is None:
        return None
    return _inspect_swarm_bytes(
        board_bytes,
        roster_bytes,
        sanitize_display_path(str(board_path)) if board_bytes is not None else None,
    )


def list_brain_artifacts(brain_dir: Path, *, stop_at: Path | None = None) -> list[dict[str, Any]]:
    if not brain_dir.is_dir() or is_blocked_or_sentinel_path(brain_dir, stop_at=stop_at):
        return []
    out: list[dict[str, Any]] = []
    try:
        entries = sorted(brain_dir.iterdir())
    except OSError:
        return []
    for p in entries:
        try:
            if (
                p.is_file()
                and p.suffix.lower() in {".md", ".json", ".html", ".csv", ".txt"}
                and not p.name.startswith(".")
                and not is_blocked_or_sentinel_path(p, stop_at=stop_at)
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
        except OSError:
            continue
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


def _resolve_read_session_context(
    agy_home: Path,
    session_id_prefix: str,
    *,
    archived_convs: dict[str, Path] | None = None,
    excluded_session_ids: Sequence[str] = (),
    project_root: Path | None = None,
    enforce_project_scope: bool = False,
    archive_root: Path | None = None,
) -> tuple[str, dict[str, Any], Path, Path, Path | None, bool, str]:
    """Resolve session prefix and enforce Layer-0/sentinel, exclusion, and project-scope pre-checks."""
    if is_blocked_or_sentinel_path(agy_home):
        raise ValueError(f"agy_home blocked by Layer-0/sentinel policy: {agy_home}")

    arch_map = archived_convs or {}
    summary_rows, _, _ = open_ro_summaries(
        agy_home / "conversation_summaries.db", stop_at=agy_home
    )
    matches = [
        r["conversation_id"]
        for r in summary_rows
        if r["conversation_id"].startswith(session_id_prefix)
    ]
    if not matches:
        brain_root = agy_home / "brain"
        if brain_root.is_dir() and not is_blocked_or_sentinel_path(brain_root, stop_at=agy_home):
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

    # Enforce --exclude-session-id (including transitive subagent descendants).
    if excluded_session_ids:
        resolved_excluded = _resolve_excluded_ids(
            set(excluded_session_ids), summary_rows, extra_cids=set(arch_map.keys()) | {cid}
        )
        if cid in resolved_excluded:
            raise ValueError(f"Session '{cid}' is excluded by --exclude-session-id")

    row_meta = next((r for r in summary_rows if r["conversation_id"] == cid), {})
    brain_dir = agy_home / "brain" / cid
    tpath = brain_dir / ".system_generated" / "logs" / "transcript.jsonl"
    arch_path = arch_map.get(cid)

    # Enforce Layer-0 firewall & `.no-cloud-analysis` sentinel on brain dir, transcript, and archive!
    if is_blocked_or_sentinel_path(brain_dir, stop_at=agy_home):
        raise ValueError(f"Session '{cid}' is blocked by Layer-0/sentinel policy")
    if (tpath.exists() or tpath.is_symlink()) and is_blocked_or_sentinel_path(tpath, stop_at=agy_home):
        raise ValueError(f"Transcript for session '{cid}' is blocked by Layer-0/sentinel policy")
    if arch_path is not None and is_blocked_or_sentinel_path(arch_path, stop_at=archive_root):
        raise ValueError(f"Archive for session '{cid}' is blocked by Layer-0/sentinel policy")

    # Project scope pre-check from workspace_uris (may defer to transcript touched_paths if ancestor/missing).
    need_transcript_scope_check = False
    pstr = str(project_root) if project_root is not None else ""
    if enforce_project_scope and pstr:
        try:
            raw_uris = json.loads(row_meta.get("workspace_uris") or "[]")
        except (ValueError, TypeError):
            raw_uris = []
        wps = [sanitize_display_path(uri_to_path(u)) for u in raw_uris if isinstance(u, str)]
        if wps:
            direct_hit = any(path_is_under(wp, pstr) for wp in wps)
            ancestor_hit = any(path_is_under(pstr, wp) for wp in wps)
            if not direct_hit:
                if ancestor_hit:
                    need_transcript_scope_check = True
                else:
                    raise ValueError(f"Session '{cid}' is outside project scope '{pstr}'")
        else:
            need_transcript_scope_check = True

    return cid, row_meta, brain_dir, tpath, arch_path, need_transcript_scope_check, pstr


def _transcript_touches_project_root(
    tpath: Path,
    arch_path: Path | None,
    cid: str,
    pstr: str,
) -> bool:
    """Return True if transcript tool calls touch any safe path under `pstr`."""
    stream_ctx: Any = None
    if tpath.is_file():
        stream_ctx = tpath.open("rb")
    elif arch_path is not None:
        front = read_agy_archive_front(arch_path, cid, need_transcript=True, need_swarm=False)
        if front.transcript_bytes is not None:
            stream_ctx = io.BytesIO(front.transcript_bytes)
    if stream_ctx is None:
        return False
    with stream_ctx as fh:
        for lineno, line in enumerate(fh, 1):
            if lineno == 1 and is_null_byte_corrupted(line):
                return False
            if not line.strip():
                continue
            try:
                obj = loads_json(line)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(obj, dict) or obj.get("type") != "PLANNER_RESPONSE":
                continue
            for tc in obj.get("tool_calls") or []:
                if isinstance(tc, dict) and any(
                    path_is_under(tp, pstr) for tp in _extract_safe_touched_paths(tc)
                ):
                    return True
    return False


def read_agy_artifact(
    agy_home: Path,
    session_id_prefix: str,
    artifact_name: str,
    *,
    max_chars: int = DEFAULT_ARTIFACT_MAX_CHARS,
    archived_convs: dict[str, Path] | None = None,
    excluded_session_ids: Sequence[str] = (),
    project_root: Path | None = None,
    enforce_project_scope: bool = False,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    """Read a named brain artifact from live `brain/<cid>/<name>` or archived `.tar.zst`."""
    if max_chars <= 0:
        raise ValueError("--max-chars must be a positive integer")
    norm_name = _validate_artifact_name(artifact_name)
    cid, row_meta, brain_dir, tpath, arch_path, need_transcript_scope_check, pstr = (
        _resolve_read_session_context(
            agy_home,
            session_id_prefix,
            archived_convs=archived_convs,
            excluded_session_ids=excluded_session_ids,
            project_root=project_root,
            enforce_project_scope=enforce_project_scope,
            archive_root=archive_root,
        )
    )

    if (
        enforce_project_scope
        and need_transcript_scope_check
        and not _transcript_touches_project_root(tpath, arch_path, cid, pstr)
    ):
        raise ValueError(f"Session '{cid}' is outside project scope '{pstr}'")

    raw_bytes: bytes | None = None
    raw_size = 0
    raw_capped = False
    storage_kind = "live"
    display_source = ""

    live_candidate = brain_dir / norm_name
    if live_candidate.exists() or live_candidate.is_symlink():
        try:
            brain_root_resolved = brain_dir.resolve(strict=True)
            artifact_resolved = live_candidate.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"Artifact '{norm_name}' cannot be resolved: {exc}") from exc
        if not artifact_resolved.is_relative_to(brain_root_resolved):
            raise ValueError(
                f"Artifact '{norm_name}' escapes brain directory via symlink"
            )
        if not artifact_resolved.is_file():
            raise ValueError(f"Artifact '{norm_name}' is not a regular file")
        if artifact_resolved.suffix.lower() not in ALLOWED_ARTIFACT_SUFFIXES:
            raise ValueError(
                f"Resolved artifact target '{artifact_resolved.name}' has disallowed suffix"
            )
        if is_blocked_or_sentinel_path(live_candidate, stop_at=agy_home) or is_blocked_or_sentinel_path(
            artifact_resolved, stop_at=agy_home
        ):
            raise ValueError(f"Artifact '{norm_name}' is blocked by Layer-0/sentinel policy")
        st = artifact_resolved.stat()
        raw_size = int(st.st_size)
        with artifact_resolved.open("rb") as fh:
            raw_bytes = fh.read(_MAX_ARTIFACT_RAW_BYTES + 1)
        if len(raw_bytes) > _MAX_ARTIFACT_RAW_BYTES:
            raw_bytes = raw_bytes[:_MAX_ARTIFACT_RAW_BYTES]
            raw_capped = True
        storage_kind = "live"
        display_source = sanitize_display_path(str(live_candidate))
    elif arch_path is not None:
        target_member = f"brain/{cid}/{norm_name}"
        try:
            with (
                open_binary_maybe_zst(arch_path) as zfh,
                tarfile.open(fileobj=zfh, mode="r|") as tf,
            ):
                for member in tf:
                    mname = _norm_tar_member_name(member.name)
                    if mname != target_member:
                        continue
                    if not member.isfile():
                        raise ValueError(
                            f"Artifact '{norm_name}' inside archive is not a regular file"
                        )
                    ef = tf.extractfile(member)
                    if ef is None:
                        raise ValueError(f"Artifact '{norm_name}' could not be extracted from archive")
                    raw_size = int(member.size)
                    raw_bytes = ef.read(_MAX_ARTIFACT_RAW_BYTES + 1)
                    if len(raw_bytes) > _MAX_ARTIFACT_RAW_BYTES:
                        raw_bytes = raw_bytes[:_MAX_ARTIFACT_RAW_BYTES]
                        raw_capped = True
                    storage_kind = "archived_zst"
                    display_source = sanitize_display_path(str(arch_path))
                    break
        except ArchiveCorruptError:
            raise
        except (tarfile.TarError, EOFError) as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated tar archive {arch_path.name}: {exc}"
            ) from exc

    if raw_bytes is None:
        raise ValueError(f"Artifact '{norm_name}' not found for session '{cid}'")

    decoded = raw_bytes.decode("utf-8", errors="replace")
    clean, redaction_count, suppression_reason = redact_record_text(decoded)
    total_chars = len(clean)
    was_truncated = raw_capped or (total_chars > max_chars)
    content = clean[:max_chars]
    safe_title = sanitize_title(str(row_meta.get("title") or ""))

    return {
        "schema_version": SCHEMA_VERSION,
        "source_agent": "antigravity-cli",
        "mode": "read",
        "summary": {
            "harness": "agy",
            "status": "complete",
            "session_id": cid,
            "conversation_id": cid,
            "title": safe_title,
            "artifact_name": norm_name,
            "storage": storage_kind,
            "bytes": raw_size,
            "total_chars": total_chars,
            "truncated": was_truncated,
            "redactions": redaction_count,
            "records_suppressed": 1 if suppression_reason else 0,
        },
        "next_commands": [],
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
            "title": safe_title,
            "storage": storage_kind,
            "file": display_source,
        },
        "artifact": {
            "name": norm_name,
            "storage": storage_kind,
            "bytes": raw_size,
            "total_chars": total_chars,
            "truncated": was_truncated,
            "redactions": redaction_count,
            "suppression_reason": suppression_reason,
            "content": content,
        },
        "diagnostics": {"status": "complete"},
    }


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
    tail: int | None = None,
    kinds: Sequence[str] | frozenset[str] | None = None,
    use_regex: bool = False,
    output_format: str = "json",
    archived_convs: dict[str, Path] | None = None,
    excluded_session_ids: Sequence[str] = (),
    project_root: Path | None = None,
    enforce_project_scope: bool = False,
    archive_root: Path | None = None,
    agy_home_arg: str | None = None,
    home_arg: str | None = None,
    archive_dir_arg: str | None = None,
    no_archive: bool = False,
) -> dict[str, Any]:
    """Unified `--mode read` over `transcript.jsonl` + optional `swarm/board.jsonl` (live or archived)."""
    if tail is not None and tail <= 0:
        raise ValueError("--tail must be a positive integer")

    if isinstance(kinds, frozenset):
        kinds_filter: frozenset[str] | None = kinds if kinds else None
    elif kinds:
        kinds_filter = parse_kinds_filter(list(kinds))
    else:
        kinds_filter = None

    cleaned_terms = [t.strip() for t in match_terms if t and t.strip()]
    match_pred = compile_match_predicate(cleaned_terms, use_regex=use_regex)
    lazy_mode = not cleaned_terms

    cid, row_meta, brain_dir, tpath, arch_path, need_transcript_scope_check, pstr = (
        _resolve_read_session_context(
            agy_home,
            session_id_prefix,
            archived_convs=archived_convs,
            excluded_session_ids=excluded_session_ids,
            project_root=project_root,
            enforce_project_scope=enforce_project_scope,
            archive_root=archive_root,
        )
    )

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

    records_store: Any = collections.deque(maxlen=tail) if tail is not None else []
    total_records = 0
    redactions = 0
    suppressed = 0
    touches_project_root = not need_transcript_scope_check

    def _kind_allowed(raw_kind: str) -> bool:
        return kinds_filter is None or _canonical_record_kind(raw_kind) in kinds_filter

    def _append_record(rec: dict[str, Any]) -> None:
        nonlocal total_records
        total_records += 1
        records_store.append(rec)

    def _add_text_record(
        base: dict[str, Any],
        raw_text: str,
    ) -> None:
        nonlocal redactions, suppressed
        if not _kind_allowed(str(base.get("kind") or "")):
            return
        if lazy_mode:
            base["_raw_text"] = raw_text
            _append_record(base)
            return
        # Match against FULL redacted text BEFORE truncating to `max_chars_per_record`.
        clean, r_cnt, sup_r = redact_record_text(raw_text)
        redactions += r_cnt
        if sup_r:
            suppressed += 1
        if not match_pred(clean):
            return
        excerpt, was_trunc = _excerpt_around_match(
            clean, cleaned_terms, max_chars_per_record, use_regex=use_regex
        )
        base["text"] = excerpt
        base["truncated"] = was_trunc
        base["suppression_reason"] = sup_r
        _append_record(base)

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
                tcalls = obj.get("tool_calls") or []
                if need_transcript_scope_check and not touches_project_root:
                    for tc in tcalls:
                        if isinstance(tc, dict) and any(
                            path_is_under(tp, pstr) for tp in _extract_safe_touched_paths(tc)
                        ):
                            touches_project_root = True
                            break
                if include_tool_outline and _kind_allowed("tool"):
                    for tc in tcalls:
                        if not isinstance(tc, dict):
                            continue
                        if lazy_mode:
                            _append_record(
                                {
                                    "source": "transcript",
                                    "line": lineno,
                                    "kind": "tool",
                                    "timestamp_utc": ts_iso,
                                    "_raw_tool_call": tc,
                                }
                            )
                        else:
                            outline = _summarize_raw_tool_call(tc)
                            if match_pred(json.dumps(outline, ensure_ascii=False)):
                                _append_record(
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

    if enforce_project_scope and not touches_project_root:
        raise ValueError(f"Session '{cid}' is outside project scope '{pstr}'")

    # Also include swarm board posts if `.system_generated/swarm/board.jsonl` exists (live or archived) and allowed!
    if _kind_allowed("swarm_post"):
        board_path = brain_dir / ".system_generated" / "swarm" / "board.jsonl"
        board_ctx: Any = None
        if front is not None and front.swarm_board_bytes is not None:
            board_ctx = io.BytesIO(front.swarm_board_bytes)
        elif board_path.is_file() and not is_blocked_or_sentinel_path(board_path, stop_at=agy_home):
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

    if tail is not None:
        tail_offset = max(0, total_records - tail)
        pagination = build_pagination(
            total_records=total_records,
            offset=tail_offset,
            limit=tail,
        )
        page_records = list(records_store)
    else:
        pagination = build_pagination(
            total_records=total_records,
            page=page if offset is None else None,
            page_size=page_size,
            offset=offset,
            limit=page_size,
        )
        eff_offset = pagination["offset"]
        page_records = records_store[eff_offset : eff_offset + page_size]

    eff_page = pagination["page"]
    total_pages = pagination["total_pages"]

    if lazy_mode:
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
            elif "_raw_tool_call" in rec:
                rec["tool"] = _summarize_raw_tool_call(rec.pop("_raw_tool_call"))
            finalized.append(rec)
        page_records = finalized

    next_commands: list[str] = []
    if pagination["has_more"]:
        next_commands.append(
            _build_read_next_command(
                cid,
                pagination=pagination,
                used_offset=(offset is not None),
                match_terms=match_terms,
                use_regex=use_regex,
                kinds_filter=kinds_filter,
                include_tool_outline=include_tool_outline,
                output_format=output_format,
                agy_home_arg=agy_home_arg,
                home_arg=home_arg,
                archive_dir_arg=archive_dir_arg,
                no_archive=no_archive,
            )
        )

    safe_title = sanitize_title(str(row_meta.get("title") or ""))
    return {
        "schema_version": SCHEMA_VERSION,
        "source_agent": "antigravity-cli",
        "mode": "read",
        "summary": {
            "harness": "agy",
            "status": "complete",
            "session_id": cid,
            "conversation_id": cid,
            "title": safe_title,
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
            "title": safe_title,
            "storage": storage_kind,
            "file": display_source,
            "swarm": (
                _inspect_swarm_bytes(
                    front.swarm_board_bytes,
                    front.swarm_roster_bytes,
                    display_source,
                )
                if front is not None
                else inspect_swarm_dir(brain_dir, stop_at=agy_home)
            ),
        },
        "pagination": pagination,
        "records": page_records,
        "diagnostics": {"status": "complete"},
    }


def render_text(payload: dict[str, Any], *, window_label: str = "") -> str:
    mode = payload.get("mode")
    next_cmds = payload.get("next_commands") or []
    next_cmd = next_cmds[0] if next_cmds else None

    if mode == "read":
        s = payload["session"]
        if "artifact" in payload:
            art = payload["artifact"]
            trunc_part = " truncated" if art.get("truncated") else ""
            header = (
                f"[agy|read|{payload['diagnostics']['status']}] session={s['conversation_id']} "
                f"artifact={art['name']} storage={art['storage']} bytes={art['bytes']} "
                f"chars={len(art['content'])}/{art['total_chars']}{trunc_part}"
            )
            body = str(art.get("content") or "")
            return f"{header}\n{body}\n" if body else f"{header}\n"
        adapted_records = [
            ({**rec, "tools": [rec["tool"]]} if "tool" in rec and "tools" not in rec else rec)
            for rec in payload["records"]
        ]
        return format_read_records_text(
            harness="agy",
            session_id=s["conversation_id"],
            records=adapted_records,
            pagination=payload["pagination"],
            title=s.get("title") or "",
            status=payload["diagnostics"]["status"],
            next_command=next_cmd,
        )

    if mode == "locate":
        loc = payload["locator"]
        return format_locate_text(
            harness="agy",
            items=loc["candidates"],
            total_matched=loc["candidate_count"],
            status=payload["diagnostics"]["status"],
            window_label=window_label,
            next_command=next_cmd,
        )

    cov = payload["coverage"]
    status = payload["diagnostics"]["status"]
    lines = [
        (
            f"[agy|evidence|{status}] window={window_label} sessions={len(payload['sessions'])} "
            f"interactive={cov['interactive_tui_in_range']} non_tui={cov['top_level_non_tui_in_range']} "
            f"subagents={cov['subagent_in_range']} batch={cov['headless_batch_in_range']}"
        )
    ]
    for s in payload["sessions"]:
        ts = str(s.get("event_time_max") or s.get("last_modified_time") or "-")
        if len(ts) >= 19 and "T" in ts:
            ts = ts[:19].replace("T", " ")
        cls = str(s.get("classification") or "")
        cls_part = f" [{cls}]" if cls and cls != "interactive_tui" else ""
        st_part = " [zst]" if s.get("storage") == "archived_zst" else ""
        title = str(s.get("title") or "").strip()
        title_part = f" | {title}" if title else ""
        lines.append(
            f"- [agy] {s['conversation_id']} ({ts}){cls_part}{st_part} "
            f"u={s['user_turns']} a={s['assistant_turns']} tools={s['total_tool_calls']} "
            f"err={s.get('error_count', 0)} subs={s['subagent_count']}{title_part}"
        )
    if next_cmd:
        lines.append(f"NEXT: {next_cmd}")
    return "\n".join(lines) + "\n"


def render_markdown(payload: dict[str, Any]) -> str:
    if payload.get("mode") == "read":
        s = payload["session"]
        if "artifact" in payload:
            art = payload["artifact"]
            lines = [
                f"# AGY Artifact Read: `{s['conversation_id']}` / `{art['name']}`",
                (
                    f"- Storage: `{art['storage']}` · Bytes: `{art['bytes']}` · "
                    f"Chars: `{len(art['content'])}/{art['total_chars']}` · Truncated: `{art['truncated']}`"
                ),
                "",
                str(art.get("content") or ""),
            ]
            return "\n".join(lines) + "\n"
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
    parser.add_argument("--no-git", action="store_true", help="Skip Git repository activity scanning")
    parser.add_argument(
        "--home",
        default=None,
        help="Override user home directory (derives <home>/.gemini/antigravity-cli when --agy-home is omitted)",
    )
    parser.add_argument(
        "--agy-home",
        default=None,
        help="Override Antigravity CLI home (default: <home>/.gemini/antigravity-cli)",
    )
    parser.add_argument("--t0-manifest", default=None, help="Optional T0 manifest JSON freezing conversation set & byte limits")
    parser.add_argument("--exclude-session-id", action="append", default=[], help="Conversation ID(s) to exclude (self-reference)")
    parser.add_argument("--activity-gap-minutes", type=int, default=30)
    parser.add_argument("--page", type=int, default=1, help="Page number for --mode read (1-based)")
    parser.add_argument("--page-size", type=int, default=25, help="Records per page for --mode read")
    parser.add_argument("--offset", type=int, default=None, help="0-based record offset alias for --mode read")
    parser.add_argument("--limit", type=int, default=None, help="Record limit alias for --mode read")
    parser.add_argument("--tail", type=int, default=None, help="Return only the last N matching records in --mode read")
    parser.add_argument(
        "--kinds",
        action="append",
        default=[],
        help="Repeatable/comma-separated record kinds filter for --mode read (user,assistant,tool,error,swarm)",
    )
    parser.add_argument(
        "--regex",
        action="store_true",
        default=False,
        help="Interpret --match terms as case-insensitive regular expressions in --mode read",
    )
    parser.add_argument(
        "--read-artifact",
        default=None,
        help="Read a named brain artifact (e.g. audit-report.md or scratch/notes.md) in --mode read",
    )
    parser.add_argument(
        "--max-chars",
        type=int,
        default=DEFAULT_ARTIFACT_MAX_CHARS,
        help=f"Maximum characters returned by --read-artifact (default: {DEFAULT_ARTIFACT_MAX_CHARS})",
    )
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
    parser.add_argument("--format", choices=["json", "markdown", "text"], default="json")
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

    effective_home = Path(args.home).expanduser() if args.home else Path.home()
    if args.agy_home:
        raw_agy_home = Path(args.agy_home).expanduser()
    else:
        raw_agy_home = effective_home / ".gemini" / "antigravity-cli"

    if is_blocked_or_sentinel_path(raw_agy_home):
        print(f"ERROR: agy_home blocked by Layer-0/sentinel policy: {raw_agy_home}", file=sys.stderr)
        return 2
    agy_home = raw_agy_home.resolve()
    if is_blocked_or_sentinel_path(agy_home):
        print(f"ERROR: agy_home blocked by Layer-0/sentinel policy: {agy_home}", file=sys.stderr)
        return 2

    archive_root = resolve_archive_root(
        store_root=agy_home,
        archive_dir=getattr(args, "archive_dir", None),
        no_archive=bool(getattr(args, "no_archive", False)),
        home=effective_home if args.home else None,
    )
    archived_convs = discover_agy_archives(archive_root)

    if args.read_artifact is not None and args.mode != "read":
        print("ERROR: --read-artifact is only supported with --mode read", file=sys.stderr)
        return 2

    if args.mode == "read":
        if not args.session_id:
            print("ERROR: --mode read requires --session-id", file=sys.stderr)
            return 2
        read_project_root = (
            Path(args.project_root).expanduser().resolve()
            if args.project_root
            else Path.cwd().resolve()
        )
        enforce_read_project_scope = (args.scope == "project") or (
            args.scope == "local" and args.project_root is not None
        )
        if args.read_artifact is not None:
            if args.max_chars <= 0:
                print("ERROR: --max-chars must be a positive integer", file=sys.stderr)
                return 2
            try:
                payload = read_agy_artifact(
                    agy_home,
                    args.session_id,
                    args.read_artifact,
                    max_chars=args.max_chars,
                    archived_convs=archived_convs,
                    excluded_session_ids=args.exclude_session_id or (),
                    project_root=read_project_root,
                    enforce_project_scope=enforce_read_project_scope,
                    archive_root=archive_root,
                )
            except (ValueError, ArchiveCorruptError, OSError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            if args.format == "json":
                rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
            elif args.format == "text":
                rendered = render_text(payload)
            else:
                rendered = render_markdown(payload)
            art = payload["artifact"]
            summary_lines = build_summary_lines(
                harness="agy",
                mode="read",
                status="complete",
                window_label=f"artifact={art['name']}",
                matched_count=1,
                top_ids=[payload["session"]["conversation_id"]],
                warnings_count=0,
                output_path=Path(args.output).expanduser() if args.output else None,
                bytes_written=len(rendered.encode("utf-8")),
                next_command=None,
            )
            emit_cli_output(
                payload_text=rendered,
                output_path=Path(args.output).expanduser() if args.output else None,
                summary_lines=summary_lines,
                mode_is_json_stdout=(args.format == "json"),
            )
            return 0

        if args.tail is not None and args.tail <= 0:
            print("ERROR: --tail must be a positive integer", file=sys.stderr)
            return 2
        if args.limit is not None and args.limit <= 0:
            print("ERROR: --limit must be a positive integer", file=sys.stderr)
            return 2
        if args.offset is not None and args.offset < 0:
            print("ERROR: --offset must be >= 0", file=sys.stderr)
            return 2
        if args.page_size <= 0:
            print("ERROR: --page-size must be a positive integer", file=sys.stderr)
            return 2
        if args.tail is None and args.offset is None and args.page <= 0:
            print("ERROR: --page must be a positive integer", file=sys.stderr)
            return 2
        try:
            kinds_filter = parse_kinds_filter(args.kinds)
            compile_match_predicate(args.match, use_regex=bool(args.regex))
            eff_page_size = args.limit if args.limit is not None else args.page_size
            payload = read_agy_session(
                agy_home,
                args.session_id,
                include_tool_outline=args.include_tool_outline,
                match_terms=args.match,
                page=args.page,
                page_size=eff_page_size,
                max_chars_per_record=max(200, args.max_chars_per_record),
                offset=args.offset,
                tail=args.tail,
                kinds=kinds_filter,
                use_regex=bool(args.regex),
                output_format=args.format,
                archived_convs=archived_convs,
                excluded_session_ids=args.exclude_session_id or (),
                project_root=read_project_root,
                enforce_project_scope=enforce_read_project_scope,
                archive_root=archive_root,
                agy_home_arg=args.agy_home,
                home_arg=args.home,
                archive_dir_arg=args.archive_dir,
                no_archive=bool(args.no_archive),
            )
        except (ValueError, ArchiveCorruptError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if args.format == "json":
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        elif args.format == "text":
            rendered = render_text(payload)
        else:
            rendered = render_markdown(payload)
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
        read_history(
            hist_path,
            start_utc,
            end_utc,
            t0_hist_bytes,
            need_hash=(args.mode != "locate"),
            stop_at=agy_home,
        )
        if "history" in sources
        else (set(), [], {}, "skipped", [])
    )

    # 2. Summaries DB (strict RO SQLite via _common)
    sum_path = agy_home / "conversation_summaries.db"
    summary_rows, sum_status, sum_warnings = (
        open_ro_summaries(sum_path, stop_at=agy_home) if "summaries" in sources else ([], "skipped", [])
    )

    # Expand self-reference exclusions (unambiguous prefix + transitive across all nesting depths)!
    excluded_ids = _resolve_excluded_ids(
        excluded_ids,
        summary_rows,
        extra_cids=hist_conv_ids | set(archived_convs.keys()),
    )
    if excluded_ids:
        hist_entries = [
            h
            for h in hist_entries
            if not (h.get("conversation_id") and h["conversation_id"] in excluded_ids)
        ]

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
        Passing `--session-id` narrows the selection but NEVER bypasses `--scope project`.
        """
        cid = row["conversation_id"]
        if target_session_id and not (
            cid == target_session_id or row.get("parent_conversation_id") == target_session_id
        ):
            return "excluded"
        if args.scope == "global":
            return "direct"
        if args.scope == "session":
            return (
                "direct"
                if cid == target_session_id or row.get("parent_conversation_id") == target_session_id
                else "excluded"
            )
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
    aborted_empty_stubs_filtered = 0
    blocked_conversations_filtered = 0
    blocked_cids: set[str] = set()
    transcript_warnings: list[str] = []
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
    pstr_for_scope = str(project_root) if args.scope in ("project", "local") else None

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

        # Enforce Layer-0 firewall & `.no-cloud-analysis` sentinel on brain dir & transcript!
        if is_blocked_or_sentinel_path(brain_dir, stop_at=agy_home) or (
            (tpath.exists() or tpath.is_symlink())
            and is_blocked_or_sentinel_path(tpath, stop_at=agy_home)
        ):
            blocked_conversations_filtered += 1
            blocked_cids.add(cid)
            continue

        raw_arch = None if tpath.is_file() else archived_convs.get(cid)
        if raw_arch is not None and is_blocked_or_sentinel_path(raw_arch, stop_at=archive_root):
            blocked_conversations_filtered += 1
            blocked_cids.add(cid)
            continue
        arch_path = raw_arch

        # Filter out 0-step / 0001-01-01 IDLE stubs BEFORE counting missing transcripts!
        if (
            not tpath.is_file()
            and arch_path is None
            and step_count == 0
            and (lmt is None or lmt_raw.startswith("0001-01-01"))
        ):
            zero_ts_stubs_filtered += 1
            continue

        if lmt is not None and lmt < start_utc:
            continue

        # Separate genuinely aborted tiny stubs (`step_count <= 2`, no transcript ever created)
        # into `aborted_empty_stubs_filtered` (info) instead of marking `status = "partial"`.
        if not tpath.is_file() and arch_path is None and step_count <= 2:
            if (lmt is not None and start_utc <= lmt < end_utc) or cid in hist_in_range_cids:
                aborted_empty_stubs_filtered += 1
            continue

        eligible_rows.append((row, row_class, scope_status, tpath, arch_path, lmt, step_count))
        if tpath.is_file():
            tpaths_to_check.append(tpath)
        elif arch_path is not None:
            tpaths_to_check.append(arch_path)

    if blocked_cids:
        hist_entries = [
            h for h in hist_entries if not (h.get("conversation_id") and h["conversation_id"] in blocked_cids)
        ]
        hist_in_range_cids -= blocked_cids

    cache_stats: dict[str, Any] = {"enabled": False, "hits": 0, "misses": 0, "writes": 0}
    with SidecarIndexCache(
        harness="agy",
        store_root=agy_home,
        cache_path=Path(args.cache_path) if args.cache_path else None,
        disabled=bool(args.no_cache),
    ) as idx_cache:
        cached_map = (
            idx_cache.get_many(
                tpaths_to_check,
                include_search_text=(args.mode == "locate" and bool(args.match)),
            )
            if idx_cache.active
            else {}
        )
        for row, row_class, scope_status, tpath, arch_path, lmt, step_count in eligible_rows:
            cid = row["conversation_id"]
            brain_dir = agy_home / "brain" / cid
            raw_title = str(row.get("title") or "")
            title = sanitize_title(raw_title)
            title_suppressed, _ = should_suppress_record(raw_title)
            title_hit = any(t.casefold() in title.casefold() for t in args.match) if args.match else False
            t_max = (t0_agy_convs.get(cid) or {}).get("transcript_bytes") if t0_agy_convs else None
            has_live = tpath.is_file()
            source_path = tpath if has_live else arch_path

            # Check live swarm board path & stat signature (for cache freshness & locate prefilter).
            live_board_path = brain_dir / ".system_generated" / "swarm" / "board.jsonl"
            live_board_allowed = (
                has_live
                and "swarm" in sources
                and live_board_path.is_file()
                and not is_blocked_or_sentinel_path(live_board_path, stop_at=agy_home)
            )
            live_board_sig: list[int] | None = None
            if live_board_allowed:
                try:
                    bst = live_board_path.stat()
                    live_board_sig = [bst.st_mtime_ns, bst.st_size]
                except OSError:
                    live_board_allowed = False
                    live_board_sig = None

            norm_tpath = (
                str(source_path.expanduser().resolve(strict=False))
                if source_path is not None
                else ""
            )
            cached = cached_map.get(norm_tpath) if (norm_tpath and t_max is None) else None
            if (
                cached is not None
                and has_live
                and "swarm" in sources
                and cached.meta.get("swarm_board_sig") != live_board_sig
            ):
                cached = None

            cache_match_res: bool | None = None
            if cached is not None and args.mode == "locate":
                if cached.min_ts_utc and cached.max_ts_utc and cid not in hist_in_range_cids:
                    c_min = parse_iso_utc(cached.min_ts_utc)
                    c_max = parse_iso_utc(cached.max_ts_utc)
                    if c_min is not None and c_max is not None and (c_max < start_utc or c_min >= end_utc):
                        continue
                if args.match and not title_hit:
                    cache_match_res = cached.matches_all_or_any(args.match)
                    if cache_match_res is False:
                        continue
                    if cache_match_res is None and has_live and not (
                        file_contains_any_ascii_term(tpath, args.match)
                        or (
                            live_board_allowed
                            and file_contains_any_ascii_term(live_board_path, args.match)
                        )
                    ):
                        continue
            elif cached is None and args.mode == "locate" and args.match and not title_hit and has_live:
                if not (
                    file_contains_any_ascii_term(tpath, args.match)
                    or (
                        live_board_allowed
                        and file_contains_any_ascii_term(live_board_path, args.match)
                    )
                ):
                    continue

            # Capture stat_sig BEFORE reading transcript/archive so concurrent appends never freeze stale cache!
            stat_sig: tuple[int, int, int] | None = None
            if source_path is not None:
                try:
                    st = source_path.stat()
                    stat_sig = (st.st_mtime_ns, st.st_size, st.st_ino)
                except OSError:
                    stat_sig = None

            # Read archived .tar.zst ONCE and reuse front for both in-memory ASCII prefilter & parsing!
            arch_front = None
            has_transcript_payload = has_live
            archive_failed = False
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
                except (ArchiveCorruptError, OSError) as exc:
                    transcript_warnings.append(f"corrupt_archive:{cid}:{type(exc).__name__}")
                    arch_front = None
                    has_transcript_payload = False
                    archive_failed = True

            if (
                not has_live
                and arch_front is not None
                and args.mode == "locate"
                and args.match
                and not title_hit
                and (cached is None or cache_match_res is None)
                and not _bytes_contain_any_ascii_term(
                    [arch_front.transcript_bytes, arch_front.swarm_board_bytes],
                    args.match,
                )
            ):
                continue

            # Read live swarm board bytes once when needed (for locate search, cache indexing, and metadata).
            live_board_bytes: bytes | None = None
            if live_board_allowed:
                try:
                    live_board_bytes = live_board_path.read_bytes()
                except OSError as exc:
                    transcript_warnings.append(f"swarm_board_read_error:{cid}:{type(exc).__name__}")
                    live_board_bytes = None

            swarm_board_bytes = (
                live_board_bytes
                if has_live
                else (arch_front.swarm_board_bytes if arch_front is not None else None)
            )
            swarm_scan = (
                _scan_swarm_board_bytes(swarm_board_bytes, args.match, start_utc, end_utc)
                if ("swarm" in sources and swarm_board_bytes is not None)
                else {"match_hits": 0, "search_parts": [], "had_suppressed": False, "timestamps": []}
            )

            td_read_failed = False
            if "transcripts" in sources and has_transcript_payload and source_path is not None:
                cache_out: dict[str, Any] | None = (
                    {} if (idx_cache.active and cached is None and t_max is None) else None
                )
                try:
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
                        project_root_str=pstr_for_scope,
                    )
                except (ArchiveCorruptError, OSError) as exc:
                    transcript_warnings.append(f"transcript_read_error:{cid}:{type(exc).__name__}")
                    td_read_failed = True
                    td = {
                        "read_bytes": 0,
                        "sha256_read_bytes": "",
                        "user_turns": 0,
                        "assistant_turns": 0,
                        "error_count": 0,
                        "error_previews": [],
                        "tool_call_counts": {},
                        "total_tool_calls": 0,
                        "models_used": {},
                        "touched_paths": [],
                        "touches_project_root": False,
                        "event_time_min": None,
                        "event_time_max": None,
                        "event_timestamps": [],
                        "prompts": [],
                        "prompts_capped": False,
                        "latest_assistant_preview": None,
                        "first_prompt_preview": "",
                        "match_hits": 0,
                        "had_tier2_suppressed": False,
                        "reader_records": None,
                        "malformed_lines": 0,
                    }
                if not td_read_failed and cache_out is not None:
                    meta_to_store = (
                        dict(cache_out["meta"]) if isinstance(cache_out.get("meta"), dict) else {}
                    )
                    if has_live:
                        meta_to_store["swarm_board_sig"] = live_board_sig
                    all_search_parts = [
                        title,
                        *(cache_out.get("search_parts") or []),
                        *swarm_scan["search_parts"],
                    ]
                    any_suppressed = bool(
                        cache_out.get("search_truncated")
                        or swarm_scan["had_suppressed"]
                        or title_suppressed
                    )
                    idx_cache.put(
                        source_path,
                        session_id=cid,
                        min_ts_utc=str(cache_out.get("min_ts_utc") or ""),
                        max_ts_utc=str(cache_out.get("max_ts_utc") or ""),
                        title=title,
                        meta=meta_to_store,
                        search_parts=all_search_parts,
                        search_truncated=any_suppressed,
                        stat_sig=stat_sig,
                    )
                if not td_read_failed and need_transcript_hash:
                    source_manifest.append(
                        {
                            "path": sanitize_display_path(str(source_path)),
                            "read_bytes": td["read_bytes"],
                            "sha256_read_bytes": td["sha256_read_bytes"],
                        }
                    )
            else:
                has_hist_in_range_pre = cid in hist_in_range_cids
                lmt_in_range_pre = lmt is not None and (start_utc <= lmt < end_utc)
                if "transcripts" in sources and not archive_failed and (has_hist_in_range_pre or lmt_in_range_pre):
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
                    "touches_project_root": False,
                    "event_time_min": None,
                    "event_time_max": None,
                    "event_timestamps": [],
                    "prompts": [],
                    "prompts_capped": False,
                    "latest_assistant_preview": None,
                    "first_prompt_preview": "",
                    "match_hits": 0,
                    "had_tier2_suppressed": False,
                    "reader_records": None,
                    "malformed_lines": 0,
                }

            # Enforce strict $HOME-leak prevention for ancestor-workspace sessions (uncapped touched paths)!
            if scope_status == "ancestor_needs_transcript_check" and not td.get("touches_project_root"):
                continue

            has_hist_in_range = cid in hist_in_range_cids
            has_events_in_range = bool(td["event_timestamps"]) or bool(swarm_scan["timestamps"])
            lmt_in_range = lmt is not None and (start_utc <= lmt < end_utc)
            if not (has_events_in_range or has_hist_in_range or (not has_transcript_payload and lmt_in_range)):
                continue

            if row_class == "interactive_tui":
                all_interactive_ts.extend(td["event_timestamps"])

            # Linked subagents (all nesting depths, NO silent [:30] truncation cap!)
            linked_subs: list[dict[str, Any]] = []
            if "subagents" in sources:
                for sr in collect_descendant_subagents(cid):
                    scid = sr["conversation_id"]
                    if is_blocked_or_sentinel_path(agy_home / "brain" / scid, stop_at=agy_home):
                        continue
                    slmt = parse_iso_utc(sr.get("last_modified_time"))
                    if slmt is not None and not (start_utc <= slmt < end_utc):
                        continue
                    subagent_in_range_count += 1
                    linked_subs.append(
                        {
                            "session_id": scid,
                            "conversation_id": scid,
                            "parent_conversation_id": sr.get("parent_conversation_id") or "",
                            "agent_name": sr.get("agent_name") or "",
                            "nesting_depth": int(sr.get("nesting_depth") or 1),
                            "step_count": int(sr.get("step_count") or 0),
                            "last_modified_time": sr.get("last_modified_time"),
                        }
                    )

            if "artifacts" in sources and args.mode != "locate":
                artifacts = (
                    list_brain_artifacts(brain_dir, stop_at=agy_home)
                    if has_live
                    else (list(arch_front.brain_artifacts) if arch_front is not None else [])
                )
            else:
                artifacts = []
            if "swarm" in sources:
                if has_live:
                    roster_path = brain_dir / ".system_generated" / "swarm" / "roster.json"
                    roster_bytes: bytes | None = None
                    if roster_path.is_file() and not is_blocked_or_sentinel_path(
                        roster_path, stop_at=agy_home
                    ):
                        try:
                            roster_bytes = roster_path.read_bytes()
                        except OSError:
                            roster_bytes = None
                    swarm_info = _inspect_swarm_bytes(
                        live_board_bytes,
                        roster_bytes,
                        sanitize_display_path(str(live_board_path))
                        if live_board_bytes is not None
                        else None,
                    )
                else:
                    swarm_info = (
                        _inspect_swarm_bytes(
                            arch_front.swarm_board_bytes,
                            arch_front.swarm_roster_bytes,
                            sanitize_display_path(str(arch_path)),
                        )
                        if arch_front is not None and arch_path is not None
                        else None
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
                    "match_hits": td["match_hits"] + swarm_scan["match_hits"] + (1 if title_hit else 0),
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
                rep_cid = rep["conversation_id"]
                rep_brain_dir = agy_home / "brain" / rep_cid
                tpath = (
                    rep_brain_dir
                    / ".system_generated"
                    / "logs"
                    / "transcript.jsonl"
                )
                sample_prompt = ""
                sample_stream: Any = None
                if is_blocked_or_sentinel_path(rep_brain_dir, stop_at=agy_home):
                    continue
                if tpath.is_file() and not is_blocked_or_sentinel_path(tpath, stop_at=agy_home):
                    try:
                        sample_stream = tpath.open("rb")
                    except OSError:
                        sample_stream = None
                elif rep_cid in archived_convs and not is_blocked_or_sentinel_path(
                    archived_convs[rep_cid], stop_at=archive_root
                ):
                    try:
                        rep_front = read_agy_archive_front(
                            archived_convs[rep_cid],
                            rep_cid,
                            need_transcript=True,
                            need_swarm=False,
                        )
                        if rep_front.transcript_bytes is not None:
                            sample_stream = io.BytesIO(rep_front.transcript_bytes)
                    except (ArchiveCorruptError, OSError) as exc:
                        transcript_warnings.append(f"corrupt_batch_archive:{rep_cid}:{type(exc).__name__}")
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
        repo_roots = [effective_home / "gitlab", effective_home / "github"]

    git_entries, git_status = (
        collect_git_activity(repo_roots, start_utc, end_utc)
        if ("git" in sources and args.mode != "locate" and not args.no_git)
        else ([], "skipped")
    )

    transcripts_status = (
        "skipped"
        if "transcripts" not in sources
        else ("partial" if (missing_transcripts > 0 or transcript_warnings) else "ok")
    )
    overall_status = "complete"
    if (
        any(st in ("partial", "unavailable") for st in (hist_status, sum_status))
        or transcripts_status == "partial"
    ):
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
    transcript_info: list[dict[str, Any]] = []
    if aborted_empty_stubs_filtered:
        transcript_info.append(
            {
                "code": "aborted_empty_stubs_filtered",
                "severity": "info",
                "count": aborted_empty_stubs_filtered,
            }
        )
    diagnostics_block = {
        "status": overall_status,
        "history": {"status": hist_status, "in_range_entries": len(hist_entries), "warnings": hist_warnings},
        "summaries": {"status": sum_status, "total_rows": len(summary_rows), "warnings": sum_warnings},
        "transcripts": {
            "status": transcripts_status,
            "missing": missing_transcripts,
            "zero_ts_stubs_filtered": zero_ts_stubs_filtered,
            "aborted_empty_stubs_filtered": aborted_empty_stubs_filtered,
            "blocked_filtered": blocked_conversations_filtered,
            "corrupt_or_unreadable": len(transcript_warnings),
            "warnings": transcript_warnings,
            "info": transcript_info,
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
        "aborted_empty_stubs_filtered": aborted_empty_stubs_filtered,
        "blocked_conversations_filtered": blocked_conversations_filtered,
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
                "title": s["title"][:120],
                "match_hits": s["match_hits"],
                "event_time_min": s["event_time_min"],
                "event_time_max": s["event_time_max"],
                "user_turns": s["user_turns"],
                "assistant_turns": s["assistant_turns"],
                "error_count": s["error_count"],
                "subagent_count": s["subagent_count"],
                "workspace_paths": s["workspace_paths"][:2],
            }
            for s in ranked[:25]
        ]
        top_ids = [c["conversation_id"] for c in top_cands[:3]]
        next_commands = (
            [
                _build_followup_read_command(
                    top_ids[0],
                    agy_home_arg=args.agy_home,
                    home_arg=args.home,
                    archive_dir_arg=args.archive_dir,
                    no_archive=bool(args.no_archive),
                )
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
                "aborted_empty_stubs_filtered": aborted_empty_stubs_filtered,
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
            "coverage": {
                **coverage_block,
                "history_only_ids": hist_only_ids[:20],
            },
            "diagnostics": diagnostics_block,
        }
    else:
        top_ids = [s["conversation_id"] for s in sessions_out[:3]]
        next_commands = (
            [
                _build_followup_read_command(
                    top_ids[0],
                    agy_home_arg=args.agy_home,
                    home_arg=args.home,
                    archive_dir_arg=args.archive_dir,
                    no_archive=bool(args.no_archive),
                )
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
                "aborted_empty_stubs_filtered": aborted_empty_stubs_filtered,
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

    window_label = f"{start_local.isoformat(timespec='minutes')}..{end_local.isoformat(timespec='minutes')}"
    if args.format == "json":
        if args.mode == "locate":
            rendered = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        else:
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif args.format == "text":
        rendered = render_text(payload, window_label=window_label)
    else:
        rendered = render_markdown(payload)
    warnings_count = (
        len(hist_warnings)
        + len(sum_warnings)
        + len(transcript_warnings)
        + (1 if missing_transcripts else 0)
    )
    matched_count = (
        payload["locator"]["candidate_count"]
        if args.mode == "locate"
        else len(sessions_out)
    )
    summary_lines = build_summary_lines(
        harness="agy",
        mode=args.mode,
        status=overall_status,
        window_label=window_label,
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
