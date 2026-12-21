#!/usr/bin/env python3
from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from itertools import pairwise
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from _common import (  # noqa: E402
    SidecarIndexCache,
    atomic_write_text,
    bounded_map,
    build_pagination,
    build_summary_lines,
    compute_bundle_sha256,
    discover_codex_archived_sessions,
    discover_codex_homes,
    emit_cli_output,
    file_contains_any_ascii_term,
    format_iso_utc,
    is_blocked_store_path,
    is_zst_path,
    loads_json,
    open_binary_maybe_zst,
    open_sqlite_readonly,
    parse_iso_timestamp,
    redact_record_text,
    redact_text,
    resolve_archive_root,
    resolve_strict_local_datetime,
    resolve_timezone,
    sanitize_display_path,
    sanitize_text,
    should_enable_prefilter,
    should_suppress_record,
    sqlite_path_contained,
    strip_jsonl_suffix,
    summarize_tool_call,
)

SCHEMA_VERSION = "2.2"
SUPPORTED_SCHEMAS = ("2.2", "3.0")
COLLECTOR_VERSION = "3.1.0"
SCRIPT_PATH = Path(__file__).resolve()
SOURCE_NAMES = ("history", "sessions", "rollout_summaries", "git", "notes")
TASK_HISTORY_PRELUDE_SECONDS = 5
LOCATE_FAST_SKIP_MARKERS: tuple[bytes, ...] = (
    b'"type":"function_call_output"',
    b'"type": "function_call_output"',
    b'"type":"custom_tool_call_output"',
    b'"type": "custom_tool_call_output"',
    b'"type":"item_completed"',
    b'"type": "item_completed"',
    b'"type":"compacted"',
    b'"type": "compacted"',
    b'"type":"token_usage_record"',
    b'"type": "token_usage_record"',
    b'"type":"token_count"',
    b'"type": "token_count"',
    b'"type":"world_state"',
    b'"type": "world_state"',
    b'"type":"reasoning"',
    b'"type": "reasoning"',
)
READ_FAST_SKIP_MARKERS: tuple[bytes, ...] = (
    b'"type":"item_completed"',
    b'"type": "item_completed"',
    b'"type":"compacted"',
    b'"type": "compacted"',
    b'"type":"token_usage_record"',
    b'"type": "token_usage_record"',
    b'"type":"token_count"',
    b'"type": "token_count"',
    b'"type":"world_state"',
    b'"type": "world_state"',
    b'"type":"reasoning"',
    b'"type": "reasoning"',
)
KNOWN_SESSION_RECORD_TYPES = {
    "compacted",
    "event_msg",
    "inter_agent_communication_metadata",
    "response_item",
    "session_meta",
    "token_usage_record",
    "turn_context",
    "world_state",
}
# Unknown record type names are reported only when they look like schema identifiers.
RECORD_TYPE_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
SOURCE_NOT_PRESENT = "source_not_present"


@dataclass
class SourceDiagnostic:
    status: str = "ok"
    scan_passes: int = 0
    lines_seen: int = 0
    records_read: int = 0
    malformed_records: int = 0
    non_object_records: int = 0
    schema_errors: int = 0
    invalid_timestamps: int = 0
    unknown_records: int = 0
    unknown_record_types: dict[str, int] = field(default_factory=dict)
    io_errors: int = 0
    command_errors: int = 0
    timeouts: int = 0
    skipped_reason: str = ""
    warnings: list[str] = field(default_factory=list)
    _files_considered: set[str] = field(default_factory=set)
    _files_read: set[str] = field(default_factory=set)

    def consider(self, path: Path) -> None:
        self.scan_passes += 1
        self._files_considered.add(str(path))

    def read(self, path: Path) -> None:
        self._files_read.add(str(path))
        if self.status == "unavailable":
            self.status = "partial"

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def unavailable(self, message: str) -> None:
        self.status = "partial" if self._files_read else "unavailable"
        self.warn(message)

    def skip(self, reason: str) -> None:
        self.status = "skipped"
        self.skipped_reason = reason

    def as_dict(self) -> dict[str, Any]:
        status = self.status
        if status == "ok" and (
            self.malformed_records
            or self.non_object_records
            or self.schema_errors
            or self.invalid_timestamps
            or self.io_errors
            or self.command_errors
            or self.timeouts
        ):
            status = "partial"
        return {
            "status": status,
            "files_considered": len(self._files_considered),
            "files_read": len(self._files_read),
            "scan_passes": self.scan_passes,
            "lines_seen": self.lines_seen,
            "records_read": self.records_read,
            "malformed_records": self.malformed_records,
            "non_object_records": self.non_object_records,
            "schema_errors": self.schema_errors,
            "invalid_timestamps": self.invalid_timestamps,
            "unknown_records": self.unknown_records,
            "unknown_record_types": dict(sorted(self.unknown_record_types.items())),
            "io_errors": self.io_errors,
            "command_errors": self.command_errors,
            "timeouts": self.timeouts,
            "skipped_reason": self.skipped_reason,
            "warnings": self.warnings,
        }


class CollectorDiagnostics:
    def __init__(self) -> None:
        self._sources = {name: SourceDiagnostic() for name in SOURCE_NAMES}
        self.jsonl_diagnosed_paths: set[Path] = set()

    def source(self, name: str) -> SourceDiagnostic:
        return self._sources[name]

    def as_dict(self) -> dict[str, Any]:
        return {"sources": {name: item.as_dict() for name, item in self._sources.items()}}


@dataclass
class ScopeMetrics:
    events: int = 0
    user_events: int = 0
    assistant_events: int = 0
    tool_call_records: int = 0
    tool_invocations_estimate: int = 0
    unresolved_tool_call_records: int = 0
    invocation_unresolved_records: int = 0
    workdir_unresolved_records: int = 0
    syntax_dynamic_uncertain_records: int = 0
    records_by_type: dict[str, int] = field(
        default_factory=lambda: {"function_call": 0, "custom_tool_call": 0}
    )
    explicit_workdir_records: int = 0
    session_cwd_fallback_records: int = 0
    tool_workdirs: set[str] = field(default_factory=set)
    first_event: datetime | None = None
    last_event: datetime | None = None


@dataclass
class ActivityAnchor:
    timestamp: datetime
    kind: str
    workdirs: tuple[str, ...] = ()


@dataclass
class LocatorHit:
    timestamp: datetime | None
    kind: str
    turn_id: str


@dataclass
class TaskInventory:
    turn_id: str
    start: datetime
    end: datetime | None = None
    metrics: ScopeMetrics = field(default_factory=ScopeMetrics)
    anchors: list[ActivityAnchor] = field(default_factory=list)


@dataclass
class SessionInventory:
    path: Path
    canonical: dict[str, Any]
    session_meta_records: int
    invalid_session_meta_records: int
    parent_session_id: str
    forked_from_id: str
    thread_source: str
    agent_path: str
    spawn_depth: Any
    metrics: ScopeMetrics
    tasks: list[TaskInventory]
    unbound_anchors: list[ActivityAnchor]
    unbound_workdirs: set[str]
    locator_hits: list[LocatorHit] = field(default_factory=list)
    codex_home_label: str = ""

    @property
    def session_id(self) -> str:
        return str(self.canonical.get("id") or strip_jsonl_suffix(self.path.name))

    @property
    def cwd(self) -> str:
        return str(self.canonical.get("cwd") or "")


@dataclass
class SessionScanResult:
    inventories: list[SessionInventory]
    strategy: str
    requested_session_ids: tuple[str, ...]
    files_available: int
    files_read: int
    fallback_used: bool


@dataclass
class SessionSelection:
    inventory: SessionInventory
    scope_match: dict[str, str]
    task_indexes: tuple[int, ...] | None
    history_binding: str
    project_root: Path | None = None


def non_negative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return parsed


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be one or greater")
    return parsed


def source_names(value: str) -> tuple[str, ...]:
    aliases = {
        "history": "history",
        "sessions": "sessions",
        "summaries": "rollout_summaries",
        "rollout_summaries": "rollout_summaries",
        "git": "git",
        "notes": "notes",
    }
    requested: list[str] = []
    unknown: list[str] = []
    for item in value.split(","):
        name = item.strip().lower()
        if not name:
            continue
        if name not in aliases:
            unknown.append(name)
            continue
        canonical = aliases[name]
        if canonical not in requested:
            requested.append(canonical)
    if unknown:
        raise argparse.ArgumentTypeError(
            "unknown source(s): " + ", ".join(sorted(unknown))
        )
    if not requested:
        raise argparse.ArgumentTypeError("at least one source is required")
    return tuple(requested)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract a sanitized evidence pack for a Codex Session Analysis."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=(
            f"codex-session-analysis {COLLECTOR_VERSION} "
            f"(schema {SCHEMA_VERSION})"
        ),
    )
    parser.add_argument("--start", help="Start date/time, e.g. 2026-05-15 or 2026-05-15 08:00")
    parser.add_argument("--end", help="End date/time, e.g. 2026-05-18 17:40. Defaults to now")
    parser.add_argument("--timezone", default="Europe/Berlin", help="Timezone for naive date/time input")
    parser.add_argument(
        "--scope",
        choices=("local", "session", "project", "global"),
        default="local",
        help="Report scope. local is the default and combines current session plus current project",
    )
    parser.add_argument("--session-id", help="Limit to this Codex session ID. Prefixes are accepted")
    parser.add_argument(
        "--exclude-session-id",
        action="append",
        default=[],
        help="Exclude this Codex session ID (or prefix), e.g. for self-exclusion. Repeatable.",
    )
    parser.add_argument(
        "--mode",
        choices=("evidence", "locate", "read"),
        default="evidence",
        help="locate (slim ranked candidates), evidence (T0-fenced index), or read (paginated session reader)",
    )
    parser.add_argument(
        "--schema",
        choices=SUPPORTED_SCHEMAS,
        default=None,
        help="Output JSON schema version (defaults to 3.0 for --mode locate, 2.2 for --mode evidence/read)",
    )
    parser.add_argument(
        "--match",
        action="append",
        default=[],
        help="Text to locate in sanitized source fields. Repeat for multiple terms",
    )
    parser.add_argument(
        "--sources",
        type=source_names,
        help="Comma-separated sources: history,sessions,summaries,git,notes",
    )
    parser.add_argument("--cwd", default=str(Path.cwd()), help="Current working directory for local/project scope")
    parser.add_argument("--project-root", help="Project root for project/local scope. Defaults to git root of --cwd")
    parser.add_argument(
        "--default-range",
        choices=("today-yesterday", "today", "last-7-days"),
        default="today-yesterday",
        help="Date range used when --start is omitted",
    )
    parser.add_argument("--now", help="Override current time for deterministic tests, e.g. 2026-05-18 17:53")
    parser.add_argument("--home", default=None, help="Home directory to inspect (defaults to user home)")
    parser.add_argument("--codex-home", help="Primary Codex data directory. Defaults to $CODEX_HOME or <home>/.codex")
    parser.add_argument(
        "--extra-codex-home",
        action="append",
        default=[],
        help="Additional Codex home directory to include (subject to PII firewall). Repeatable.",
    )
    parser.add_argument(
        "--all-codex-homes",
        action="store_true",
        help="Scan all allowlisted sibling Codex homes (.codex, .codex-local, .codex-deepseek, .codex-pstack, .codex-qwen4) under the PII firewall",
    )
    parser.add_argument(
        "--repo-root",
        action="append",
        default=[],
        help="Directory containing git repositories. May be passed multiple times. Defaults to <home>/gitlab and <home>/github",
    )
    parser.add_argument("--notes-root", help="Obsidian/Markdown notes root. Defaults to <home>/Obsidian")
    parser.add_argument("--machine", default=platform.node() or "unknown", help="Machine label to include in the evidence pack")
    parser.add_argument("--output", help="Write output to this file instead of stdout")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--prompt-preview-chars", type=non_negative_int, default=420)
    parser.add_argument(
        "--activity-gap-minutes",
        type=positive_int,
        default=30,
        help="Maximum gap contributing to the non-additive activity-coverage estimate",
    )
    parser.add_argument("--page", type=positive_int, default=None, help="Page number for --mode read (1-based)")
    parser.add_argument("--page-size", type=positive_int, default=None, help="Records per page for --mode read")
    parser.add_argument("--offset", type=non_negative_int, default=None, help="0-based record offset alias for --mode read")
    parser.add_argument("--limit", type=positive_int, default=None, help="Record count limit alias for --mode read")
    parser.add_argument("--no-cache", action="store_true", help="Disable the read-only sidecar metadata index cache")
    parser.add_argument("--cache-path", default=None, help="Override path to the read-only sidecar SQLite index")
    parser.add_argument("--archive-dir", default=None, help="Override cold-archive directory (default ~/.local/share/session-archive)")
    parser.add_argument("--no-archive", action="store_true", help="Disable reading compressed cold-archive (.jsonl.zst) sessions")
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
        help="Omit tool outlines in --mode read and return user/assistant text only",
    )
    parser.add_argument(
        "--max-chars-per-record",
        type=positive_int,
        default=4000,
        help="Maximum characters per record in --mode read",
    )
    args = parser.parse_args(argv)
    args._home_explicit = args.home is not None
    if args.home is None:
        args.home = str(Path.home())
    if args.schema is None:
        args.schema = "3.0" if args.mode == "locate" else SCHEMA_VERSION
    if args.limit is not None and args.page_size is None:
        args.page_size = args.limit
    if args.page_size is None:
        args.page_size = 25
    if args.offset is not None and args.page is None:
        args.page = (args.offset // args.page_size) + 1
    if args.page is None:
        args.page = 1
    if args.mode == "locate" and not any(term.strip() for term in args.match):
        parser.error("--mode locate requires at least one non-empty --match")
    if args.mode == "read" and not (args.session_id or any(term.strip() for term in args.match)):
        parser.error("--mode read requires --session-id (or at least one --match term)")
    return args


def parse_dt(value: str, tz: ZoneInfo, *, is_end: bool) -> datetime:
    raw = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        try:
            day = datetime.fromisoformat(raw).date()
        except ValueError as exc:
            raise SystemExit(f"error: invalid date/time {raw!r}") from exc
        raw = datetime.combine(day, time.max if is_end else time.min).isoformat()
    try:
        return resolve_strict_local_datetime(raw, tz)
    except ValueError as exc:
        msg = str(exc)
        if "does not exist" in msg or "is ambiguous" in msg:
            raise SystemExit(f"error: {msg}") from exc
        raise SystemExit(f"error: invalid date/time {value.strip()!r}") from exc


def parse_now(value: str | None, tz: ZoneInfo) -> datetime:
    if not value:
        return datetime.now(tz).astimezone(timezone.utc)
    return parse_dt(value, tz, is_end=False)


def default_start_for_range(default_range: str, end: datetime, tz: ZoneInfo) -> datetime:
    local_end = end.astimezone(tz)
    local_day = local_end.date()
    if default_range == "today":
        start_day = local_day
    elif default_range == "last-7-days":
        start_day = local_day.fromordinal(local_day.toordinal() - 6)
    else:
        start_day = local_day.fromordinal(local_day.toordinal() - 1)
    return datetime.combine(start_day, time.min, tzinfo=tz).astimezone(timezone.utc)


def parse_event_ts(value: Any) -> datetime | None:
    return parse_iso_timestamp(value, allow_naive_utc=True, epoch_unit="seconds")


def redact(text: str) -> str:
    return sanitize_text(text)


def preview(text: str, limit: int) -> str:
    text = redact(" ".join(text.split()))
    if len(text) <= limit:
        return text
    if limit <= 3:
        return "." * limit
    return text[: limit - 3].rstrip() + "..."


def _lowered_terms(match_terms: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    return tuple(term.strip().casefold() for term in match_terms if term and term.strip())


def matches_lowered_terms(values: list[str], terms: tuple[str, ...]) -> bool:
    if not terms or not values:
        return False
    haystack = "\n".join(values).casefold()
    return any(term in haystack for term in terms)


def matches_terms(values: list[str], match_terms: list[str] | tuple[str, ...]) -> bool:
    return matches_lowered_terms(values, _lowered_terms(match_terms))


def unknown_record_type_label(value: Any) -> str:
    if value is None or value == "":
        return "<missing>"
    if isinstance(value, str) and RECORD_TYPE_NAME_RE.fullmatch(value):
        return value
    return "<non_identifier>"


def iter_jsonl_with_ts(
    path: Path,
    diagnostics: CollectorDiagnostics | None = None,
    source: str = "sessions",
    *,
    fast_skip_markers: tuple[bytes, ...] = (),
) -> Any:
    """Stream a JSONL file as `(obj, parsed_ts)` using `loads_json` (`orjson` when installed).

    Parses each record's timestamp at most once and optionally byte-skips high-volume
    non-locator record types before JSON decoding.
    """
    resolved = normalize_path(path)
    source_diagnostic = diagnostics.source(source) if diagnostics else None
    record_diagnostics = False
    if source_diagnostic:
        source_diagnostic.consider(resolved)
        record_diagnostics = resolved not in diagnostics.jsonl_diagnosed_paths
        diagnostics.jsonl_diagnosed_paths.add(resolved)

    ts_key = "ts" if source == "history" else "timestamp"
    try:
        with open_binary_maybe_zst(resolved) as handle:
            if source_diagnostic and record_diagnostics:
                source_diagnostic.read(resolved)
            for raw in handle:
                raw = raw.strip()
                if not raw:
                    continue
                if source_diagnostic and record_diagnostics:
                    source_diagnostic.lines_seen += 1
                if fast_skip_markers:
                    head = raw[:512]
                    if any(m in head for m in fast_skip_markers) or (
                        len(raw) > 512 and any(m in raw[-256:] for m in fast_skip_markers)
                    ):
                        if source_diagnostic and record_diagnostics:
                            source_diagnostic.records_read += 1
                        continue
                try:
                    obj = loads_json(raw)
                except (ValueError, UnicodeError):
                    if source_diagnostic and record_diagnostics:
                        source_diagnostic.malformed_records += 1
                    continue
                if isinstance(obj, dict):
                    timestamp_value = obj.get(ts_key)
                    ts = parse_event_ts(timestamp_value) if timestamp_value is not None else None
                    if source_diagnostic and record_diagnostics:
                        source_diagnostic.records_read += 1
                        if timestamp_value is not None and ts is None:
                            source_diagnostic.invalid_timestamps += 1
                        if source == "sessions":
                            raw_type = obj.get("type")
                            record_type = raw_type if isinstance(raw_type, str) else ""
                            if record_type not in KNOWN_SESSION_RECORD_TYPES:
                                source_diagnostic.unknown_records += 1
                                type_label = unknown_record_type_label(raw_type)
                                source_diagnostic.unknown_record_types[type_label] = (
                                    source_diagnostic.unknown_record_types.get(type_label, 0) + 1
                                )
                            elif record_type == "session_meta":
                                payload = obj.get("payload")
                                if not (
                                    isinstance(payload, dict)
                                    and isinstance(payload.get("id"), str)
                                    and bool(payload["id"])
                                ):
                                    source_diagnostic.schema_errors += 1
                    yield obj, ts
                elif source_diagnostic and record_diagnostics:
                    source_diagnostic.non_object_records += 1
    except OSError:
        if source_diagnostic and record_diagnostics:
            source_diagnostic.io_errors += 1
            source_diagnostic.unavailable("one or more source files could not be read")
        return


def iter_jsonl(
    path: Path,
    diagnostics: CollectorDiagnostics | None = None,
    source: str = "sessions",
) -> Any:
    for obj, _ in iter_jsonl_with_ts(path, diagnostics, source):
        yield obj


def read_jsonl(
    path: Path,
    diagnostics: CollectorDiagnostics | None = None,
    source: str = "sessions",
) -> list[dict[str, Any]]:
    """Compatibility wrapper for small sources and direct callers."""
    return list(iter_jsonl(path, diagnostics, source))


def iso_utc(ts: datetime) -> str:
    return ts.astimezone(timezone.utc).isoformat(timespec="seconds")


def in_range(ts: datetime | None, start: datetime, end: datetime) -> bool:
    return bool(ts and start <= ts <= end)


def normalize_path(path: Path) -> Path:
    return path.expanduser().resolve(strict=False)


def path_is_under(path: str | Path, root: Path) -> bool:
    try:
        normalize_path(Path(path)).relative_to(normalize_path(root))
        return True
    except (OSError, ValueError):
        return False


def resolve_tool_workdir(value: str, session_cwd: str) -> str | None:
    """Resolve static workdirs without depending on the collector process CWD."""
    candidate = value.strip()
    if not candidate or any(marker in candidate for marker in ("$", "`", "${")):
        return None
    path = Path(candidate).expanduser()
    if not path.is_absolute():
        if not session_cwd:
            return None
        path = Path(session_cwd) / path
    return str(normalize_path(path))


def find_git_root(path: Path) -> Path | None:
    cmd = ["git", "-C", str(path), "rev-parse", "--show-toplevel"]
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=6,
        )
    except (OSError, subprocess.TimeoutExpired):
        proc = None
    if proc and proc.returncode == 0:
        root = proc.stdout.strip()
        if root:
            return normalize_path(Path(root))

    current = normalize_path(path)
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def session_matches(value: str, session_ids: set[str]) -> bool:
    if not session_ids:
        return False
    return any(value == session_id or value.startswith(session_id) or session_id.startswith(value) for session_id in session_ids)


def canonical_session_metadata(rows: list[dict[str, Any]]) -> dict[str, Any]:
    meta_records: list[dict[str, Any]] = []
    invalid_meta_records = 0
    for obj in rows:
        if obj.get("type") != "session_meta":
            continue
        payload = obj.get("payload")
        if isinstance(payload, dict) and isinstance(payload.get("id"), str) and payload["id"]:
            meta_records.append(payload)
        else:
            invalid_meta_records += 1

    canonical = meta_records[0] if meta_records else {}
    source = canonical.get("source")
    spawn: dict[str, Any] = {}
    if isinstance(source, dict):
        subagent = source.get("subagent")
        if isinstance(subagent, dict) and isinstance(subagent.get("thread_spawn"), dict):
            spawn = subagent["thread_spawn"]
    parent_session_id = str(spawn.get("parent_thread_id") or "")
    thread_source = ""
    if isinstance(source, str):
        thread_source = source
    elif isinstance(source, dict):
        thread_source = str(source.get("type") or next(iter(source), ""))

    return {
        "canonical": canonical,
        "session_meta_records": len(meta_records),
        "invalid_session_meta_records": invalid_meta_records,
        "parent_session_id": parent_session_id,
        "forked_from_id": str(canonical.get("forked_from_id") or ""),
        "thread_source": thread_source,
        "agent_path": str(spawn.get("agent_path") or ""),
        "spawn_depth": spawn.get("depth"),
    }


_JS_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")
_JS_HEX2_RE = re.compile(r"[0-9A-Fa-f]{2}")
_JS_HEX4_RE = re.compile(r"[0-9A-Fa-f]{4}")
_JS_HEX_BRACE_RE = re.compile(r"[0-9A-Fa-f]{1,6}")
_JS_STR_STOP_RE = {
    '"': re.compile(r'["\\]'),
    "'": re.compile(r"['\\]"),
    "`": re.compile(r"[`\\]|\$\{"),
}
_JS_TRIVIA_WS_RE = re.compile(r"\s+")
_JS_PAREN_INTEREST_RE = re.compile(r"""['"`/()]""")
_JS_SIMPLE_ESCAPES = {
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "0": "\0",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "/": "/",
}


def decode_javascript_string(value: str) -> tuple[str, bool]:
    """Decode a quoted JavaScript string without evaluating Python syntax."""
    if len(value) < 2 or value[0] not in {"'", '"'} or value[-1] != value[0]:
        return "", True
    # Fast path: >99% of JS string literals contain no backslash escapes at all.
    if "\\" not in value:
        return value[1:-1], False
    result: list[str] = []
    uncertain = False
    cursor = 1
    limit = len(value) - 1
    while cursor < limit:
        bs = value.find("\\", cursor, limit)
        if bs < 0:
            result.append(value[cursor:limit])
            break
        if bs > cursor:
            result.append(value[cursor:bs])
        cursor = bs + 1
        if cursor >= limit:
            return "", True
        escaped = value[cursor]
        simple = _JS_SIMPLE_ESCAPES.get(escaped)
        if simple is not None:
            result.append(simple)
            cursor += 1
            continue
        if escaped in {"\n", "\r"}:
            if escaped == "\r" and cursor + 1 < limit and value[cursor + 1] == "\n":
                cursor += 1
            cursor += 1
            continue
        if escaped == "x" and cursor + 2 < limit:
            digits = value[cursor + 1 : cursor + 3]
            if _JS_HEX2_RE.fullmatch(digits):
                result.append(chr(int(digits, 16)))
                cursor += 3
                continue
        if escaped == "u":
            if cursor + 1 < limit and value[cursor + 1] == "{":
                closing = value.find("}", cursor + 2, limit)
                digits = value[cursor + 2 : closing] if closing >= 0 else ""
                if digits and _JS_HEX_BRACE_RE.fullmatch(digits):
                    codepoint = int(digits, 16)
                    if codepoint <= 0x10FFFF:
                        result.append(chr(codepoint))
                        cursor = closing + 1
                        continue
            elif cursor + 4 < limit:
                digits = value[cursor + 1 : cursor + 5]
                if _JS_HEX4_RE.fullmatch(digits):
                    result.append(chr(int(digits, 16)))
                    cursor += 5
                    continue
        # JavaScript's legacy non-escape character form drops the backslash.
        # Preserve that value while surfacing conservative parser uncertainty.
        uncertain = True
        result.append(escaped)
        cursor += 1
    return "".join(result), uncertain


def decode_literal(value: str) -> str:
    """Compatibility wrapper used by the lexical scanner and tests."""
    return decode_javascript_string(value)[0]


def javascript_wrapper_details(source: str) -> tuple[list[str], list[str], bool]:
    tool_names: list[str] = []
    workdirs: list[str] = []
    unresolved = False
    length = len(source)

    def scan_string(position: int, limit: int = length, *, decode: bool = True) -> tuple[str, int]:
        nonlocal unresolved
        quote = source[position]
        stop_re = _JS_STR_STOP_RE[quote]
        cursor = position + 1
        while cursor < limit:
            m = stop_re.search(source, cursor, limit)
            if m is None:
                unresolved = True
                return "", limit
            hit = m.group(0)
            pos = m.start()
            if hit == "\\":
                cursor = pos + 2
                continue
            if hit == "${":
                unresolved = True
                cursor = pos + 2
                continue
            # Closing quote reached!
            if decode and quote in {"'", '"'}:
                decoded, decode_uncertain = decode_javascript_string(source[position : pos + 1])
                if decode_uncertain:
                    unresolved = True
                return decoded, pos + 1
            return "", pos + 1
        unresolved = True
        return "", limit

    def skip_trivia(position: int, limit: int = length) -> int:
        nonlocal unresolved
        while position < limit:
            ws = _JS_TRIVIA_WS_RE.match(source, position, limit)
            if ws is not None:
                position = ws.end()
                continue
            if source.startswith("//", position):
                newline = source.find("\n", position + 2, limit)
                position = limit if newline < 0 else newline + 1
                continue
            if source.startswith("/*", position):
                closing = source.find("*/", position + 2, limit)
                if closing < 0:
                    unresolved = True
                    return limit
                position = closing + 2
                continue
            break
        return position

    def previous_significant_char(position: int) -> str:
        cursor = position - 1
        while cursor >= 0:
            while cursor >= 0 and source[cursor].isspace():
                cursor -= 1
            if cursor >= 1 and source[cursor - 1 : cursor + 1] == "*/":
                opening = source.rfind("/*", 0, cursor - 1)
                if opening < 0:
                    return ""
                cursor = opening - 1
                continue
            return source[cursor] if cursor >= 0 else ""
        return ""

    def skip_regex(position: int, limit: int = length) -> int:
        nonlocal unresolved
        unresolved = True
        cursor = position + 1
        in_character_class = False
        while cursor < limit:
            char = source[cursor]
            if char == "\\":
                cursor += 2
                continue
            if char == "[":
                in_character_class = True
            elif char == "]":
                in_character_class = False
            elif char == "/" and not in_character_class:
                cursor += 1
                while cursor < limit and source[cursor].isalpha():
                    cursor += 1
                return cursor
            cursor += 1
        return limit

    def regex_literal_end(position: int, limit: int = length) -> int | None:
        if source.startswith("/=", position):
            return None
        cursor = position + 1
        in_character_class = False
        while cursor < limit:
            char = source[cursor]
            if char in "\r\n":
                return None
            if char == "\\":
                cursor += 2
                continue
            if char == "[":
                in_character_class = True
            elif char == "]":
                in_character_class = False
            elif char == "/" and not in_character_class:
                cursor += 1
                flags: set[str] = set()
                while cursor < limit and source[cursor].isalpha():
                    flag = source[cursor]
                    if flag not in "dgimsuvy" or flag in flags:
                        return None
                    flags.add(flag)
                    cursor += 1
                return cursor
            cursor += 1
        return None

    def slash_begins_regex(position: int) -> bool:
        """Use a conservative lexical heuristic to separate regex from division."""
        cursor = position - 1
        while cursor >= 0 and source[cursor].isspace():
            cursor -= 1
        if cursor < 0:
            return True
        previous = source[cursor]
        if previous in ")}":
            # After a control condition or block, `/.../` may begin a valid
            # expression statement. Only classify it as such if a complete,
            # lexically valid regex literal is present; otherwise keep
            # scanning it as division.
            return regex_literal_end(position) is not None
        if previous in "]'\"`" or previous.isdigit():
            return False
        if previous.isalpha() or previous in "_$":
            end = cursor + 1
            while cursor >= 0 and (source[cursor].isalnum() or source[cursor] in "_$"):
                cursor -= 1
            keyword = source[cursor + 1 : end]
            return keyword in {
                "await",
                "case",
                "delete",
                "do",
                "else",
                "in",
                "instanceof",
                "new",
                "return",
                "throw",
                "typeof",
                "void",
                "yield",
            }
        return not (previous in "+-" and cursor > 0 and source[cursor - 1] == previous)

    def parse_workdir_value(position: int, limit: int) -> int:
        nonlocal unresolved
        cursor = skip_trivia(position, limit)
        if cursor < limit and source[cursor] in {"'", '"'}:
            value, cursor = scan_string(cursor, limit)
            if value:
                workdirs.append(value)
            else:
                unresolved = True
            return cursor
        unresolved = True
        return cursor

    def extract_call_workdirs(start: int, end: int) -> None:
        nonlocal unresolved
        argument_start = skip_trivia(start, end)
        if argument_start >= end:
            return
        if source[argument_start] != "{":
            # An identifier, function result, or another indirect argument may
            # contain a workdir that static inspection cannot attribute.
            unresolved = True
            return

        cursor = start
        brace_depth = 0
        bracket_depth = 0
        parenthesis_depth = 0
        expect_property_key = False
        object_end: int | None = None
        while cursor < end:
            after_trivia = skip_trivia(cursor, end)
            if after_trivia != cursor:
                cursor = after_trivia
                continue
            if cursor >= end:
                break
            char = source[cursor]
            if char in {"'", '"', "`"}:
                want_key = (
                    brace_depth == 1
                    and bracket_depth == 0
                    and parenthesis_depth == 0
                    and expect_property_key
                )
                string_value, after_string = scan_string(cursor, end, decode=want_key)
                if want_key:
                    after_key = skip_trivia(after_string, end)
                    if string_value == "workdir" and after_key < end and source[after_key] == ":":
                        cursor = parse_workdir_value(after_key + 1, end)
                        expect_property_key = False
                    else:
                        expect_property_key = False
                        cursor = after_string
                else:
                    cursor = after_string
                continue
            if char == "/":
                cursor = skip_regex(cursor, end) if slash_begins_regex(cursor) else cursor + 1
                continue
            if char == "{":
                brace_depth += 1
                if brace_depth == 1:
                    expect_property_key = True
                cursor += 1
                continue
            if char == "}":
                if brace_depth == 1:
                    object_end = cursor + 1
                    brace_depth = 0
                    cursor += 1
                    break
                brace_depth = max(0, brace_depth - 1)
                cursor += 1
                continue
            at_property_level = (
                brace_depth == 1 and bracket_depth == 0 and parenthesis_depth == 0
            )
            if at_property_level and expect_property_key and source.startswith("...", cursor):
                unresolved = True
                expect_property_key = False
                cursor += 3
                continue
            if char == "[":
                if at_property_level and expect_property_key:
                    # A computed key may evaluate to "workdir".
                    unresolved = True
                    expect_property_key = False
                bracket_depth += 1
                cursor += 1
                continue
            if char == "]":
                bracket_depth = max(0, bracket_depth - 1)
                cursor += 1
                continue
            if char == "(":
                parenthesis_depth += 1
                cursor += 1
                continue
            if char == ")":
                parenthesis_depth = max(0, parenthesis_depth - 1)
                cursor += 1
                continue
            if at_property_level and char == ",":
                expect_property_key = True
                cursor += 1
                continue
            identifier_match = _JS_IDENT_RE.match(source, cursor, end)
            if not identifier_match:
                cursor += 1
                continue
            identifier = identifier_match.group(0)
            after_identifier = identifier_match.end()
            if identifier == "workdir" and at_property_level and expect_property_key:
                after_key = skip_trivia(after_identifier, end)
                if after_key < end and source[after_key] == ":":
                    cursor = parse_workdir_value(after_key + 1, end)
                    expect_property_key = False
                    continue
                # `{workdir}` is shorthand for a dynamic value.
                unresolved = True
                expect_property_key = False
            elif at_property_level and expect_property_key:
                expect_property_key = False
            cursor = after_identifier

        if object_end is None:
            unresolved = True
            return
        if skip_trivia(object_end, end) != end:
            # Additional positional arguments are outside the supported
            # one-object tool-call schema and may affect attribution.
            unresolved = True

    def closing_parenthesis(opening: int) -> int | None:
        nonlocal unresolved
        depth = 1
        cursor = opening + 1
        while cursor < length:
            m = _JS_PAREN_INTEREST_RE.search(source, cursor, length)
            if m is None:
                break
            cursor = m.start()
            char = m.group(0)
            if char in {"'", '"', "`"}:
                _, cursor = scan_string(cursor, decode=False)
                continue
            if char == "/":
                if source.startswith("//", cursor):
                    newline = source.find("\n", cursor + 2, length)
                    cursor = length if newline < 0 else newline + 1
                    continue
                if source.startswith("/*", cursor):
                    closing = source.find("*/", cursor + 2, length)
                    if closing < 0:
                        unresolved = True
                        return None
                    cursor = closing + 2
                    continue
                cursor = skip_regex(cursor) if slash_begins_regex(cursor) else cursor + 1
                continue
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return cursor
            cursor += 1
        unresolved = True
        return None

    cursor = 0
    while cursor < length:
        after_trivia = skip_trivia(cursor)
        if after_trivia != cursor:
            cursor = after_trivia
            continue
        if cursor >= length:
            break
        char = source[cursor]
        if char in {"'", '"', "`"}:
            _, cursor = scan_string(cursor, decode=False)
            continue
        if char == "/":
            cursor = skip_regex(cursor) if slash_begins_regex(cursor) else cursor + 1
            continue
        identifier_match = _JS_IDENT_RE.match(source, cursor, length)
        if not identifier_match:
            cursor += 1
            continue
        identifier = identifier_match.group(0)
        after_identifier = identifier_match.end()
        if identifier == "tools" and previous_significant_char(cursor) != ".":
            position = skip_trivia(after_identifier)
            optional_member = False
            if source.startswith("?.", position):
                position = skip_trivia(position + 2)
                optional_member = True
            tool_name = ""
            if optional_member:
                method_match = _JS_IDENT_RE.match(source, position, length)
                if method_match:
                    tool_name = method_match.group(0)
                    position = method_match.end()
            elif position < length and source[position] == ".":
                position = skip_trivia(position + 1)
                method_match = _JS_IDENT_RE.match(source, position, length)
                if method_match:
                    tool_name = method_match.group(0)
                    position = method_match.end()
            elif position < length and source[position] == "[":
                position = skip_trivia(position + 1)
                if position < length and source[position] in {"'", '"'}:
                    tool_name, position = scan_string(position)
                    position = skip_trivia(position)
                    if position < length and source[position] == "]":
                        position += 1
                    else:
                        tool_name = ""
            position = skip_trivia(position)
            if source.startswith("?.", position):
                position = skip_trivia(position + 2)
            if tool_name and position < length and source[position] == "(":
                tool_names.append(tool_name)
                closing = closing_parenthesis(position)
                if closing is not None:
                    extract_call_workdirs(position + 1, closing)

        cursor = after_identifier

    return tool_names, list(dict.fromkeys(workdirs)), unresolved


def object_workdirs(value: Any) -> list[str]:
    workdirs: list[str] = []
    if isinstance(value, dict):
        candidate = value.get("workdir")
        if isinstance(candidate, (str, Path)) and str(candidate):
            workdirs.append(str(candidate))
        for child in value.values():
            workdirs.extend(object_workdirs(child))
    elif isinstance(value, list):
        for child in value:
            workdirs.extend(object_workdirs(child))
    return list(dict.fromkeys(workdirs))


def parse_tool_record(payload: dict[str, Any]) -> dict[str, Any] | None:
    record_type = str(payload.get("type") or "")
    if record_type not in {"function_call", "custom_tool_call"}:
        return None

    name = str(payload.get("name") or "")
    workdirs: list[str] = []
    invocations_estimate = 1
    invocation_resolved = True
    syntax_dynamic_uncertain = False
    workdir_attribution = "session_cwd_fallback"

    if record_type == "function_call":
        arguments = payload.get("arguments")
        if isinstance(arguments, dict):
            parsed: Any = arguments
        elif isinstance(arguments, str):
            try:
                parsed = loads_json(arguments)
            except (ValueError, UnicodeError):
                parsed = None
        else:
            parsed = None
        if isinstance(parsed, (dict, list)):
            workdirs = object_workdirs(parsed)
        else:
            syntax_dynamic_uncertain = True
            workdir_attribution = "unresolved"
    else:
        raw_input = payload.get("input")
        parsed_input: Any = None
        if isinstance(raw_input, (dict, list)):
            parsed_input = raw_input
        elif isinstance(raw_input, str):
            try:
                parsed_input = loads_json(raw_input)
            except (ValueError, UnicodeError):
                parsed_input = None

        if isinstance(parsed_input, (dict, list)):
            workdirs = object_workdirs(parsed_input)
        elif isinstance(raw_input, str) and name == "exec":
            nested_calls, workdirs, dynamic_workdir = javascript_wrapper_details(raw_input)
            invocations_estimate = len(nested_calls) or 1
            invocation_resolved = bool(nested_calls)
            syntax_dynamic_uncertain = dynamic_workdir
        elif isinstance(raw_input, str):
            invocation_resolved = True
        else:
            invocation_resolved = False
            syntax_dynamic_uncertain = True

    if workdirs:
        workdir_attribution = "explicit"
    elif syntax_dynamic_uncertain or not invocation_resolved:
        workdir_attribution = "unresolved"
    resolved = (
        invocation_resolved
        and workdir_attribution != "unresolved"
        and not syntax_dynamic_uncertain
    )

    return {
        "record_type": record_type,
        "name": name,
        "invocations_estimate": invocations_estimate,
        "workdirs": workdirs,
        "resolved": resolved,
        "invocation_resolved": invocation_resolved,
        "workdir_attribution": workdir_attribution,
        "syntax_dynamic_uncertain": syntax_dynamic_uncertain,
    }


def metadata_details(
    canonical: dict[str, Any],
    session_meta_records: int,
    invalid_session_meta_records: int,
) -> dict[str, Any]:
    source = canonical.get("source")
    spawn: dict[str, Any] = {}
    if isinstance(source, dict):
        subagent = source.get("subagent")
        if isinstance(subagent, dict) and isinstance(subagent.get("thread_spawn"), dict):
            spawn = subagent["thread_spawn"]
    if isinstance(source, str):
        thread_source = source
    elif isinstance(source, dict):
        thread_source = str(source.get("type") or next(iter(source), ""))
    else:
        thread_source = ""
    return {
        "canonical": canonical,
        "session_meta_records": session_meta_records,
        "invalid_session_meta_records": invalid_session_meta_records,
        "parent_session_id": str(spawn.get("parent_thread_id") or ""),
        "forked_from_id": str(canonical.get("forked_from_id") or ""),
        "thread_source": thread_source,
        "agent_path": str(spawn.get("agent_path") or ""),
        "spawn_depth": spawn.get("depth"),
    }


def observe_metrics(
    metrics: ScopeMetrics,
    obj: dict[str, Any],
    ts: datetime,
    call: dict[str, Any] | None,
) -> None:
    metrics.events += 1
    metrics.first_event = ts if metrics.first_event is None else min(metrics.first_event, ts)
    metrics.last_event = ts if metrics.last_event is None else max(metrics.last_event, ts)
    payload = obj.get("payload")
    if (
        obj.get("type") == "event_msg"
        and isinstance(payload, dict)
        and payload.get("type") == "user_message"
    ):
        metrics.user_events += 1
    elif (
        obj.get("type") == "event_msg"
        and isinstance(payload, dict)
        and payload.get("type") == "agent_message"
    ) or (
        obj.get("type") == "response_item"
        and isinstance(payload, dict)
        and payload.get("type") == "message"
        and payload.get("role") == "assistant"
    ):
        metrics.assistant_events += 1
    if not call:
        return
    metrics.tool_call_records += 1
    metrics.tool_invocations_estimate += int(call["invocations_estimate"])
    metrics.records_by_type[call["record_type"]] += 1
    metrics.tool_workdirs.update(str(item) for item in call["workdirs"])
    if not call["resolved"]:
        metrics.unresolved_tool_call_records += 1
    if not call["invocation_resolved"]:
        metrics.invocation_unresolved_records += 1
    if call["syntax_dynamic_uncertain"]:
        metrics.syntax_dynamic_uncertain_records += 1
    if call["workdir_attribution"] == "explicit":
        metrics.explicit_workdir_records += 1
    elif call["workdir_attribution"] == "session_cwd_fallback":
        metrics.session_cwd_fallback_records += 1
    else:
        metrics.workdir_unresolved_records += 1


def activity_anchor(
    obj: dict[str, Any],
    ts: datetime,
    call: dict[str, Any] | None,
) -> ActivityAnchor | None:
    payload = obj.get("payload")
    if not isinstance(payload, dict):
        return None
    if obj.get("type") == "event_msg" and payload.get("type") in {
        "user_message",
        "task_started",
        "task_complete",
    }:
        return ActivityAnchor(ts, str(payload.get("type")))
    if call:
        return ActivityAnchor(ts, "tool_call", tuple(str(item) for item in call["workdirs"]))
    if (
        obj.get("type") == "response_item"
        and payload.get("type") == "message"
        and payload.get("phase") == "final_answer"
    ):
        return ActivityAnchor(ts, "final_answer")
    return None


def scan_session_file(
    path: Path,
    start: datetime,
    end: datetime,
    diagnostics: CollectorDiagnostics | None = None,
    match_terms: list[str] | tuple[str, ...] = (),
    *,
    fast_locate: bool = False,
    cache_out: dict[str, Any] | None = None,
) -> SessionInventory | None:
    canonical: dict[str, Any] = {}
    session_meta_records = 0
    invalid_session_meta_records = 0
    metrics = ScopeMetrics()
    tasks: list[TaskInventory] = []
    current_task: TaskInventory | None = None
    unbound_anchors: list[ActivityAnchor] = []
    unbound_workdirs: set[str] = set()
    locator_hits: list[LocatorHit] = []
    saw_record = False
    first_timestamp: datetime | None = None
    last_timestamp: datetime | None = None
    lowered = _lowered_terms(match_terms)
    collect_cache = cache_out is not None
    cache_search_parts: list[str] = []
    cache_workdirs: set[str] = set()

    skip_markers = LOCATE_FAST_SKIP_MARKERS if fast_locate else ()
    for obj, ts in iter_jsonl_with_ts(path, diagnostics, "sessions", fast_skip_markers=skip_markers):
        saw_record = True
        rec_type = obj.get("type")
        payload = obj.get("payload")
        if rec_type == "session_meta":
            if isinstance(payload, dict) and isinstance(payload.get("id"), str) and payload["id"]:
                session_meta_records += 1
                if not canonical:
                    canonical = payload
            else:
                invalid_session_meta_records += 1

        if ts is not None:
            if first_timestamp is None or ts < first_timestamp:
                first_timestamp = ts
            if last_timestamp is None or ts > last_timestamp:
                last_timestamp = ts

        in_window = ts is not None and start <= ts <= end
        event_type = payload.get("type") if isinstance(payload, dict) else ""
        if event_type == "task_started" and ts is not None:
            if current_task is not None:
                current_task.end = ts
                tasks.append(current_task)
            current_task = TaskInventory(str(payload.get("turn_id") or ""), ts)

        # Only invoke expensive tool-argument parsing when needed for window metrics, match, or cache.
        call = (
            parse_tool_record(payload)
            if (
                rec_type == "response_item"
                and isinstance(payload, dict)
                and (in_window or bool(lowered) or collect_cache)
            )
            else None
        )

        if lowered or collect_cache:
            searchable_values: list[str] = []
            if rec_type == "session_meta" and isinstance(payload, dict):
                searchable_values.extend(
                    str(payload.get(key) or "") for key in ("id", "cwd", "forked_from_id")
                )
            if event_type == "user_message" and isinstance(payload, dict):
                msg_val = str(payload.get("message") or "")
                if msg_val:
                    searchable_values.append(msg_val)
            if call:
                searchable_values.append(str(call["name"]))
                wds = [str(item) for item in call["workdirs"]]
                searchable_values.extend(wds)
                if collect_cache:
                    cache_workdirs.update(wds)
            if current_task is not None and current_task.turn_id:
                searchable_values.append(current_task.turn_id)

            if collect_cache and searchable_values:
                cache_search_parts.extend(v for v in searchable_values if v)

            if lowered and matches_lowered_terms(searchable_values, lowered):
                locator_hits.append(
                    LocatorHit(
                        ts,
                        (
                            "user_message"
                            if event_type == "user_message"
                            else "tool_call"
                            if call
                            else "session_metadata"
                        ),
                        current_task.turn_id if current_task is not None else "",
                    )
                )

        if in_window:
            assert ts is not None
            observe_metrics(metrics, obj, ts, call)
            anchor = activity_anchor(obj, ts, call)
            if current_task is not None:
                observe_metrics(current_task.metrics, obj, ts, call)
                if anchor:
                    current_task.anchors.append(anchor)
            else:
                if anchor:
                    unbound_anchors.append(anchor)
                if call:
                    unbound_workdirs.update(str(item) for item in call["workdirs"])

        if event_type == "task_complete" and current_task is not None:
            current_task.end = ts or last_timestamp
            tasks.append(current_task)
            current_task = None

    if not saw_record:
        return None
    if current_task is not None:
        current_task.end = last_timestamp
        tasks.append(current_task)

    details = metadata_details(canonical, session_meta_records, invalid_session_meta_records)
    inv = SessionInventory(
        path=normalize_path(path),
        metrics=metrics,
        tasks=tasks,
        unbound_anchors=unbound_anchors,
        unbound_workdirs=unbound_workdirs,
        locator_hits=locator_hits,
        **details,
    )
    if collect_cache and cache_out is not None:
        cache_out["session_id"] = inv.session_id
        cache_out["cwd"] = inv.cwd
        cache_out["min_ts_utc"] = format_iso_utc(first_timestamp) if first_timestamp else ""
        cache_out["max_ts_utc"] = format_iso_utc(last_timestamp) if last_timestamp else ""
        cache_out["meta"] = {
            "parent_session_id": inv.parent_session_id,
            "forked_from_id": inv.forked_from_id,
            "workdirs": sorted(cache_workdirs)[:64],
        }
        cache_out["search_parts"] = cache_search_parts
    return inv


def _sqlite_prefilter_rollouts(
    codex_home: Path,
    lower_bound_epoch: int,
    diagnostics: CollectorDiagnostics | None = None,
) -> set[Path]:
    """Query `state_5.sqlite` strictly read-only (`?mode=ro`, live WAL visible)
    and return contained rollout paths updated at or after `lower_bound_epoch`
    plus 1-hop parent/child edges from `thread_spawn_edges`."""
    db_path = codex_home / "state_5.sqlite"
    conn, snap_dir, warns = open_sqlite_readonly(db_path)
    if diagnostics is not None:
        for w in warns:
            if w.get("severity") == "warning":
                diagnostics.source("sessions").warn(str(w.get("message") or w.get("code")))
    if conn is None:
        return set()

    selected_paths: set[Path] = set()
    try:
        rows = conn.execute(
            "SELECT id, rollout_path FROM threads WHERE updated_at >= ?",
            (lower_bound_epoch,),
        ).fetchall()
        matched_ids: set[str] = set()
        for tid, raw_path in rows:
            if isinstance(tid, str) and tid:
                matched_ids.add(tid)
            if isinstance(raw_path, str) and raw_path:
                cand = Path(raw_path)
                if sqlite_path_contained(cand, codex_home) and cand.is_file():
                    selected_paths.add(normalize_path(cand))

        # 1-hop parent/child expansion via thread_spawn_edges if table exists.
        if matched_ids:
            has_edges = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='thread_spawn_edges'"
            ).fetchone()
            if has_edges:
                placeholders = ",".join("?" for _ in matched_ids)
                id_list = list(matched_ids)
                edge_rows = conn.execute(
                    f"SELECT parent_thread_id, child_thread_id FROM thread_spawn_edges "
                    f"WHERE parent_thread_id IN ({placeholders}) OR child_thread_id IN ({placeholders})",
                    id_list + id_list,
                ).fetchall()
                neighbor_ids: set[str] = set()
                for p_id, c_id in edge_rows:
                    if isinstance(p_id, str) and p_id not in matched_ids:
                        neighbor_ids.add(p_id)
                    if isinstance(c_id, str) and c_id not in matched_ids:
                        neighbor_ids.add(c_id)
                if neighbor_ids:
                    n_ph = ",".join("?" for _ in neighbor_ids)
                    for (raw_path,) in conn.execute(
                        f"SELECT rollout_path FROM threads WHERE id IN ({n_ph})",
                        list(neighbor_ids),
                    ).fetchall():
                        if isinstance(raw_path, str) and raw_path:
                            cand = Path(raw_path)
                            if sqlite_path_contained(cand, codex_home) and cand.is_file():
                                selected_paths.add(normalize_path(cand))
    except Exception as exc:
        if diagnostics is not None:
            diagnostics.source("sessions").warn(f"sqlite prefilter query fallback: {exc}")
        return set()
    finally:
        conn.close()
        if snap_dir is not None:
            shutil.rmtree(snap_dir, ignore_errors=True)
    return selected_paths


def _history_in_range_session_ids(
    codex_home: Path,
    start: datetime,
    end: datetime,
    match_terms: list[str] | tuple[str, ...] = (),
) -> set[str]:
    """Fast streaming scan of `history.jsonl` for session IDs active inside `[start, end]`."""
    history_path = codex_home / "history.jsonl"
    if not history_path.is_file():
        return set()
    ids: set[str] = set()
    lowered = _lowered_terms(match_terms)
    try:
        with history_path.open("rb") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = loads_json(line)
                except (ValueError, UnicodeError):
                    continue
                if not isinstance(obj, dict):
                    continue
                ts = parse_event_ts(obj.get("ts") or obj.get("timestamp"))
                if in_range(ts, start, end):
                    sid = str(obj.get("session_id") or "").strip()
                    if not sid:
                        continue
                    if lowered:
                        text = str(obj.get("text") or "")
                        if not matches_lowered_terms([sid, text], lowered):
                            continue
                    ids.add(sid)
    except OSError:
        return set()
    return ids


def _discover_codex_session_paths(
    codex_home: Path,
    archive_root: Path | None = None,
) -> list[Path]:
    """Return live (`*.jsonl`, in-place `*.jsonl.zst`) + cold-archived Codex sessions, preferring live on overlap."""
    sessions_root = codex_home / "sessions"
    by_key: dict[str, Path] = {}
    if sessions_root.is_dir():
        for p in sorted(sessions_root.rglob("*.jsonl")):
            if p.is_file():
                rel_key = strip_jsonl_suffix(p.relative_to(sessions_root).as_posix())
                by_key[rel_key] = p
        for p in sorted(sessions_root.rglob("*.jsonl.zst")):
            if p.is_file():
                rel_key = strip_jsonl_suffix(p.relative_to(sessions_root).as_posix())
                by_key.setdefault(rel_key, p)
    if archive_root is not None:
        arch_base = archive_root / "codex" / codex_home.name
        for p in discover_codex_archived_sessions(archive_root, codex_home.name):
            try:
                rel_key = strip_jsonl_suffix(p.relative_to(arch_base).as_posix())
            except ValueError:
                rel_key = strip_jsonl_suffix(p.name)
            by_key.setdefault(rel_key, p)
    return sorted(by_key.values(), key=lambda x: str(x))


def build_session_inventory(
    codex_home: Path,
    start: datetime,
    end: datetime,
    session_ids: set[str] | None = None,
    diagnostics: CollectorDiagnostics | None = None,
    match_terms: list[str] | tuple[str, ...] = (),
    *,
    enable_prefilter: bool = False,
    fast_locate: bool = False,
    cache: SidecarIndexCache | None = None,
    always_scan_session_ids: set[str] | None = None,
    archive_root: Path | None = None,
) -> SessionScanResult:
    sessions_root = codex_home / "sessions"
    requested = tuple(sorted(session_ids or set()))
    home_label = codex_home.name
    all_paths = _discover_codex_session_paths(codex_home, archive_root)
    if not sessions_root.exists() and not all_paths:
        if diagnostics:
            diagnostics.source("sessions").unavailable("sessions source directory does not exist")
        return SessionScanResult([], "unavailable", requested, 0, 0, False)

    candidate_paths = all_paths
    strategy = "full_scan"
    fallback_used = False
    if requested:
        filename_matches = [
            path
            for path in all_paths
            if any(session_id in strip_jsonl_suffix(path.name) for session_id in requested)
        ]
        if filename_matches:
            candidate_paths = filename_matches
            strategy = "session_id_filename_fast_path"
        else:
            strategy = "session_id_full_scan_fallback"
            fallback_used = True
    elif enable_prefilter and all_paths:
        # Zero-Recall-Loss Union-Pre-Filter:
        # (a) state_5.sqlite updated_at >= start - 3600 (live WAL visible)
        # (b) stat().st_mtime >= start - 3600 (preserved on .jsonl.zst archives too!)
        # (c) UUID present in in-range history.jsonl
        lower_bound = int(start.timestamp()) - 3600
        sqlite_paths = _sqlite_prefilter_rollouts(codex_home, lower_bound, diagnostics)
        sqlite_stems = {strip_jsonl_suffix(p.name) for p in sqlite_paths}
        history_uuids = _history_in_range_session_ids(codex_home, start, end)
        union_paths: list[Path] = []
        for path in all_paths:
            norm = normalize_path(path)
            p_stem = strip_jsonl_suffix(path.name)
            if norm in sqlite_paths or (sqlite_stems and p_stem in sqlite_stems):
                union_paths.append(path)
                continue
            try:
                if path.stat().st_mtime >= lower_bound:
                    union_paths.append(path)
                    continue
            except OSError:
                union_paths.append(path)
                continue
            if history_uuids and any(uid in p_stem for uid in history_uuids):
                union_paths.append(path)
        candidate_paths = union_paths
        strategy = "union_prefilter"

    cached_map = cache.get_many(candidate_paths) if (cache is not None and cache.active) else {}
    must_scan = always_scan_session_ids or set()
    inventories: list[SessionInventory] = []
    for path in candidate_paths:
        norm_key = str(normalize_path(path))
        cached = cached_map.get(norm_key)
        if cached is not None and not requested:
            if cached.min_ts_utc and cached.max_ts_utc:
                c_min = parse_event_ts(cached.min_ts_utc)
                c_max = parse_event_ts(cached.max_ts_utc)
                if c_min is not None and c_max is not None and (c_max < start or c_min > end):
                    continue
            if fast_locate and match_terms:
                history_pinned = bool(
                    must_scan
                    and (
                        (cached.session_id and session_matches(cached.session_id, must_scan))
                        or any(mid in strip_jsonl_suffix(path.name) for mid in must_scan)
                    )
                )
                if not history_pinned:
                    m_res = cached.matches_all_or_any(match_terms)
                    if m_res is False:
                        continue
                    if m_res is None and not file_contains_any_ascii_term(path, match_terms):
                        continue
        elif fast_locate and match_terms and not requested and (cache is None or not cache.active):
            history_pinned = bool(must_scan and any(mid in strip_jsonl_suffix(path.name) for mid in must_scan))
            if not history_pinned and not file_contains_any_ascii_term(path, match_terms):
                continue

        cache_out: dict[str, Any] | None = (
            {} if (cache is not None and cache.active and cached is None) else None
        )
        inv = scan_session_file(
            path,
            start,
            end,
            diagnostics,
            match_terms,
            fast_locate=fast_locate,
            cache_out=cache_out,
        )
        if inv is not None:
            inv.codex_home_label = home_label
            inventories.append(inv)
            if cache is not None and cache_out:
                cache.put(
                    path,
                    session_id=str(cache_out.get("session_id") or ""),
                    min_ts_utc=str(cache_out.get("min_ts_utc") or ""),
                    max_ts_utc=str(cache_out.get("max_ts_utc") or ""),
                    cwd=str(cache_out.get("cwd") or ""),
                    meta=cache_out.get("meta") if isinstance(cache_out.get("meta"), dict) else {},
                    search_parts=cache_out.get("search_parts") or [],
                )
    if cache is not None and cache.active:
        cache.flush()

    # 1-hop parent / fork pull-in when union pre-filtering or cache skipped a referenced parent.
    if (strategy == "union_prefilter" or cached_map) and inventories:
        already_read = {inv.path for inv in inventories}
        needed_parents: set[str] = set()
        for inv in inventories:
            if inv.metrics.events:
                if inv.parent_session_id:
                    needed_parents.add(inv.parent_session_id)
                if inv.forked_from_id:
                    needed_parents.add(inv.forked_from_id)
        if needed_parents:
            scanned_ids = {inv.session_id for inv in inventories}
            missing_parents = {
                pid
                for pid in needed_parents
                if not any(session_matches(sid, {pid}) for sid in scanned_ids)
            }
            if missing_parents:
                for path in all_paths:
                    if normalize_path(path) in already_read:
                        continue
                    if any(pid in strip_jsonl_suffix(path.name) for pid in missing_parents):
                        inv = scan_session_file(
                            path, start, end, diagnostics, match_terms, fast_locate=fast_locate
                        )
                        if inv is not None:
                            inv.codex_home_label = home_label
                            inventories.append(inv)
                            already_read.add(inv.path)

    matching = [
        inventory
        for inventory in inventories
        if not requested or session_matches(inventory.session_id, set(requested))
    ]

    if requested and strategy == "session_id_filename_fast_path" and not matching:
        fallback_used = True
        strategy = "session_id_validation_fallback"
        already_read = {inventory.path for inventory in inventories}
        for path in all_paths:
            if normalize_path(path) in already_read:
                continue
            inventory = scan_session_file(
                path, start, end, diagnostics, match_terms, fast_locate=fast_locate
            )
            if inventory is not None:
                inventory.codex_home_label = home_label
                inventories.append(inventory)
        matching = [
            inventory
            for inventory in inventories
            if session_matches(inventory.session_id, set(requested))
        ]

    return SessionScanResult(
        matching if requested else inventories,
        strategy,
        requested,
        len(all_paths),
        len(inventories),
        fallback_used,
    )


def session_scope_match(
    rows: list[dict[str, Any]],
    meta_cwd: str,
    cwd_root: Path,
    start: datetime | None = None,
    end: datetime | None = None,
) -> dict[str, str] | None:
    if meta_cwd and path_is_under(meta_cwd, cwd_root):
        return {"reason": "metadata_cwd", "matched_path": meta_cwd}
    for obj in rows:
        if start is not None and end is not None and not in_range(parse_event_ts(obj.get("timestamp")), start, end):
            continue
        payload = obj.get("payload") or {}
        if not isinstance(payload, dict):
            continue
        call = parse_tool_record(payload)
        if not call:
            continue
        for workdir in call["workdirs"]:
            resolved_workdir = resolve_tool_workdir(workdir, meta_cwd)
            if resolved_workdir and path_is_under(resolved_workdir, cwd_root):
                return {"reason": "tool_workdir", "matched_path": resolved_workdir}
    return None


def session_touches_cwd_root(
    rows: list[dict[str, Any]],
    meta_cwd: str,
    cwd_root: Path,
    start: datetime | None = None,
    end: datetime | None = None,
) -> bool:
    return session_scope_match(rows, meta_cwd, cwd_root, start, end) is not None


def collect_history(
    codex_home: Path,
    start: datetime,
    end: datetime,
    local_tz: ZoneInfo,
    limit: int,
    session_ids: set[str] | None = None,
    session_windows: dict[str, list[tuple[datetime, datetime]] | None] | None = None,
    match_terms: list[str] | tuple[str, ...] = (),
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, Any]]:
    history_path = codex_home / "history.jsonl"
    entries: list[dict[str, Any]] = []
    for obj in read_jsonl(history_path, diagnostics, "history"):
        ts = parse_event_ts(obj.get("ts") or obj.get("timestamp"))
        if not in_range(ts, start, end):
            continue
        text = str(obj.get("text") or obj.get("message") or obj.get("content") or "")
        session_id = str(obj.get("session_id") or "")
        if session_ids is not None and not session_matches(session_id, session_ids):
            continue
        if match_terms and not matches_terms([session_id, text], match_terms):
            continue
        if session_windows is not None:
            matching_window = next(
                (
                    windows
                    for selected_id, windows in session_windows.items()
                    if session_matches(session_id, {selected_id})
                ),
                [],
            )
            if matching_window is not None and not any(
                window_start <= ts <= window_end
                for window_start, window_end in matching_window
            ):
                continue
        suppressed_t2, suppress_reason = should_suppress_record(text)
        _, redaction_hits = redact_text(text)
        secret_context = bool(suppressed_t2 or redaction_hits > 0)
        entries.append(
            {
                "local_time": ts.astimezone(local_tz).isoformat(timespec="minutes") if ts else "",
                "session": session_id[:8],
                "session_id": session_id,
                "codex_home": codex_home.name,
                "text": "" if secret_context else preview(text, limit),
                "secret_context": "yes" if secret_context else "no",
                "preview_suppressed": secret_context,
                "preview_suppression_reason": (
                    suppress_reason or "secret_context" if secret_context else ""
                ),
            }
        )
    return entries


def collect_history_activity_events(
    codex_home: Path,
    start: datetime,
    end: datetime,
    session_ids: set[str] | None = None,
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, Any]]:
    history_path = codex_home / "history.jsonl"
    events: list[dict[str, Any]] = []
    for obj in read_jsonl(history_path, diagnostics, "history"):
        ts = parse_event_ts(obj.get("ts") or obj.get("timestamp"))
        if not in_range(ts, start, end):
            continue
        session_id = str(obj.get("session_id") or "")
        if session_ids is not None and not session_matches(session_id, session_ids):
            continue
        events.append(
            {
                "timestamp": iso_utc(ts),
                "session_id": session_id,
                "source": "history",
                "project": "",
                "cwd": "",
            }
        )
    return events


def combine_metrics(metrics_rows: list[ScopeMetrics]) -> ScopeMetrics:
    combined = ScopeMetrics()
    for metrics in metrics_rows:
        combined.events += metrics.events
        combined.user_events += metrics.user_events
        combined.assistant_events += metrics.assistant_events
        combined.tool_call_records += metrics.tool_call_records
        combined.tool_invocations_estimate += metrics.tool_invocations_estimate
        combined.unresolved_tool_call_records += metrics.unresolved_tool_call_records
        combined.invocation_unresolved_records += metrics.invocation_unresolved_records
        combined.workdir_unresolved_records += metrics.workdir_unresolved_records
        combined.syntax_dynamic_uncertain_records += metrics.syntax_dynamic_uncertain_records
        combined.explicit_workdir_records += metrics.explicit_workdir_records
        combined.session_cwd_fallback_records += metrics.session_cwd_fallback_records
        for record_type, count in metrics.records_by_type.items():
            combined.records_by_type[record_type] += count
        combined.tool_workdirs.update(metrics.tool_workdirs)
        if metrics.first_event is not None:
            combined.first_event = (
                metrics.first_event
                if combined.first_event is None
                else min(combined.first_event, metrics.first_event)
            )
        if metrics.last_event is not None:
            combined.last_event = (
                metrics.last_event
                if combined.last_event is None
                else max(combined.last_event, metrics.last_event)
            )
    return combined


def selection_metrics(selection: SessionSelection) -> ScopeMetrics:
    if selection.task_indexes is None:
        return selection.inventory.metrics
    return combine_metrics(
        [selection.inventory.tasks[index].metrics for index in selection.task_indexes]
    )


def full_session_selection(
    inventory: SessionInventory,
    reason: str,
) -> SessionSelection:
    return SessionSelection(
        inventory,
        {"reason": reason, "matched_path": ""},
        None,
        "full_session",
    )


def project_session_selection(
    inventory: SessionInventory,
    cwd_root: Path,
) -> SessionSelection | None:
    metadata_match = bool(inventory.cwd and path_is_under(inventory.cwd, cwd_root))
    matching_indexes: list[int] = []
    matching_workdirs: set[str] = set()
    for index, task in enumerate(inventory.tasks):
        if not task.metrics.events:
            continue
        task_matches = {
            resolved
            for workdir in task.metrics.tool_workdirs
            if (resolved := resolve_tool_workdir(workdir, inventory.cwd)) is not None
            and path_is_under(resolved, cwd_root)
        }
        if metadata_match or task_matches:
            matching_indexes.append(index)
            matching_workdirs.update(task_matches)

    unbound_matches = {
        resolved
        for workdir in inventory.unbound_workdirs
        if (resolved := resolve_tool_workdir(workdir, inventory.cwd)) is not None
        and path_is_under(resolved, cwd_root)
    }
    if not metadata_match and not matching_indexes and not unbound_matches:
        return None

    if metadata_match:
        scope_match = {"reason": "metadata_cwd", "matched_path": inventory.cwd}
    else:
        matched_path = min(matching_workdirs | unbound_matches)
        scope_match = {"reason": "tool_workdir", "matched_path": matched_path}
    history_binding = "task_bound" if matching_indexes else "unbound_suppressed"
    return SessionSelection(
        inventory,
        scope_match,
        tuple(matching_indexes),
        history_binding,
        normalize_path(cwd_root),
    )


def history_windows_for_selections(
    selections: list[SessionSelection],
) -> dict[str, list[tuple[datetime, datetime]] | None]:
    windows_by_session: dict[str, list[tuple[datetime, datetime]] | None] = {}
    for selection in selections:
        session_id = selection.inventory.session_id
        if selection.task_indexes is None:
            windows_by_session[session_id] = None
            continue
        if windows_by_session.get(session_id) is None and session_id in windows_by_session:
            continue
        windows = windows_by_session.setdefault(session_id, [])
        assert windows is not None
        for index in selection.task_indexes:
            task = selection.inventory.tasks[index]
            task_end = task.end or task.metrics.last_event or task.start
            if task_end >= task.start:
                windows.append(
                    (
                        task.start - timedelta(seconds=TASK_HISTORY_PRELUDE_SECONDS),
                        task_end,
                    )
                )
    return windows_by_session


def inventory_scope_match(
    inventory: SessionInventory,
    cwd_root: Path,
) -> dict[str, str] | None:
    selection = project_session_selection(inventory, cwd_root)
    return selection.scope_match if selection else None


def tool_activity_from_metrics(metrics: ScopeMetrics) -> dict[str, Any]:
    workdirs = sorted(metrics.tool_workdirs)
    return {
        "call_records": metrics.tool_call_records,
        "invocations_estimate": metrics.tool_invocations_estimate,
        "invocations_estimate_kind": "syntactic_call_site_estimate",
        "unresolved_records": metrics.unresolved_tool_call_records,
        "records_by_type": dict(metrics.records_by_type),
        "workdir_attribution": {
            "explicit_records": metrics.explicit_workdir_records,
            "session_cwd_fallback_records": metrics.session_cwd_fallback_records,
            "unresolved_records": metrics.workdir_unresolved_records,
            "paths": workdirs,
        },
        "parser_resolution": {
            "invocation": {
                "resolved_records": (
                    metrics.tool_call_records - metrics.invocation_unresolved_records
                ),
                "unresolved_records": metrics.invocation_unresolved_records,
            },
            "workdir": {
                "explicit_records": metrics.explicit_workdir_records,
                "session_cwd_fallback_records": metrics.session_cwd_fallback_records,
                "unresolved_records": metrics.workdir_unresolved_records,
            },
            "syntax_dynamic_uncertain_records": metrics.syntax_dynamic_uncertain_records,
        },
    }


def session_from_selection(
    selection: SessionSelection,
    local_tz: ZoneInfo,
) -> dict[str, Any]:
    inventory = selection.inventory
    scope_match = selection.scope_match
    metrics = selection_metrics(selection)
    start_ts = parse_event_ts(inventory.canonical.get("timestamp"))
    tool_activity = tool_activity_from_metrics(metrics)
    matched_path = scope_match["matched_path"]
    return {
        "session": inventory.session_id[:8],
        "session_id": inventory.session_id,
        "started": start_ts.astimezone(local_tz).isoformat(timespec="minutes") if start_ts else "",
        "first_event": metrics.first_event.astimezone(local_tz).isoformat(timespec="minutes") if metrics.first_event else "",
        "last_event": metrics.last_event.astimezone(local_tz).isoformat(timespec="minutes") if metrics.last_event else "",
        "cwd": inventory.cwd,
        "events": metrics.events,
        "user_events": metrics.user_events,
        "assistant_events": metrics.assistant_events,
        "codex_home": inventory.codex_home_label,
        "storage": "archived_zst" if is_zst_path(inventory.path) else "live",
        "tool_calls": metrics.tool_call_records,
        "file": str(inventory.path),
        "identity_source": "first_session_meta" if inventory.session_meta_records else "filename_fallback",
        "session_meta_records": inventory.session_meta_records,
        "invalid_session_meta_records": inventory.invalid_session_meta_records,
        "parent_session_id": inventory.parent_session_id,
        "forked_from_session_id": inventory.forked_from_id,
        "forked_from_id": inventory.forked_from_id,
        "thread_source": inventory.thread_source,
        "agent_path": inventory.agent_path,
        "spawn_depth": inventory.spawn_depth,
        "scope_match": scope_match,
        "match_reason": scope_match["reason"],
        "matched_workdirs": [matched_path] if matched_path else [],
        "match_uncertain": (
            scope_match["reason"] == "tool_workdir"
            or selection.history_binding == "unbound_suppressed"
        ),
        "task_scope": {
            "mode": selection.history_binding,
            "matched_tasks": (
                len(selection.task_indexes)
                if selection.task_indexes is not None
                else len([task for task in inventory.tasks if task.metrics.events])
            ),
            "tasks_in_range": len([task for task in inventory.tasks if task.metrics.events]),
            "history_previews_bound": selection.history_binding != "unbound_suppressed",
        },
        "tool_call_records": metrics.tool_call_records,
        "tool_invocations_estimate": metrics.tool_invocations_estimate,
        "tool_workdirs": sorted(metrics.tool_workdirs),
        "unresolved_tool_call_records": metrics.unresolved_tool_call_records,
        "tool_activity": tool_activity,
    }


def sessions_from_inventory(
    inventories: list[SessionInventory],
    local_tz: ZoneInfo,
    session_ids: set[str] | None = None,
    cwd_root: Path | None = None,
) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    for inventory in inventories:
        if inventory.metrics.events == 0:
            continue
        if session_ids is not None and not session_matches(inventory.session_id, session_ids):
            continue
        if cwd_root is not None:
            selection = project_session_selection(inventory, cwd_root)
            if selection is None:
                continue
        elif session_ids is not None:
            selection = full_session_selection(inventory, "session_id")
        else:
            selection = full_session_selection(inventory, "time_range")
        sessions.append(session_from_selection(selection, local_tz))
    return sessions


def collect_sessions(
    codex_home: Path,
    start: datetime,
    end: datetime,
    local_tz: ZoneInfo,
    session_ids: set[str] | None = None,
    cwd_root: Path | None = None,
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, Any]]:
    scan = build_session_inventory(codex_home, start, end, session_ids, diagnostics)
    return sessions_from_inventory(scan.inventories, local_tz, session_ids, cwd_root)


def activity_events_from_selections(
    selections: list[SessionSelection],
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    git_root_cache: dict[str, Path | None] = {}

    def cached_git_root(path_value: str) -> Path | None:
        if not path_value:
            return None
        if path_value not in git_root_cache:
            git_root_cache[path_value] = find_git_root(Path(path_value))
        return git_root_cache[path_value]

    for selection in selections:
        inventory = selection.inventory
        project_root = cached_git_root(inventory.cwd)
        project = project_root.name if project_root else (Path(inventory.cwd).name if inventory.cwd else "unknown")
        if selection.task_indexes is None:
            anchors = [anchor for task in inventory.tasks for anchor in task.anchors]
            anchors.extend(inventory.unbound_anchors)
        elif selection.history_binding == "unbound_suppressed":
            anchors = inventory.unbound_anchors
        else:
            anchors = [
                anchor
                for index in selection.task_indexes
                for anchor in inventory.tasks[index].anchors
            ]
        for anchor in anchors:
            if selection.project_root is not None:
                matching_anchor_workdirs = tuple(
                    resolved
                    for workdir in anchor.workdirs
                    if (
                        resolved := resolve_tool_workdir(workdir, inventory.cwd)
                    )
                    is not None
                    and path_is_under(resolved, selection.project_root)
                )
                event_cwds = matching_anchor_workdirs or (
                    (selection.scope_match["matched_path"],)
                    if selection.scope_match["matched_path"]
                    else ()
                )
            else:
                resolved_anchor_workdirs = tuple(
                    resolved
                    for workdir in anchor.workdirs
                    if (resolved := resolve_tool_workdir(workdir, inventory.cwd))
                    is not None
                )
                event_cwds = resolved_anchor_workdirs or (
                    (inventory.cwd,) if inventory.cwd else ()
                )
            for event_cwd in dict.fromkeys(str(item) for item in event_cwds if item):
                event_project_root = cached_git_root(event_cwd)
                event_project = event_project_root.name if event_project_root else project
                events.append(
                    {
                        "timestamp": iso_utc(anchor.timestamp),
                        "session_id": inventory.session_id,
                        "source": "session",
                        "project": event_project,
                        "cwd": event_cwd,
                    }
                )
    return events


def activity_events_from_inventory(
    inventories: list[SessionInventory],
    session_ids: set[str] | None = None,
    cwd_root: Path | None = None,
) -> list[dict[str, Any]]:
    selections: list[SessionSelection] = []
    for inventory in inventories:
        if not inventory.metrics.events:
            continue
        if session_ids is not None and not session_matches(inventory.session_id, session_ids):
            continue
        if cwd_root is not None:
            selection = project_session_selection(inventory, cwd_root)
            if selection is None:
                continue
        else:
            selection = full_session_selection(
                inventory,
                "session_id" if session_ids is not None else "time_range",
            )
        selections.append(selection)
    return activity_events_from_selections(selections)


def collect_session_activity_events(
    codex_home: Path,
    start: datetime,
    end: datetime,
    session_ids: set[str] | None = None,
    cwd_root: Path | None = None,
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, Any]]:
    scan = build_session_inventory(codex_home, start, end, session_ids, diagnostics)
    return activity_events_from_inventory(scan.inventories, session_ids, cwd_root)


def parse_utc_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def estimate_active_seconds(timestamps: list[datetime], gap_cap_seconds: int) -> int:
    if len(timestamps) < 2:
        return 0
    ordered = sorted(set(timestamps))
    return int(sum(min((right - left).total_seconds(), gap_cap_seconds) for left, right in pairwise(ordered)))


def estimate_work_time(activity_events: list[dict[str, Any]], local_tz: ZoneInfo, gap_minutes: int) -> dict[str, Any]:
    gap_cap_seconds = max(1, gap_minutes) * 60
    timestamps: list[datetime] = []
    per_project: dict[str, list[datetime]] = {}

    for event in activity_events:
        try:
            ts = parse_utc_iso(str(event["timestamp"]))
        except (KeyError, ValueError):
            continue
        timestamps.append(ts)
        project = str(event.get("project") or "").strip()
        if project:
            per_project.setdefault(project, []).append(ts)

    by_day: list[dict[str, Any]] = []
    day_groups: dict[str, list[datetime]] = {}
    for ts in timestamps:
        day_groups.setdefault(ts.astimezone(local_tz).date().isoformat(), []).append(ts)

    for day, day_timestamps in sorted(day_groups.items()):
        ordered = sorted(day_timestamps)
        first = ordered[0].astimezone(local_tz)
        last = ordered[-1].astimezone(local_tz)
        span_seconds = int((ordered[-1] - ordered[0]).total_seconds()) if len(ordered) > 1 else 0
        active_seconds = estimate_active_seconds(ordered, gap_cap_seconds)
        by_day.append(
            {
                "day": day,
                "start": first.isoformat(timespec="minutes"),
                "end": last.isoformat(timespec="minutes"),
                "span_hours": round(span_seconds / 3600, 2),
                "active_hours_estimate": round(active_seconds / 3600, 2),
                "events": len(day_timestamps),
            }
        )

    project_rows: list[dict[str, Any]] = []
    for project, project_timestamps in sorted(per_project.items()):
        ordered = sorted(project_timestamps)
        first = ordered[0].astimezone(local_tz)
        last = ordered[-1].astimezone(local_tz)
        span_seconds = int((ordered[-1] - ordered[0]).total_seconds()) if len(ordered) > 1 else 0
        active_seconds = estimate_active_seconds(ordered, gap_cap_seconds)
        project_rows.append(
            {
                "project": project,
                "start": first.isoformat(timespec="minutes"),
                "end": last.isoformat(timespec="minutes"),
                "span_hours": round(span_seconds / 3600, 2),
                "active_hours_estimate": round(active_seconds / 3600, 2),
                "events": len(project_timestamps),
            }
        )
    project_rows.sort(key=lambda item: (item["active_hours_estimate"], item["events"]), reverse=True)

    extreme_days = [item["day"] for item in by_day if item["active_hours_estimate"] > 20]
    warnings: list[dict[str, str]] = [
        {
            "code": "activity_coverage_non_additive",
            "severity": "info",
            "message": "Activity coverage is not time tracking; project rows may overlap and must not be summed.",
        }
    ]
    if extreme_days:
        warnings.append(
            {
                "code": "activity_coverage_extreme_day",
                "severity": "warning",
                "message": "At least one day exceeds 20 estimated activity-coverage hours; overlapping or long-lived sessions are likely.",
            }
        )

    return {
        "metric_name": "codex_activity_coverage_estimate",
        "non_additive": True,
        "is_time_tracking": False,
        "method": (
            "Non-additive Codex activity coverage from session/tool timestamps, falling back to prompt history if no "
            f"session events exist. Gaps up to {gap_minutes} minutes contribute to coverage; longer gaps are capped. "
            "Span hours include pauses, parallel sessions may overlap, and project rows must not be summed."
        ),
        "gap_cap_minutes": gap_minutes,
        "warning_flags": {
            "extreme_day_count": len(extreme_days),
            "extreme_days": extreme_days,
            "project_totals_non_additive": True,
        },
        "warnings": warnings,
        "by_day": by_day,
        "by_project": project_rows,
    }


def infer_session_id(
    codex_home: Path,
    start: datetime,
    end: datetime,
    local_tz: ZoneInfo,
    cwd_root: Path | None = None,
) -> str | None:
    candidates = collect_sessions(codex_home, start, end, local_tz, cwd_root=cwd_root)
    if not candidates:
        return None
    candidates.sort(key=lambda item: item["last_event"], reverse=True)
    return str(candidates[0]["session_id"])


def summary_title(path: Path) -> str:
    name = path.stem
    parts = name.split("-", 5)
    if len(parts) >= 6:
        return parts[-1].replace("_", " ")
    return name.replace("_", " ")


def collect_rollout_summaries(
    codex_home: Path,
    start: datetime,
    end: datetime,
    local_tz: ZoneInfo,
    match_terms: list[str] | None = None,
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, str]]:
    root = codex_home / "memories" / "rollout_summaries"
    results: list[dict[str, str]] = []
    if not root.exists():
        if diagnostics:
            diagnostics.source("rollout_summaries").skip(SOURCE_NOT_PRESENT)
        return results
    for path in sorted(root.glob("*.md")):
        source_diagnostic = diagnostics.source("rollout_summaries") if diagnostics else None
        if source_diagnostic:
            source_diagnostic.consider(path)
        ts_match = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2})", path.name)
        ts = None
        if ts_match:
            try:
                ts = datetime.strptime(ts_match.group(1), "%Y-%m-%dT%H-%M-%S").replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                if source_diagnostic:
                    source_diagnostic.invalid_timestamps += 1
                continue
        if not in_range(ts, start, end):
            continue
        if match_terms:
            haystack = path.name.lower()
            try:
                haystack += "\n" + path.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                if source_diagnostic:
                    source_diagnostic.io_errors += 1
                    source_diagnostic.unavailable("one or more rollout summaries could not be read")
                continue
            if source_diagnostic:
                source_diagnostic.read(path)
            if not any(term.lower() in haystack for term in match_terms if term):
                continue
        elif source_diagnostic:
            source_diagnostic.read(path)
        results.append(
            {
                "local_time": ts.astimezone(local_tz).isoformat(timespec="minutes") if ts else "",
                "title": summary_title(path),
                "file": str(path),
            }
        )
    return results


def default_repo_roots(home: Path) -> list[Path]:
    return [home / "gitlab", home / "github"]


def git_repos(repo_roots: list[Path], diagnostics: CollectorDiagnostics | None = None) -> list[Path]:
    repos: list[Path] = []
    for root in repo_roots:
        if not root.exists():
            if diagnostics:
                diagnostics.source("git").unavailable("one or more configured repository roots do not exist")
            continue
        if (root / ".git").exists():
            repos.append(root)
            continue
        try:
            children = sorted(root.iterdir())
        except OSError:
            if diagnostics:
                diagnostics.source("git").io_errors += 1
                diagnostics.source("git").unavailable("one or more repository roots could not be read")
            continue
        for child in children:
            if child.is_dir() and (child / ".git").exists():
                repos.append(child)
    return repos


def _run_git_log_raw(
    repo: Path,
    start: datetime,
    end: datetime,
) -> tuple[Path, list[dict[str, Any]], str | None, int]:
    cmd = [
        "git",
        "-C",
        str(repo),
        "log",
        "--all",
        f"--since={start.isoformat()}",
        f"--until={end.isoformat()}",
        "--date=iso-strict",
        "-z",
        "--pretty=format:%aI%x00%an%x00%ae%x00%cI%x00%cn%x00%ce%x00%h%x00%s",
    ]
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=12,
        )
    except subprocess.TimeoutExpired:
        return repo, [], "timeout", 0
    except OSError:
        return repo, [], "os_error", 0
    if proc.returncode != 0:
        return repo, [], "returncode", 0

    commits: list[dict[str, Any]] = []
    malformed = 0
    parts = proc.stdout.split("\x00")
    if parts and parts[-1] == "":
        parts.pop()
    for offset in range(0, len(parts), 8):
        fields = parts[offset : offset + 8]
        if len(fields) != 8:
            malformed += 1
            continue
        author_date, author_name, author_email, committer_date, committer_name, committer_email, commit_hash, subject = fields
        commits.append(
            {
                "date": committer_date,
                "hash": commit_hash,
                "subject": redact(subject),
                "author": {"name": author_name, "email": author_email, "date": author_date},
                "committer": {"name": committer_name, "email": committer_email, "date": committer_date},
            }
        )
    return repo, commits, None, malformed


def _apply_git_diag(
    repo: Path,
    err: str | None,
    malformed: int,
    diagnostics: CollectorDiagnostics | None,
) -> None:
    source_diagnostic = diagnostics.source("git") if diagnostics else None
    if not source_diagnostic:
        return
    source_diagnostic.consider(repo)
    if err == "timeout":
        source_diagnostic.timeouts += 1
        source_diagnostic.unavailable("one or more git log commands timed out")
    elif err == "os_error":
        source_diagnostic.command_errors += 1
        source_diagnostic.unavailable("one or more git log commands could not start")
    elif err == "returncode":
        source_diagnostic.command_errors += 1
        source_diagnostic.unavailable("one or more git log commands failed")
    else:
        source_diagnostic.read(repo)
        source_diagnostic.malformed_records += malformed


def run_git_log(
    repo: Path,
    start: datetime,
    end: datetime,
    diagnostics: CollectorDiagnostics | None = None,
) -> list[dict[str, Any]]:
    _, commits, err, malformed = _run_git_log_raw(repo, start, end)
    _apply_git_diag(repo, err, malformed, diagnostics)
    return commits


def collect_git(
    repo_roots: list[Path],
    start: datetime,
    end: datetime,
    diagnostics: CollectorDiagnostics | None = None,
) -> dict[str, list[dict[str, Any]]]:
    repos = git_repos(repo_roots, diagnostics)
    activity: dict[str, list[dict[str, Any]]] = {}
    results = bounded_map(lambda repo: _run_git_log_raw(repo, start, end), repos)
    for repo, commits, err, malformed in results:
        _apply_git_diag(repo, err, malformed, diagnostics)
        if commits:
            activity[str(repo)] = commits
    return activity


def collect_notes(
    root: Path,
    start: datetime,
    end: datetime,
    local_tz: ZoneInfo,
    match_terms: list[str] | None = None,
    diagnostics: CollectorDiagnostics | None = None,
    required: bool = False,
) -> list[dict[str, str]]:
    notes: list[dict[str, str]] = []
    if not root.exists():
        if diagnostics and required:
            diagnostics.source("notes").unavailable("notes source directory does not exist")
        elif diagnostics:
            diagnostics.source("notes").skip(SOURCE_NOT_PRESENT)
        return notes
    for path in sorted(root.rglob("*.md")):
        source_diagnostic = diagnostics.source("notes") if diagnostics else None
        if source_diagnostic:
            source_diagnostic.consider(path)
        try:
            mtime = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
        except OSError:
            if source_diagnostic:
                source_diagnostic.io_errors += 1
                source_diagnostic.unavailable("one or more notes could not be inspected")
            continue
        if not in_range(mtime, start, end):
            continue
        if match_terms:
            haystack = str(path).lower()
            try:
                haystack += "\n" + path.read_text(encoding="utf-8", errors="replace").lower()
            except OSError:
                if source_diagnostic:
                    source_diagnostic.io_errors += 1
                    source_diagnostic.unavailable("one or more notes could not be read")
                continue
            if source_diagnostic:
                source_diagnostic.read(path)
            if not any(term.lower() in haystack for term in match_terms if term):
                continue
        elif source_diagnostic:
            source_diagnostic.read(path)
        notes.append(
            {
                "local_time": mtime.astimezone(local_tz).isoformat(timespec="minutes"),
                "file": str(path),
            }
        )
    return notes


def resolve_scope(args: argparse.Namespace, codex_home: Path, local_tz: ZoneInfo) -> dict[str, Any]:
    cwd = normalize_path(Path(args.cwd))
    project_root = normalize_path(Path(args.project_root)) if args.project_root else find_git_root(cwd)
    effective_project_root = project_root or cwd
    now = parse_now(args.now, local_tz)
    end = parse_dt(args.end, local_tz, is_end=True) if args.end else now
    start = parse_dt(args.start, local_tz, is_end=False) if args.start else default_start_for_range(args.default_range, end, local_tz)
    warnings: list[str] = []
    if project_root is None and args.scope in {"local", "project"}:
        warnings.append("could not detect a git project root; using --cwd as project root")

    session_id = args.session_id or os.environ.get("CODEX_THREAD_ID") or os.environ.get("CODEX_SESSION_ID")
    if session_id and not args.session_id:
        warnings.append("using session_id from CODEX_THREAD_ID/CODEX_SESSION_ID environment")

    if end < start:
        raise SystemExit("error: --end must be after --start")

    return {
        "requested": args.scope,
        "effective": args.scope,
        "cwd": str(cwd),
        "project_root": str(effective_project_root),
        "project_root_detected": project_root is not None,
        "session_id": session_id or "",
        "default_range": args.default_range,
        "start": start,
        "end": end,
        "warnings": warnings,
    }


def infer_session_id_from_inventory(
    inventories: list[SessionInventory],
    cwd_root: Path | None = None,
) -> str | None:
    candidates = [
        inventory
        for inventory in inventories
        if inventory.metrics.events
        and (cwd_root is None or inventory_scope_match(inventory, cwd_root) is not None)
    ]
    if not candidates:
        return None
    candidates.sort(
        key=lambda inventory: inventory.metrics.last_event or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )
    return candidates[0].session_id


def current_script_sha256() -> str:
    try:
        return hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest()
    except OSError:
        return ""


def enabled_sources(args: argparse.Namespace) -> set[str]:
    if args.sources:
        return set(args.sources)
    if args.mode == "locate":
        return {"history", "sessions", "rollout_summaries"}
    return set(SOURCE_NAMES)


def selection_locator_hits(selection: SessionSelection) -> list[LocatorHit]:
    if selection.task_indexes is None:
        return selection.inventory.locator_hits
    turn_ids = {
        selection.inventory.tasks[index].turn_id
        for index in selection.task_indexes
    }
    if selection.history_binding == "unbound_suppressed":
        return [hit for hit in selection.inventory.locator_hits if not hit.turn_id]
    return [hit for hit in selection.inventory.locator_hits if hit.turn_id in turn_ids]


def build_locator_summary(
    selections: list[SessionSelection],
    history: list[dict[str, Any]],
    sources: set[str],
) -> dict[str, Any]:
    history_session_ids = {str(item["session_id"]) for item in history}
    candidates: list[dict[str, Any]] = []
    represented_session_ids: set[str] = set()
    for selection in selections:
        hits = selection_locator_hits(selection)
        inventory = selection.inventory
        if not hits and not any(
            session_matches(inventory.session_id, {history_id})
            for history_id in history_session_ids
        ):
            continue
        represented_session_ids.add(inventory.session_id)
        task_rows: list[dict[str, Any]] = []
        for task in inventory.tasks:
            task_hits = [hit for hit in hits if hit.turn_id == task.turn_id]
            if not task_hits:
                continue
            task_rows.append(
                {
                    "turn_id": task.turn_id,
                    "start_utc": iso_utc(task.start),
                    "end_utc": iso_utc(task.end) if task.end else "",
                    "hit_count": len(task_hits),
                    "hit_kinds": sorted({hit.kind for hit in task_hits}),
                }
            )
        hit_timestamps = [hit.timestamp for hit in hits if hit.timestamp is not None]
        candidates.append(
            {
                "session_id": inventory.session_id,
                "cwd": inventory.cwd,
                "file": str(inventory.path),
                "storage": "archived_zst" if is_zst_path(inventory.path) else "live",
                "scope_match": selection.scope_match,
                "history_binding": selection.history_binding,
                "hit_count": len(hits),
                "hit_kinds": sorted({hit.kind for hit in hits}),
                "last_hit_utc": iso_utc(max(hit_timestamps)) if hit_timestamps else "",
                "tasks": task_rows,
            }
        )
    candidates.sort(
        key=lambda candidate: (candidate["hit_count"], candidate["last_hit_utc"]),
        reverse=True,
    )
    for rank, candidate in enumerate(candidates, 1):
        candidate["rank"] = rank
    history_only_ids = sorted(
        history_id
        for history_id in history_session_ids
        if not any(
            session_matches(history_id, {represented})
            for represented in represented_session_ids
        )
    )
    return {
        "query": {
            "term_count": 0,
            "terms_included": False,
            "sources": [name for name in SOURCE_NAMES if name in sources],
        },
        "candidate_count": len(candidates) + len(history_only_ids),
        "candidates": candidates,
        "history_only_session_ids": history_only_ids,
    }


def finalize_diagnostics(
    diagnostics: CollectorDiagnostics,
    sessions: list[dict[str, Any]],
) -> dict[str, Any]:
    result = diagnostics.as_dict()
    source_rows = result["sources"]
    warnings: list[dict[str, str]] = []
    for source, item in source_rows.items():
        if item["status"] in {"partial", "unavailable"}:
            warnings.append(
                {
                    "code": f"{source}_{item['status']}",
                    "severity": "warning",
                    "source": source,
                    "message": f"The {source} source has incomplete collector coverage; inspect its counters.",
                }
            )
        elif item["status"] == "skipped" and item["skipped_reason"] == SOURCE_NOT_PRESENT:
            warnings.append(
                {
                    "code": f"{source}_not_present",
                    "severity": "info",
                    "source": source,
                    "message": f"The optional {source} source does not exist on this machine; nothing was missed.",
                }
            )
        elif item["status"] == "skipped":
            warnings.append(
                {
                    "code": f"{source}_skipped",
                    "severity": "info",
                    "source": source,
                    "message": f"The {source} source was intentionally skipped: {item['skipped_reason']}.",
                }
            )
        if item["unknown_records"]:
            warnings.append(
                {
                    "code": f"{source}_unknown_record_types",
                    "severity": "info",
                    "source": source,
                    "message": (
                        f"{item['unknown_records']} records use types this collector does not interpret; "
                        "they do not reduce coverage. See unknown_record_types."
                    ),
                }
            )

    records_by_type = {"function_call": 0, "custom_tool_call": 0}
    call_records = 0
    invocations_estimate = 0
    unresolved_records = 0
    invocation_unresolved_records = 0
    explicit_workdir_records = 0
    fallback_workdir_records = 0
    workdir_unresolved_records = 0
    syntax_dynamic_uncertain_records = 0
    recognized_workdirs: set[str] = set()
    for session in sessions:
        tool_activity = session["tool_activity"]
        call_records += int(tool_activity["call_records"])
        invocations_estimate += int(tool_activity["invocations_estimate"])
        unresolved_records += int(tool_activity["unresolved_records"])
        parser_resolution = tool_activity["parser_resolution"]
        invocation_unresolved_records += int(
            parser_resolution["invocation"]["unresolved_records"]
        )
        explicit_workdir_records += int(parser_resolution["workdir"]["explicit_records"])
        fallback_workdir_records += int(
            parser_resolution["workdir"]["session_cwd_fallback_records"]
        )
        workdir_unresolved_records += int(
            parser_resolution["workdir"]["unresolved_records"]
        )
        syntax_dynamic_uncertain_records += int(
            parser_resolution["syntax_dynamic_uncertain_records"]
        )
        for record_type, count in tool_activity["records_by_type"].items():
            records_by_type[record_type] += int(count)
        recognized_workdirs.update(tool_activity["workdir_attribution"]["paths"])

    partial = any(item["status"] in {"partial", "unavailable"} for item in source_rows.values())
    result.update(
        {
            "status": "partial" if partial else "complete",
            "complete": not partial,
            "warnings": warnings,
            "tool_parser": {
                "call_records": call_records,
                "invocations_estimate": invocations_estimate,
                "invocations_estimate_kind": "syntactic_call_site_estimate",
                "unresolved_records": unresolved_records,
                "records_by_type": records_by_type,
                "recognized_workdirs": len(recognized_workdirs),
                "resolution": {
                    "invocation": {
                        "resolved_records": call_records - invocation_unresolved_records,
                        "unresolved_records": invocation_unresolved_records,
                    },
                    "workdir": {
                        "explicit_records": explicit_workdir_records,
                        "session_cwd_fallback_records": fallback_workdir_records,
                        "unresolved_records": workdir_unresolved_records,
                    },
                    "syntax_dynamic_uncertain_records": syntax_dynamic_uncertain_records,
                },
            },
        }
    )
    return result


def _extract_codex_message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, str) and item.strip():
                parts.append(item)
            elif isinstance(item, dict):
                txt = item.get("text") or item.get("output_text") or item.get("input_text")
                if isinstance(txt, str) and txt.strip():
                    parts.append(txt)
        return "\n".join(parts)
    return ""


def _parse_codex_tool_exit_code(output_text: Any) -> int | None:
    if not isinstance(output_text, str):
        return None
    m = re.search(r"(?i)exit code:\s*(-?\d+)", output_text)
    if m:
        try:
            return int(m.group(1))
        except ValueError:
            return None
    try:
        parsed = json.loads(output_text)
        if isinstance(parsed, dict):
            meta = parsed.get("metadata")
            if isinstance(meta, dict) and isinstance(meta.get("exit_code"), int):
                return meta["exit_code"]
            if isinstance(parsed.get("exit_code"), int):
                return parsed["exit_code"]
    except (json.JSONDecodeError, TypeError):
        pass
    return None


def _read_session_meta_fast(path: Path, home_label: str) -> SessionInventory | None:
    """Read `session_meta` from the prefix of a Codex rollout without scanning the entire file."""
    canonical: dict[str, Any] = {}
    meta_count = 0
    invalid_count = 0
    try:
        with open_binary_maybe_zst(path) as handle:
            for idx, raw in enumerate(handle):
                if idx >= 48 and canonical:
                    break
                if idx >= 256:
                    break
                raw = raw.strip()
                if not raw or b'"session_meta"' not in raw[:128]:
                    continue
                try:
                    obj = loads_json(raw)
                except (ValueError, UnicodeError):
                    continue
                if isinstance(obj, dict) and obj.get("type") == "session_meta":
                    payload = obj.get("payload")
                    if isinstance(payload, dict) and isinstance(payload.get("id"), str) and payload["id"]:
                        meta_count += 1
                        canonical = payload
                        break
                    invalid_count += 1
    except OSError:
        return None
    if not canonical:
        return None
    details = metadata_details(canonical, meta_count, invalid_count)
    return SessionInventory(
        path=normalize_path(path),
        metrics=ScopeMetrics(),
        tasks=[],
        unbound_anchors=[],
        unbound_workdirs=set(),
        locator_hits=[],
        codex_home_label=home_label,
        **details,
    )


def _read_codex_session_records(
    session_path: Path,
    local_tz: ZoneInfo,
    *,
    include_tool_outline: bool,
    max_chars_per_record: int,
    match_terms: list[str] | tuple[str, ...] = (),
    page_offset: int | None = None,
    page_limit: int | None = None,
) -> tuple[list[dict[str, Any]], int, int, int]:
    """Stream a Codex rollout JSONL into redacted user/assistant/tool-outline records.

    When `match_terms` is empty and `page_offset`/`page_limit` are given, performs lazy
    3-tier redaction ONLY on the returned page slice (5-10x faster on large sessions).
    Returns `(page_or_all_records, total_records, redactions, suppressed)`.
    """
    raw_records: list[dict[str, Any]] = []
    tool_by_call_id: dict[str, dict[str, Any]] = {}
    last_user_text: str | None = None
    last_assistant_text: str | None = None
    redactions = 0
    suppressed = 0
    lowered = _lowered_terms(match_terms)
    lazy_slice = (not lowered) and (page_offset is not None) and (page_limit is not None)

    def _append_text_record(line_no: int, kind: str, ts_utc: str, ts_local: str, text: str) -> None:
        nonlocal redactions, suppressed
        if lazy_slice:
            raw_records.append(
                {
                    "line": line_no,
                    "kind": kind,
                    "timestamp_utc": ts_utc,
                    "local_time": ts_local,
                    "_raw_text": text,
                }
            )
            return
        clean, r_cnt, sup_reason = redact_record_text(text)
        redactions += r_cnt
        if sup_reason:
            suppressed += 1
        raw_records.append(
            {
                "line": line_no,
                "kind": kind,
                "timestamp_utc": ts_utc,
                "local_time": ts_local,
                "text": clean[:max_chars_per_record],
                "truncated": len(clean) > max_chars_per_record,
                "suppression_reason": sup_reason,
            }
        )

    for line_no, (obj, ts) in enumerate(
        iter_jsonl_with_ts(session_path, None, "sessions", fast_skip_markers=READ_FAST_SKIP_MARKERS), 1
    ):
        rec_type = obj.get("type")
        payload = obj.get("payload")
        if not isinstance(payload, dict):
            continue
        ts_local = ts.astimezone(local_tz).isoformat(timespec="seconds") if ts else ""
        ts_utc = iso_utc(ts) if ts else ""

        if rec_type == "event_msg":
            ev_type = payload.get("type")
            if ev_type == "user_message":
                text = str(payload.get("message") or "").strip()
                if text:
                    last_user_text = text
                    _append_text_record(line_no, "user", ts_utc, ts_local, text)
            elif ev_type == "agent_message":
                text = str(payload.get("message") or "").strip()
                if text:
                    last_assistant_text = text
                    _append_text_record(line_no, "assistant", ts_utc, ts_local, text)
        elif rec_type == "response_item":
            p_type = payload.get("type")
            if p_type == "message":
                role = str(payload.get("role") or "").lower()
                text = _extract_codex_message_text(payload.get("content")).strip()
                if role == "user" and text and text != last_user_text:
                    last_user_text = text
                    _append_text_record(line_no, "user", ts_utc, ts_local, text)
                elif role == "assistant" and text and text != last_assistant_text:
                    last_assistant_text = text
                    _append_text_record(line_no, "assistant", ts_utc, ts_local, text)
            elif include_tool_outline and p_type in {"function_call", "custom_tool_call"}:
                tool_name = str(payload.get("name") or "unknown")
                raw_args = payload.get("arguments") or payload.get("input")
                tool_input: Any = raw_args
                if isinstance(raw_args, str):
                    try:
                        tool_input = loads_json(raw_args)
                    except (ValueError, UnicodeError):
                        tool_input = raw_args
                outline = summarize_tool_call(tool_name, tool_input)
                rec = {
                    "line": line_no,
                    "kind": "tool",
                    "timestamp_utc": ts_utc,
                    "local_time": ts_local,
                    "tool": outline,
                }
                call_id = str(payload.get("call_id") or "")
                if call_id:
                    tool_by_call_id[call_id] = outline
                raw_records.append(rec)
            elif include_tool_outline and p_type in {"function_call_output", "custom_tool_call_output"}:
                call_id = str(payload.get("call_id") or "")
                if call_id and call_id in tool_by_call_id:
                    code = _parse_codex_tool_exit_code(payload.get("output"))
                    if code is not None:
                        tool_by_call_id[call_id]["exit_code"] = code

    if lowered:
        filtered: list[dict[str, Any]] = []
        for rec in raw_records:
            haystack = [str(rec.get("text") or ""), json.dumps(rec.get("tool") or {}, ensure_ascii=False)]
            if matches_lowered_terms(haystack, lowered):
                filtered.append(rec)
        raw_records = filtered

    total_records = len(raw_records)
    if page_offset is not None and page_limit is not None:
        raw_records = raw_records[page_offset : page_offset + page_limit]

    if lazy_slice:
        finalized: list[dict[str, Any]] = []
        for rec in raw_records:
            if "_raw_text" in rec:
                clean, r_cnt, sup_reason = redact_record_text(rec.pop("_raw_text"))
                redactions += r_cnt
                if sup_reason:
                    suppressed += 1
                rec["text"] = clean[:max_chars_per_record]
                rec["truncated"] = len(clean) > max_chars_per_record
                rec["suppression_reason"] = sup_reason
            finalized.append(rec)
        raw_records = finalized

    return raw_records, total_records, redactions, suppressed


def _resolve_codex_homes_for_args(
    args: argparse.Namespace,
    home: Path,
) -> tuple[Path, list[Path], list[str], list[dict[str, Any]]]:
    if args.codex_home:
        primary = Path(args.codex_home).expanduser()
    elif not getattr(args, "_home_explicit", True) and os.environ.get("CODEX_HOME"):
        primary = Path(os.environ["CODEX_HOME"]).expanduser()
    else:
        primary = home / ".codex"

    extra = [Path(p).expanduser() for p in getattr(args, "extra_codex_home", [])]
    active_homes, siblings_not_scanned, fw_warnings = discover_codex_homes(
        primary,
        all_codex_homes=bool(getattr(args, "all_codex_homes", False)),
        extra_homes=extra,
    )
    return primary, active_homes, siblings_not_scanned, fw_warnings


def _build_read_payload(
    args: argparse.Namespace,
    home: Path,
    primary_codex_home: Path,
    active_homes: list[Path],
    siblings_not_scanned: list[str],
    fw_warnings: list[dict[str, Any]],
    local_tz: ZoneInfo,
) -> dict[str, Any]:
    diagnostics = CollectorDiagnostics()
    target_id = str(args.session_id or "").strip()
    matched_inventory: SessionInventory | None = None
    scan_start = datetime(1970, 1, 1, tzinfo=timezone.utc)
    now_dt = parse_now(args.now, local_tz)
    end_dt = parse_dt(args.end, local_tz, is_end=True) if args.end else now_dt
    start_dt = (
        parse_dt(args.start, local_tz, is_end=False)
        if args.start
        else default_start_for_range(args.default_range, end_dt, local_tz)
    )

    archive_root = resolve_archive_root(
        store_root=primary_codex_home,
        archive_dir=getattr(args, "archive_dir", None),
        no_archive=bool(getattr(args, "no_archive", False)),
        home=home if getattr(args, "_home_explicit", False) else None,
    )

    if target_id:
        target_low = target_id.lower()
        # Pass 1: O(N_filenames) fast path across ALL active homes (live + cold archive).
        for chome in active_homes:
            for path in _discover_codex_session_paths(chome, archive_root):
                if target_low in strip_jsonl_suffix(path.name).lower():
                    inv = _read_session_meta_fast(path, chome.name)
                    if inv is not None and inv.session_id.lower().startswith(target_low):
                        matched_inventory = inv
                        break
            if matched_inventory is not None:
                break
        # Pass 2: fallback prefix meta scan ONLY when filename fast path missed across every home.
        if matched_inventory is None:
            for chome in active_homes:
                for path in _discover_codex_session_paths(chome, archive_root):
                    inv = _read_session_meta_fast(path, chome.name)
                    if inv is not None and inv.session_id.lower().startswith(target_low):
                        matched_inventory = inv
                        break
                if matched_inventory is not None:
                    break
    else:
        enable_pf = should_enable_prefilter(explicit_now=bool(args.now), start_utc=start_dt)
        best: list[SessionInventory] = []
        with SidecarIndexCache(
            harness="codex",
            store_root=primary_codex_home,
            cache_path=Path(args.cache_path) if getattr(args, "cache_path", None) else None,
            disabled=bool(getattr(args, "no_cache", False)),
        ) as idx_cache:
            for chome in active_homes:
                scan = build_session_inventory(
                    chome,
                    start_dt,
                    end_dt,
                    None,
                    diagnostics,
                    args.match,
                    enable_prefilter=enable_pf,
                    fast_locate=True,
                    cache=idx_cache,
                    archive_root=archive_root,
                )
                best.extend(inv for inv in scan.inventories if inv.locator_hits)
        if best:
            best.sort(key=lambda inv: (len(inv.locator_hits), inv.metrics.last_event or scan_start), reverse=True)
            matched_inventory = best[0]

    if matched_inventory is None:
        raise SystemExit(
            f"error: no Codex session matched session_id={target_id!r} across {[str(h) for h in active_homes]}"
        )

    page = int(getattr(args, "page", 1))
    page_size = int(getattr(args, "page_size", 25))
    raw_offset = getattr(args, "offset", None)
    offset = int(raw_offset) if raw_offset is not None else (page - 1) * page_size
    page_records, total_records, redactions, suppressed = _read_codex_session_records(
        matched_inventory.path,
        local_tz,
        include_tool_outline=bool(getattr(args, "include_tool_outline", True)),
        max_chars_per_record=int(getattr(args, "max_chars_per_record", 4000)),
        match_terms=args.match,
        page_offset=offset,
        page_limit=page_size,
    )
    pagination = build_pagination(
        total_records=total_records,
        page=page if raw_offset is None else None,
        page_size=page_size,
        offset=raw_offset,
        limit=page_size,
    )
    page = pagination["page"]
    total_pages = pagination["total_pages"]

    next_commands: list[str] = []
    if pagination["has_more"]:
        all_flag = " --all-codex-homes" if getattr(args, "all_codex_homes", False) else ""
        next_commands.append(
            f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
            f"--mode read --session-id {matched_inventory.session_id} "
            f"--page {page + 1} --page-size {page_size}{all_flag}"
        )

    collector_diagnostics = finalize_diagnostics(diagnostics, [])
    unclassified_siblings: list[str] = []
    for w in fw_warnings:
        if w.get("code") == "unclassified_codex_siblings" and isinstance(w.get("siblings"), list):
            unclassified_siblings.extend(str(s) for s in w["siblings"])
        collector_diagnostics["warnings"].append(
            {
                "code": str(w.get("code", "firewall")),
                "severity": str(w.get("severity", "info")),
                "source": "sessions",
                "message": str(w.get("message", "")),
            }
        )
    collector_diagnostics["siblings_not_scanned"] = siblings_not_scanned
    if unclassified_siblings:
        collector_diagnostics["unclassified_siblings"] = unclassified_siblings

    return {
        "schema_version": getattr(args, "schema", SCHEMA_VERSION),
        "mode": "read",
        "summary": {
            "harness": "codex",
            "status": collector_diagnostics["status"],
            "session_id": matched_inventory.session_id,
            "codex_home": matched_inventory.codex_home_label,
            "cwd": sanitize_display_path(matched_inventory.cwd),
            "total_records": total_records,
            "page": page,
            "total_pages": total_pages,
            "include_tool_outline": bool(getattr(args, "include_tool_outline", True)),
            "redactions": redactions,
            "records_suppressed": suppressed,
            "siblings_not_scanned": siblings_not_scanned,
        },
        "next_commands": next_commands,
        "collector": {
            "name": "codex-session-analysis",
            "version": COLLECTOR_VERSION,
            "script_sha256": current_script_sha256(),
            "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
            "generated_at_utc": iso_utc(now_dt),
        },
        "session": {
            "session_id": matched_inventory.session_id,
            "codex_home": matched_inventory.codex_home_label,
            "storage": "archived_zst" if is_zst_path(matched_inventory.path) else "live",
            "cwd": sanitize_display_path(matched_inventory.cwd),
            "file": sanitize_display_path(matched_inventory.path),
            "parent_session_id": matched_inventory.parent_session_id,
            "forked_from_id": matched_inventory.forked_from_id,
        },
        "pagination": pagination,
        "records": page_records,
        "diagnostics": collector_diagnostics,
    }


def build_payload(args: argparse.Namespace) -> dict[str, Any]:
    home = Path(args.home).expanduser()
    codex_home, active_homes, siblings_not_scanned, fw_warnings = _resolve_codex_homes_for_args(
        args, home
    )
    repo_roots = [Path(root).expanduser() for root in args.repo_root] if args.repo_root else default_repo_roots(home)
    notes_root = Path(args.notes_root).expanduser() if args.notes_root else home / "Obsidian"

    try:
        local_tz = resolve_timezone(args.timezone)
    except ValueError as exc:
        raise SystemExit(
            f"error: timezone data for {args.timezone!r} is not available. "
            "Run this script through uv, for example: "
            "uv run --no-project --with tzdata -- python extract_codex_session_evidence.py ..."
        ) from exc

    if not active_homes:
        raise SystemExit(
            f"error: Codex home {codex_home} is blocked by Layer-0 PII/sentinel policy."
        )

    if args.mode == "read":
        return _build_read_payload(
            args,
            home,
            codex_home,
            active_homes,
            siblings_not_scanned,
            fw_warnings,
            local_tz,
        )

    diagnostics = CollectorDiagnostics()
    sources = enabled_sources(args)
    for source_name in SOURCE_NAMES:
        if source_name not in sources:
            diagnostics.source(source_name).skip("source_filter")
    scope = resolve_scope(args, codex_home, local_tz)
    start = scope["start"]
    end = scope["end"]

    excluded_ids = {
        item.strip()
        for item in getattr(args, "exclude_session_id", [])
        if isinstance(item, str) and item.strip()
    }

    requested_scan_ids = (
        {scope["session_id"]}
        if args.scope == "session" and scope["session_id"]
        else None
    )
    scan_start = (
        datetime(1970, 1, 1, tzinfo=timezone.utc)
        if args.scope == "session" and not args.start
        else start
    )
    enable_pf = should_enable_prefilter(explicit_now=bool(args.now), start_utc=scan_start)

    archive_root = resolve_archive_root(
        store_root=codex_home,
        archive_dir=getattr(args, "archive_dir", None),
        no_archive=bool(getattr(args, "no_archive", False)),
        home=home if getattr(args, "_home_explicit", False) else None,
    )

    if "sessions" in sources:
        combined_inventories: list[SessionInventory] = []
        seen_paths: set[Path] = set()
        total_available = 0
        total_read = 0
        strategies: list[str] = []
        any_fallback = False
        homes_to_scan = active_homes
        if requested_scan_ids and len(active_homes) > 1:
            req_low = tuple(sid.lower() for sid in requested_scan_ids)
            matching_homes = [
                chome
                for chome in active_homes
                if any(
                    any(sid in strip_jsonl_suffix(p.name).lower() for sid in req_low)
                    for p in _discover_codex_session_paths(chome, archive_root)
                )
            ]
            if matching_homes:
                homes_to_scan = matching_homes
        cache_stats: dict[str, Any] = {"enabled": False, "hits": 0, "misses": 0, "writes": 0}
        history_pin_ids: set[str] = set()
        if args.mode == "locate" and "history" in sources and args.match:
            for chome in homes_to_scan:
                history_pin_ids.update(_history_in_range_session_ids(chome, scan_start, end, args.match))
        with SidecarIndexCache(
            harness="codex",
            store_root=codex_home,
            cache_path=Path(args.cache_path) if getattr(args, "cache_path", None) else None,
            disabled=bool(getattr(args, "no_cache", False)),
        ) as idx_cache:
            for chome in homes_to_scan:
                scan = build_session_inventory(
                    chome,
                    scan_start,
                    end,
                    requested_scan_ids,
                    diagnostics,
                    args.match if args.mode == "locate" else (),
                    enable_prefilter=enable_pf,
                    fast_locate=(args.mode == "locate"),
                    cache=idx_cache,
                    always_scan_session_ids=history_pin_ids,
                    archive_root=archive_root,
                )
                total_available += scan.files_available
                total_read += scan.files_read
                strategies.append(scan.strategy)
                any_fallback = any_fallback or scan.fallback_used
                for inv in scan.inventories:
                    if inv.path not in seen_paths:
                        seen_paths.add(inv.path)
                        combined_inventories.append(inv)
            cache_stats = idx_cache.stats()
        if excluded_ids:
            combined_inventories = [
                inv
                for inv in combined_inventories
                if not session_matches(inv.session_id, excluded_ids)
            ]
        # Preserve single-home strategy string cleanly when only 1 home was scanned.
        effective_strategy = strategies[0] if len(set(strategies)) == 1 else "multi_home:" + ",".join(sorted(set(strategies)))
        session_scan = SessionScanResult(
            combined_inventories,
            effective_strategy,
            tuple(sorted(requested_scan_ids or set())),
            total_available,
            total_read,
            any_fallback,
        )
    else:
        cache_stats = {"enabled": False, "hits": 0, "misses": 0, "writes": 0}
        session_scan = SessionScanResult(
            [], "source_filter", tuple(sorted(requested_scan_ids or set())), 0, 0, False
        )

    if args.scope == "local" and not scope["session_id"]:
        inferred = infer_session_id_from_inventory(
            session_scan.inventories,
            Path(scope["project_root"]),
        )
        if not inferred:
            inferred = infer_session_id_from_inventory(session_scan.inventories)
            if inferred:
                scope["warnings"].append(
                    "inferred session_id from latest session in range without cwd/project match"
                )
        if inferred:
            scope["session_id"] = inferred
            scope["warnings"].append(f"inferred session_id={inferred}")
        else:
            scope["warnings"].append(
                "could not infer a current Codex session_id for this scope"
            )
    elif args.scope == "session" and not scope["session_id"]:
        # Never silently guess an unrelated newest session when `--scope session` has no ID.
        scope["warnings"].append(
            "session scope requested without --session-id or CODEX_THREAD_ID; refusing to guess an unrelated session"
        )

    if args.scope == "session" and not args.start and scope["session_id"]:
        selected_for_start = next(
            (
                inventory
                for inventory in session_scan.inventories
                if session_matches(inventory.session_id, {scope["session_id"]})
            ),
            None,
        )
        if selected_for_start:
            session_started = parse_event_ts(selected_for_start.canonical.get("timestamp"))
            if session_started:
                start = session_started
                scope["start"] = start

    scope["session_scan"] = {
        "strategy": session_scan.strategy,
        "files_available": session_scan.files_available,
        "files_read": session_scan.files_read,
        "fallback_used": session_scan.fallback_used,
    }

    selected_session_ids: set[str] | None = None
    selected_repo_roots = repo_roots
    summary_terms: list[str] | None = None
    notes_terms: list[str] | None = None
    selected: list[SessionSelection] = []

    if args.scope == "global":
        scope["notes_mode"] = "all_in_range"
        selected = [
            full_session_selection(inventory, "time_range")
            for inventory in session_scan.inventories
            if inventory.metrics.events
        ]
    elif args.scope == "session":
        scope["notes_mode"] = "disabled"
        selected_session_ids = {scope["session_id"]} if scope["session_id"] else set()
        selected_repo_roots = [Path(scope["project_root"])]
        summary_terms = [Path(scope["project_root"]).name, scope["session_id"]]
        selected = [
            full_session_selection(inventory, "session_id")
            for inventory in session_scan.inventories
            if inventory.metrics.events
            and session_matches(inventory.session_id, selected_session_ids)
        ]
    elif args.scope == "project":
        scope["notes_mode"] = "project_terms"
        project_root = Path(scope["project_root"])
        selected = [
            selection
            for inventory in session_scan.inventories
            if inventory.metrics.events
            and (selection := project_session_selection(inventory, project_root))
            is not None
        ]
        selected_session_ids = {selection.inventory.session_id for selection in selected}
        selected_repo_roots = [Path(scope["project_root"])]
        summary_terms = [Path(scope["project_root"]).name]
        notes_terms = summary_terms
    else:
        scope["notes_mode"] = "project_terms"
        local_ids = {scope["session_id"]} if scope["session_id"] else set()
        project_root = Path(scope["project_root"])
        for inventory in session_scan.inventories:
            if not inventory.metrics.events:
                continue
            if session_matches(inventory.session_id, local_ids):
                selected.append(full_session_selection(inventory, "session_id"))
                continue
            project_selection = project_session_selection(inventory, project_root)
            if project_selection is not None:
                selected.append(project_selection)
                local_ids.add(inventory.session_id)
        selected_session_ids = local_ids
        selected_repo_roots = [Path(scope["project_root"])]
        summary_terms = [Path(scope["project_root"]).name, scope["session_id"]]
        notes_terms = summary_terms

    if "history" in sources:
        history: list[dict[str, Any]] = []
        session_windows = (
            None
            if args.scope in {"global", "session"}
            else history_windows_for_selections(selected)
        )
        for chome in active_homes:
            history.extend(
                collect_history(
                    chome,
                    start,
                    end,
                    local_tz,
                    args.prompt_preview_chars,
                    session_ids=selected_session_ids,
                    session_windows=session_windows,
                    match_terms=args.match if args.mode == "locate" else (),
                    diagnostics=diagnostics,
                )
            )
        if excluded_ids:
            history = [
                item
                for item in history
                if not session_matches(str(item.get("session_id") or ""), excluded_ids)
            ]
        history.sort(key=lambda item: str(item.get("local_time") or ""))
    else:
        history = []

    if args.mode == "locate":
        history_session_ids = {str(item["session_id"]) for item in history}
        selected = [
            selection
            for selection in selected
            if selection_locator_hits(selection)
            or any(
                session_matches(selection.inventory.session_id, {history_id})
                for history_id in history_session_ids
            )
        ]
    activity_events = activity_events_from_selections(selected)
    if not activity_events:
        activity_events = [
            {
                "timestamp": iso_utc(timestamp),
                "session_id": item["session_id"],
                "source": "history",
                "project": "",
                "cwd": "",
            }
            for item in history
            if (timestamp := parse_event_ts(item["local_time"])) is not None
        ]
    sessions = [session_from_selection(selection, local_tz) for selection in selected]
    if "rollout_summaries" in sources:
        rollout_summaries: list[dict[str, Any]] = []
        for chome in active_homes:
            rollout_summaries.extend(
                collect_rollout_summaries(
                    chome,
                    start,
                    end,
                    local_tz,
                    match_terms=(args.match if args.mode == "locate" else summary_terms),
                    diagnostics=diagnostics,
                )
            )
    else:
        rollout_summaries = []
    if "git" in sources:
        git_activity = collect_git(selected_repo_roots, start, end, diagnostics)
        if args.mode == "locate":
            git_activity = {
                repo: [
                    commit
                    for commit in commits
                    if matches_terms(
                        [
                            repo,
                            str(commit["subject"]),
                            str(commit["author"]["name"]),
                            str(commit["committer"]["name"]),
                        ],
                        args.match,
                    )
                ]
                for repo, commits in git_activity.items()
            }
            git_activity = {repo: commits for repo, commits in git_activity.items() if commits}
    else:
        git_activity = {}
    if "notes" not in sources:
        notes = []
    elif args.scope == "session":
        diagnostics.source("notes").skip("session_scope_unbound")
        notes = []
    else:
        notes = collect_notes(
            notes_root,
            start,
            end,
            local_tz,
            match_terms=(args.match if args.mode == "locate" else notes_terms),
            diagnostics=diagnostics,
            required=bool(args.notes_root),
        )
    work_time_estimate = estimate_work_time(activity_events, local_tz, args.activity_gap_minutes)
    collector_diagnostics = finalize_diagnostics(diagnostics, sessions)
    unclassified_siblings: list[str] = []
    for w in fw_warnings:
        if w.get("code") == "unclassified_codex_siblings" and isinstance(w.get("siblings"), list):
            unclassified_siblings.extend(str(s) for s in w["siblings"])
        collector_diagnostics["warnings"].append(
            {
                "code": str(w.get("code", "firewall")),
                "severity": str(w.get("severity", "info")),
                "source": "sessions",
                "message": str(w.get("message", "")),
            }
        )
    collector_diagnostics["siblings_not_scanned"] = siblings_not_scanned
    if unclassified_siblings:
        collector_diagnostics["unclassified_siblings"] = unclassified_siblings
    collector_diagnostics["cache"] = cache_stats
    locator = (
        build_locator_summary(selected, history, sources)
        if args.mode == "locate"
        else None
    )
    if locator is not None:
        locator["query"]["term_count"] = len(
            [term for term in args.match if term.strip()]
        )

    schema_ver = getattr(args, "schema", SCHEMA_VERSION)
    all_flag = " --all-codex-homes" if getattr(args, "all_codex_homes", False) else ""
    top_ids = (
        [c["session_id"] for c in locator["candidates"][:3]]
        if locator is not None
        else [s["session_id"] for s in sessions[:3]]
    )
    next_commands: list[str] = []
    if top_ids:
        next_commands.append(
            f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
            f"--mode read --session-id {top_ids[0]}{all_flag}"
        )

    collector_block = {
        "name": "codex-session-analysis",
        "version": COLLECTOR_VERSION,
        "script_sha256": current_script_sha256(),
        "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
        "generated_at_utc": iso_utc(parse_now(args.now, local_tz)),
    }
    range_block = {
        "timezone": args.timezone,
        "start_local": start.astimezone(local_tz).isoformat(timespec="minutes"),
        "end_local": end.astimezone(local_tz).isoformat(timespec="minutes"),
        "start_utc": start.isoformat(timespec="seconds"),
        "end_utc": end.isoformat(timespec="seconds"),
        "end_exclusive_utc": (end + timedelta(microseconds=1)).isoformat(timespec="seconds"),
    }
    scope_block = {
        key: value
        for key, value in scope.items()
        if key not in {"start", "end"}
    }
    paths_block = {
        "home": str(home),
        "codex_home": str(codex_home),
        "codex_homes_scanned": [str(h) for h in active_homes],
        "repo_roots": [str(root) for root in selected_repo_roots],
        "notes_root": str(notes_root),
    }

    if schema_ver == "3.0" and args.mode == "locate":
        return {
            "schema_version": "3.0",
            "mode": "locate",
            "summary": {
                "harness": "codex",
                "status": collector_diagnostics["status"],
                "candidate_count": locator["candidate_count"] if locator else 0,
                "top_session_ids": top_ids,
                "codex_homes_scanned": [h.name for h in active_homes],
                "siblings_not_scanned": siblings_not_scanned,
                "files_read": session_scan.files_read,
                "files_available": session_scan.files_available,
            },
            "next_commands": next_commands,
            "collector": collector_block,
            "machine": args.machine,
            "sources_enabled": [name for name in SOURCE_NAMES if name in sources],
            "scope": scope_block,
            "range": range_block,
            "paths": paths_block,
            "locator": locator,
            "diagnostics": collector_diagnostics,
        }

    payload: dict[str, Any] = {
        "schema_version": schema_ver,
        "mode": args.mode,
        "summary": {
            "harness": "codex",
            "status": collector_diagnostics["status"],
            "sessions_matched": len(sessions),
            "history_matched": len(history),
            "top_session_ids": top_ids,
            "codex_homes_scanned": [h.name for h in active_homes],
            "siblings_not_scanned": siblings_not_scanned,
        },
        "next_commands": next_commands,
        "collector": collector_block,
        "privacy": {
            "raw_prompts_included": False,
            "prompt_preview_policy": "suppress_secret_context",
            "redaction": "3-tier",
            "secret_context_previews_suppressed": sum(1 for item in history if item["preview_suppressed"]),
        },
        "machine": args.machine,
        "sources_enabled": [name for name in SOURCE_NAMES if name in sources],
        "scope": scope_block,
        "range": range_block,
        "paths": paths_block,
        "history": history,
        "sessions": sessions,
        "rollout_summaries": rollout_summaries,
        "git_activity": git_activity,
        "git_attribution": {
            "mode": "repository_evidence_only",
            "codex_attribution_inferred": False,
            "message": "Git activity is repository evidence only; commits are not automatically attributable to Codex.",
        },
        "notes": notes,
        "work_time_estimate": work_time_estimate,
        "diagnostics": collector_diagnostics,
        "locator": locator,
    }
    return payload


def emit_read_markdown(payload: dict[str, Any]) -> None:
    session = payload["session"]
    pag = payload["pagination"]
    print(f"# Codex Session Read: `{session['session_id']}`")
    print()
    print(
        f"- Home: `{session['codex_home']}` · cwd: `{session['cwd'] or '(unknown)'}` · "
        f"page {pag['page']}/{pag['total_pages']} ({pag['total_records']} records)"
    )
    print()
    for rec in payload["records"]:
        kind = rec["kind"]
        ts = rec.get("local_time") or rec.get("timestamp_utc") or ""
        if kind == "tool":
            t = rec["tool"]
            detail = t.get("cmd") or t.get("path") or ""
            ec = f" exit={t['exit_code']}" if "exit_code" in t else ""
            print(f"- [{ts}] **tool:{t['tool']}** ({t['kind']}) `{detail}`{ec}")
        else:
            print(f"### [{ts}] {kind.upper()} (L{rec['line']})")
            print()
            print(rec["text"])
            print()
    if payload.get("next_commands"):
        print(f"Next: `{payload['next_commands'][0]}`")


def emit_locator_markdown(payload: dict[str, Any]) -> None:
    locator = payload["locator"]
    collector = payload["collector"]
    report_range = payload["range"]
    print("# Codex Session Locator")
    print()
    print(
        f"- Provenance: schema v{payload['schema_version']}; {collector['name']} "
        f"{collector['version']}; `{collector['script_sha256']}`; coverage={payload['diagnostics']['status']}"
    )
    print(f"- Scope: {payload['scope']['effective']}")
    print(
        f"- Range: {report_range['start_local']} to {report_range['end_local']} "
        f"({report_range['timezone']})"
    )
    print(f"- Sources: {', '.join(locator['query']['sources'])}")
    print(
        f"- Query: {locator['query']['term_count']} term(s); terms intentionally omitted from metadata"
    )
    print(f"- Candidates: {locator['candidate_count']}")
    print()
    print("## Session And Task Candidates")
    print()
    if not locator["candidates"]:
        print("No session-backed candidates found.")
    for candidate in locator["candidates"]:
        print(
            f"- #{candidate['rank']} `{candidate['session_id']}`; cwd={candidate['cwd'] or '(unknown)'}; "
            f"match={candidate['scope_match']['reason']}; hits={candidate['hit_count']} "
            f"({', '.join(candidate['hit_kinds']) or 'history'})"
        )
        for task in candidate["tasks"]:
            print(
                f"  - task `{task['turn_id'] or '(unbound)'}` {task['start_utc']} to "
                f"{task['end_utc'] or '(open)'}; hits={task['hit_count']} "
                f"({', '.join(task['hit_kinds'])})"
            )
    for session_id in locator["history_only_session_ids"]:
        print(f"- `{session_id}`; history-only candidate")
    print()
    history_items = payload.get("history") or []
    print(f"## Matching Prompt Previews ({len(history_items)})")
    print()
    for item in history_items:
        if item["preview_suppressed"]:
            print(
                f"- {item['local_time']} session `{item['session']}` "
                "[secret-context; preview suppressed]"
            )
        else:
            print(f"- {item['local_time']} session `{item['session']}`: {item['text']}")
    print()
    summary_items = payload.get("rollout_summaries") or []
    print(f"## Matching Rollout Summaries ({len(summary_items)})")
    print()
    for item in summary_items:
        print(f"- {item['local_time']}: {item['title']} ({item['file']})")
    print()
    print(
        "Next step: choose a candidate session ID, then run evidence mode with "
        "`--scope session --session-id <id> --output <private-path>` or read mode with "
        "`--mode read --session-id <id>`."
    )


def emit_markdown(payload: dict[str, Any]) -> None:
    if payload.get("mode") == "read":
        emit_read_markdown(payload)
        return
    if payload.get("mode") == "locate":
        emit_locator_markdown(payload)
        return
    r = payload["range"]
    paths = payload["paths"]
    scope = payload["scope"]
    collector = payload["collector"]
    diagnostics = payload["diagnostics"]
    print("# Codex Activity Evidence Pack")
    print()
    print(
        f"- Contract: schema v{payload['schema_version']}; collector {collector['name']} "
        f"{collector['version']}; script SHA-256 `{collector['script_sha256']}`"
    )
    print(f"- Coverage: {diagnostics['status']}")
    print(f"- Machine: {payload['machine']}")
    print(f"- Scope: {scope['effective']}")
    print(f"- Scope cwd: {scope['cwd']}")
    print(f"- Scope project root: {scope['project_root']}")
    if scope.get("session_id"):
        print(f"- Scope session: {scope['session_id']}")
    print(f"- Local range: {r['start_local']} to {r['end_local']} ({r['timezone']})")
    print(f"- UTC range: {r['start_utc']} to {r['end_utc']}")
    print(f"- Codex home: {paths['codex_home']}")
    print(f"- Repo roots: {', '.join(paths['repo_roots'])}")
    print(f"- Notes root: {paths['notes_root']}")
    print(
        "- Safety: secret-context prompt previews are suppressed. Remaining previews and commit subjects are redacted "
        "heuristically; this is evidence, not a raw archive."
    )
    print(f"- Git attribution: {payload['git_attribution']['message']}")
    print("- Activity interpretation: coverage is non-additive and is not time tracking; project rows may overlap.")
    for warning in scope.get("warnings", []):
        print(f"- Warning: {warning}")
    print()

    estimate = payload["work_time_estimate"]
    print("## Codex Activity Coverage By Day")
    print()
    print(f"Method: {estimate['method']}")
    for warning in estimate["warnings"]:
        print(f"- {warning['severity'].title()} [{warning['code']}]: {warning['message']}")
    print()
    if estimate["by_day"]:
        print("| Day | First event | Last event | Span h | Active estimate h | Events |")
        print("| --- | --- | --- | ---: | ---: | ---: |")
        for item in estimate["by_day"]:
            print(
                f"| {item['day']} | {item['start']} | {item['end']} | "
                f"{item['span_hours']:.2f} | {item['active_hours_estimate']:.2f} | {item['events']} |"
            )
    else:
        print("No activity events found for this scope/range.")
    print()

    print("## Codex Activity Coverage By Project")
    print()
    if estimate["by_project"]:
        print("| Project | First event | Last event | Span h | Active estimate h | Events |")
        print("| --- | --- | --- | ---: | ---: | ---: |")
        for item in estimate["by_project"]:
            print(
                f"| {item['project']} | {item['start']} | {item['end']} | "
                f"{item['span_hours']:.2f} | {item['active_hours_estimate']:.2f} | {item['events']} |"
            )
    else:
        print("No project-attributed activity events found for this scope/range.")
    print()

    history = payload["history"]
    print(f"## User Prompt Index ({len(history)})")
    for item in history:
        if item["preview_suppressed"]:
            print(f"- {item['local_time']} session `{item['session']}` [secret-context; preview suppressed]")
        else:
            print(f"- {item['local_time']} session `{item['session']}`: {item['text']}")
    print()

    sessions = payload["sessions"]
    print(f"## Codex Sessions ({len(sessions)})")
    for item in sessions:
        parent = item["parent_session_id"] or "none"
        forked_from = item["forked_from_session_id"] or "none"
        print(
            f"- `{item['session']}` {item['first_event']} to {item['last_event']}: "
            f"{item['cwd'] or '(no cwd)'}; events={item['events']}, user={item['user_events']}, "
            f"tool-call records={item['tool_call_records']}, tool-invocation estimate={item['tool_invocations_estimate']}, "
            f"unresolved tool records={item['unresolved_tool_call_records']}, match={item['match_reason']}, "
            f"task-scope={item['task_scope']['mode']} ({item['task_scope']['matched_tasks']} matched), "
            f"parent={parent}, forked-from={forked_from}"
        )
    print()

    summaries = payload["rollout_summaries"]
    print(f"## Rollout Summaries ({len(summaries)})")
    for item in summaries:
        print(f"- {item['local_time']}: {item['title']} ({item['file']})")
    print()

    git_activity = payload["git_activity"]
    total_commits = sum(len(commits) for commits in git_activity.values())
    print(f"## Git Activity ({len(git_activity)} repos, {total_commits} commits)")
    print()
    print(payload["git_attribution"]["message"])
    for repo, commits in git_activity.items():
        print(f"### {repo}")
        for commit in commits:
            author = commit["author"]
            committer = commit["committer"]
            attribution = f"author={author['name']} <{author['email']}>"
            if (author["name"], author["email"]) != (committer["name"], committer["email"]):
                attribution += f"; committer={committer['name']} <{committer['email']}>"
            print(f"- {commit['date']} `{commit['hash']}` {commit['subject']} ({attribution})")
        print()

    print("## Collector Diagnostics")
    print()
    print("| Source | Status | Files read/considered | Scans | Lines | Records | Malformed | Non-object | Schema errors | Invalid time | Unknown | I/O | Command | Timeouts |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for source, item in diagnostics["sources"].items():
        print(
            f"| {source} | {item['status']} | {item['files_read']}/{item['files_considered']} | "
            f"{item['scan_passes']} | {item['lines_seen']} | {item['records_read']} | {item['malformed_records']} | "
            f"{item['non_object_records']} | {item['schema_errors']} | {item['invalid_timestamps']} | {item['unknown_records']} | "
            f"{item['io_errors']} | {item['command_errors']} | {item['timeouts']} |"
        )
    for warning in diagnostics["warnings"]:
        print(f"- {warning['severity'].title()} [{warning['code']}] ({warning['source']}): {warning['message']}")
    for source, item in diagnostics["sources"].items():
        if item["unknown_record_types"]:
            counts = ", ".join(f"`{name}` {count}" for name, count in item["unknown_record_types"].items())
            print(f"- Unknown {source} record types: {counts}")
    print()

    notes = payload["notes"]
    if scope.get("notes_mode") == "disabled":
        print("## Obsidian Notes (not scanned)")
        print()
        print("Notes were not scanned because session scope has no strict session-to-note binding.")
    else:
        print(f"## Obsidian Notes ({len(notes)})")
        for item in notes:
            print(f"- {item['local_time']}: {item['file']}")


def _render_output_text(output_format: str, payload: dict[str, Any]) -> str:
    if output_format == "json":
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        emit_markdown(payload)
    return buf.getvalue()


def write_private_output(
    output_path: Path,
    output_format: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    text = _render_output_text(output_format, payload)
    return atomic_write_text(output_path.expanduser(), text, mode=0o600)


def main() -> int:
    args = parse_args()
    payload = build_payload(args)
    rendered = _render_output_text(args.format, payload)

    mode = payload.get("mode", args.mode)
    diag = payload.get("diagnostics") or {}
    status = str(diag.get("status") or "complete")
    warnings_count = len(diag.get("warnings") or [])
    siblings = diag.get("siblings_not_scanned") or []
    next_cmds = payload.get("next_commands") or []
    if mode == "read":
        pag = payload.get("pagination") or {}
        window_label = f"page={pag.get('page', 1)}/{pag.get('total_pages', 1)}"
        matched_count = int(pag.get("total_records") or 0)
        top_ids = [str((payload.get("session") or {}).get("session_id") or "")]
    else:
        rng = payload.get("range") or {}
        window_label = f"{rng.get('start_local', '')}..{rng.get('end_local', '')}"
        summary = payload.get("summary") or {}
        matched_count = int(summary.get("candidate_count", summary.get("sessions_matched", 0)))
        top_ids = list(summary.get("top_session_ids") or [])

    summary_lines = build_summary_lines(
        harness="codex",
        mode=str(mode),
        status=status,
        window_label=window_label,
        matched_count=matched_count,
        top_ids=top_ids,
        warnings_count=warnings_count,
        output_path=Path(args.output).expanduser() if args.output else None,
        bytes_written=len(rendered.encode("utf-8")),
        siblings_not_scanned=siblings,
        next_command=next_cmds[0] if next_cmds else None,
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
