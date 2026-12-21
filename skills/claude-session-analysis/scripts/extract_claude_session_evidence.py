#!/usr/bin/env python3
"""Read-only, streaming Claude Code evidence collector. Python 3.12+; stdlib only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, time, timedelta, timezone
from functools import lru_cache
from itertools import pairwise
from pathlib import Path, PurePosixPath, PureWindowsPath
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
    emit_cli_output,
    file_contains_any_ascii_term,
    format_iso_utc,
    is_blocked_store_path,
    is_jsonl_or_zst_path,
    is_null_byte_corrupted,
    is_zst_path,
    loads_json,
    open_binary_maybe_zst,
    parse_iso_timestamp,
    read_bytes_maybe_zst,
    redact_record_text,
    redact_text,
    resolve_archive_root,
    resolve_strict_local_datetime,
    resolve_timezone,
    sanitize_display_path,
    sanitize_text,
    should_enable_prefilter,
    should_suppress_record,
    strip_jsonl_suffix,
    summarize_tool_call,
)

SCHEMA_VERSION = "2.0"
COLLECTOR_VERSION = "2.1.0"
SCRIPT_PATH = Path(__file__).resolve()
SOURCES = ("history", "sessions", "subagents", "git", "notes")
UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$", re.IGNORECASE)
KNOWN_TYPES = {
    "user",
    "assistant",
    "system",
    "attachment",
    "mode",
    "permission-mode",
    "atis-latch",
    "file-history-snapshot",
    "file-history-delta",
    "last-prompt",
    "ai-title",
    "custom-title",
    "agent-name",
    "queue-operation",
    "cost-state",
    "pr-link",
    "continued-in",
    "fork-context-ref",
    "summary",
    "progress",
    # Artifact synchronization metadata, not conversation/result evidence.
    "frame-link",
    "artifact-comment-monitor",
    "artifact-autoreact-ledger",
    # Claude Code 2.1.296+ wire/telemetry/bridge metadata types.
    "api-request",
    "api-request-blob",
    "api-request-shape",
    "data-flow-records",
    "data-flow-incomplete",
    "bridge-session",
    "derived-from",
    "session-owner",
    "tools-used",
}
FAST_SKIP_TYPE_MARKERS = (
    b'"type":"api-request-blob"',
    b'"type": "api-request-blob"',
    b'"type":"api-request-shape"',
    b'"type": "api-request-shape"',
    b'"type":"api-request"',
    b'"type": "api-request"',
    b'"type":"data-flow-records"',
    b'"type": "data-flow-records"',
    b'"type":"data-flow-incomplete"',
    b'"type": "data-flow-incomplete"',
)
LOCATE_SKIP_TYPE_MARKERS = FAST_SKIP_TYPE_MARKERS + (
    b'"type":"attachment"',
    b'"type": "attachment"',
    b'"type":"progress"',
    b'"type": "progress"',
    b'"type":"file-history-snapshot"',
    b'"type": "file-history-snapshot"',
    b'"type":"file-history-delta"',
    b'"type": "file-history-delta"',
    b'"type":"queue-operation"',
    b'"type": "queue-operation"',
    b'"type":"artifact-autoreact-ledger"',
    b'"type": "artifact-autoreact-ledger"',
    b'"type":"artifact-comment-monitor"',
    b'"type": "artifact-comment-monitor"',
    b'"type":"frame-link"',
    b'"type": "frame-link"',
    b'"type":"tool_result"',
    b'"type": "tool_result"',
)
_FAST_SKIP_RE = re.compile(b"|".join(re.escape(m) for m in FAST_SKIP_TYPE_MARKERS))
_LOCATE_SKIP_RE = re.compile(b"|".join(re.escape(m) for m in LOCATE_SKIP_TYPE_MARKERS))
KNOWN_SYSTEM = {
    "turn_duration",
    "compact_boundary",
    "away_summary",
    "informational",
    "local_command",
    "scheduled_task_fire",
    "agents_killed",
    "stop_hook_summary",
    "api_error",
    "retry",
    "notification",
    "init",
    "model_refusal_fallback",
    "bridge_status",
}
MAX_LINE_BYTES = 16 * 1024 * 1024
MAX_REFS = 24
MAX_FILES_PER_TURN = 100


def sanitize(value: str) -> str:
    return sanitize_text(value)


def preview(value: str, limit: int) -> tuple[str, bool]:
    suppressed_t2, _ = should_suppress_record(value)
    if suppressed_t2:
        return "", True
    redacted, _ = redact_text(value)
    return " ".join(redacted.split())[:limit], False


def _find_uuid_ancestor(path: Path) -> str | None:
    for parent in path.parents:
        if UUID_RE.fullmatch(parent.name):
            return parent.name.lower()
    return None


def _file_contains_any_ascii_term(path: Path, lowered_terms: tuple[str, ...]) -> bool:
    return file_contains_any_ascii_term(path, lowered_terms)


def _workflow_agent_id(path: Path, session_dir: Path) -> str:
    """Namespace workflow agents as `wf/<wf_id>/<agent_id>` so they never collide with flat subagents."""
    base_id = strip_jsonl_suffix(path.name).removeprefix("agent-")
    try:
        rel_parts = path.relative_to(session_dir).parts
    except ValueError:
        return base_id
    if "workflows" in rel_parts:
        wf_idx = rel_parts.index("workflows")
        if wf_idx + 1 < len(rel_parts) - 1:
            wf_id = rel_parts[wf_idx + 1]
            return f"wf/{wf_id}/{base_id}"
    return base_id


def safe_name(value: Any, fallback: str = "unknown") -> str:
    return sanitize(value[:200]) if isinstance(value, str) else fallback


def path_kind(value: str) -> type[PureWindowsPath | PurePosixPath]:
    return (
        PureWindowsPath
        if re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith("\\\\")
        else PurePosixPath
    )


@lru_cache(maxsize=4096)
def normalized(value: str, cwd: str = "") -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("~")
        or any(c in value for c in ("$", "`", "\x00", "\n"))
    ):
        return None
    kind = path_kind(value if path_kind(value)(value).is_absolute() else cwd)
    p = kind(value)
    if not p.is_absolute():
        if not cwd or not kind(cwd).is_absolute():
            return None
        p = kind(cwd) / p
    parts: list[str] = []
    for part in p.parts:
        if part == "..":
            if len(parts) > 1:
                parts.pop()
        elif part != ".":
            parts.append(part)
    return str(kind(*parts))


def under(value: str, root: str) -> bool:
    left, right = normalized(value), normalized(root)
    if left is None or right is None or path_kind(left) is not path_kind(right):
        return False
    try:
        path_kind(left)(left).relative_to(path_kind(right)(right))
        return True
    except ValueError:
        return False


def utc(ts: datetime) -> str:
    return format_iso_utc(ts, timespec="milliseconds")


def event_time(value: Any, *, history: bool = False) -> datetime | None:
    return parse_iso_timestamp(
        value,
        allow_naive_utc=False,
        epoch_unit="milliseconds" if history else "none",
    )


def local_datetime(value: str, tz: ZoneInfo) -> datetime:
    try:
        return resolve_strict_local_datetime(value, tz)
    except ValueError as exc:
        raise ValueError("ambiguous_or_nonexistent_local_time") from exc


def git_root(value: str) -> str | None:
    if path_kind(value) is PureWindowsPath and os.name != "nt":
        return None
    path = Path(value)
    for candidate in (path, *path.parents):
        if (candidate / ".git").exists():
            return str(candidate)
    return None


@dataclass
class Diagnostic:
    status: str = "ok"
    counts: Counter[str] = field(default_factory=Counter)
    codes: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    skipped_reason: str = ""

    def warn(self, code: str, *, partial: bool = True) -> None:
        self.codes.add(code)
        if partial and self.status != "skipped":
            self.status = "partial"

    def skip(self, reason: str) -> None:
        self.status, self.skipped_reason = "skipped", reason

    def as_dict(self) -> dict[str, Any]:
        counters = {
            key: self.counts[key]
            for key in (
                "files_considered",
                "files_read",
                "transcript_files_read",
                "scan_passes",
                "lines_seen",
                "records_read",
                "malformed_records",
                "non_object_records",
                "invalid_timestamps",
                "unknown_records",
                "schema_errors",
                "io_errors",
                "duplicate_records",
                "oversized_records",
                "fast_skipped_records",
                "null_byte_corrupted_files",
                "command_errors",
                "timeouts",
            )
        }
        return {
            "status": self.status,
            **counters,
            "warnings": sorted(self.codes),
            "skipped_reason": self.skipped_reason,
        }


@dataclass
class FileInfo:
    path: Path
    session_id: str
    agent_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    declared_ids: set[str] = field(default_factory=set)
    cwds: set[str] = field(default_factory=set)
    versions: set[str] = field(default_factory=set)
    types: Counter[str] = field(default_factory=Counter)
    duplicate_records: int = 0
    first: datetime | None = None
    last: datetime | None = None
    background: bool = False
    compact_boundaries: int = 0
    identity_conflict: bool = False
    title_hits: int = 0
    records_in_range: int = 0
    aliases: list[dict[str, str]] = field(default_factory=list)
    record_session_ids_in_range: set[str] = field(default_factory=set)

    @property
    def session_ids(self) -> set[str]:
        return {self.session_id} | {a["session_id"] for a in self.aliases}


@dataclass
class Slice:
    counts: Counter[str] = field(default_factory=Counter)
    tools: Counter[str] = field(default_factory=Counter)
    timestamps: list[float] = field(default_factory=list)
    files: set[str] = field(default_factory=set)
    refs: list[dict[str, Any]] = field(default_factory=list)
    events: dict[bytes, tuple[str, float, str]] = field(default_factory=dict)
    reader_lines: dict[str, set[int]] = field(default_factory=dict)

    def observe(
        self,
        kind: str,
        ts: datetime,
        ref: dict[str, Any],
        tool: str = "",
        file: str = "",
    ) -> None:
        identity = f"{ref['file']}:{ref['line']}:{kind}:{ref.get('tool_use_id', '')}:{ref.get('block_index', '')}"
        key = hashlib.blake2b(identity.encode(), digest_size=16).digest()
        if key in self.events:
            return
        self.events[key] = (kind, ts.timestamp(), tool)
        self.reader_lines.setdefault(ref["file"], set()).add(ref["line"])
        self.counts[kind] += 1
        if tool:
            self.tools[tool] += 1
        if kind in {
            "human_prompt",
            "tool_call",
            "assistant_text",
            "agent_prompt",
            "scheduled",
            "peer",
        }:
            self.timestamps.append(ts.timestamp())
        if file and len(self.files) < MAX_FILES_PER_TURN:
            self.files.add(file)
        if len(self.refs) < MAX_REFS:
            self.refs.append(ref)


@dataclass
class Turn:
    id: str
    session_id: str
    agent_id: str
    origin: str
    origin_confidence: str
    prompt_cwd: str
    prompt_ref: dict[str, Any] | None
    prompt_timestamp: datetime | None
    prompt_preview: str = ""
    preview_suppressed: bool = False
    slices: dict[str, Slice] = field(default_factory=dict)
    result_preview: str = ""
    result_ref: dict[str, Any] | None = None
    text_suppressed: bool = False
    result_cwd: str = ""
    result_timestamp: datetime | None = None
    context_refs: list[dict[str, Any]] = field(default_factory=list)
    unbound_parent: bool = False
    lineage_tainted: bool = False


def text_blocks(record: dict[str, Any]) -> str:
    msg = record.get("message", {})
    content = msg.get("content", []) if isinstance(msg, dict) else []
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "")
            for b in content
            if isinstance(b, dict)
            and b.get("type") == "text"
            and isinstance(b.get("text"), str)
        )
    return ""


def blocks(record: dict[str, Any]) -> list[dict[str, Any]]:
    msg = record.get("message", {})
    content = msg.get("content", []) if isinstance(msg, dict) else []
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return (
        [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
    )


def origin(record: dict[str, Any], is_agent: bool) -> tuple[str, str]:
    if any(b.get("type") == "tool_result" for b in blocks(record)):
        return "tool_result", "explicit"
    if record.get("isCompactSummary"):
        return "compaction_summary", "explicit"
    turn_origin = record.get("turnOrigin")
    if turn_origin is not None and not isinstance(turn_origin, str):
        return "unknown", "uncertain"
    prompt_source = record.get("promptSource")
    if prompt_source is not None and not isinstance(prompt_source, str):
        return "unknown", "uncertain"
    if turn_origin in {"task_notification", "auto_continuation", "peer", "scheduled"}:
        return str(turn_origin), "explicit"
    if record.get("scheduledTaskId") or record.get("scheduledFireId"):
        return "scheduled", "explicit"
    if record.get("isMeta") or record.get("promptSource") == "system":
        return "meta", "explicit"
    if is_agent or record.get("isSidechain"):
        return "agent_prompt", "explicit"
    if turn_origin == "human" or record.get("promptSource") in {"typed", "queued"}:
        return "human", "explicit"
    if turn_origin:
        return "unknown", "uncertain"
    text = text_blocks(record).lstrip()
    markers = {
        "<task-notification": "task_notification",
        "<scheduled-wakeup": "scheduled",
        "<background-task": "auto_continuation",
        "<teammate-message": "peer",
        "[Request interrupted": "interruption",
        "<local-command": "local_command",
        "<command-name>": "local_command",
    }
    for marker, label in markers.items():
        if text.startswith(marker):
            return label, "heuristic"
    return ("human", "heuristic") if text else ("unknown", "uncertain")


def tool_paths(
    name: str, arguments: Any, cwd: str
) -> tuple[list[str], list[str], bool]:
    """Parse static paths only. Never execute or expand transcript code."""
    if not isinstance(arguments, dict):
        return [], [], True
    paths: list[str] = []
    workdirs: list[str] = []
    uncertain = False
    for key in ("file_path", "path", "cwd", "workdir"):
        value = arguments.get(key)
        if isinstance(value, str):
            resolved = normalized(value, cwd)
            if resolved:
                (workdirs if key in {"cwd", "workdir"} else paths).append(resolved)
            else:
                uncertain = True
    if name == "Bash":
        command = arguments.get("command")
        if not isinstance(command, str):
            return paths, workdirs, True
        if not re.search(r"\bcd\s|\bgit\s+-C\s", command):
            return paths, workdirs, any(mark in command for mark in ("$", "`"))
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            return paths, workdirs, True
        current = cwd
        for index, token in enumerate(tokens[:-1]):
            if token == "cd" and (
                index == 0 or tokens[index - 1] in {"&&", ";", "||", "\n"}
            ):
                target = normalized(tokens[index + 1], current)
                if target:
                    workdirs.append(target)
                    current = target
                else:
                    uncertain = True
            if token == "git" and tokens[index + 1] == "-C" and index + 2 < len(tokens):
                target = normalized(tokens[index + 2], current)
                if target:
                    workdirs.append(target)
                else:
                    uncertain = True
        if any(mark in command for mark in ("$", "`")):
            uncertain = True
    return paths, workdirs, uncertain


class Collector:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        try:
            self.tz = resolve_timezone(args.timezone)
        except ValueError as exc:
            raise ZoneInfoNotFoundError(args.timezone) from exc
        self.end = (
            local_datetime(args.now, self.tz)
            if args.now
            else datetime.now(timezone.utc)
        )
        if args.end:
            self.end = local_datetime(args.end, self.tz)
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.end):
                day = datetime.fromisoformat(args.end).date() + timedelta(days=1)
                self.end = local_datetime(day.isoformat(), self.tz)
        local_end = self.end.astimezone(self.tz)
        start_defaults = {
            "today-yesterday": datetime.combine(
                local_end.date() - timedelta(days=1), time.min
            ),
            "today": datetime.combine(local_end.date(), time.min),
            "last-7-days": local_end.replace(tzinfo=None) - timedelta(days=7),
        }
        self.start = local_datetime(
            args.start or start_defaults[args.default_range].isoformat(), self.tz
        )
        if self.start >= self.end:
            raise ValueError("invalid_time_range")
        self.home = Path(args.home).expanduser().resolve()
        env_claude = (
            os.environ.get("CLAUDE_CONFIG_DIR")
            if not getattr(args, "_home_explicit", True)
            else None
        )
        self.root = (
            Path(args.claude_home or env_claude or self.home / ".claude")
            .expanduser()
            .resolve()
        )
        if is_blocked_store_path(self.root):
            raise ValueError("blocked_store_path")
        self.project = normalized(args.project_root or git_root(args.cwd) or args.cwd)
        if self.project is None:
            raise ValueError("invalid_project_root")
        self.enabled = (
            set(args.sources.split(","))
            if args.sources
            else {"history", "sessions", "subagents"}
        )
        if not args.sources and args.mode == "evidence":
            self.enabled.add("git")
        self.diag = {name: Diagnostic() for name in SOURCES}
        for name in SOURCES:
            if name not in self.enabled:
                self.diag[name].skip("source_filter")
        if args.scope == "session" and "notes" in self.enabled:
            self.diag["notes"].skip("session_scope_unbound")
        self.files: list[FileInfo] = []
        self.turns: list[Turn] = []
        self.history: list[dict[str, Any]] = []
        self.manifest: list[dict[str, Any]] = []
        self.relationships: list[dict[str, Any]] = []
        self.seen: set[bytes] = set()
        self.tool_owners: dict[str, Turn] = {}
        self.tool_call_refs: dict[str, dict[str, Any]] = {}
        self.seen_calls: set[str] = set()
        self.seen_results: set[str] = set()
        self.api_ids: set[str] = set()
        self.unresolved: Counter[str] = Counter()
        self.scan_mode = "full_inventory"
        self.selected_id = ""
        self.matches = tuple(term.casefold() for term in args.match)
        self.hit_turns: Counter[str] = Counter()
        self.hit_history: set[int] = set()
        self.metadata_cache: dict[str, dict[str, Any]] = {}
        self.unselected_sources: list[dict[str, str]] = []
        self.workflow_journals: list[dict[str, Any]] = []
        self.non_interactive_meta_only: list[dict[str, Any]] = []
        self._pruned_file_pool: dict[str, list[FileInfo]] = {}
        self._all_main_sids: set[str] = set()
        self.prefilter_stats: dict[str, Any] = {
            "enabled": False,
            "candidates_total": 0,
            "candidates_kept": 0,
            "byte_term_skipped": 0,
            "cache_skipped": 0,
            "pulled_in_1hop": 0,
        }
        self._cache_hit_paths: set[str] = set()
        self._last_scan_match_truncated = False
        self.archive_root = resolve_archive_root(
            store_root=self.root,
            archive_dir=getattr(args, "archive_dir", None),
            no_archive=bool(getattr(args, "no_archive", False)),
            home=self.home if getattr(args, "_home_explicit", False) else None,
        )
        self.cache = SidecarIndexCache(
            harness="claude",
            store_root=self.root,
            cache_path=Path(args.cache_path) if getattr(args, "cache_path", None) else None,
            disabled=bool(getattr(args, "no_cache", False)),
        )

    def in_range(self, ts: datetime | None) -> bool:
        return ts is not None and self.start <= ts < self.end

    def matches_text(self, value: str) -> bool:
        return bool(
            self.matches and any(term in value.casefold() for term in self.matches)
        )

    def records(
        self, path: Path, source: str, *, transcript: bool = False
    ) -> Iterator[tuple[int, dict[str, Any]]]:
        diagnostic = self.diag[source]
        resolved = str(path.resolve())
        if resolved in diagnostic.paths:
            raise ValueError("duplicate_source_pass")
        diagnostic.paths.add(resolved)
        diagnostic.counts["files_considered"] += 1
        need_hash = self.args.mode != "locate"
        digest = hashlib.sha256() if need_hash else None
        read_bytes = 0
        count = 0
        compressed = is_zst_path(path)
        try:
            initial = path.stat()
            with open_binary_maybe_zst(path) as handle:
                if not compressed:
                    initial = os.fstat(handle.fileno())
                diagnostic.counts["files_read"] += 1
                diagnostic.counts["scan_passes"] += 1
                if transcript:
                    diagnostic.counts["transcript_files_read"] += 1
                remaining: int | None = None if compressed else initial.st_size
                null_corrupted = False
                while remaining is None or remaining > 0:
                    read_limit = (
                        MAX_LINE_BYTES + 1
                        if remaining is None
                        else min(remaining, MAX_LINE_BYTES + 1)
                    )
                    raw = handle.readline(read_limit)
                    if not raw:
                        if remaining is not None and remaining > 0:
                            diagnostic.warn("source_shrank_during_read")
                        break
                    if remaining is not None:
                        remaining -= len(raw)
                    read_bytes += len(raw)
                    if digest is not None:
                        digest.update(raw)
                    count += 1
                    diagnostic.counts["lines_seen"] += 1
                    if count == 1 and is_null_byte_corrupted(raw):
                        null_corrupted = True
                        diagnostic.counts["null_byte_corrupted_files"] += 1
                        diagnostic.warn("null_byte_corrupted_file", partial=False)
                        if digest is not None:
                            while remaining is None or remaining > 0:
                                chunk = handle.read(
                                    65536 if remaining is None else min(remaining, 65536)
                                )
                                if not chunk:
                                    break
                                if remaining is not None:
                                    remaining -= len(chunk)
                                read_bytes += len(chunk)
                                digest.update(chunk)
                        break
                    if len(raw) > MAX_LINE_BYTES:
                        diagnostic.counts["oversized_records"] += 1
                        diagnostic.warn("oversized_record_skipped")
                        while (remaining is None or remaining > 0) and not raw.endswith(b"\n"):
                            raw = handle.readline(
                                MAX_LINE_BYTES
                                if remaining is None
                                else min(remaining, MAX_LINE_BYTES)
                            )
                            if not raw:
                                break
                            if remaining is not None:
                                remaining -= len(raw)
                            read_bytes += len(raw)
                            if digest is not None:
                                digest.update(raw)
                        continue
                    if not raw.strip():
                        continue
                    skip_re = (
                        _LOCATE_SKIP_RE
                        if self.args.mode == "locate"
                        else _FAST_SKIP_RE
                    )
                    if transcript and (
                        skip_re.search(raw, 0, min(len(raw), 1024)) is not None
                        or (
                            len(raw) > 1024
                            and skip_re.search(raw, len(raw) - 512) is not None
                        )
                    ):
                        diagnostic.counts["records_read"] += 1
                        diagnostic.counts["fast_skipped_records"] += 1
                        continue
                    if (
                        transcript
                        and self.args.mode == "locate"
                        and self.args.match
                        and count > 5
                        and len(raw) > 8192
                        and all(m.isascii() for m in self.args.match)
                    ):
                        raw_lower = raw.lower()
                        if not any(
                            m.lower().encode("utf-8") in raw_lower
                            for m in self.args.match
                        ) and b'"custom-title"' not in raw[:512] and b'"ai-title"' not in raw[:512]:
                            diagnostic.counts["records_read"] += 1
                            diagnostic.counts["fast_skipped_records"] += 1
                            self._last_scan_match_truncated = True
                            continue
                    try:
                        record = loads_json(raw)
                    except (ValueError, UnicodeError):
                        diagnostic.counts["malformed_records"] += 1
                        diagnostic.warn(
                            "incomplete_tail"
                            if (remaining == 0) and not raw.endswith(b"\n")
                            else "malformed_record"
                        )
                        continue
                    if not isinstance(record, dict):
                        diagnostic.counts["non_object_records"] += 1
                        diagnostic.warn("non_object_record")
                        continue
                    diagnostic.counts["records_read"] += 1
                    yield count, record
                after_fd = None if compressed else os.fstat(handle.fileno())
            after_path = path.stat()
            if compressed:
                same_inode = (
                    initial.st_ino == after_path.st_ino
                    and initial.st_dev == after_path.st_dev
                )
                appended_only = False
                mutated_or_replaced = (
                    (not same_inode)
                    or (after_path.st_size != initial.st_size)
                    or (after_path.st_mtime_ns != initial.st_mtime_ns)
                )
            else:
                assert after_fd is not None
                same_inode = (
                    initial.st_ino == after_fd.st_ino == after_path.st_ino
                    and initial.st_dev == after_fd.st_dev == after_path.st_dev
                )
                appended_only = (
                    same_inode
                    and after_path.st_size > read_bytes
                    and after_path.st_size >= initial.st_size
                )
                mutated_or_replaced = (not same_inode) or (after_path.st_size < read_bytes) or (
                    after_path.st_size == initial.st_size
                    and after_path.st_mtime_ns != initial.st_mtime_ns
                )
            if mutated_or_replaced:
                diagnostic.warn("source_changed_during_read")
            elif appended_only:
                diagnostic.warn("source_appended_during_read", partial=False)
            if need_hash and digest is not None:
                self.manifest.append(
                    {
                        "source": source,
                        "file": sanitize_display_path(resolved),
                        "sha256_read_bytes": digest.hexdigest(),
                        "bytes_read": read_bytes,
                        "initial_size": initial.st_size,
                        "initial_mtime_ns": initial.st_mtime_ns,
                        "changed_during_read": mutated_or_replaced,
                        "mutated_or_replaced_during_read": mutated_or_replaced,
                        "appended_only_during_read": appended_only,
                        "null_byte_corrupted": null_corrupted,
                        "lines_seen": count,
                    }
                )
        except OSError:
            diagnostic.counts["io_errors"] += 1
            diagnostic.warn("source_io_error")
            if not diagnostic.counts["files_read"]:
                diagnostic.status = "unavailable"

    def ref(self, info: FileInfo, line: int, record: dict[str, Any]) -> dict[str, Any]:
        disp = getattr(info, "_display_path", None)
        if disp is None:
            disp = sanitize_display_path(str(info.path))
            setattr(info, "_display_path", disp)
        return {
            "file": disp,
            "line": line,
            "record_uuid": safe_name(record.get("uuid"), ""),
            "type": safe_name(record.get("type")),
        }

    def metadata(self, path: Path) -> dict[str, Any]:
        diagnostic = self.diag["subagents"]
        resolved = str(path.resolve())
        if resolved in self.metadata_cache:
            return self.metadata_cache[resolved]
        self.metadata_cache[resolved] = {}
        diagnostic.counts["files_considered"] += 1
        try:
            size = path.stat().st_size
            if size > 1024 * 1024:
                diagnostic.warn("oversized_agent_metadata")
                return {}
            raw = path.read_bytes()
            diagnostic.counts["files_read"] += 1
            diagnostic.counts["scan_passes"] += 1
            if is_null_byte_corrupted(raw):
                diagnostic.counts["null_byte_corrupted_files"] += 1
                diagnostic.warn("null_byte_corrupted_file", partial=False)
                self.manifest.append(
                    {
                        "source": "subagents",
                        "file": sanitize_display_path(str(path)),
                        "bytes_read": len(raw),
                        "sha256_read_bytes": hashlib.sha256(raw).hexdigest(),
                        "null_byte_corrupted": True,
                    }
                )
                return {}
            self.manifest.append(
                {
                    "source": "subagents",
                    "file": sanitize_display_path(str(path)),
                    "bytes_read": len(raw),
                    "sha256_read_bytes": hashlib.sha256(raw).hexdigest(),
                }
            )
            record = loads_json(raw)
            if not isinstance(record, dict):
                diagnostic.warn("non_object_agent_metadata")
                return {}
            result = {
                key: safe_name(record[key])
                for key in ("agentType", "model", "parentAgentId", "toolUseId", "name")
                if isinstance(record.get(key), str)
            }
            result.update(
                {
                    key: record[key]
                    for key in ("isFork", "stoppedByUser", "spawnDepth")
                    if isinstance(record.get(key), (bool, int))
                }
            )
            self.metadata_cache[resolved] = result
            return result
        except (OSError, ValueError, UnicodeError):
            diagnostic.warn("agent_metadata_unreadable")
            return {}

    def _collect_workflow_journal(self, journal_path: Path, owner_sid: str) -> None:
        """Lightweight dedicated parser for `workflows/<wf_id>/journal.jsonl` (never fed into `scan()`)."""
        wf_id = journal_path.parent.name
        event_counts: Counter[str] = Counter()
        total_events = 0
        try:
            raw = read_bytes_maybe_zst(journal_path)
        except OSError:
            return
        if is_null_byte_corrupted(raw):
            self.diag["subagents"].counts["null_byte_corrupted_files"] += 1
            self.diag["subagents"].warn("null_byte_corrupted_file", partial=False)
            return
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                obj = loads_json(line)
            except (ValueError, UnicodeError):
                continue
            if isinstance(obj, dict):
                total_events += 1
                ev_type = obj.get("type") or obj.get("event") or "unknown"
                if isinstance(ev_type, str):
                    event_counts[safe_name(ev_type)] += 1
        self.workflow_journals.append(
            {
                "session_id": owner_sid,
                "workflow_id": safe_name(wf_id),
                "file": sanitize_display_path(str(journal_path.resolve())),
                "total_events": total_events,
                "event_counts": dict(sorted(event_counts.items())),
            }
        )

    def discover(self) -> None:
        live_projects = self.root / "projects"
        archive_projects = (
            self.archive_root / "claude" / "projects"
            if self.archive_root is not None
            else None
        )
        live_dirs: list[Path] = []
        arch_dirs: list[Path] = []
        live_ok = False
        try:
            live_dirs = sorted(p for p in live_projects.iterdir() if p.is_dir())
            live_ok = True
        except OSError:
            pass
        if archive_projects is not None and archive_projects.is_dir():
            try:
                arch_dirs = sorted(p for p in archive_projects.iterdir() if p.is_dir())
            except OSError:
                arch_dirs = []
        if not live_ok and not arch_dirs:
            self.diag["sessions"].warn("projects_directory_unavailable")
            self.diag["sessions"].status = "unavailable"
            return

        # Prefer live over archive (and .jsonl over .jsonl.zst) whenever both exist.
        mains_by_key: dict[tuple[str, str], Path] = {}
        for d in live_dirs:
            for p in sorted(d.glob("*.jsonl")):
                if UUID_RE.fullmatch(p.stem):
                    mains_by_key[(d.name, p.stem.lower())] = p
            for p in sorted(d.glob("*.jsonl.zst")):
                sid = strip_jsonl_suffix(p.name)
                if UUID_RE.fullmatch(sid):
                    mains_by_key.setdefault((d.name, sid.lower()), p)
        for d in arch_dirs:
            for p in sorted(d.glob("*.jsonl.zst")):
                sid = strip_jsonl_suffix(p.name)
                if UUID_RE.fullmatch(sid):
                    mains_by_key.setdefault((d.name, sid.lower()), p)
            for p in sorted(d.glob("*.jsonl")):
                if UUID_RE.fullmatch(p.stem):
                    mains_by_key.setdefault((d.name, p.stem.lower()), p)
        mains = sorted(mains_by_key.values(), key=lambda x: str(x))

        agent_directories: list[Path] = []
        seen_agent_keys: set[tuple[str, str]] = set()
        for d in live_dirs + arch_dirs:
            for p in sorted(d.iterdir()):
                if p.is_dir() and UUID_RE.fullmatch(p.name):
                    akey = (d.name, p.name.lower())
                    if akey not in seen_agent_keys:
                        seen_agent_keys.add(akey)
                        agent_directories.append(p)

        requested = self.args.session_id
        if requested:
            candidates = {
                strip_jsonl_suffix(p.name).lower()
                for p in mains
                if strip_jsonl_suffix(p.name).lower().startswith(requested)
            }
            if "subagents" in self.enabled:
                candidates.update(
                    p.name.lower() for p in agent_directories if p.name.lower().startswith(requested)
                )
            candidates.update(
                row["session_id"]
                for row in self.history
                if row["session_id"].startswith(requested)
            )
            if len(candidates) != 1:
                raise ValueError(
                    "session_id_ambiguous" if candidates else "session_id_not_found"
                )
            self.selected_id = candidates.pop()
            if self.args.scope != "local":
                mains = [p for p in mains if strip_jsonl_suffix(p.name).lower() == self.selected_id]
            self.scan_mode = (
                "project_inventory_with_explicit_session"
                if self.args.scope == "local"
                else "validated_session_filename"
            )

        enable_pf = (
            not self.selected_id
            and should_enable_prefilter(
                explicit_now=bool(self.args.now),
                start_utc=self.start,
            )
        )
        lower_bound = self.start.timestamp() - 86400
        history_sids = {row["session_id"] for row in self.history}
        self.prefilter_stats["enabled"] = enable_pf
        if enable_pf:
            self.scan_mode = "union_prefilter"

        def _passes_prefilter(info: FileInfo) -> bool:
            if not enable_pf:
                return True
            if info.session_ids & history_sids:
                return True
            try:
                # Follows symlinks cleanly via Path.stat().
                return info.path.stat().st_mtime >= lower_bound
            except OSError:
                return True

        all_candidates: list[FileInfo] = []
        if "sessions" in self.enabled:
            for p in mains:
                sid_clean = strip_jsonl_suffix(p.name).lower()
                self._all_main_sids.add(sid_clean)
                all_candidates.append(FileInfo(p.resolve(), sid_clean))
            for directory in live_dirs:
                for path in sorted(directory.glob("*.jsonl*")):
                    if is_jsonl_or_zst_path(path) and UUID_RE.fullmatch(strip_jsonl_suffix(path.name)):
                        continue
                    if (
                        self.selected_id
                        and self.args.scope != "local"
                        and not path.name.startswith(self.selected_id)
                    ):
                        continue
                    self.unselected_sources.append(
                        {
                            "file": sanitize_display_path(str(path)),
                            "reason": "unrecognized_or_archived_transcript_filename",
                        }
                    )
                    self.diag["sessions"].warn("unselected_transcript_candidate")

        journal_candidates: list[tuple[Path, str]] = []
        meta_only_candidates: list[tuple[Path, str, Path]] = []
        if "subagents" in self.enabled:
            # Inventory ALL subagent AND nested workflow agent aliases BEFORE pruning.
            agent_sources: dict[str, FileInfo] = {}
            for directory in agent_directories:
                session_uuid = directory.name.lower()
                search_roots = [
                    sub
                    for sub in (directory / "subagents", directory / "workflows")
                    if sub.is_dir()
                ]
                seen_paths_in_dir: set[Path] = set()
                seen_meta_in_dir: set[Path] = set()
                for root_dir in search_roots:
                    agent_files = sorted(
                        p
                        for p in root_dir.rglob("*")
                        if p.is_file() and is_jsonl_or_zst_path(p)
                    )
                    for path in agent_files:
                        if path in seen_paths_in_dir:
                            continue
                        seen_paths_in_dir.add(path)
                        if path.name in {"journal.jsonl", "journal.jsonl.zst"}:
                            journal_candidates.append((path, session_uuid))
                            continue
                        canonical = path.resolve()
                        key = str(canonical)
                        agent_id = _workflow_agent_id(path, directory)
                        if key not in agent_sources:
                            agent_sources[key] = FileInfo(
                                canonical, session_uuid, agent_id
                            )
                        info = agent_sources[key]
                        info.aliases.append(
                            {"file": str(path), "session_id": session_uuid}
                        )
                        if agent_id != info.agent_id:
                            info.identity_conflict = True
                            self.diag["subagents"].warn("agent_alias_identity_conflict")
                    for mpath in sorted(root_dir.rglob("*.meta.json")):
                        if mpath in seen_meta_in_dir:
                            continue
                        seen_meta_in_dir.add(mpath)
                        base_name = mpath.name.removesuffix(".meta.json")
                        sibling_jsonl = mpath.with_name(base_name + ".jsonl")
                        sibling_jsonl_zst = mpath.with_name(base_name + ".jsonl.zst")
                        if not sibling_jsonl.is_file() and not sibling_jsonl_zst.is_file():
                            meta_only_candidates.append((mpath, session_uuid, directory))

            for info in agent_sources.values():
                if (
                    self.selected_id
                    and self.args.scope != "local"
                    and self.selected_id not in info.session_ids
                ):
                    continue
                # Resolve canonical owning session UUID via ancestor walk (works for both
                # `subagents/*.jsonl` and nested `subagents/workflows/<wf_id>/agent-*.jsonl`).
                owner = _find_uuid_ancestor(info.path)
                if owner and owner in info.session_ids:
                    info.session_id = owner
                all_candidates.append(info)

        self.prefilter_stats["candidates_total"] = len(all_candidates)
        pf_candidates: list[FileInfo] = []
        for info in all_candidates:
            if _passes_prefilter(info):
                pf_candidates.append(info)
            else:
                for sid in info.session_ids:
                    self._pruned_file_pool.setdefault(sid, []).append(info)

        cached_map = (
            self.cache.get_many([info.path for info in pf_candidates])
            if self.cache.active
            else {}
        )
        history_matched_sids = {self.history[i]["session_id"] for i in self.hit_history}

        for info in pf_candidates:
            norm_key = str(info.path.resolve(strict=False))
            cached = cached_map.get(norm_key)
            if cached is not None:
                self._cache_hit_paths.add(norm_key)
                if not self.selected_id:
                    if cached.min_ts_utc and cached.max_ts_utc and not (info.session_ids & history_sids):
                        c_min = event_time(cached.min_ts_utc)
                        c_max = event_time(cached.max_ts_utc)
                        if c_min is not None and c_max is not None and (c_max < self.start or c_min >= self.end):
                            self.prefilter_stats["cache_skipped"] += 1
                            for sid in info.session_ids:
                                self._pruned_file_pool.setdefault(sid, []).append(info)
                            continue
                    if self.args.mode == "locate" and self.matches:
                        if not (info.session_ids & history_matched_sids):
                            m_res = cached.matches_all_or_any(self.matches)
                            if m_res is False:
                                self.prefilter_stats["cache_skipped"] += 1
                                continue
                            if m_res is None and not _file_contains_any_ascii_term(info.path, self.matches):
                                self.prefilter_stats["byte_term_skipped"] += 1
                                continue
            else:
                # Cold file (cache miss): C-speed streaming byte pre-check skips non-matching
                # huge transcripts (0 recall loss for ASCII terms!).
                if (
                    self.args.mode == "locate"
                    and self.matches
                    and not (info.session_ids & history_matched_sids)
                    and not _file_contains_any_ascii_term(info.path, self.matches)
                ):
                    self.prefilter_stats["byte_term_skipped"] += 1
                    continue

            if info.agent_id:
                meta_path = info.path.with_name(
                    strip_jsonl_suffix(info.path.name) + ".meta.json"
                )
                info.metadata = self.metadata(meta_path) if meta_path.exists() else {}
                if not meta_path.exists():
                    self.diag["subagents"].warn("agent_metadata_missing")
            self.files.append(info)
        self.prefilter_stats["candidates_kept"] = len(self.files)

        # Parse only in-window / selected workflow journals via the dedicated journal parser.
        kept_sids = {sid for f in self.files for sid in f.session_ids} | history_sids
        if self.selected_id:
            kept_sids.add(self.selected_id)
        for jpath, owner_sid in journal_candidates:
            if self.selected_id and self.args.scope != "local" and owner_sid != self.selected_id:
                continue
            if enable_pf and owner_sid not in kept_sids:
                try:
                    if jpath.stat().st_mtime < lower_bound:
                        continue
                except OSError:
                    continue
            self._collect_workflow_journal(jpath, owner_sid)

        # Capture headless/non-interactive `.meta.json` traces that have no persisted `.jsonl` transcript.
        encoded_proj = re.sub(r"[^A-Za-z0-9]", "-", self.project).lower()
        for mpath, owner_sid, session_dir in meta_only_candidates:
            if self.selected_id and self.args.scope != "local" and owner_sid != self.selected_id:
                continue
            proj_slug = session_dir.parent.name
            if self.args.scope in {"project", "local"} and (
                not self.selected_id or owner_sid != self.selected_id
            ):
                slug_low = proj_slug.lower()
                if slug_low != encoded_proj and not slug_low.startswith(encoded_proj + "-"):
                    continue
            try:
                st = mpath.stat()
            except OSError:
                continue
            mtime_dt = datetime.fromtimestamp(st.st_mtime, timezone.utc)
            if not self.in_range(mtime_dt):
                continue
            try:
                raw = mpath.read_bytes()
            except OSError:
                continue
            if is_null_byte_corrupted(raw):
                self.diag["subagents"].counts["null_byte_corrupted_files"] += 1
                self.diag["subagents"].warn("null_byte_corrupted_file", partial=False)
                continue
            try:
                obj = loads_json(raw)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(obj, dict):
                continue
            raw_desc = str(obj.get("description") or "")
            desc_prev, desc_sup = preview(raw_desc, 200) if raw_desc else ("", False)
            agent_type = safe_name(obj.get("agentType"), "")
            model_name = safe_name(obj.get("model"), "")
            if self.args.mode == "locate" and self.matches:
                hay = " ".join(
                    [owner_sid, proj_slug, agent_type, model_name, "" if desc_sup else raw_desc]
                )
                if not self.matches_text(hay):
                    continue
            stem_base = mpath.name.removesuffix(".meta.json").removeprefix("agent-")
            self.non_interactive_meta_only.append(
                {
                    "session_id": owner_sid,
                    "agent_id": stem_base,
                    "project_dir": proj_slug,
                    "file": sanitize_display_path(str(mpath)),
                    "modified_at_utc": utc(mtime_dt),
                    "agent_type": agent_type,
                    "model": model_name,
                    "request_non_interactive": bool(obj.get("requestNonInteractive")),
                    "finished": obj.get("finished") if isinstance(obj.get("finished"), bool) else None,
                    "spawn_depth": obj.get("spawnDepth") if isinstance(obj.get("spawnDepth"), int) else None,
                    "description_preview": desc_prev,
                    "description_suppressed": desc_sup,
                }
            )

        self.files.sort(
            key=lambda f: (
                bool(f.agent_id),
                f.metadata.get("spawnDepth", 0),
                str(f.path),
            )
        )

    def collect_history(self) -> None:
        if "history" not in self.enabled:
            return
        for line, record in self.records(self.root / "history.jsonl", "history"):
            ts = event_time(record.get("timestamp"), history=True)
            if ts is None:
                self.diag["history"].counts["invalid_timestamps"] += 1
                self.diag["history"].warn("invalid_timestamp")
                continue
            if not self.in_range(ts):
                continue
            sid = record.get("sessionId")
            project = normalized(record.get("project", ""))
            if (
                not isinstance(sid, str)
                or not UUID_RE.fullmatch(sid)
                or project is None
            ):
                self.diag["history"].counts["schema_errors"] += 1
                self.diag["history"].warn("invalid_history_identity")
                continue
            value = record.get("display", "")
            text, suppressed = preview(
                value if isinstance(value, str) else "", self.args.prompt_preview_chars
            )
            stripped = value.strip() if isinstance(value, str) else ""
            # Only exact local UI commands are classified as command-only. Custom
            # slash commands, arguments and empty/pasted prompts remain uncertain.
            input_kind = (
                "local_command"
                if stripped
                in {"/usage", "/exit", "/quit", "/help", "/status", "/clear"}
                else "unresolved_command"
                if stripped.startswith("/")
                else "substantive"
                if stripped
                else "unknown"
            )
            index = len(self.history)
            if isinstance(value, str) and self.matches_text(value):
                self.hit_history.add(index)
            self.history.append(
                {
                    "session_id": sid,
                    "timestamp": utc(ts),
                    "project": sanitize_display_path(project),
                    "text": text,
                    "input_kind": input_kind,
                    "command": stripped if input_kind == "local_command" else None,
                    "preview_suppressed": suppressed,
                    "reference": {
                        "file": sanitize_display_path(str(self.root / "history.jsonl")),
                        "line": line,
                    },
                }
            )

    def new_turn(
        self,
        info: FileInfo,
        line: int,
        record: dict[str, Any],
        label: str,
        confidence: str,
        ts: datetime | None,
        cwd: str,
        session_id: str | None = None,
    ) -> Turn:
        text, suppressed = preview(text_blocks(record), self.args.prompt_preview_chars)
        identifier = record.get("uuid") or f"line-{line}"
        sid = session_id or info.session_id
        turn = Turn(
            f"{sid}/{info.agent_id or 'main'}/{identifier}",
            sid,
            info.agent_id,
            label,
            confidence,
            cwd,
            self.ref(info, line, record),
            ts,
            text,
            suppressed,
        )
        self.turns.append(turn)
        if self.in_range(ts) and self.matches_text(text_blocks(record)):
            self.hit_turns[turn.id] += 1
        return turn

    def observe(
        self,
        turn: Turn,
        kind: str,
        ts: datetime | None,
        ref: dict[str, Any],
        cwd: str,
        *,
        paths: list[str] | None = None,
        tool: str = "",
    ) -> None:
        if not self.in_range(ts):
            return
        assert ts is not None
        locations = set([cwd] if cwd else []) | set(paths or [])
        if not locations:
            locations = {"<unresolved>"}
        for location in locations:
            turn.slices.setdefault(location, Slice()).observe(
                kind, ts, ref, tool, location if location in (paths or []) else ""
            )

    def scan(self, info: FileInfo) -> None:
        source = "subagents" if info.agent_id else "sessions"
        diagnostic = self.diag[source]
        parents: dict[str, Turn | None] = {}
        current: Turn | None = None
        tainted_parents: set[str] = set()
        pending_taint = False
        norm_key = str(info.path.resolve(strict=False))
        want_cache_put = self.cache.active and norm_key not in self._cache_hit_paths
        cache_search_parts: list[str] = []
        cache_titles: list[str] = []
        self._last_scan_match_truncated = False
        for line, record in self.records(info.path, source, transcript=True):
            typ = record.get("type", "<missing>")
            if not isinstance(typ, str):
                typ = "<invalid>"
            info.types[safe_name(typ)] += 1
            if typ not in KNOWN_TYPES:
                diagnostic.counts["unknown_records"] += 1
                diagnostic.warn("unknown_record_type")
            sid = record.get("sessionId")
            if isinstance(sid, str):
                info.declared_ids.add(sid)
            elif sid is not None:
                diagnostic.counts["schema_errors"] += 1
                diagnostic.warn("invalid_session_identity_type")
            missing_shared_sid = sid is None and len(info.session_ids) > 1
            invalid_sid = sid is not None and not isinstance(sid, str)
            if typ in {"user", "assistant"} and (missing_shared_sid or invalid_sid):
                diagnostic.warn(
                    "shared_record_session_missing"
                    if missing_shared_sid
                    else "record_session_identity_invalid"
                )
                # An unattributable prompt must not leave a previous innocent
                # turn active. Its descendants remain countable but text-private
                # until a fresh valid prompt or a known safe branch anchor.
                if isinstance(record.get("uuid"), str):
                    tainted_parents.add(record["uuid"])
                current = None
                pending_taint = True
                continue
            event_sid = sid if isinstance(sid, str) else info.session_id
            if current is not None and current.session_id != event_sid:
                current = None
            cwd = normalized(record.get("cwd", "")) or ""
            if cwd:
                info.cwds.add(cwd)
            if isinstance(record.get("version"), str):
                info.versions.add(safe_name(record["version"]))
            info.background |= record.get("sessionKind") == "bg"
            ts = event_time(record.get("timestamp"))
            if record.get("timestamp") is not None and ts is None:
                diagnostic.counts["invalid_timestamps"] += 1
                diagnostic.warn("invalid_timestamp")
            if ts:
                info.first = min(info.first, ts) if info.first else ts
                info.last = max(info.last, ts) if info.last else ts
            if self.in_range(ts):
                info.records_in_range += 1
                info.record_session_ids_in_range.add(event_sid)
            ref = self.ref(info, line, record)
            if typ in {"continued-in", "fork-context-ref"}:
                relationship = {
                    "kind": typ,
                    "session_id": event_sid,
                    "agent_id": info.agent_id,
                    "reference": ref,
                }
                for key in (
                    "continuedInSessionId",
                    "parentSessionId",
                    "parentLastUuid",
                    "agentId",
                ):
                    if isinstance(record.get(key), str):
                        relationship[key] = safe_name(record[key])
                self.relationships.append(relationship)
            if typ in {"ai-title", "custom-title"}:
                value = record.get("aiTitle") or record.get("customTitle")
                if isinstance(value, str):
                    if want_cache_put and value.strip():
                        cache_titles.append(value.strip())
                        cache_search_parts.append(value.strip())
                    if self.matches_text(value):
                        info.title_hits += 1
            if typ in {"user", "assistant"}:
                message = record.get("message")
                content = message.get("content") if isinstance(message, dict) else None
                if not isinstance(message, dict) or not isinstance(
                    content, (str, list)
                ):
                    diagnostic.counts["schema_errors"] += 1
                    diagnostic.warn("invalid_message_shape")
            uuid = record.get("uuid")
            key = (
                hashlib.blake2b(uuid.encode(), digest_size=16).digest()
                if isinstance(uuid, str)
                else None
            )
            if key is not None:
                if key in self.seen:
                    info.duplicate_records += 1
                    diagnostic.counts["duplicate_records"] += 1
                    parents[uuid] = None
                    continue
                self.seen.add(key)
            parent = record.get("parentUuid") or record.get("logicalParentUuid")
            bound = parents.get(parent) if isinstance(parent, str) else None
            if isinstance(parent, str) and parent in tainted_parents:
                pending_taint = True
                if current is not None and not current.lineage_tainted:
                    current = None
            if bound is not None and bound.session_id == event_sid:
                current = bound
                pending_taint = bound.lineage_tainted
            elif bound is not None:
                self.unresolved["cross_session_parent_anchor"] += 1
                pending_taint = pending_taint or bound.preview_suppressed
                bound = None
            elif (
                isinstance(parent, str) and parent not in parents and self.in_range(ts)
            ):
                self.unresolved["parent_without_local_anchor"] += 1
                if current:
                    current.unbound_parent = True
            if typ == "user":
                label, confidence = origin(record, bool(info.agent_id))
                if label in {"human", "agent_prompt", "scheduled", "peer", "unknown"}:
                    if want_cache_put:
                        utxt = text_blocks(record)
                        if utxt:
                            cache_search_parts.append(utxt)
                    current = self.new_turn(
                        info, line, record, label, confidence, ts, cwd, event_sid
                    )
                    pending_taint = False
                    current.unbound_parent = bool(
                        parent and (parent not in parents or bound is None)
                    )
                    kind = "human_prompt" if label == "human" else label
                    self.observe(current, kind, ts, ref, cwd)
                elif label == "compaction_summary":
                    if current and len(current.context_refs) < MAX_REFS:
                        current.context_refs.append(ref)
                elif label == "tool_result":
                    for block in blocks(record):
                        if block.get("type") != "tool_result":
                            continue
                        tool_id = block.get("tool_use_id")
                        if not isinstance(tool_id, str):
                            self.unresolved["tool_result_without_id"] += 1
                            continue
                        if tool_id in self.seen_results:
                            continue
                        owner = self.tool_owners.get(tool_id)
                        call_ref = self.tool_call_refs.get(tool_id, {})
                        shared_continuation = bool(
                            owner
                            and owner.session_id != event_sid
                            and owner.agent_id == info.agent_id
                            and info.agent_id
                            and {owner.session_id, event_sid}.issubset(info.session_ids)
                            and len(info.session_ids) > 1
                            and call_ref.get("file") == ref["file"]
                            and isinstance(parent, str)
                            and parent == call_ref.get("record_uuid")
                        )
                        if shared_continuation:
                            source_owner = owner
                            if not (
                                current
                                and current.session_id == event_sid
                                and current.prompt_ref == ref
                            ):
                                current = self.new_turn(
                                    info,
                                    line,
                                    {**record, "message": {}},
                                    "continuation",
                                    "inferred",
                                    ts,
                                    cwd,
                                    event_sid,
                                )
                            current.preview_suppressed |= (
                                source_owner.preview_suppressed
                            )
                            current.lineage_tainted |= (
                                pending_taint or source_owner.lineage_tainted
                            )
                            current.preview_suppressed |= current.lineage_tainted
                            pending_taint = current.lineage_tainted
                            self.relationships.append(
                                {
                                    "kind": "continued_tool_result",
                                    "session_id": event_sid,
                                    "source_session_id": source_owner.session_id,
                                    "agent_id": info.agent_id,
                                    "tool_use_id": safe_name(tool_id),
                                    "source_turn_id": source_owner.id,
                                    "continuation_turn_id": current.id,
                                    "source_call_reference": call_ref,
                                    "reference": ref,
                                }
                            )
                            owner = current
                        if (
                            owner
                            and (not pending_taint or owner.lineage_tainted)
                            and (owner.session_id, owner.agent_id)
                            == (
                                event_sid,
                                info.agent_id,
                            )
                        ):
                            self.seen_results.add(tool_id)
                            current = owner
                            result = record.get("toolUseResult")
                            code = next(
                                (
                                    result[k]
                                    for k in ("exit_code", "exitCode", "code")
                                    if isinstance(result, dict)
                                    and isinstance(result.get(k), int)
                                ),
                                None,
                            )
                            kind = (
                                "tool_error"
                                if block.get("is_error")
                                or (code is not None and code != 0)
                                else "tool_returned"
                            )
                            self.observe(
                                owner,
                                kind,
                                ts,
                                {**ref, "tool_use_id": safe_name(tool_id)},
                                cwd,
                            )
                            if isinstance(result, dict) and isinstance(
                                result.get("agentId"), str
                            ):
                                self.relationships.append(
                                    {
                                        "kind": "tool_agent_result",
                                        "session_id": event_sid,
                                        "agent_id": safe_name(result["agentId"]),
                                        "tool_use_id": safe_name(tool_id),
                                        "parent_turn_id": owner.id,
                                        "reference": ref,
                                    }
                                )
                        else:
                            self.unresolved["tool_result_without_call"] += 1
            elif typ == "assistant":
                if current is None:
                    current = self.new_turn(
                        info,
                        line,
                        {**record, "message": {}},
                        "continuation",
                        "uncertain",
                        ts,
                        cwd,
                        event_sid,
                    )
                    current.unbound_parent = bool(parent)
                if pending_taint:
                    current.lineage_tainted = True
                    current.preview_suppressed = True
                    current.unbound_parent = True
                    diagnostic.warn("ambiguous_identity_descendant_text_suppressed")
                atxt = text_blocks(record)
                if want_cache_put and atxt:
                    cache_search_parts.append(atxt)
                if self.in_range(ts) and self.matches_text(atxt):
                    self.hit_turns[current.id] += 1
                msg = record.get("message", {})
                if not isinstance(msg, dict):
                    diagnostic.counts["schema_errors"] += 1
                    diagnostic.warn("invalid_message_object")
                    continue
                api_id = record.get("requestId") or msg.get("id")
                if isinstance(api_id, str) and api_id not in self.api_ids:
                    self.api_ids.add(api_id)
                    self.observe(current, "assistant_response", ts, ref, cwd)
                for block_index, block in enumerate(blocks(record)):
                    if block.get("type") == "tool_use":
                        tool_id, name = block.get("id"), block.get("name")
                        if not isinstance(tool_id, str) or not isinstance(name, str):
                            diagnostic.counts["schema_errors"] += 1
                            diagnostic.warn("invalid_tool_identity")
                            continue
                        if tool_id in self.seen_calls:
                            continue
                        self.seen_calls.add(tool_id)
                        self.tool_owners[tool_id] = current
                        self.tool_call_refs[tool_id] = ref
                        if self.args.mode == "locate" and self.args.scope == "global":
                            paths, workdirs, uncertain = [], [], False
                        else:
                            paths, workdirs, uncertain = tool_paths(
                                name, block.get("input"), cwd
                            )
                        if uncertain and self.in_range(ts):
                            self.unresolved["dynamic_or_unresolved_tool_paths"] += 1
                        self.observe(
                            current,
                            "tool_call",
                            ts,
                            {**ref, "tool_use_id": safe_name(tool_id)},
                            cwd,
                            paths=paths + workdirs,
                            tool=safe_name(name),
                        )
                    elif block.get("type") == "text" and isinstance(
                        block.get("text"), str
                    ):
                        self.observe(
                            current,
                            "assistant_text",
                            ts,
                            {**ref, "block_index": block_index},
                            cwd,
                        )
                        if self.in_range(ts):
                            value, suppressed = preview(
                                block["text"], self.args.prompt_preview_chars
                            )
                            current.result_preview, current.text_suppressed = (
                                value,
                                suppressed,
                            )
                            (
                                current.result_ref,
                                current.result_cwd,
                                current.result_timestamp,
                            ) = ref, cwd, ts
            elif typ == "system":
                subtype = record.get("subtype")
                if subtype == "compact_boundary":
                    info.compact_boundaries += 1
                if subtype and (
                    not isinstance(subtype, str) or subtype not in KNOWN_SYSTEM
                ):
                    diagnostic.counts["unknown_records"] += 1
                    diagnostic.warn("unknown_system_subtype")
            if isinstance(uuid, str):
                parents[uuid] = current
                if pending_taint:
                    tainted_parents.add(uuid)
        expected_ids = info.session_ids if info.agent_id else {info.session_id}
        if info.declared_ids and not info.declared_ids.issubset(expected_ids):
            info.identity_conflict = True
            diagnostic.counts["schema_errors"] += 1
            diagnostic.warn("session_identity_conflict")
        if not info.declared_ids:
            diagnostic.warn("session_identity_filename_only", partial=False)
        if want_cache_put:
            if info.cwds:
                cache_search_parts.extend(sorted(info.cwds))
            self.cache.put(
                info.path,
                session_id=info.session_id,
                min_ts_utc=utc(info.first) if info.first else "",
                max_ts_utc=utc(info.last) if info.last else "",
                cwd=next(iter(sorted(info.cwds)), ""),
                title=cache_titles[-1] if cache_titles else "",
                meta={"agent_id": info.agent_id, "cwds": sorted(info.cwds)[:16]},
                search_parts=cache_search_parts,
                search_truncated=self._last_scan_match_truncated,
            )

    def selected_turns(self) -> list[dict[str, Any]]:
        conflicting = {
            (sid, f.agent_id)
            for f in self.files
            if f.identity_conflict
            for sid in f.session_ids | f.declared_ids
        }
        output = []
        for turn in self.turns:
            if (turn.session_id, turn.agent_id) in conflicting:
                continue
            if (
                self.selected_id
                and self.args.scope != "local"
                and turn.session_id != self.selected_id
            ):
                continue
            session_override = self.args.scope == "session" or (
                self.args.scope == "local" and turn.session_id == self.selected_id
            )
            slices = (
                turn.slices
                if self.args.scope == "global" or session_override
                else {k: v for k, v in turn.slices.items() if under(k, self.project)}
            )
            if not slices:
                continue
            events = {
                key: value for sl in slices.values() for key, value in sl.events.items()
            }
            counts = Counter(event[0] for event in events.values())
            tools = Counter(event[2] for event in events.values() if event[2])
            timestamps = sorted({event[1] for event in events.values()})
            activity = sorted(
                {
                    event[1]
                    for event in events.values()
                    if event[0]
                    in {
                        "human_prompt",
                        "agent_prompt",
                        "tool_call",
                        "assistant_text",
                        "scheduled",
                        "peer",
                    }
                }
            )
            project_mode = (
                self.args.scope in {"local", "project"} and not session_override
            )
            prompt_bound = not project_mode or under(turn.prompt_cwd, self.project)
            result_bound = not project_mode or under(turn.result_cwd, self.project)
            refs = []
            ref_keys = set()
            for sl in slices.values():
                for ref in sl.refs:
                    key = (
                        ref["file"],
                        ref["line"],
                        ref.get("tool_use_id"),
                        ref.get("block_index"),
                    )
                    if key not in ref_keys and len(refs) < MAX_REFS:
                        refs.append(ref)
                        ref_keys.add(key)
            reader_lines: dict[str, set[int]] = {}
            for sl in slices.values():
                for file, lines in sl.reader_lines.items():
                    reader_lines.setdefault(file, set()).update(lines)
            reader_records = []
            for file, lines in sorted(reader_lines.items()):
                ranges: list[list[int]] = []
                for line in sorted(lines):
                    if ranges and ranges[-1][1] + 1 == line:
                        ranges[-1][1] = line
                    else:
                        ranges.append([line, line])
                reader_records.append({"file": file, "line_ranges": ranges})
            output.append(
                {
                    "id": sanitize(turn.id),
                    "session_id": turn.session_id,
                    "agent_id": turn.agent_id,
                    "origin": turn.origin,
                    "origin_confidence": turn.origin_confidence,
                    "origin_is_personal_authorship_proof": False,
                    "lineage_tainted": turn.lineage_tainted,
                    "start_utc": utc(
                        datetime.fromtimestamp(timestamps[0], timezone.utc)
                    ),
                    "end_utc": utc(
                        datetime.fromtimestamp(timestamps[-1], timezone.utc)
                    ),
                    "prompt": {
                        "text": turn.prompt_preview if prompt_bound else "",
                        "preview_suppressed": turn.preview_suppressed
                        or not prompt_bound,
                        "suppression_reason": "ambiguous_identity_context"
                        if turn.lineage_tainted
                        else "secret_context"
                        if turn.preview_suppressed
                        else "project_unbound"
                        if not prompt_bound
                        else "",
                        "reference": turn.prompt_ref,
                        "timestamp": utc(turn.prompt_timestamp)
                        if turn.prompt_timestamp
                        else None,
                        "context_outside_range": not self.in_range(
                            turn.prompt_timestamp
                        ),
                        "cwd": sanitize(turn.prompt_cwd),
                    },
                    "latest_assistant_text": {
                        "text": turn.result_preview
                        if result_bound and not turn.preview_suppressed
                        else "",
                        "preview_suppressed": turn.text_suppressed
                        or turn.preview_suppressed
                        or not result_bound,
                        "reference": turn.result_ref if result_bound else None,
                        "is_verified_outcome": False,
                        "timestamp": utc(turn.result_timestamp)
                        if turn.result_timestamp
                        else None,
                        "cwd": sanitize(turn.result_cwd) if result_bound else "",
                    },
                    "metrics": dict(counts),
                    "tool_calls_by_name": dict(tools),
                    "scope_match": {
                        "reason": "session_id"
                        if session_override
                        else "time_range"
                        if self.args.scope == "global"
                        else "event_path",
                        "prompt_bound": prompt_bound,
                        "match_uncertain": not prompt_bound
                        or turn.unbound_parent
                        or turn.origin_confidence == "uncertain",
                    },
                    "locations": sorted(sanitize(k) for k in slices),
                    "files_touched": sorted(
                        sanitize(p) for sl in slices.values() for p in sl.files
                    ),
                    "references": refs,
                    "references_capped": sum(
                        len(lines) for lines in reader_lines.values()
                    )
                    > len({(r["file"], r["line"]) for r in refs}),
                    "reader_records": reader_records,
                    "compaction_context_references": turn.context_refs,
                    "_activity_timestamps": activity,
                    "_location_activity": {
                        sanitize(k): sorted(
                            {
                                v[1]
                                for v in sl.events.values()
                                if v[0]
                                in {
                                    "human_prompt",
                                    "agent_prompt",
                                    "tool_call",
                                    "assistant_text",
                                    "scheduled",
                                    "peer",
                                }
                            }
                        )
                        for k, sl in slices.items()
                    },
                }
            )
        return sorted(output, key=lambda row: (row["start_utc"], row["id"]))

    def selected_history(
        self, turns: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], set[str]]:
        main_ids = {
            info.session_id
            for info in self.files
            if not info.agent_id and not info.identity_conflict
        } | (self._all_main_sids if self.args.mode == "locate" else set())
        humans: dict[str, list[dict[str, Any]]] = {}
        for turn in turns:
            if turn["origin"] == "human" and turn["prompt"]["timestamp"]:
                humans.setdefault(turn["session_id"], []).append(turn)
        rows = []
        missing = set()
        for index, item in enumerate(self.history):
            sid = item["session_id"]
            override = self.args.scope == "session" or (
                self.args.scope == "local" and sid == self.selected_id
            )
            if (
                self.selected_id
                and self.args.scope != "local"
                and sid != self.selected_id
            ):
                continue
            ts = event_time(item["timestamp"])
            assert ts is not None
            candidates = [
                t
                for t in humans.get(sid, [])
                if abs((event_time(t["prompt"]["timestamp"]) - ts).total_seconds()) <= 5
            ]
            candidates.sort(
                key=lambda t: abs(
                    (event_time(t["prompt"]["timestamp"]) - ts).total_seconds()
                )
            )
            bound = candidates[0] if candidates else None
            if self.args.scope in {"project", "local"} and not override:
                if bound is None and not under(item["project"], self.project):
                    continue
                if bound is not None and not bound["scope_match"]["prompt_bound"]:
                    bound = None
            row = {
                **item,
                "bound_turn_id": bound["id"] if bound else None,
                "history_only": sid not in main_ids
                if "sessions" in self.enabled
                else None,
                "binding_uncertain": bound is None,
            }
            if (
                self.args.scope in {"project", "local"}
                and not override
                and bound is None
            ):
                row.update(
                    {
                        "text": "",
                        "preview_suppressed": True,
                        "suppression_reason": "project_unbound",
                    }
                )
            if bound and bound["prompt"]["preview_suppressed"]:
                row.update(
                    {
                        "text": "",
                        "preview_suppressed": True,
                        "suppression_reason": "secret_context",
                    }
                )
            if index in self.hit_history:
                row["locator_hit"] = True
            rows.append(row)
            if sid not in main_ids and "sessions" in self.enabled:
                missing.add(sid)
        return rows, missing

    def collect_git(
        self, turns: list[dict[str, Any]]
    ) -> dict[str, list[dict[str, Any]]]:
        if "git" not in self.enabled:
            return {}
        diagnostic = self.diag["git"]
        repos: set[Path] = set()
        if self.args.scope == "global":
            for value in self.args.repo_root or [
                str(self.home / "gitlab"),
                str(self.home / "github"),
            ]:
                root = Path(value).expanduser()
                if (root / ".git").exists():
                    repos.add(root)
                    continue
                try:
                    repos.update(
                        p
                        for p in root.iterdir()
                        if p.is_dir() and (p / ".git").exists()
                    )
                except OSError:
                    diagnostic.warn("repository_root_unavailable")
        else:
            locations = {p for turn in turns for p in turn["locations"]}
            if self.args.scope in {"local", "project"}:
                locations.add(self.project)
            repos.update(Path(root) for value in locations if (root := git_root(value)))
        sorted_repos = sorted(repos)

        def _query_repo(repo: Path) -> tuple[Path, str | None, str]:
            command = [
                "git",
                "-C",
                str(repo),
                "log",
                "--all",
                f"--since={utc(self.start)}",
                f"--until={utc(self.end)}",
                "-z",
                "--format=%H%x00%aI%x00%an%x00%ae%x00%cI%x00%cn%x00%ce%x00%s",
            ]
            try:
                proc = subprocess.run(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=12,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return repo, "timeout", ""
            except OSError:
                return repo, "os_error", ""
            if proc.returncode:
                return repo, "returncode", ""
            return repo, None, proc.stdout or ""

        result = {}
        for repo, err, stdout in bounded_map(_query_repo, sorted_repos):
            diagnostic.counts["files_considered"] += 1
            if err == "timeout":
                diagnostic.counts["timeouts"] += 1
                diagnostic.warn("git_log_timeout")
                continue
            if err == "os_error":
                diagnostic.counts["command_errors"] += 1
                diagnostic.warn("git_unavailable")
                continue
            if err == "returncode":
                diagnostic.counts["command_errors"] += 1
                diagnostic.warn("git_log_failed")
                continue
            diagnostic.counts["files_read"] += 1
            diagnostic.counts["scan_passes"] += 1
            fields = stdout.rstrip("\x00").split("\x00") if stdout else []
            commits = []
            for offset in range(0, len(fields), 8):
                row = fields[offset : offset + 8]
                if len(row) != 8:
                    diagnostic.warn("malformed_git_record")
                    continue
                hash_, ad, an, ae, cd, cn, ce, subject = row
                if not self.in_range(event_time(cd)):
                    continue
                title, suppressed = preview(subject, 300)
                commits.append(
                    {
                        "hash": hash_,
                        "subject": title,
                        "subject_suppressed": suppressed,
                        "author": {
                            "date": ad,
                            "name": sanitize(an),
                            "email": sanitize(ae),
                        },
                        "committer": {
                            "date": cd,
                            "name": sanitize(cn),
                            "email": sanitize(ce),
                        },
                        "authorship_attributed_to_claude": False,
                    }
                )
            if commits:
                result[sanitize(str(repo))] = commits
        return result

    def collect_notes(self) -> list[dict[str, Any]]:
        if self.diag["notes"].status == "skipped":
            return []
        diagnostic = self.diag["notes"]
        root = Path(self.args.notes_root or self.home / "Obsidian").expanduser()
        if not root.is_dir():
            diagnostic.warn("notes_root_unavailable")
            diagnostic.status = "unavailable"
            return []
        output = []
        for path in sorted(root.rglob("*.md")):
            diagnostic.counts["files_considered"] += 1
            try:
                ts = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)
                if self.in_range(ts):
                    output.append(
                        {
                            "file": sanitize(str(path)),
                            "modified_at_utc": utc(ts),
                            "is_session_bound": False,
                            "is_activity_proof": False,
                        }
                    )
            except OSError:
                diagnostic.counts["io_errors"] += 1
                diagnostic.warn("note_stat_failed")
        return output

    def activity(self, turns: list[dict[str, Any]]) -> dict[str, Any]:
        gap = self.args.activity_gap_minutes * 60
        groups: dict[str, set[float]] = {}
        by_location: dict[str, set[float]] = {}
        by_origin: dict[str, set[float]] = {}
        for turn in turns:
            for ts in turn["_activity_timestamps"]:
                day = datetime.fromtimestamp(ts, self.tz).date().isoformat()
                groups.setdefault(day, set()).add(ts)
                by_origin.setdefault(turn["origin"], set()).add(ts)
            for location, timestamps in turn["_location_activity"].items():
                by_location.setdefault(location, set()).update(timestamps)

        def coverage(values: set[float]) -> dict[str, Any]:
            ordered = sorted(values)
            return {
                "events": len(ordered),
                "first_utc": utc(datetime.fromtimestamp(ordered[0], timezone.utc)),
                "last_utc": utc(datetime.fromtimestamp(ordered[-1], timezone.utc)),
                "span_hours": round((ordered[-1] - ordered[0]) / 3600, 3),
                "coverage_hours_estimate": round(
                    sum(min(right - left, gap) for left, right in pairwise(ordered))
                    / 3600,
                    3,
                ),
            }

        return {
            "metric_name": "claude_activity_coverage",
            "is_time_tracking": False,
            "non_additive": True,
            "gap_cap_minutes": self.args.activity_gap_minutes,
            "method": "Unique observed prompt/tool/text timestamps; gaps capped. Includes autonomous activity. Location and origin rows overlap; never sum them.",
            "by_day": [
                {"day": key, **coverage(value)} for key, value in sorted(groups.items())
            ],
            "by_location": [
                {"location": key, **coverage(value)}
                for key, value in sorted(by_location.items())
                if value
            ],
            "by_origin": [
                {"origin": key, **coverage(value)}
                for key, value in sorted(by_origin.items())
            ],
        }

    def locator(
        self, turns: list[dict[str, Any]], history: list[dict[str, Any]]
    ) -> dict[str, Any]:
        candidates: dict[str, dict[str, Any]] = {}
        for turn in turns:
            if not self.hit_turns[turn["id"]]:
                continue
            candidate = candidates.setdefault(
                turn["session_id"],
                {
                    "session_id": turn["session_id"],
                    "turns": [],
                    "hit_count": 0,
                    "history_only": False,
                },
            )
            candidate["turns"].append(
                {
                    "id": turn["id"],
                    "agent_id": turn["agent_id"],
                    "origin": turn["origin"],
                    "start_utc": turn["start_utc"],
                    "prompt": turn["prompt"],
                    "scope_match": turn["scope_match"],
                }
            )
            candidate["hit_count"] += self.hit_turns[turn["id"]]
        for row in history:
            if not row.get("locator_hit"):
                continue
            candidate = candidates.setdefault(
                row["session_id"],
                {
                    "session_id": row["session_id"],
                    "turns": [],
                    "hit_count": 0,
                    "history_only": row["history_only"],
                },
            )
            candidate["hit_count"] += 1
            candidate.setdefault("history_references", []).append(row["reference"])
        selected_ids = {t["session_id"] for t in turns}
        for info in self.files:
            if info.title_hits and info.session_id in selected_ids:
                candidate = candidates.setdefault(
                    info.session_id,
                    {
                        "session_id": info.session_id,
                        "turns": [],
                        "hit_count": 0,
                        "history_only": False,
                    },
                )
                candidate["hit_count"] += info.title_hits
        ranked = sorted(
            candidates.values(), key=lambda row: (-row["hit_count"], row["session_id"])
        )
        return {
            "query": {"term_count": len(self.matches), "terms_included": False},
            "candidate_count": len(ranked),
            "candidates": ranked,
        }

    def build(self) -> dict[str, Any]:
        try:
            return self._build_inner()
        finally:
            self.cache.close()

    def _build_inner(self) -> dict[str, Any]:
        self.collect_history()
        self.discover()
        if self.args.scope == "session" and not self.selected_id:
            raise ValueError("session_scope_requires_session_id")
        scanned_paths: set[Path] = set()
        for info in list(self.files):
            scanned_paths.add(info.path)
            self.scan(info)
        self.cache.flush()

        # 1-hop pull-in for continued-in / parentSessionId pruned by pre-filter.
        if self._pruned_file_pool and self.relationships:
            pull_sids: set[str] = set()
            for rel in self.relationships:
                for key in ("continuedInSessionId", "parentSessionId"):
                    val = rel.get(key)
                    if isinstance(val, str) and val.lower() in self._pruned_file_pool:
                        pull_sids.add(val.lower())
            pulled: list[FileInfo] = []
            for sid in sorted(pull_sids):
                for info in self._pruned_file_pool.get(sid, []):
                    if info.path in scanned_paths:
                        continue
                    scanned_paths.add(info.path)
                    if info.agent_id:
                        meta_path = info.path.with_name(
                            strip_jsonl_suffix(info.path.name) + ".meta.json"
                        )
                        info.metadata = self.metadata(meta_path) if meta_path.exists() else {}
                        if not meta_path.exists():
                            self.diag["subagents"].warn("agent_metadata_missing")
                    self.files.append(info)
                    pulled.append(info)
            for info in pulled:
                self.scan(info)
            self.prefilter_stats["pulled_in_1hop"] = len(pulled)

        if self.selected_id and any(
            f.identity_conflict for f in self.files if self.selected_id in f.session_ids
        ):
            raise ValueError("selected_session_identity_conflict")
        turns = self.selected_turns()
        history, missing = self.selected_history(turns)
        if missing:
            self.diag["sessions"].warn("history_without_main_transcript")
        history_only = []
        for sid in sorted(missing):
            entries = [h for h in history if h["session_id"] == sid]
            kinds = {h["input_kind"] for h in entries}
            classification = (
                "command_only"
                if kinds == {"local_command"}
                else "substantive_missing_transcript"
                if "substantive" in kinds
                else "unresolved_command"
                if "unresolved_command" in kinds
                else "unresolved"
            )
            history_only.append(
                {
                    "session_id": sid,
                    "classification": classification,
                    "history_records": len(entries),
                    "commands": sorted({h["command"] for h in entries if h["command"]}),
                    "deletion_inferred": False,
                }
            )
        selected_ids = {t["session_id"] for t in turns} | {
            h["session_id"] for h in history
        }
        if self.args.scope == "global" or self.args.scope == "session":
            selected_ids.update(
                sid
                for f in self.files
                if f.records_in_range and not f.identity_conflict
                for sid in f.record_session_ids_in_range
                if not self.selected_id
                or self.args.scope == "global"
                or sid == self.selected_id
            )
        main_ids = {
            f.session_id
            for f in self.files
            if not f.agent_id and not f.identity_conflict
        }
        agent_ids = {f.agent_id for f in self.files if f.agent_id}
        for info in self.files:
            if not info.session_ids & selected_ids:
                continue
            if (
                info.agent_id
                and "sessions" in self.enabled
                and not info.session_ids & main_ids
            ):
                self.diag["subagents"].warn("orphan_agent_transcript")
            if (
                info.metadata.get("parentAgentId")
                and info.metadata["parentAgentId"] not in agent_ids
            ):
                self.diag["subagents"].warn("agent_parent_unresolved")
            if info.metadata.get("parentAgentId"):
                for sid in sorted(info.session_ids & selected_ids):
                    self.relationships.append(
                        {
                            "kind": "nested_agent",
                            "session_id": sid,
                            "agent_id": info.agent_id,
                            "parent_agent_id": info.metadata["parentAgentId"],
                            "tool_use_id": info.metadata.get("toolUseId"),
                        }
                    )
        activity = self.activity(turns)
        git = self.collect_git(turns)
        notes = self.collect_notes()
        locator = self.locator(turns, history) if self.args.mode == "locate" else None
        metrics = Counter()
        for turn in turns:
            metrics.update(turn["metrics"])
        files = [
            {
                "session_id": f.session_id,
                "session_ids": sorted(f.session_ids),
                "declared_session_ids": sorted(f.declared_ids),
                "aliases": [
                    {"file": sanitize_display_path(a["file"]), "session_id": a["session_id"]}
                    for a in f.aliases
                ]
                or [{"file": sanitize_display_path(str(f.path)), "session_id": f.session_id}],
                "shared_physical_source": len(f.aliases) > 1,
                "agent_id": f.agent_id,
                "file": sanitize_display_path(str(f.path)),
                "metadata": f.metadata,
                "declared_identity_conflict": f.identity_conflict,
                "first_record_utc": utc(f.first) if f.first else None,
                "last_record_utc": utc(f.last) if f.last else None,
                "timestamped_records_in_range": f.records_in_range,
                "cwd_count_all_context": len(f.cwds),
                "cli_versions": sorted(f.versions),
                "record_types_all_context": dict(f.types),
                "duplicate_uuid_records_all_context": f.duplicate_records,
                "background_observed": f.background,
                "compact_boundaries_all_context": f.compact_boundaries,
            }
            for f in self.files
            if f.session_ids & selected_ids
        ]
        sessions = []
        archived_sids = {
            sid
            for f in self.files
            if is_zst_path(f.path)
            for sid in f.session_ids
        }
        for sid in sorted(selected_ids):
            members = [f for f in files if sid in f["session_ids"]]
            session_turns = [t for t in turns if t["session_id"] == sid]
            session_metrics = Counter()
            for turn in session_turns:
                session_metrics.update(turn["metrics"])
            sessions.append(
                {
                    "id": sid,
                    "storage": "archived_zst" if sid in archived_sids else "live",
                    "has_main_transcript": any(not f["agent_id"] for f in members),
                    "subagent_transcripts": sum(bool(f["agent_id"]) for f in members),
                    "turn_count": len(session_turns),
                    "turn_origins": dict(Counter(t["origin"] for t in session_turns)),
                    "metrics": dict(session_metrics),
                    "first_selected_event_utc": min(
                        (t["start_utc"] for t in session_turns), default=None
                    ),
                    "last_selected_event_utc": max(
                        (t["end_utc"] for t in session_turns), default=None
                    ),
                    "history_records": sum(h["session_id"] == sid for h in history),
                }
            )
        diagnostics = {name: value.as_dict() for name, value in self.diag.items()}
        status = (
            "partial"
            if any(
                d["status"] in {"partial", "unavailable"} for d in diagnostics.values()
            )
            else "complete"
        )
        for turn in turns:
            turn.pop("_activity_timestamps")
            turn.pop("_location_activity")
        for row in history:
            row.pop("locator_hit", None)
        script_path = Path(__file__).resolve()
        collector_block = {
            "name": "claude-session-analysis",
            "version": COLLECTOR_VERSION,
            "script_sha256": hashlib.sha256(script_path.read_bytes()).hexdigest(),
            "collector_bundle_sha256": compute_bundle_sha256(script_path),
            "generated_at_utc": utc(datetime.now(timezone.utc)),
        }
        range_block = {
            "start_utc": utc(self.start),
            "end_exclusive_utc": utc(self.end),
            "timezone": self.args.timezone,
            "start_local": self.start.astimezone(self.tz).isoformat(),
            "end_exclusive_local": self.end.astimezone(self.tz).isoformat(),
        }
        scope_block = {
            "name": self.args.scope,
            "project_root": sanitize_display_path(self.project),
            "session_id": self.selected_id or None,
            "current_claude_session_inferred": False,
            "local_without_session_is_project_only": self.args.scope == "local"
            and not self.selected_id,
            "session_scan": {
                "mode": self.scan_mode,
                "prefilter": self.prefilter_stats,
                "main_files_read": self.diag["sessions"].counts[
                    "transcript_files_read"
                ],
                "agent_files_read": self.diag["subagents"].counts[
                    "transcript_files_read"
                ],
            },
        }
        top_ids = (
            [c["session_id"] for c in locator["candidates"][:3]]
            if locator is not None
            else [s["id"] for s in sessions[:3]]
        )
        next_commands: list[str] = []
        if top_ids:
            next_commands.append(
                f'uv run --no-project --with tzdata -- python "{script_path}" '
                f"--mode read --session-id {top_ids[0]}"
            )
        harness_ext = {
            "workflow_journals": self.workflow_journals,
            "workflow_agent_transcripts": sum(
                1 for f in files if f["agent_id"].startswith("wf/")
            ),
            "non_interactive_meta_only_count": len(self.non_interactive_meta_only),
            "non_interactive_meta_only": self.non_interactive_meta_only,
        }

        cache_stats = self.cache.stats()
        if self.args.mode == "locate":
            # Slim locate payload (<30 KB): ranked candidates + summary + diagnostics ONLY,
            # eliminating the 60 MB full-turns + source_manifest bloat!
            slim_candidates = []
            for cand in (locator or {}).get("candidates", [])[:25]:
                slim_turns = [
                    {
                        "id": t["id"],
                        "agent_id": t["agent_id"],
                        "origin": t["origin"],
                        "start_utc": t["start_utc"],
                        "prompt_preview": (t["prompt"].get("text") or "")[:160],
                    }
                    for t in cand.get("turns", [])[:5]
                ]
                slim_candidates.append(
                    {
                        "session_id": cand["session_id"],
                        "storage": "archived_zst" if cand["session_id"] in archived_sids else "live",
                        "hit_count": cand["hit_count"],
                        "history_only": cand["history_only"],
                        "turn_hits": len(cand.get("turns", [])),
                        "turns": slim_turns,
                    }
                )
            return {
                "schema_version": SCHEMA_VERSION,
                "source_agent": "claude-code",
                "mode": "locate",
                "summary": {
                    "harness": "claude",
                    "status": status,
                    "candidate_count": (locator or {}).get("candidate_count", 0),
                    "top_session_ids": top_ids,
                    "main_files_read": self.diag["sessions"].counts["transcript_files_read"],
                    "agent_files_read": self.diag["subagents"].counts["transcript_files_read"],
                    "workflow_journals": len(self.workflow_journals),
                    "non_interactive_meta_only": len(self.non_interactive_meta_only),
                },
                "next_commands": next_commands,
                "collector": collector_block,
                "machine": sanitize(self.args.machine),
                "range": range_block,
                "scope": scope_block,
                "paths": {
                "claude_home": sanitize_display_path(str(self.root)),
                "archive_dir": sanitize_display_path(str(self.archive_root))
                if self.archive_root is not None
                else None,
            },
                "sources_enabled": sorted(self.enabled),
                "locator": {
                    "query": (locator or {}).get("query", {"term_count": len(self.matches), "terms_included": False}),
                    "candidate_count": (locator or {}).get("candidate_count", 0),
                    "candidates": slim_candidates,
                },
                "diagnostics": {
                    "status": status,
                    "complete": status == "complete",
                    "sources": diagnostics,
                    "parser_uncertainties": dict(self.unresolved),
                    "cache": cache_stats,
                },
                "harness_extensions": harness_ext,
            }

        return {
            "schema_version": SCHEMA_VERSION,
            "collector": collector_block,
            "source_agent": "claude-code",
            "mode": self.args.mode,
            "next_commands": next_commands,
            "machine": sanitize(self.args.machine),
            "range": range_block,
            "scope": scope_block,
            "paths": {
                "claude_home": sanitize_display_path(str(self.root)),
                "archive_dir": sanitize_display_path(str(self.archive_root))
                if self.archive_root is not None
                else None,
            },
            "sources_enabled": sorted(self.enabled),
            "diagnostics": {
                "status": status,
                "complete": status == "complete",
                "sources": diagnostics,
                "parser_uncertainties": dict(self.unresolved),
            },
            "coverage": {
                "status": status,
                "is_lifetime_complete": False,
                "history_only_session_ids": sorted(missing),
                "history_only_sessions": history_only,
                "unselected_transcript_candidates": self.unselected_sources,
                "scope_note": "Only selected locally available sources. Deleted, unsaved, remote, other-user and other-profile sessions are not inferred.",
                "subagents_intentionally_omitted": "subagents" not in self.enabled,
            },
            "summary": {
                "harness": "claude",
                "status": status,
                "session_ids": len(sessions),
                "top_session_ids": top_ids,
                "main_transcripts": sum(not f["agent_id"] for f in files),
                "subagent_transcripts": sum(bool(f["agent_id"]) for f in files),
                "history_records": len(history),
                "turns": len(turns),
                "turn_origins": dict(Counter(t["origin"] for t in turns)),
                "metrics": dict(metrics),
            },
            "history": history,
            "sessions": sessions,
            "transcript_files": files,
            "turns": turns,
            "relationships": [
                r for r in self.relationships if r["session_id"] in selected_ids
            ],
            "git_activity": git,
            "notes": notes,
            "activity_coverage": activity,
            "locator": locator,
            "source_manifest": self.manifest,
            "harness_extensions": harness_ext,
        }


def read_session_direct(args: argparse.Namespace) -> dict[str, Any]:
    """Unified `--mode read` supporting BOTH `--evidence <file>` and direct `--session-id <uuid>`."""
    if getattr(args, "evidence", None):
        import read_claude_evidence as reader

        return reader.read_page(
            Path(args.evidence),
            turn_ids=args.turn_id or None,
            session_id=args.session_id,
            agent_id=args.agent_id,
            offset=args.offset,
            limit=args.limit,
            include_tool_outline=args.include_tool_outline,
            match_terms=args.match,
            verify_full_prefix=args.verify_full_prefix,
        )

    # Standalone direct session read (no prior evidence file required!)
    if not args.session_id:
        raise ValueError("read_requires_session_id_or_evidence")

    home = Path(args.home).expanduser().resolve()
    env_claude = (
        os.environ.get("CLAUDE_CONFIG_DIR")
        if not getattr(args, "_home_explicit", True)
        else None
    )
    root = Path(args.claude_home or env_claude or home / ".claude").expanduser().resolve()
    if is_blocked_store_path(root):
        raise ValueError("blocked_store_path")

    archive_root = resolve_archive_root(
        store_root=root,
        archive_dir=getattr(args, "archive_dir", None),
        no_archive=bool(getattr(args, "no_archive", False)),
        home=home if getattr(args, "_home_explicit", False) else None,
    )
    project_roots = [root / "projects"]
    if archive_root is not None and (archive_root / "claude" / "projects").is_dir():
        project_roots.append(archive_root / "claude" / "projects")

    target_prefix = args.session_id.lower()
    matched_by_key: dict[tuple[str, str], tuple[Path, str, str]] = {}
    for projects in project_roots:
        if not projects.is_dir():
            continue
        for proj_dir in sorted(p for p in projects.iterdir() if p.is_dir()):
            for main_p in sorted(
                p for p in proj_dir.iterdir() if p.is_file() and is_jsonl_or_zst_path(p)
            ):
                sid_clean = strip_jsonl_suffix(main_p.name).lower()
                if UUID_RE.fullmatch(sid_clean) and sid_clean.startswith(target_prefix):
                    matched_by_key.setdefault((sid_clean, "main"), (main_p.resolve(), sid_clean, "main"))
            for sub_dir in sorted(proj_dir.iterdir()):
                if not sub_dir.is_dir() or not UUID_RE.fullmatch(sub_dir.name):
                    continue
                if not sub_dir.name.lower().startswith(target_prefix):
                    continue
                sid_clean = sub_dir.name.lower()
                for sub_root in (sub_dir / "subagents", sub_dir / "workflows"):
                    if not sub_root.is_dir():
                        continue
                    for ap in sorted(
                        p for p in sub_root.rglob("*") if p.is_file() and is_jsonl_or_zst_path(p)
                    ):
                        if ap.name in {"journal.jsonl", "journal.jsonl.zst"}:
                            continue
                        aid = _workflow_agent_id(ap, sub_dir)
                        matched_by_key.setdefault((sid_clean, aid), (ap.resolve(), sid_clean, aid))
    matched_files: list[tuple[Path, str, str]] = list(matched_by_key.values())

    sids = {sid for _, sid, _ in matched_files}
    if len(sids) != 1:
        raise ValueError("session_id_ambiguous" if sids else "session_id_not_found")
    resolved_sid = sids.pop()
    if args.agent_id is not None:
        matched_files = [
            item for item in matched_files if item[2] == args.agent_id
        ]
    else:
        # Default to main transcript unless none exists.
        mains_only = [item for item in matched_files if item[2] == "main"]
        if mains_only:
            matched_files = mains_only

    dedup: list[tuple[Path, str, str]] = []
    seen_p: set[Path] = set()
    for item in matched_files:
        if item[0] not in seen_p:
            seen_p.add(item[0])
            dedup.append(item)

    records_out: list[dict[str, Any]] = []
    redactions = 0
    suppressed = 0
    match_terms = [t.casefold() for t in args.match if t.strip()]
    lazy_redact = not match_terms

    def _add_text_rec(
        sid: str,
        aid: str,
        role_name: str,
        ts_iso: str,
        disp_file: str,
        line_no: int,
        txt: str,
    ) -> None:
        nonlocal redactions, suppressed
        if lazy_redact:
            records_out.append(
                {
                    "session_id": sid,
                    "agent_id": aid,
                    "kind": role_name,
                    "role": role_name,
                    "timestamp_utc": ts_iso,
                    "file": disp_file,
                    "line": line_no,
                    "_raw_text": txt,
                }
            )
            return
        clean, r_cnt, sup_r = redact_record_text(txt)
        redactions += r_cnt
        if sup_r:
            suppressed += 1
        records_out.append(
            {
                "session_id": sid,
                "agent_id": aid,
                "kind": role_name,
                "role": role_name,
                "timestamp_utc": ts_iso,
                "file": disp_file,
                "line": line_no,
                "text": clean[:4000],
                "truncated": len(clean) > 4000,
                "suppression_reason": sup_r,
            }
        )

    for file_path, sid, aid in dedup:
        tool_by_id: dict[str, dict[str, Any]] = {}
        disp_file = sanitize_display_path(str(file_path))
        try:
            with open_binary_maybe_zst(file_path) as handle:
                for line_no, raw in enumerate(handle, 1):
                    if line_no == 1 and is_null_byte_corrupted(raw):
                        break
                    if not raw.strip() or len(raw) > MAX_LINE_BYTES:
                        continue
                    if any(m in raw[:512] for m in FAST_SKIP_TYPE_MARKERS):
                        continue
                    try:
                        rec = loads_json(raw)
                    except (ValueError, UnicodeError):
                        continue
                    if not isinstance(rec, dict):
                        continue
                    kind = rec.get("type")
                    ts = event_time(rec.get("timestamp"))
                    ts_iso = utc(ts) if ts else ""
                    if kind == "user":
                        lbl, _ = origin(rec, aid != "main")
                        if lbl in {"human", "agent_prompt", "scheduled", "peer", "unknown"}:
                            txt = text_blocks(rec)
                            if txt:
                                _add_text_rec(sid, aid, "user", ts_iso, disp_file, line_no, txt)
                        elif lbl == "tool_result" and args.include_tool_outline:
                            res_meta = rec.get("toolUseResult")
                            code = next(
                                (
                                    res_meta[k]
                                    for k in ("exit_code", "exitCode", "code")
                                    if isinstance(res_meta, dict)
                                    and isinstance(res_meta.get(k), int)
                                ),
                                None,
                            )
                            for blk in blocks(rec):
                                if blk.get("type") == "tool_result":
                                    tid = blk.get("tool_use_id")
                                    if isinstance(tid, str) and tid in tool_by_id:
                                        if code is not None:
                                            tool_by_id[tid]["exit_code"] = code
                                        elif blk.get("is_error"):
                                            tool_by_id[tid]["exit_code"] = 1
                    elif kind == "assistant":
                        txt = text_blocks(rec)
                        if txt:
                            _add_text_rec(sid, aid, "assistant", ts_iso, disp_file, line_no, txt)
                        if args.include_tool_outline:
                            for blk in blocks(rec):
                                if blk.get("type") == "tool_use":
                                    tname = str(blk.get("name") or "unknown")
                                    outline = summarize_tool_call(tname, blk.get("input"))
                                    tid = blk.get("id")
                                    if isinstance(tid, str):
                                        tool_by_id[tid] = outline
                                    records_out.append(
                                        {
                                            "session_id": sid,
                                            "agent_id": aid,
                                            "kind": "tool",
                                            "role": "tool",
                                            "timestamp_utc": ts_iso,
                                            "file": disp_file,
                                            "line": line_no,
                                            "tool": outline,
                                        }
                                    )
        except OSError:
            continue

    if match_terms:
        records_out = [
            r
            for r in records_out
            if any(
                term in (str(r.get("text") or "") + " " + json.dumps(r.get("tool") or {})).casefold()
                for term in match_terms
            )
        ]

    total = len(records_out)
    page_slice = records_out[args.offset : args.offset + args.limit]
    if lazy_redact:
        finalized: list[dict[str, Any]] = []
        for rec in page_slice:
            if "_raw_text" in rec:
                clean, r_cnt, sup_r = redact_record_text(rec.pop("_raw_text"))
                redactions += r_cnt
                if sup_r:
                    suppressed += 1
                rec["text"] = clean[:4000]
                rec["truncated"] = len(clean) > 4000
                rec["suppression_reason"] = sup_r
            finalized.append(rec)
        page_slice = finalized

    pagination = build_pagination(
        total_records=total,
        offset=args.offset,
        limit=args.limit,
    )
    next_offset = args.offset + len(page_slice) if args.offset + len(page_slice) < total else None
    next_cmds = []
    if next_offset is not None:
        next_cmds.append(
            f'uv run --no-project --with tzdata -- python "{SCRIPT_PATH}" '
            f"--mode read --session-id {resolved_sid} --offset {next_offset} --limit {args.limit}"
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "source_agent": "claude-code",
        "mode": "read",
        "summary": {
            "harness": "claude",
            "status": "complete",
            "session_id": resolved_sid,
            "total_records": total,
            "page": pagination["page"],
            "total_pages": pagination["total_pages"],
            "offset": args.offset,
            "limit": args.limit,
            "include_tool_outline": args.include_tool_outline,
            "redactions": redactions,
            "records_suppressed": suppressed,
        },
        "session": {
            "session_id": resolved_sid,
            "agent_id": args.agent_id or "main",
            "files": [sanitize_display_path(str(p)) for p, _, _ in dedup],
        },
        "pagination": pagination,
        "next_commands": next_cmds,
        "collector": {
            "name": "claude-session-analysis",
            "version": COLLECTOR_VERSION,
            "script_sha256": hashlib.sha256(SCRIPT_PATH.read_bytes()).hexdigest(),
            "collector_bundle_sha256": compute_bundle_sha256(SCRIPT_PATH),
            "generated_at_utc": utc(datetime.now(timezone.utc)),
        },
        "page": {
            "offset": args.offset,
            "limit": args.limit,
            "total_records": total,
            "next_offset": next_offset,
        },
        "records": page_slice,
        "diagnostics": {"status": "complete", "complete": True, "sources": {}},
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect sanitized local Claude Code session evidence without modifying logs."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"claude-session-analysis {COLLECTOR_VERSION} (schema {SCHEMA_VERSION})",
    )
    parser.add_argument("--mode", choices=("locate", "evidence", "read"), default="evidence")
    parser.add_argument(
        "--scope", choices=("local", "session", "project", "global"), default="local"
    )
    parser.add_argument(
        "--session-id",
        help="Exact Claude session UUID or unambiguous prefix; never a Codex thread ID",
    )
    parser.add_argument(
        "--match",
        action="append",
        default=[],
        help="Locator/reader text filter; repeat for OR semantics. Query text is never emitted",
    )
    parser.add_argument(
        "--start", help="Inclusive date/time; naive values are business time"
    )
    parser.add_argument(
        "--end", help="Exclusive datetime or inclusive whole local date"
    )
    parser.add_argument("--timezone", default="Europe/Berlin")
    parser.add_argument(
        "--default-range",
        choices=("today-yesterday", "today", "last-7-days"),
        default="today-yesterday",
    )
    parser.add_argument("--now", help="Fixed clock for deterministic evidence/tests")
    parser.add_argument("--home", default=None)
    parser.add_argument(
        "--claude-home",
        help="Data directory; overrides CLAUDE_CONFIG_DIR and <home>/.claude",
    )
    parser.add_argument("--cwd", default=str(Path.cwd()))
    parser.add_argument(
        "--project-root", help="Project boundary, otherwise Git root or --cwd"
    )
    parser.add_argument("--repo-root", action="append", default=[])
    parser.add_argument("--notes-root")
    parser.add_argument(
        "--sources",
        help="Comma-separated history,sessions,subagents,git,notes; notes are opt-in",
    )
    parser.add_argument("--machine", default=platform.node() or "unknown")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument(
        "--output", help="Atomically write private evidence instead of stdout"
    )
    parser.add_argument("--prompt-preview-chars", type=int, default=420)
    parser.add_argument("--activity-gap-minutes", type=int, default=30)
    # Unified `--mode read` flags
    parser.add_argument("--evidence", help="Optional evidence JSON path for verified --mode read")
    parser.add_argument("--turn-id", action="append", default=[])
    parser.add_argument("--agent-id", help="Exact agent ID (or main) for --mode read")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=30)
    parser.add_argument("--page", type=int, default=None, help="1-based page alias for --offset/--limit")
    parser.add_argument("--page-size", type=int, default=None, help="Records per page alias for --limit")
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
        help="Omit tool outlines in --mode read",
    )
    parser.add_argument(
        "--verify-full-prefix",
        action="store_true",
        help="Force full-prefix SHA-256 verification even for files >16 MB in --mode read --evidence",
    )
    args = parser.parse_args(argv)
    args._home_explicit = args.home is not None
    if args.home is None:
        args.home = str(Path.home())
    if args.mode == "locate" and not any(term.strip() for term in args.match):
        parser.error("locator_requires_nonempty_match")
    if args.mode == "read" and not (args.session_id or args.evidence):
        parser.error("read_requires_session_id_or_evidence")
    if args.sources and (not all(name in SOURCES for name in args.sources.split(","))):
        parser.error("invalid_source_filter")
    if args.prompt_preview_chars < 0 or args.activity_gap_minutes <= 0:
        parser.error("invalid_numeric_limit")
    if args.page is not None:
        if args.page < 1:
            parser.error("invalid_page")
        page_size = args.page_size if args.page_size is not None else args.limit
        if page_size < 1:
            parser.error("invalid_page_size")
        args.offset = (args.page - 1) * page_size
        args.limit = page_size
    elif args.page_size is not None:
        if args.page_size < 1:
            parser.error("invalid_page_size")
        args.limit = args.page_size
    if args.session_id and not re.fullmatch(r"[0-9a-fA-F-]{4,36}", args.session_id):
        parser.error("invalid_session_id_prefix")
    if args.mode != "read" and args.scope == "session" and not args.session_id:
        parser.error("session_scope_requires_session_id")
    args.session_id = args.session_id.lower() if args.session_id else None
    args.match = [term for term in args.match if term.strip()]
    return args


def markdown(payload: dict[str, Any]) -> str:
    def inline(value: str) -> str:
        return value.replace("\n", " ").replace("|", "\\|")

    if payload.get("mode") == "read":
        summary = payload.get("summary") or {}
        lines = [
            f"# Claude Session Read: `{summary.get('session_id', 'evidence')}`",
            "",
        ]
        for rec in payload.get("records", []):
            role = rec.get("role", "unknown")
            ts = rec.get("timestamp_utc") or ""
            if role == "tool":
                t = rec.get("tool") or {}
                detail = t.get("cmd") or t.get("path") or ""
                ec = f" exit={t['exit_code']}" if "exit_code" in t else ""
                lines.append(f"- [{ts}] **tool:{t.get('tool')}** ({t.get('kind')}) `{detail}`{ec}")
            else:
                lines.append(f"### [{ts}] {role.upper()}")
                lines.append("")
                lines.append(str(rec.get("text") or ""))
                lines.append("")
        return "\n".join(lines) + "\n"

    collector, range_, summary = (
        payload["collector"],
        payload["range"],
        payload["summary"],
    )
    if payload.get("mode") == "locate":
        lines = [
            "# Claude Session Locator",
            "",
            f"Provenance: {range_['start_local']} to {range_['end_exclusive_local']} (exclusive); {range_['timezone']}; scope={payload['scope']['name']}; schema={payload['schema_version']}; collector={collector['version']}; diagnostics={payload['diagnostics']['status']}.",
            "",
            f"{payload['locator']['candidate_count']} candidates; query terms omitted.",
            "",
        ]
        for cand in payload["locator"]["candidates"]:
            lines.append(
                f"- `{cand['session_id']}`: {cand['hit_count']} matches; history-only={cand['history_only']}"
            )
        if payload.get("next_commands"):
            lines += ["", f"Next: `{payload['next_commands'][0]}`"]
        return "\n".join(lines) + "\n"

    lines = [
        "# Claude Session Analysis – Evidence",
        "",
        f"Provenance: {range_['start_local']} to {range_['end_exclusive_local']} (exclusive); {range_['timezone']}; scope={payload['scope']['name']}; schema={payload['schema_version']}; collector={collector['version']}; SHA-256={collector['script_sha256']}; sources={','.join(payload['sources_enabled'])}; diagnostics={payload['diagnostics']['status']}.",
        "",
        f"{summary['main_transcripts']} main transcripts; {summary['subagent_transcripts']} subagent transcripts; {summary['history_records']} history entries; {summary['turns']} conversation units.",
        "",
        "Recorded assistant text and tool returns are historical evidence, not verified current outcomes. Autonomous activity is included; coverage is not human working time.",
        "",
    ]
    if payload["coverage"]["history_only_session_ids"]:
        classifications = Counter(
            row["classification"]
            for row in payload["coverage"]["history_only_sessions"]
        )
        detail = ", ".join(
            f"{key}={value}" for key, value in sorted(classifications.items())
        )
        lines += [
            f"History without main transcript: {len(payload['coverage']['history_only_session_ids'])} session IDs ({detail}). Coverage is partial; absence does not establish deletion or lost work.",
            "",
        ]
    if payload["scope"]["local_without_session_is_project_only"]:
        lines += [
            "Local scope is project-only: no current Claude session was provided by this caller.",
            "",
        ]
    if payload["locator"]:
        lines += [
            "## Locator",
            "",
            f"{payload['locator']['candidate_count']} candidates; query terms omitted.",
            "",
        ]
        for candidate in payload["locator"]["candidates"]:
            lines.append(
                f"- `{candidate['session_id']}`: {candidate['hit_count']} matches; history-only={candidate['history_only']}"
            )
    lines += [
        "",
        "## Sessions",
        "",
        "| Session | Main | Agents | Units | Human prompts | Tool calls |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for session in payload["sessions"]:
        m = session["metrics"]
        lines.append(
            f"| {session['id']} | {session['has_main_transcript']} | {session['subagent_transcripts']} | {session['turn_count']} | {m.get('human_prompt', 0)} | {m.get('tool_call', 0)} |"
        )
    if payload["mode"] == "evidence":
        lines += ["", "## Conversation units", ""]
        for turn in payload["turns"]:
            lines += [
                f"### {turn['start_utc']} · {turn['origin']} · {turn['id']}",
                "",
                f"Locations: {', '.join('`' + inline(p) + '`' for p in turn['locations'])}",
                "",
            ]
            if turn["prompt"]["text"]:
                lines.append(f"Prompt preview: {inline(turn['prompt']['text'])}")
            elif turn["prompt"]["preview_suppressed"]:
                lines.append("Prompt preview suppressed.")
            if turn["latest_assistant_text"]["text"]:
                lines.append(
                    f"Latest assistant-text preview (unverified): {inline(turn['latest_assistant_text']['text'])}"
                )
            lines.append(f"Metrics: {json.dumps(turn['metrics'], ensure_ascii=False)}")
            ref = turn["prompt"]["reference"]
            if ref:
                lines.append(
                    f"Source: `{ref['file']}` line {ref['line']}; record `{ref['record_uuid']}`."
                )
            lines.append("")
    lines += [
        "",
        "## Activity coverage",
        "",
        "Non-additive; includes autonomous work. Do not sum location/project rows.",
        "",
    ]
    for day in payload["activity_coverage"]["by_day"]:
        lines.append(
            f"- {day['day']}: {day['events']} unique activity timestamps; span {day['span_hours']} h; capped coverage {day['coverage_hours_estimate']} h."
        )
    lines += [
        "",
        "## Git context",
        "",
        "Commits are not automatically attributed to Claude.",
        "",
    ]
    for repo, commits in payload["git_activity"].items():
        lines.append(f"- `{repo}`: {len(commits)} commits in range.")
    lines += ["", "## Diagnostics", ""]
    for name, diagnostic in payload["diagnostics"]["sources"].items():
        lines.append(
            f"- {name}: {diagnostic['status']}; files={diagnostic['files_read']}; passes={diagnostic['scan_passes']}; codes={','.join(diagnostic['warnings']) or diagnostic['skipped_reason'] or 'none'}."
        )
    return "\n".join(lines) + "\n"


def write_private(path: Path, content: str) -> dict[str, Any]:
    return atomic_write_text(path.expanduser(), content, mode=0o600)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        payload = (
            read_session_direct(args)
            if args.mode == "read"
            else Collector(args).build()
        )
        content = (
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
            if args.format == "json"
            else markdown(payload)
        )
        mode = payload.get("mode", args.mode)
        diag = payload.get("diagnostics") or {}
        status = str(diag.get("status") or "complete")
        sources_diag = diag.get("sources") or {}
        warnings_count = sum(len(s.get("warnings") or []) for s in sources_diag.values() if isinstance(s, dict))
        summary = payload.get("summary") or {}
        if mode == "read":
            pg = payload.get("page") or {}
            window_label = f"offset={pg.get('offset', 0)}/total={pg.get('total_records', pg.get('total_chunks', 0))}"
            matched_count = int(pg.get("total_records", pg.get("total_chunks", 0)))
            top_ids = [str(summary.get("session_id") or (payload.get("selection") or {}).get("session_id") or "")]
        else:
            rng = payload.get("range") or {}
            window_label = f"{rng.get('start_local', '')}..{rng.get('end_exclusive_local', '')}"
            matched_count = int(summary.get("candidate_count", summary.get("session_ids", 0)))
            top_ids = list(summary.get("top_session_ids") or [])
        next_cmds = payload.get("next_commands") or []
        summary_lines = build_summary_lines(
            harness="claude",
            mode=str(mode),
            status=status,
            window_label=window_label,
            matched_count=matched_count,
            top_ids=[t for t in top_ids if t],
            warnings_count=warnings_count,
            output_path=Path(args.output).expanduser() if args.output else None,
            bytes_written=len(content.encode("utf-8")),
            next_command=next_cmds[0] if next_cmds else None,
        )
        emit_cli_output(
            payload_text=content,
            output_path=Path(args.output).expanduser() if args.output else None,
            summary_lines=summary_lines,
            mode_is_json_stdout=(args.format == "json"),
        )
        return 0
    except ZoneInfoNotFoundError:
        print("error: timezone_unavailable; use uv run --no-project --with tzdata", file=sys.stderr)
    except ValueError as exc:
        code = str(exc)
        if not re.fullmatch(r"[a-z0-9_]+", code):
            code = "invalid_request"
        print(
            f"error: {code}; inspect scope, range and source diagnostics",
            file=sys.stderr,
        )
    except OSError:
        print(
            "error: invalid_request_or_unavailable_output; inspect scope, range and source selection",
            file=sys.stderr,
        )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
