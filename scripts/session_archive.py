#!/usr/bin/env python3
"""Lossless Zstd cold-archiver and 1:1 restorer for Codex CLI, Claude Code, and AGY sessions.

Design invariants:
1. NEVER deletes a session: every archived file is compressed to a temporary file,
   fully round-trip decompressed and SHA-256 verified against the source, and only
   then swapped into `~/.local/share/session-archive` before unlinking the uncompressed copy.
2. Safe dry-run by default: `archive` and `restore` make ZERO filesystem changes unless
   `--apply` is explicitly passed.
3. Layer-0 Privacy Firewall: strictly uses `discover_codex_homes` and blocks `.codex-pii`,
   `.no-cloud-analysis`, HR/payroll paths, `.env`, `auth.json`, `.claude.json`, and
   other users' home directories.
4. Hot sessions (`<= --older-than-days`, default 30) and active files (open FDs or
   non-empty SQLite `-wal`) are NEVER touched.
5. Restored sessions default to `--keep-archive` so even restore never deletes archive data;
   read-only `session-analysis` collectors automatically prefer live sessions over archived
   copies whenever both exist.

Usage:
  uv run --no-project python scripts/session_archive.py status
  uv run --no-project python scripts/session_archive.py archive --older-than-days 30
  uv run --no-project python scripts/session_archive.py archive --older-than-days 30 --apply
  uv run --no-project python scripts/session_archive.py restore <session-id-or-prefix> --apply
  uv run --no-project python scripts/session_archive.py verify
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import math
import os
import re
import shutil
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CORE_PARENT = REPO_ROOT / "core"
if str(CORE_PARENT) not in sys.path:
    sys.path.insert(0, str(CORE_PARENT))

from session_analysis_common import (  # noqa: E402
    ARCHIVE_META_FILENAME,
    ARCHIVE_SCHEMA_VERSION,
    default_archive_root,
    discover_codex_homes,
    format_iso_utc,
    has_no_cloud_sentinel,
    has_zstd_support,
    is_blocked_file_path,
    is_blocked_store_path,
    is_zst_path,
    open_binary_maybe_zst,
    open_zstd_reader,
    open_zstd_writer,
    strip_jsonl_suffix,
    zstd_backend,
)
from session_analysis_common import redaction as _redaction  # noqa: E402

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
CLAUDE_COMPRESS_MIN_BYTES = 4096
MANIFEST_FILENAME = "manifest.jsonl"
CHUNK_BYTES = 1024 * 1024


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _sha256_zst_decompressed(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    with open_zstd_reader(path) as fh:
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def _drain_stream(fh: Any) -> None:
    """Drain remaining bytes to EOF so Zstd frame checksums and truncation are verified."""
    while True:
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            break


def _stat_signature(st: os.stat_result) -> tuple[int, int, int]:
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _assert_source_unchanged(src: Path, st_before: os.stat_result) -> None:
    """Re-stat `src` and abort if mtime_ns, size, or inode changed since `st_before`."""
    try:
        st_now = src.stat()
    except OSError as exc:
        raise RuntimeError(f"source_mutated_during_archive:{src.name}") from exc
    if _stat_signature(st_now) != _stat_signature(st_before):
        raise RuntimeError(f"source_mutated_during_archive:{src.name}")


def _validate_single_segment(name: str, *, label: str = "unsafe_archive_member") -> str:
    if (
        not isinstance(name, str)
        or not name
        or "\x00" in name
        or "/" in name
        or "\\" in name
        or name in {".", ".."}
    ):
        raise RuntimeError(f"{label}:{name!r}")
    return name


def _validate_safe_rel_path(
    rel_str: str,
    base_dir: Path,
    *,
    label: str = "unsafe_archive_member",
) -> Path:
    """Validate that `rel_str` is strictly relative and resolves strictly inside `base_dir`."""
    if not isinstance(rel_str, str) or not rel_str or "\x00" in rel_str or "\\" in rel_str:
        raise RuntimeError(f"{label}:{rel_str!r}")
    if rel_str.startswith("/"):
        raise RuntimeError(f"{label}:{rel_str}")
    rel = Path(rel_str)
    if rel.is_absolute() or not rel.parts or ".." in rel.parts or rel.parts == (".",):
        raise RuntimeError(f"{label}:{rel_str}")
    base_res = base_dir.resolve(strict=False)
    dst = base_dir / rel
    dst_res = dst.resolve(strict=False)
    if dst_res == base_res or not dst_res.is_relative_to(base_res):
        raise RuntimeError(f"{label}:{rel_str}")
    return dst


def _active_blocked_tokens() -> frozenset[str]:
    extra = _redaction._extra_blocked_tokens()
    return (_redaction._BLOCKED_STORE_TOKENS | extra) if extra else _redaction._BLOCKED_STORE_TOKENS


_BLOCKED_DEFAULT_ENTRY_RE = re.compile(r"pii|hr|lohn|sage|payroll|personal")


def _is_blocked_entry_name(
    name: str,
    *,
    blocked_tokens: frozenset[str],
    is_file: bool,
    has_extra_tokens: bool = False,
) -> bool:
    """Zero-syscall equivalent of `is_blocked_file_path` for a non-symlink child inside a checked root."""
    low = name.lower()
    if is_file:
        if low in _redaction._BLOCKED_EXACT_FILENAMES:
            return True
        if low.startswith(".env.") and not any(low.endswith(s) for s in _redaction._SAFE_ENV_SUFFIXES):
            return True
    if not has_extra_tokens and not _BLOCKED_DEFAULT_ENTRY_RE.search(low):
        return False
    if low in blocked_tokens:
        return True
    if any(tok in blocked_tokens for tok in _redaction._SEGMENT_SPLIT_RE.split(low) if tok):
        return True
    return False


def _scandir_tree(
    root_dir: Path,
    *,
    blocked_tokens: frozenset[str],
    collect_paths: bool,
    open_fds_strs: set[str],
) -> tuple[int, int, float | None, bool, list[Path]]:
    """Fast iterative `os.scandir` recursive file counter/sizer avoiding `Path.rglob` overhead."""
    file_count = 0
    total_bytes = 0
    max_mtime: float | None = None
    any_open = False
    collected: list[Path] = []

    root_str = os.fspath(root_dir)
    root_res_str = str(root_dir.resolve(strict=False)) if open_fds_strs else ""
    has_extra = blocked_tokens != _redaction._BLOCKED_STORE_TOKENS
    stack: list[tuple[str, str]] = [(root_str, root_res_str)]

    while stack:
        cur_dir, cur_res = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if _is_blocked_entry_name(
                                entry.name,
                                blocked_tokens=blocked_tokens,
                                is_file=False,
                                has_extra_tokens=has_extra,
                            ):
                                continue
                            next_res = os.path.join(cur_res, entry.name) if open_fds_strs else ""
                            stack.append((entry.path, next_res))
                        elif entry.is_file(follow_symlinks=False):
                            if _is_blocked_entry_name(
                                entry.name,
                                blocked_tokens=blocked_tokens,
                                is_file=True,
                                has_extra_tokens=has_extra,
                            ):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            file_count += 1
                            total_bytes += st.st_size
                            mt = st.st_mtime
                            if max_mtime is None or mt > max_mtime:
                                max_mtime = mt
                            if collect_paths:
                                collected.append(Path(entry.path))
                            if open_fds_strs and os.path.join(cur_res, entry.name) in open_fds_strs:
                                any_open = True
                    except OSError:
                        continue
        except OSError:
            continue

    return file_count, total_bytes, max_mtime, any_open, collected


def _non_negative_finite_float(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid float value: {raw!r}") from exc
    if not math.isfinite(val) or val < 0.0:
        raise argparse.ArgumentTypeError(f"--older-than-days must be a finite number >= 0 (got {raw!r})")
    return val


def _collect_open_fd_paths() -> set[Path]:
    """Collect resolved file paths currently open by processes of this user (Linux `/proc`)."""
    opened: set[Path] = set()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return opened
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return opened
    for pid_dir in entries:
        if not pid_dir.name.isdigit():
            continue
        try:
            if my_uid is not None and pid_dir.stat().st_uid != my_uid:
                continue
            fd_dir = pid_dir / "fd"
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                except OSError:
                    continue
                if target.startswith("/"):
                    opened.add(Path(target).resolve(strict=False))
        except OSError:
            continue
    return opened


def _safe_dir_chmod(path: Path, mode: int = 0o700) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _safe_file_chmod(path: Path, mode: int = 0o600) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, mode)
        except OSError:
            pass


def _append_manifest_record(archive_root: Path, record: dict[str, Any]) -> None:
    archive_root.mkdir(parents=True, exist_ok=True)
    _safe_dir_chmod(archive_root, 0o700)
    manifest = archive_root / MANIFEST_FILENAME
    line = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
    fd = os.open(manifest, flags, 0o600)
    try:
        with os.fdopen(fd, "ab") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    finally:
        _safe_file_chmod(manifest, 0o600)


def _load_manifest_records(archive_root: Path) -> list[dict[str, Any]]:
    manifest = archive_root / MANIFEST_FILENAME
    if not manifest.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, dict):
                out.append(obj)
    except OSError:
        return []
    return out


def _load_active_manifest_records(archive_root: Path) -> dict[str, dict[str, Any]]:
    """Replay append-only `manifest.jsonl` into currently active `{archive_rel: record}`."""
    active: dict[str, dict[str, Any]] = {}
    for rec in _load_manifest_records(archive_root):
        event = str(rec.get("event") or "archived")
        rel = rec.get("archive_rel")
        if event in {"removed_after_restore", "superseded"}:
            if isinstance(rel, str) and rel:
                active.pop(rel, None)
            continue
        for old_rel in rec.get("supersedes") or []:
            if isinstance(old_rel, str) and old_rel:
                active.pop(old_rel, None)
        if isinstance(rel, str) and rel:
            active[rel] = rec
    return active


def _record_archive_event(
    archive_root: Path | None,
    *,
    event: str,
    harness: str,
    session_id: str,
    archive_rel: str | None,
) -> None:
    if archive_root is None or not archive_rel or not archive_root.is_dir():
        return
    _append_manifest_record(
        archive_root,
        {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "event": event,
            "harness": harness,
            "session_id": session_id,
            "archive_rel": archive_rel,
            "recorded_at_utc": format_iso_utc(datetime.datetime.now(datetime.timezone.utc)),
        },
    )


def _extract_codex_session_id(path: Path) -> str:
    stem = strip_jsonl_suffix(path.name)
    m = re.search(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$", stem, re.I)
    if m:
        return m.group(1).lower()
    # Fallback: quick first-lines session_meta peek
    try:
        with open_binary_maybe_zst(path) as fh:
            for idx, raw in enumerate(fh):
                if idx >= 32:
                    break
                if b'"session_meta"' not in raw[:128]:
                    continue
                obj = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(obj, dict) and obj.get("type") == "session_meta":
                    sid = (obj.get("payload") or {}).get("id")
                    if isinstance(sid, str) and sid:
                        return sid
    except (OSError, ValueError):
        pass
    return stem


def _remove_empty_parents(start_dir: Path, stop_at: Path) -> None:
    cur = start_dir
    stop_res = stop_at.resolve(strict=False)
    while True:
        cur_res = cur.resolve(strict=False)
        if cur_res == stop_res or not cur_res.is_relative_to(stop_res):
            break
        try:
            cur.rmdir()
        except OSError:
            break
        cur = cur.parent


def _compress_and_verify_single_file(
    src: Path,
    dst: Path,
    *,
    level: int,
    threads: int,
    st_before: os.stat_result | None = None,
    orig_sha: str | None = None,
    orig_bytes: int | None = None,
) -> dict[str, Any]:
    """Compress `src` -> `dst` (`.zst`) atomically with full round-trip SHA-256 verification."""
    if st_before is None:
        st_before = src.stat()
    if orig_sha is None or orig_bytes is None:
        orig_sha, orig_bytes = _sha256_file(src)
    if orig_bytes != st_before.st_size:
        raise RuntimeError(f"source_mutated_during_archive:{src.name}")

    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp.zst"
    try:
        with src.open("rb") as rfh, open_zstd_writer(tmp, level=level, threads=threads) as wfh:
            while True:
                chunk = rfh.read(CHUNK_BYTES)
                if not chunk:
                    break
                wfh.write(chunk)
        _safe_file_chmod(tmp, 0o600)

        # Full lossless round-trip verification!
        ver_sha, ver_bytes = _sha256_zst_decompressed(tmp)
        if ver_sha != orig_sha or ver_bytes != orig_bytes:
            raise RuntimeError(
                f"zstd_verify_mismatch:{src.name}:expected={orig_sha[:12]}({orig_bytes}),got={ver_sha[:12]}({ver_bytes})"
            )

        # Ensure source was NOT modified while we compressed it.
        _assert_source_unchanged(src, st_before)

        os.utime(tmp, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        os.replace(tmp, dst)
        _safe_file_chmod(dst, 0o600)
        comp_bytes = dst.stat().st_size
        return {
            "raw_bytes": orig_bytes,
            "compressed_bytes": comp_bytes,
            "sha256": orig_sha,
            "mtime_ns": st_before.st_mtime_ns,
            "atime_ns": st_before.st_atime_ns,
            "mode": st_before.st_mode & 0o777,
            "compressed": True,
            "stat_before": st_before,
        }
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _copy_and_verify_single_file(
    src: Path,
    dst: Path,
    *,
    st_before: os.stat_result | None = None,
    orig_sha: str | None = None,
    orig_bytes: int | None = None,
) -> dict[str, Any]:
    """Copy a tiny metadata file verbatim into archive with SHA-256 verification."""
    if st_before is None:
        st_before = src.stat()
    if orig_sha is None or orig_bytes is None:
        orig_sha, orig_bytes = _sha256_file(src)
    if orig_bytes != st_before.st_size:
        raise RuntimeError(f"source_mutated_during_archive:{src.name}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    try:
        shutil.copyfile(src, tmp)
        _safe_file_chmod(tmp, 0o600)
        ver_sha, ver_bytes = _sha256_file(tmp)
        if ver_sha != orig_sha or ver_bytes != orig_bytes:
            raise RuntimeError(f"copy_verify_mismatch:{src.name}")
        _assert_source_unchanged(src, st_before)
        os.utime(tmp, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        os.replace(tmp, dst)
        _safe_file_chmod(dst, 0o600)
        return {
            "raw_bytes": orig_bytes,
            "compressed_bytes": orig_bytes,
            "sha256": orig_sha,
            "mtime_ns": st_before.st_mtime_ns,
            "atime_ns": st_before.st_atime_ns,
            "mode": st_before.st_mode & 0o777,
            "compressed": False,
            "stat_before": st_before,
        }
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@dataclass
class CandidateItem:
    harness: str
    session_id: str
    label: str
    raw_bytes: int
    max_mtime: float
    archive_target: Path
    source_paths: list[Path]
    meta: dict[str, Any] = field(default_factory=dict)


def _discover_codex_candidates(
    *,
    home: Path,
    codex_home: Path | None,
    all_codex_homes: bool,
    archive_root: Path,
    cutoff_ts: float,
    open_fds: set[Path],
    collect_paths: bool = True,
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    primary = codex_home or (home / ".codex")
    active_homes, _, fw_warnings = discover_codex_homes(
        primary,
        all_codex_homes=all_codex_homes,
    )
    warnings = [str(w.get("message") or "") for w in fw_warnings if w.get("severity") == "warning"]
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    items: list[CandidateItem] = []
    blocked_tokens = _active_blocked_tokens()
    open_fds_strs = {str(p) for p in open_fds}

    for chome in active_homes:
        if is_blocked_store_path(chome) or has_no_cloud_sentinel(chome):
            continue
        sessions_root = chome / "sessions"
        if not sessions_root.is_dir():
            continue
        sessions_root_str = os.fspath(sessions_root)
        sessions_res_str = str(sessions_root.resolve(strict=False)) if open_fds_strs else ""
        stack: list[tuple[str, str]] = [(sessions_root_str, sessions_res_str)]
        discovered: list[tuple[str, os.stat_result]] = []

        while stack:
            cur_dir, cur_res = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if _is_blocked_entry_name(entry.name, blocked_tokens=blocked_tokens, is_file=False):
                                    continue
                                next_res = os.path.join(cur_res, entry.name) if open_fds_strs else ""
                                stack.append((entry.path, next_res))
                            elif entry.is_file(follow_symlinks=False) and entry.name.endswith(".jsonl"):
                                if _is_blocked_entry_name(entry.name, blocked_tokens=blocked_tokens, is_file=True):
                                    continue
                                st = entry.stat(follow_symlinks=False)
                                if st.st_mtime >= cutoff_ts:
                                    stats["hot_count"] += 1
                                    stats["hot_bytes"] += st.st_size
                                    continue
                                if open_fds_strs and os.path.join(cur_res, entry.name) in open_fds_strs:
                                    stats["skipped_active"] += 1
                                    warnings.append(f"Skipped open Codex file: {entry.name}")
                                    continue
                                stats["cold_count"] += 1
                                stats["cold_bytes"] += st.st_size
                                if collect_paths:
                                    discovered.append((entry.path, st))
                        except OSError:
                            continue
            except OSError:
                continue

        if collect_paths:
            discovered.sort(key=lambda pair: pair[0])
            for p_str, st in discovered:
                p = Path(p_str)
                rel = p.relative_to(sessions_root)
                dst = archive_root / "codex" / chome.name / f"{rel.as_posix()}.zst"
                sid = _extract_codex_session_id(p)
                items.append(
                    CandidateItem(
                        harness="codex",
                        session_id=sid,
                        label=f"{chome.name}/{rel.as_posix()}",
                        raw_bytes=st.st_size,
                        max_mtime=st.st_mtime,
                        archive_target=dst,
                        source_paths=[p],
                        meta={"codex_home": str(chome), "codex_home_name": chome.name, "rel_path": rel.as_posix()},
                    )
                )
    return items, stats, warnings


def _discover_claude_candidates(
    *,
    home: Path,
    claude_home: Path | None,
    archive_root: Path,
    cutoff_ts: float,
    open_fds: set[Path],
    collect_paths: bool = True,
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    root = (claude_home or (home / ".claude")).expanduser()
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    warnings: list[str] = []
    if not root.is_dir() or is_blocked_store_path(root) or has_no_cloud_sentinel(root):
        return [], stats, warnings
    projects = root / "projects"
    if not projects.is_dir():
        return [], stats, warnings

    blocked_tokens = _active_blocked_tokens()
    open_fds_strs = {str(p) for p in open_fds}
    items: list[CandidateItem] = []

    try:
        proj_entries = sorted(
            (e for e in os.scandir(projects) if e.is_dir(follow_symlinks=True)),
            key=lambda e: e.name,
        )
    except OSError:
        return [], stats, warnings

    for proj_entry in proj_entries:
        proj_dir = Path(proj_entry.path)
        if is_blocked_store_path(proj_dir) or has_no_cloud_sentinel(proj_dir):
            continue
        proj_res_str = str(proj_dir.resolve(strict=False)) if open_fds_strs else ""

        main_files: dict[str, tuple[str, os.stat_result]] = {}
        sub_dirs: dict[str, str] = {}
        try:
            with os.scandir(proj_dir) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_file(follow_symlinks=False) and entry.name.endswith(".jsonl"):
                            stem = entry.name[: -len(".jsonl")]
                            if UUID_RE.fullmatch(stem):
                                main_files[stem.lower()] = (entry.path, entry.stat(follow_symlinks=False))
                        elif entry.is_dir(follow_symlinks=False) and UUID_RE.fullmatch(entry.name):
                            sub_dirs[entry.name.lower()] = entry.path
                    except OSError:
                        continue
        except OSError:
            continue

        session_ids = sorted(set(main_files) | set(sub_dirs)) if collect_paths else (set(main_files) | set(sub_dirs))
        for sid in session_ids:
            files: list[Path] = []
            max_m: float | None = None
            total_bytes = 0
            any_open = False
            file_count = 0

            main_info = main_files.get(sid)
            if main_info is not None:
                mpath_str, mst = main_info
                file_count += 1
                total_bytes += mst.st_size
                max_m = mst.st_mtime
                if collect_paths:
                    files.append(Path(mpath_str))
                if open_fds_strs and os.path.join(proj_res_str, os.path.basename(mpath_str)) in open_fds_strs:
                    any_open = True

            sub_path_str = sub_dirs.get(sid)
            if sub_path_str is not None:
                sub_cnt, sub_bytes, sub_max_m, sub_open, sub_files = _scandir_tree(
                    Path(sub_path_str),
                    blocked_tokens=blocked_tokens,
                    collect_paths=collect_paths,
                    open_fds_strs=open_fds_strs,
                )
                file_count += sub_cnt
                total_bytes += sub_bytes
                if sub_max_m is not None and (max_m is None or sub_max_m > max_m):
                    max_m = sub_max_m
                if sub_open:
                    any_open = True
                if collect_paths and sub_files:
                    sub_files.sort()
                    files.extend(sub_files)

            if file_count == 0 or max_m is None:
                continue
            if max_m >= cutoff_ts:
                stats["hot_count"] += 1
                stats["hot_bytes"] += total_bytes
                continue
            if any_open:
                stats["skipped_active"] += 1
                warnings.append(f"Skipped open Claude session: {sid}")
                continue
            stats["cold_count"] += 1
            stats["cold_bytes"] += total_bytes
            if collect_paths:
                dst_manifest = archive_root / "claude" / "projects" / proj_dir.name / f"{sid}.archive.json"
                items.append(
                    CandidateItem(
                        harness="claude",
                        session_id=sid,
                        label=f"{proj_dir.name}/{sid}",
                        raw_bytes=total_bytes,
                        max_mtime=max_m,
                        archive_target=dst_manifest,
                        source_paths=files,
                        meta={
                            "claude_home": str(root),
                            "project_slug": proj_dir.name,
                            "project_dir": str(proj_dir),
                            "has_main": main_info is not None,
                            "has_sub_dir": sub_path_str is not None,
                        },
                    )
                )
    return items, stats, warnings


def _discover_agy_candidates(
    *,
    home: Path,
    agy_home: Path | None,
    archive_root: Path,
    cutoff_ts: float,
    open_fds: set[Path],
    collect_paths: bool = True,
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    root = (agy_home or (home / ".gemini" / "antigravity-cli")).expanduser()
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    warnings: list[str] = []
    if not root.is_dir() or is_blocked_store_path(root) or has_no_cloud_sentinel(root):
        return [], stats, warnings

    blocked_tokens = _active_blocked_tokens()
    open_fds_strs = {str(p) for p in open_fds}
    conv_dir = root / "conversations"
    brain_root = root / "brain"

    db_entries: dict[str, tuple[str, os.stat_result]] = {}
    wal_entries: dict[str, os.stat_result] = {}
    shm_entries: dict[str, os.stat_result] = {}
    conv_res_str = str(conv_dir.resolve(strict=False)) if (open_fds_strs and conv_dir.is_dir()) else ""

    if conv_dir.is_dir():
        try:
            with os.scandir(conv_dir) as it:
                for entry in it:
                    try:
                        name = entry.name
                        if name.endswith(".db"):
                            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                                continue
                            db_entries[name[:-3]] = (entry.path, entry.stat(follow_symlinks=False))
                        elif name.endswith(".db-wal"):
                            if entry.is_file(follow_symlinks=True):
                                wal_entries[name[:-7]] = entry.stat(follow_symlinks=True)
                        elif name.endswith(".db-shm"):
                            if entry.is_file(follow_symlinks=True):
                                shm_entries[name[:-7]] = entry.stat(follow_symlinks=True)
                    except OSError:
                        continue
        except OSError:
            pass

    brain_entries: dict[str, tuple[str, os.stat_result]] = {}
    if brain_root.is_dir():
        try:
            with os.scandir(brain_root) as it:
                for entry in it:
                    try:
                        if entry.name.startswith(".") or entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if _is_blocked_entry_name(entry.name, blocked_tokens=blocked_tokens, is_file=False):
                                continue
                            brain_entries[entry.name] = (entry.path, entry.stat(follow_symlinks=False))
                    except OSError:
                        continue
        except OSError:
            pass

    cids = sorted(set(db_entries) | set(brain_entries)) if collect_paths else (set(db_entries) | set(brain_entries))
    items: list[CandidateItem] = []

    for cid in cids:
        files: list[Path] = []
        max_m: float | None = None
        total_bytes = 0
        file_count = 0
        any_open = False
        non_empty_wal = False

        db_info = db_entries.get(cid)
        if db_info is not None:
            db_path_str, db_st = db_info
            file_count += 1
            total_bytes += db_st.st_size
            max_m = db_st.st_mtime
            if collect_paths:
                files.append(Path(db_path_str))
            if open_fds_strs and os.path.join(conv_res_str, f"{cid}.db") in open_fds_strs:
                any_open = True
            wst = wal_entries.get(cid)
            if wst is not None:
                if wst.st_mtime > max_m:
                    max_m = wst.st_mtime
                if wst.st_size > 0:
                    non_empty_wal = True
            sst_shm = shm_entries.get(cid)
            if sst_shm is not None and sst_shm.st_mtime > max_m:
                max_m = sst_shm.st_mtime

        b_info = brain_entries.get(cid)
        if b_info is not None:
            bdir_str, bdir_st = b_info
            if max_m is None or bdir_st.st_mtime > max_m:
                max_m = bdir_st.st_mtime
            b_cnt, b_bytes, b_max_m, b_open, b_files = _scandir_tree(
                Path(bdir_str),
                blocked_tokens=blocked_tokens,
                collect_paths=collect_paths,
                open_fds_strs=open_fds_strs,
            )
            file_count += b_cnt
            total_bytes += b_bytes
            if b_max_m is not None and (max_m is None or b_max_m > max_m):
                max_m = b_max_m
            if b_open:
                any_open = True
            if collect_paths and b_files:
                b_files.sort()
                files.extend(b_files)

        if file_count == 0 or max_m is None:
            continue
        if max_m >= cutoff_ts:
            stats["hot_count"] += 1
            stats["hot_bytes"] += total_bytes
            continue
        if any_open:
            stats["skipped_active"] += 1
            warnings.append(f"Skipped open AGY conversation: {cid}")
            continue
        if non_empty_wal:
            stats["skipped_active"] += 1
            warnings.append(f"Skipped AGY conversation with non-empty WAL: {cid}")
            continue

        stats["cold_count"] += 1
        stats["cold_bytes"] += total_bytes
        if collect_paths:
            ym = datetime.datetime.fromtimestamp(max_m, tz=datetime.timezone.utc).strftime("%Y-%m")
            dst = archive_root / "agy" / ym / f"{cid}.tar.zst"
            wst = wal_entries.get(cid)
            items.append(
                CandidateItem(
                    harness="agy",
                    session_id=cid,
                    label=f"{ym}/{cid}",
                    raw_bytes=total_bytes,
                    max_mtime=max_m,
                    archive_target=dst,
                    source_paths=files,
                    meta={
                        "agy_home": str(root),
                        "has_db": db_info is not None,
                        "has_brain": b_info is not None,
                        "zero_wal": wst is not None and wst.st_size == 0,
                        "zero_shm": cid in shm_entries,
                    },
                )
            )
    return items, stats, warnings


def _archive_codex_item(
    item: CandidateItem,
    *,
    archive_root: Path,
    level: int,
    threads: int,
) -> dict[str, Any]:
    src = item.source_paths[0]
    dst = item.archive_target
    if dst.exists():
        # Avoid overwriting an already-archived file with a different payload.
        st_before = src.stat()
        orig_sha, orig_bytes = _sha256_file(src)
        if orig_bytes != st_before.st_size:
            raise RuntimeError(f"source_mutated_during_archive:{src.name}")
        existing_sha, _ = _sha256_zst_decompressed(dst)
        if existing_sha != orig_sha:
            raise RuntimeError(f"archive_conflict_exists:{dst}")
        comp_bytes = dst.stat().st_size
        _assert_source_unchanged(src, st_before)
        src.unlink()
        _remove_empty_parents(src.parent, Path(item.meta["codex_home"]) / "sessions")
        return {
            "harness": "codex",
            "session_id": item.session_id,
            "status": "dedup_verified",
            "raw_bytes": orig_bytes,
            "compressed_bytes": comp_bytes,
            "archive_path": str(dst),
        }

    st_before = src.stat()
    info = _compress_and_verify_single_file(src, dst, level=level, threads=threads, st_before=st_before)
    rel_archive = dst.relative_to(archive_root).as_posix()
    manifest_entry = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "harness": "codex",
        "session_id": item.session_id,
        "codex_home_name": item.meta["codex_home_name"],
        "archive_rel": rel_archive,
        "original_path": str(src.resolve()),
        "raw_bytes": info["raw_bytes"],
        "compressed_bytes": info["compressed_bytes"],
        "sha256": info["sha256"],
        "mtime_ns": info["mtime_ns"],
        "zstd_level": level,
        "archived_at_utc": format_iso_utc(datetime.datetime.now(datetime.timezone.utc)),
    }
    try:
        _assert_source_unchanged(src, st_before)
    except Exception:
        dst.unlink(missing_ok=True)
        raise
    _append_manifest_record(archive_root, manifest_entry)
    # Final pre-unlink race check after manifest fsync: NEVER unlink a mutated source file.
    _assert_source_unchanged(src, st_before)
    src.unlink()
    _remove_empty_parents(src.parent, Path(item.meta["codex_home"]) / "sessions")
    return {
        "harness": "codex",
        "session_id": item.session_id,
        "status": "archived",
        "raw_bytes": info["raw_bytes"],
        "compressed_bytes": info["compressed_bytes"],
        "archive_path": str(dst),
    }


def _claude_entry_is_compressed(fentry: dict[str, Any], arch_path: Path) -> bool:
    if "compressed" in fentry and fentry["compressed"] is not None:
        return bool(fentry["compressed"])
    return is_zst_path(arch_path)


def _hash_archived_claude_file(arch_path: Path, *, compressed: bool) -> tuple[str, int]:
    return _sha256_zst_decompressed(arch_path) if compressed else _sha256_file(arch_path)


@dataclass
class _ClaudeArchivePlan:
    src: Path
    rel_posix: str
    should_compress: bool
    dst: Path
    archive_rel: str
    st_before: os.stat_result
    orig_sha: str
    orig_bytes: int
    action: str = "write"


def _archive_claude_item(
    item: CandidateItem,
    *,
    archive_root: Path,
    level: int,
    threads: int,
) -> dict[str, Any]:
    proj_dir = Path(item.meta["project_dir"])
    proj_slug = str(item.meta["project_slug"])
    archive_proj = archive_root / "claude" / "projects" / proj_slug
    meta_dst = item.archive_target
    meta_dst_res = meta_dst.resolve(strict=False)

    # 1. Snapshot and pre-hash every live source file BEFORE writing anything.
    plans: list[_ClaudeArchivePlan] = []
    seen_dsts: set[Path] = set()
    for src in item.source_paths:
        st_before = src.stat()
        orig_sha, orig_bytes = _sha256_file(src)
        if orig_bytes != st_before.st_size:
            raise RuntimeError(f"source_mutated_during_archive:{src.name}")
        rel = src.relative_to(proj_dir)
        rel_posix = rel.as_posix()
        # Always compress `.jsonl`, any `.zst`-suffixed file (avoiding collisions and
        # ensuring unambiguous decompression on restore), and files >= threshold.
        should_compress = (
            rel_posix.endswith(".jsonl")
            or rel_posix.lower().endswith(".zst")
            or orig_bytes >= CLAUDE_COMPRESS_MIN_BYTES
        )
        dst = (archive_proj / f"{rel_posix}.zst") if should_compress else (archive_proj / rel)
        dst_res = dst.resolve(strict=False)
        if dst_res in seen_dsts or dst_res == meta_dst_res:
            raise RuntimeError(f"archive_destination_collision:{dst}")
        seen_dsts.add(dst_res)
        plans.append(
            _ClaudeArchivePlan(
                src=src,
                rel_posix=rel_posix,
                should_compress=should_compress,
                dst=dst,
                archive_rel=dst.relative_to(archive_root).as_posix(),
                st_before=st_before,
                orig_sha=orig_sha,
                orig_bytes=orig_bytes,
            )
        )

    # 2. Check existing `.archive.json` and any pre-existing target files BEFORE writing anything.
    existing_by_rel: dict[str, dict[str, Any]] = {}
    existing_by_arch_rel: dict[str, str] = {}
    meta_existed = meta_dst.exists()

    if meta_existed:
        try:
            existing_meta = json.loads(meta_dst.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(f"archive_conflict_exists:{meta_dst}") from exc
        if (
            not isinstance(existing_meta, dict)
            or existing_meta.get("session_id") != item.session_id
            or not isinstance(existing_meta.get("files"), list)
        ):
            raise RuntimeError(f"archive_conflict_exists:{meta_dst}")

        for entry in existing_meta["files"]:
            if not isinstance(entry, dict):
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}")
            e_rel = entry.get("rel_to_project")
            e_arch_rel = entry.get("archive_rel")
            e_sha = entry.get("sha256")
            if not isinstance(e_rel, str) or not isinstance(e_arch_rel, str) or not isinstance(e_sha, str) or not e_sha:
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}")
            try:
                e_fp = _validate_safe_rel_path(e_arch_rel, archive_root, label="archive_conflict_exists")
            except RuntimeError as exc:
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}") from exc
            if not e_fp.is_file():
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}:missing_existing_file:{e_arch_rel}")
            e_comp = _claude_entry_is_compressed(entry, e_fp)
            try:
                got_sha, _ = _hash_archived_claude_file(e_fp, compressed=e_comp)
            except Exception as exc:
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}:corrupt_existing_file:{e_arch_rel}") from exc
            if got_sha != e_sha:
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}:sha_mismatch:{e_arch_rel}")
            existing_by_rel[e_rel] = entry
            existing_by_arch_rel[e_arch_rel] = e_rel

    for plan in plans:
        if plan.rel_posix in existing_by_rel:
            ex = existing_by_rel[plan.rel_posix]
            ex_raw = ex.get("raw_bytes")
            if ex["sha256"] == plan.orig_sha and (ex_raw is None or int(ex_raw) == plan.orig_bytes):
                plan.action = "dedup"
            else:
                raise RuntimeError(f"archive_conflict_exists:{meta_dst}:{plan.rel_posix}")
        else:
            if plan.archive_rel in existing_by_arch_rel:
                raise RuntimeError(f"archive_conflict_exists:{plan.dst}")
            if plan.dst.exists():
                try:
                    ex_sha, ex_bytes = _hash_archived_claude_file(plan.dst, compressed=plan.should_compress)
                except Exception as exc:
                    raise RuntimeError(f"archive_conflict_exists:{plan.dst}") from exc
                if ex_sha != plan.orig_sha or ex_bytes != plan.orig_bytes:
                    raise RuntimeError(f"archive_conflict_exists:{plan.dst}")
                plan.action = "reuse_existing"
            else:
                plan.action = "write"

    # 3. Pure dedup shortcut: existing manifest already covers all remaining live files identically.
    if meta_existed and all(p.action == "dedup" for p in plans):
        for plan in plans:
            _assert_source_unchanged(plan.src, plan.st_before)
        for plan in plans:
            _assert_source_unchanged(plan.src, plan.st_before)
            plan.src.unlink()
        sub_dir = proj_dir / item.session_id
        if sub_dir.is_dir():
            for dirpath, _, _ in os.walk(sub_dir, topdown=False):
                try:
                    Path(dirpath).rmdir()
                except OSError:
                    pass
        total_raw = sum(p.orig_bytes for p in plans)
        total_comp = sum(int(existing_by_rel[p.rel_posix].get("compressed_bytes") or 0) for p in plans)
        return {
            "harness": "claude",
            "session_id": item.session_id,
            "status": "dedup_verified",
            "file_count": len(existing_by_rel),
            "raw_bytes": total_raw,
            "compressed_bytes": total_comp,
            "archive_path": str(meta_dst),
        }

    # 4. Write new archive files, merge with preserved existing entries, and write manifest atomically.
    archive_proj.mkdir(parents=True, exist_ok=True)
    _safe_dir_chmod(archive_proj, 0o700)

    merged_by_rel: dict[str, dict[str, Any]] = dict(existing_by_rel)
    newly_written: list[Path] = []
    tmp_meta = meta_dst.parent / f".{meta_dst.name}.{os.getpid()}.tmp"

    try:
        for plan in plans:
            if plan.action == "dedup":
                continue
            if plan.action == "write":
                if plan.should_compress:
                    info = _compress_and_verify_single_file(
                        plan.src,
                        plan.dst,
                        level=level,
                        threads=threads,
                        st_before=plan.st_before,
                        orig_sha=plan.orig_sha,
                        orig_bytes=plan.orig_bytes,
                    )
                else:
                    info = _copy_and_verify_single_file(
                        plan.src,
                        plan.dst,
                        st_before=plan.st_before,
                        orig_sha=plan.orig_sha,
                        orig_bytes=plan.orig_bytes,
                    )
                newly_written.append(plan.dst)
                comp_bytes = info["compressed_bytes"]
                compressed_flag = info["compressed"]
            else:
                comp_bytes = plan.dst.stat().st_size
                compressed_flag = plan.should_compress

            merged_by_rel[plan.rel_posix] = {
                "rel_to_project": plan.rel_posix,
                "archive_rel": plan.archive_rel,
                "original_path": str(plan.src.resolve()),
                "compressed": compressed_flag,
                "raw_bytes": plan.orig_bytes,
                "compressed_bytes": comp_bytes,
                "sha256": plan.orig_sha,
                "mtime_ns": plan.st_before.st_mtime_ns,
                "mode": plan.st_before.st_mode & 0o777,
            }

        # Verify no live source mutated before committing `.archive.json`.
        for plan in plans:
            _assert_source_unchanged(plan.src, plan.st_before)

        files_meta = [merged_by_rel[k] for k in sorted(merged_by_rel)]
        total_raw = sum(int(f.get("raw_bytes") or 0) for f in files_meta)
        total_comp = sum(int(f.get("compressed_bytes") or 0) for f in files_meta)
        max_mtime_ns = max((int(f.get("mtime_ns") or 0) for f in files_meta), default=0)

        session_manifest = {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "harness": "claude",
            "session_id": item.session_id,
            "project_slug": proj_slug,
            "claude_home": item.meta["claude_home"],
            "raw_bytes": total_raw,
            "compressed_bytes": total_comp,
            "source_mtime_ns": max_mtime_ns,
            "zstd_level": level,
            "archived_at_utc": format_iso_utc(datetime.datetime.now(datetime.timezone.utc)),
            "files": files_meta,
        }
        tmp_meta.write_text(json.dumps(session_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        _safe_file_chmod(tmp_meta, 0o600)
        os.replace(tmp_meta, meta_dst)
        _safe_file_chmod(meta_dst, 0o600)
    except Exception:
        tmp_meta.unlink(missing_ok=True)
        for p in newly_written:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    _append_manifest_record(
        archive_root,
        {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "harness": "claude",
            "session_id": item.session_id,
            "project_slug": proj_slug,
            "archive_rel": meta_dst.relative_to(archive_root).as_posix(),
            "file_count": len(files_meta),
            "raw_bytes": total_raw,
            "compressed_bytes": total_comp,
            "source_mtime_ns": max_mtime_ns,
            "zstd_level": level,
            "archived_at_utc": session_manifest["archived_at_utc"],
        },
    )

    # All files verified and manifests flushed — verify EVERY source is still unchanged right before unlink.
    for plan in plans:
        _assert_source_unchanged(plan.src, plan.st_before)
    for plan in plans:
        _assert_source_unchanged(plan.src, plan.st_before)
        plan.src.unlink()
    sub_dir = proj_dir / item.session_id
    if sub_dir.is_dir():
        for dirpath, _, _ in os.walk(sub_dir, topdown=False):
            try:
                Path(dirpath).rmdir()
            except OSError:
                pass

    return {
        "harness": "claude",
        "session_id": item.session_id,
        "status": "archived",
        "file_count": len(files_meta),
        "raw_bytes": total_raw,
        "compressed_bytes": total_comp,
        "archive_path": str(meta_dst),
    }


def _agy_member_sort_key(arcname: str, cid: str) -> tuple[int, str]:
    """Order AGY tar members for O(1) front-loaded streaming reads."""
    if arcname == f"brain/{cid}/.system_generated/logs/transcript.jsonl":
        return (1, arcname)
    if arcname == f"brain/{cid}/.system_generated/swarm/roster.json":
        return (2, arcname)
    if arcname == f"brain/{cid}/.system_generated/swarm/board.jsonl":
        return (3, arcname)
    if arcname.startswith(f"brain/{cid}/"):
        low = arcname.lower()
        if low.endswith((".md", ".json", ".txt", ".html", ".csv")) and "transcript_full" not in low:
            return (4, arcname)
        if "transcript_full" in low:
            return (5, arcname)
        return (6, arcname)
    # conversations/<cid>.db last so collectors never decompress SQLite binaries
    return (9, arcname)


def _find_existing_agy_archives_for_cid(archive_root: Path, cid: str) -> list[Path]:
    agy_dir = archive_root / "agy"
    if not agy_dir.is_dir():
        return []
    return sorted(p for p in agy_dir.rglob(f"{cid}.tar.zst") if p.is_file())


def _inspect_agy_archive(tar_zst_path: Path) -> tuple[dict[str, Any], dict[str, tuple[str, int]]]:
    """Stream-verify an entire AGY `.tar.zst` (including Zstd EOF drain) and return `(meta, member_hashes)`."""
    meta: dict[str, Any] | None = None
    seen_members: dict[str, tuple[str, int]] = {}
    with open_zstd_reader(tar_zst_path) as zfh:
        with tarfile.open(fileobj=zfh, mode="r|") as tf:
            for member in tf:
                if member.isdir():
                    continue
                if not member.isfile():
                    raise RuntimeError(f"unsafe_archive_member_type:{member.name}")
                ef = tf.extractfile(member)
                if ef is None:
                    raise RuntimeError(f"unreadable_archive_member:{member.name}")
                if member.name == ARCHIVE_META_FILENAME:
                    if meta is not None:
                        raise RuntimeError(f"duplicate_archive_meta:{tar_zst_path.name}")
                    parsed = json.loads(ef.read().decode("utf-8"))
                    if not isinstance(parsed, dict):
                        raise RuntimeError(f"invalid_archive_meta:{tar_zst_path.name}")
                    meta = parsed
                    continue
                rel_member = Path(member.name)
                if (
                    not member.name
                    or "\x00" in member.name
                    or "\\" in member.name
                    or member.name.startswith("/")
                    or rel_member.is_absolute()
                    or ".." in rel_member.parts
                ):
                    raise RuntimeError(f"unsafe_archive_member:{member.name}")
                if member.name in seen_members:
                    raise RuntimeError(f"duplicate_archive_member:{member.name}")
                d = hashlib.sha256()
                n = 0
                while True:
                    chunk = ef.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    d.update(chunk)
                    n += len(chunk)
                seen_members[member.name] = (d.hexdigest(), n)
        # Drain Zstd stream to EOF after tar zero-blocks to catch truncated/corrupt Zstd frames!
        _drain_stream(zfh)

    if meta is None or not meta.get("session_id") or not isinstance(meta.get("files"), list):
        raise RuntimeError(f"missing_archive_meta:{tar_zst_path}")

    files_by_arc: dict[str, dict[str, Any]] = {}
    for f in meta["files"]:
        if not isinstance(f, dict) or not isinstance(f.get("arcname"), str):
            raise RuntimeError(f"invalid_archive_meta:{tar_zst_path}")
        arcname = f["arcname"]
        if arcname in files_by_arc:
            raise RuntimeError(f"duplicate_manifest_member:{arcname}")
        files_by_arc[arcname] = f

    unexpected = sorted(set(seen_members) - set(files_by_arc))
    if unexpected:
        raise RuntimeError(f"unexpected_archive_members:{','.join(unexpected[:5])}")
    missing = sorted(set(files_by_arc) - set(seen_members))
    if missing:
        raise RuntimeError(f"missing_archive_members:{','.join(missing[:5])}")

    for arcname, fentry in files_by_arc.items():
        got_sha, got_bytes = seen_members[arcname]
        exp_sha = fentry.get("sha256")
        exp_bytes = fentry.get("size_bytes")
        if not isinstance(exp_sha, str) or not exp_sha or got_sha != exp_sha:
            raise RuntimeError(f"restore_sha256_mismatch:{arcname}")
        if exp_bytes is not None and got_bytes != int(exp_bytes):
            raise RuntimeError(f"restore_size_mismatch:{arcname}")

    return meta, seen_members


def _cleanup_agy_live_files(
    *,
    agy_home: Path,
    cid: str,
    staged: list[tuple[str, Path, os.stat_result, str, int]],
    has_db: bool,
) -> None:
    # Verify EVERY live file is still unchanged before unlinking any of them.
    for _, src, st_before, _, _ in staged:
        _assert_source_unchanged(src, st_before)
    for _, src, st_before, _, _ in staged:
        _assert_source_unchanged(src, st_before)
        src.unlink()
    db_wal = agy_home / "conversations" / f"{cid}.db-wal"
    db_shm = agy_home / "conversations" / f"{cid}.db-shm"
    if has_db:
        if db_wal.is_file() and db_wal.stat().st_size == 0:
            db_wal.unlink(missing_ok=True)
        if db_shm.is_file() and not (agy_home / "conversations" / f"{cid}.db").exists():
            db_shm.unlink(missing_ok=True)
    brain_dir = agy_home / "brain" / cid
    if brain_dir.is_dir():
        for dirpath, _, _ in os.walk(brain_dir, topdown=False):
            try:
                Path(dirpath).rmdir()
            except OSError:
                pass


def _archive_agy_item(
    item: CandidateItem,
    *,
    archive_root: Path,
    level: int,
    threads: int,
) -> dict[str, Any]:
    agy_home = Path(item.meta["agy_home"])
    cid = item.session_id
    dst = item.archive_target

    # Pre-hash every source file and collect precomputed brain_artifacts metadata.
    staged: list[tuple[str, Path, os.stat_result, str, int]] = []
    brain_artifacts: list[dict[str, Any]] = []
    brain_dir = agy_home / "brain" / cid
    max_mtime_ns = 0
    total_raw = 0

    for src in item.source_paths:
        st = src.stat()
        sha, nbytes = _sha256_file(src)
        if nbytes != st.st_size:
            raise RuntimeError(f"source_mutated_during_archive:{src.name}")
        arcname = src.relative_to(agy_home).as_posix()
        staged.append((arcname, src, st, sha, nbytes))
        total_raw += nbytes
        if st.st_mtime_ns > max_mtime_ns:
            max_mtime_ns = st.st_mtime_ns
        if src.parent == brain_dir and not src.name.startswith("."):
            if src.suffix.lower() in {".md", ".json", ".html", ".csv", ".txt"}:
                brain_artifacts.append(
                    {
                        "name": src.name,
                        "bytes": nbytes,
                        "mtime_utc": datetime.datetime.fromtimestamp(
                            st.st_mtime, tz=datetime.timezone.utc
                        ).isoformat(),
                    }
                )

    brain_artifacts.sort(key=lambda a: a["name"])
    staged.sort(key=lambda row: _agy_member_sort_key(row[0], cid))
    expected_hashes = {arcname: (sha, nbytes) for arcname, _, _, sha, nbytes in staged}

    # Check existing archives for this `cid` (same-month dedup/continuation or older-month supersession).
    existing_archives = _find_existing_agy_archives_for_cid(archive_root, cid)
    dst_res = dst.resolve(strict=False)
    same_path = dst if dst.exists() else None
    other_archives = [p for p in existing_archives if p.resolve(strict=False) != dst_res]

    if same_path is not None:
        try:
            existing_meta, existing_hashes = _inspect_agy_archive(same_path)
        except Exception as exc:
            raise RuntimeError(f"archive_conflict_exists:{dst}") from exc
        if existing_hashes == expected_hashes:
            # Verify no other archive for this cid is strictly newer than our verified same-month archive.
            for other_p in other_archives:
                try:
                    other_meta, _ = _inspect_agy_archive(other_p)
                except Exception as exc:
                    raise RuntimeError(f"archive_conflict_exists:{other_p}") from exc
                if int(other_meta.get("source_mtime_ns") or 0) > max_mtime_ns:
                    raise RuntimeError(f"archive_conflict_exists:{other_p}")
            for other_p in other_archives:
                old_rel = other_p.relative_to(archive_root).as_posix()
                _record_archive_event(
                    archive_root,
                    event="superseded",
                    harness="agy",
                    session_id=cid,
                    archive_rel=old_rel,
                )
                other_p.unlink(missing_ok=True)
                _remove_empty_parents(other_p.parent, archive_root / "agy")
            _cleanup_agy_live_files(
                agy_home=agy_home,
                cid=cid,
                staged=staged,
                has_db=bool(item.meta.get("has_db")),
            )
            return {
                "harness": "agy",
                "session_id": cid,
                "status": "dedup_verified",
                "file_count": len(staged),
                "raw_bytes": total_raw,
                "compressed_bytes": dst.stat().st_size,
                "archive_path": str(dst),
            }
        # Different payload in same month: allow atomic replacement ONLY if strictly newer continuation.
        existing_mtime_ns = int(existing_meta.get("source_mtime_ns") or 0)
        if max_mtime_ns <= existing_mtime_ns:
            raise RuntimeError(f"archive_conflict_exists:{dst}")

    to_supersede: list[Path] = []
    for other_p in other_archives:
        try:
            other_meta, _ = _inspect_agy_archive(other_p)
        except Exception as exc:
            raise RuntimeError(f"archive_conflict_exists:{other_p}") from exc
        old_mtime_ns = int(other_meta.get("source_mtime_ns") or 0)
        if old_mtime_ns > max_mtime_ns:
            raise RuntimeError(f"archive_conflict_exists:{other_p}")
        to_supersede.append(other_p)

    meta_payload = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "harness": "agy",
        "front_loaded": True,
        "session_id": cid,
        "agy_home": str(agy_home),
        "source_mtime_ns": max_mtime_ns,
        "raw_bytes": total_raw,
        "zstd_level": level,
        "archived_at_utc": format_iso_utc(datetime.datetime.now(datetime.timezone.utc)),
        "brain_artifacts": brain_artifacts[:40],
        "files": [
            {
                "arcname": arcname,
                "original_path": str(src.resolve()),
                "size_bytes": nbytes,
                "sha256": sha,
                "mtime_ns": st.st_mtime_ns,
                "mode": st.st_mode & 0o777,
            }
            for arcname, src, st, sha, nbytes in staged
        ],
    }
    meta_bytes = (json.dumps(meta_payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    dst.parent.mkdir(parents=True, exist_ok=True)
    _safe_dir_chmod(dst.parent, 0o700)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp"
    try:
        with open_zstd_writer(tmp, level=level, threads=threads) as zfh:
            with tarfile.open(fileobj=zfh, mode="w|", format=tarfile.PAX_FORMAT) as tf:
                meta_ti = tarfile.TarInfo(name=ARCHIVE_META_FILENAME)
                meta_ti.size = len(meta_bytes)
                meta_ti.mtime = max_mtime_ns / 1e9 if max_mtime_ns else time.time()
                meta_ti.mode = 0o600
                tf.addfile(meta_ti, io.BytesIO(meta_bytes))

                for arcname, src, st, _, nbytes in staged:
                    ti = tarfile.TarInfo(name=arcname)
                    ti.size = nbytes
                    ti.mtime = st.st_mtime
                    ti.mode = st.st_mode & 0o777
                    with src.open("rb") as rfh:
                        tf.addfile(ti, rfh)
        _safe_file_chmod(tmp, 0o600)

        # Full round-trip streaming verification of EVERY archived member + Zstd EOF drain!
        _, verified = _inspect_agy_archive(tmp)
        if verified != expected_hashes:
            raise RuntimeError(
                f"tar_zst_verify_mismatch:{cid}:expected={len(expected_hashes)},verified={len(verified)}"
            )

        # Ensure zero live modifications occurred while archiving.
        for _, src, st_before, _, _ in staged:
            _assert_source_unchanged(src, st_before)

        if max_mtime_ns:
            os.utime(tmp, ns=(max_mtime_ns, max_mtime_ns))
        os.replace(tmp, dst)
        _safe_file_chmod(dst, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    comp_bytes = dst.stat().st_size
    superseded_rels = [p.relative_to(archive_root).as_posix() for p in to_supersede]
    manifest_rec: dict[str, Any] = {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "harness": "agy",
        "session_id": cid,
        "archive_rel": dst.relative_to(archive_root).as_posix(),
        "agy_home": str(agy_home),
        "file_count": len(staged),
        "raw_bytes": total_raw,
        "compressed_bytes": comp_bytes,
        "source_mtime_ns": max_mtime_ns,
        "zstd_level": level,
        "archived_at_utc": meta_payload["archived_at_utc"],
    }
    if superseded_rels:
        manifest_rec["supersedes"] = superseded_rels
    _append_manifest_record(archive_root, manifest_rec)

    # New archive is verified, swapped, and recorded — now remove stale older-month duplicates.
    for old_p in to_supersede:
        old_p.unlink(missing_ok=True)
        _remove_empty_parents(old_p.parent, archive_root / "agy")

    # Verified 100% lossless — re-check source stats right before unlinking live files.
    _cleanup_agy_live_files(
        agy_home=agy_home,
        cid=cid,
        staged=staged,
        has_db=bool(item.meta.get("has_db")),
    )

    res: dict[str, Any] = {
        "harness": "agy",
        "session_id": cid,
        "status": "archived",
        "file_count": len(staged),
        "raw_bytes": total_raw,
        "compressed_bytes": comp_bytes,
        "archive_path": str(dst),
    }
    if superseded_rels:
        res["superseded_archives"] = superseded_rels
    return res


def _scandir_archive_files(base_dir: Path, archive_root_str: str) -> list[tuple[str, str, int]]:
    """Return `[(rel_posix, filename, size_bytes)]` under `base_dir` via fast `os.scandir`."""
    results: list[tuple[str, str, int]] = []
    if not base_dir.is_dir():
        return results
    prefix_len = len(archive_root_str.rstrip(os.sep)) + 1
    stack = [os.fspath(base_dir)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            rel = entry.path[prefix_len:].replace(os.sep, "/")
                            results.append((rel, entry.name, st.st_size))
                    except OSError:
                        continue
        except OSError:
            continue
    return results


def _collect_existing_archive_stats(archive_root: Path) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {
        h: {"archived_sessions": 0, "archived_files": 0, "compressed_bytes": 0, "raw_bytes_known": 0}
        for h in ("codex", "claude", "agy")
    }
    if not archive_root.is_dir():
        return out
    archive_root_str = os.fspath(archive_root)
    existing_rels: set[str] = set()

    for rel, name, size in _scandir_archive_files(archive_root / "codex", archive_root_str):
        if name.endswith(".jsonl.zst"):
            existing_rels.add(rel)
            out["codex"]["archived_sessions"] += 1
            out["codex"]["archived_files"] += 1
            out["codex"]["compressed_bytes"] += size

    # Single pass over claude/projects (previously walked twice with rglob!)
    for rel, name, size in _scandir_archive_files(archive_root / "claude" / "projects", archive_root_str):
        existing_rels.add(rel)
        if name.endswith(".archive.json"):
            out["claude"]["archived_sessions"] += 1
        else:
            out["claude"]["archived_files"] += 1
            out["claude"]["compressed_bytes"] += size

    for rel, name, size in _scandir_archive_files(archive_root / "agy", archive_root_str):
        if name.endswith(".tar.zst"):
            existing_rels.add(rel)
            out["agy"]["archived_sessions"] += 1
            out["agy"]["archived_files"] += 1
            out["agy"]["compressed_bytes"] += size

    # Enrich raw_bytes_known from active manifest records using in-memory `existing_rels` (zero extra stat calls)
    for rel, rec in _load_active_manifest_records(archive_root).items():
        h = str(rec.get("harness") or "")
        if h in out and rel in existing_rels:
            out[h]["raw_bytes_known"] += int(rec.get("raw_bytes") or 0)
    return out


def _fmt_mib(n: int) -> str:
    if n >= 1024 * 1024 * 1024:
        return f"{n / (1024**3):.2f} GiB"
    return f"{n / (1024**2):.1f} MiB"


def cmd_status(args: argparse.Namespace) -> int:
    home = Path(args.home).expanduser() if args.home else Path.home()
    archive_root = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_root(home)
    cutoff_ts = time.time() - float(args.older_than_days) * 86400.0
    open_fds: set[Path] = set()

    harnesses = ("codex", "claude", "agy") if args.harness == "all" else (args.harness,)
    archived_stats = _collect_existing_archive_stats(archive_root)
    report: dict[str, Any] = {
        "archive_root": str(archive_root),
        "older_than_days": args.older_than_days,
        "zstd_backend": zstd_backend(),
        "harnesses": {},
        "warnings": [],
    }

    for h in harnesses:
        if h == "codex":
            _, st, warns = _discover_codex_candidates(
                home=home,
                codex_home=Path(args.codex_home).expanduser() if args.codex_home else None,
                all_codex_homes=args.all_codex_homes,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
                collect_paths=False,
            )
        elif h == "claude":
            _, st, warns = _discover_claude_candidates(
                home=home,
                claude_home=Path(args.claude_home).expanduser() if args.claude_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
                collect_paths=False,
            )
        else:
            _, st, warns = _discover_agy_candidates(
                home=home,
                agy_home=Path(args.agy_home).expanduser() if args.agy_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
                collect_paths=False,
            )
        report["harnesses"][h] = {**st, **archived_stats[h]}
        report["warnings"].extend(warns)

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    print(f"Session Archive Status (root={archive_root}, threshold=>{args.older_than_days}d, backend={zstd_backend()})")
    print(f"{'Harness':<8} {'Hot (<=Xd)':>18} {'Cold-Eligible (>Xd)':>22} {'Archived (zst)':>24}")
    for h, info in report["harnesses"].items():
        hot_s = f"{info['hot_count']} ({_fmt_mib(info['hot_bytes'])})"
        cold_s = f"{info['cold_count']} ({_fmt_mib(info['cold_bytes'])})"
        arch_s = f"{info['archived_sessions']} ({_fmt_mib(info['compressed_bytes'])})"
        if info["raw_bytes_known"] > 0 and info["compressed_bytes"] > 0:
            ratio = info["raw_bytes_known"] / info["compressed_bytes"]
            arch_s += f" [{ratio:.1f}x]"
        print(f"{h:<8} {hot_s:>18} {cold_s:>22} {arch_s:>24}")
    return 0


def cmd_archive(args: argparse.Namespace) -> int:
    if not has_zstd_support():
        print("ERROR: no Zstd backend available (need Python 3.14+, `zstandard`, or `zstd` CLI)", file=sys.stderr)
        return 2
    home = Path(args.home).expanduser() if args.home else Path.home()
    archive_root = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_root(home)
    if is_blocked_store_path(archive_root) or has_no_cloud_sentinel(archive_root):
        print(f"ERROR: archive_dir blocked by privacy firewall: {archive_root}", file=sys.stderr)
        return 2

    cutoff_ts = time.time() - float(args.older_than_days) * 86400.0
    open_fds = _collect_open_fd_paths() if args.apply else set()
    harnesses = ("codex", "claude", "agy") if args.harness == "all" else (args.harness,)

    candidates: list[CandidateItem] = []
    per_harness_stats: dict[str, Any] = {}
    warnings: list[str] = []

    for h in harnesses:
        if h == "codex":
            items, st, warns = _discover_codex_candidates(
                home=home,
                codex_home=Path(args.codex_home).expanduser() if args.codex_home else None,
                all_codex_homes=args.all_codex_homes,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
            )
        elif h == "claude":
            items, st, warns = _discover_claude_candidates(
                home=home,
                claude_home=Path(args.claude_home).expanduser() if args.claude_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
            )
        else:
            items, st, warns = _discover_agy_candidates(
                home=home,
                agy_home=Path(args.agy_home).expanduser() if args.agy_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
            )
        candidates.extend(items)
        per_harness_stats[h] = st
        warnings.extend(warns)

    if args.limit is not None and args.limit >= 0:
        candidates = candidates[: args.limit]

    t0 = time.perf_counter()
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    total_raw = sum(c.raw_bytes for c in candidates)
    total_comp = 0

    if args.apply:
        archive_root.mkdir(parents=True, exist_ok=True)
        _safe_dir_chmod(archive_root, 0o700)
        for item in candidates:
            try:
                if item.harness == "codex":
                    res = _archive_codex_item(
                        item, archive_root=archive_root, level=args.level, threads=args.threads
                    )
                elif item.harness == "claude":
                    res = _archive_claude_item(
                        item, archive_root=archive_root, level=args.level, threads=args.threads
                    )
                else:
                    res = _archive_agy_item(
                        item, archive_root=archive_root, level=args.level, threads=args.threads
                    )
                total_comp += int(res.get("compressed_bytes") or 0)
                results.append(res)
            except Exception as exc:
                errors.append(
                    {"harness": item.harness, "session_id": item.session_id, "error": str(exc)}
                )

    elapsed_s = round(time.perf_counter() - t0, 2)
    payload: dict[str, Any] = {
        "mode": "apply" if args.apply else "dry_run",
        "archive_root": str(archive_root),
        "older_than_days": args.older_than_days,
        "zstd_level": args.level,
        "zstd_backend": zstd_backend(),
        "candidates_total": len(candidates),
        "archived_count": len(results) if args.apply else 0,
        "error_count": len(errors),
        "raw_bytes": total_raw,
        "compressed_bytes": total_comp if args.apply else None,
        "saved_bytes": (total_raw - total_comp) if args.apply else None,
        "elapsed_seconds": elapsed_s,
        "per_harness": per_harness_stats,
        "warnings": warnings,
        "errors": errors,
        "sample_items": [
            {
                "harness": c.harness,
                "session_id": c.session_id,
                "label": c.label,
                "raw_bytes": c.raw_bytes,
                "archive_target": str(c.archive_target),
            }
            for c in candidates[:20]
        ],
    }

    if args.format == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        tag = "APPLIED" if args.apply else "DRY-RUN (pass --apply to execute)"
        print(
            f"[{tag}] archive_root={archive_root} older_than_days={args.older_than_days} "
            f"level={args.level} candidates={len(candidates)} raw={_fmt_mib(total_raw)}"
        )
        for h, st in per_harness_stats.items():
            print(
                f"  - {h:<7}: cold_eligible={st['cold_count']} ({_fmt_mib(st['cold_bytes'])}), "
                f"hot_untouched={st['hot_count']} ({_fmt_mib(st['hot_bytes'])}), "
                f"skipped_active={st['skipped_active']}"
            )
        if args.apply:
            ratio = (total_raw / total_comp) if total_comp else 0.0
            saved_pct = ((1.0 - total_comp / total_raw) * 100.0) if total_raw else 0.0
            print(
                f"  Archived: {len(results)} ok, {len(errors)} errors | "
                f"{_fmt_mib(total_raw)} -> {_fmt_mib(total_comp)} "
                f"({ratio:.2f}x, -{saved_pct:.1f}%) in {elapsed_s}s"
            )
        for w in warnings[:10]:
            print(f"  WARN: {w}", file=sys.stderr)
        for e in errors[:10]:
            print(f"  ERROR: {e['harness']}:{e['session_id']}: {e['error']}", file=sys.stderr)

    return 1 if errors else 0


def _find_restore_targets(
    query: str,
    *,
    archive_root: Path,
    harness_filter: str,
) -> list[tuple[str, str, Path]]:
    """Locate archived sessions matching a path, exact session ID, or unambiguous prefix."""
    q_path = Path(query).expanduser()
    if q_path.is_file():
        if q_path.name.endswith(".tar.zst"):
            return [("agy", q_path.name[: -len(".tar.zst")], q_path.resolve())]
        if q_path.name.endswith(".archive.json"):
            return [("claude", q_path.name[: -len(".archive.json")], q_path.resolve())]
        if q_path.name.endswith(".jsonl.zst"):
            return [("codex", _extract_codex_session_id(q_path), q_path.resolve())]

    q_low = query.strip().lower()
    matches: list[tuple[str, str, Path]] = []

    if harness_filter in {"all", "codex"} and (archive_root / "codex").is_dir():
        for p in sorted((archive_root / "codex").rglob("*.jsonl.zst")):
            sid = _extract_codex_session_id(p)
            if sid.lower().startswith(q_low) or q_low in p.name.lower():
                matches.append(("codex", sid, p))

    if harness_filter in {"all", "claude"} and (archive_root / "claude" / "projects").is_dir():
        for p in sorted((archive_root / "claude" / "projects").rglob("*.archive.json")):
            sid = p.name[: -len(".archive.json")]
            if sid.lower().startswith(q_low):
                matches.append(("claude", sid, p))

    if harness_filter in {"all", "agy"} and (archive_root / "agy").is_dir():
        for p in sorted((archive_root / "agy").rglob("*.tar.zst")):
            cid = p.name[: -len(".tar.zst")]
            if cid.lower().startswith(q_low):
                matches.append(("agy", cid, p))

    return matches


def _restore_codex_target(
    archive_path: Path,
    *,
    archive_root: Path,
    home: Path,
    codex_home_override: Path | None,
    apply: bool,
    force: bool,
    remove_archive: bool,
) -> dict[str, Any]:
    archive_root_res = archive_root.resolve(strict=False)
    archive_path_res = archive_path.resolve(strict=False)

    # Try manifest first for exact original path & SHA-256
    rel_arch: str | None = None
    try:
        rel_arch = archive_path_res.relative_to(archive_root_res).as_posix()
    except ValueError:
        pass
    expected_sha: str | None = None
    expected_mtime_ns: int | None = None
    original_path: Path | None = None

    if rel_arch:
        for rec in reversed(_load_manifest_records(archive_root)):
            if rec.get("archive_rel") == rel_arch and str(rec.get("event") or "archived") == "archived":
                expected_sha = rec.get("sha256")
                expected_mtime_ns = rec.get("mtime_ns")
                if rec.get("original_path"):
                    original_path = Path(rec["original_path"])
                break

    if codex_home_override is not None:
        # Derive relative path under codex/<home_label>/... using resolved paths (handles symlink --archive-dir)
        parts = archive_path_res.relative_to(archive_root_res / "codex").parts
        if len(parts) < 2:
            raise RuntimeError(f"invalid_codex_archive_layout:{archive_path}")
        rel_sessions = Path(*parts[1:])
        dst = codex_home_override / "sessions" / rel_sessions.as_posix().removesuffix(".zst")
    elif original_path is not None:
        dst = original_path
    else:
        parts = archive_path_res.relative_to(archive_root_res / "codex").parts
        if len(parts) < 2:
            raise RuntimeError(f"invalid_codex_archive_layout:{archive_path}")
        dst = home / parts[0] / "sessions" / Path(*parts[1:]).as_posix().removesuffix(".zst")

    if (dst.exists() or dst.is_symlink()) and not force:
        raise FileExistsError(f"target_already_exists:{dst} (pass --force to overwrite)")

    if not apply:
        return {
            "harness": "codex",
            "mode": "dry_run",
            "archive_path": str(archive_path),
            "restore_target": str(dst),
            "keep_archive": not remove_archive,
        }

    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
    try:
        digest = hashlib.sha256()
        total = 0
        with open_binary_maybe_zst(archive_path) as rfh, tmp.open("wb") as wfh:
            while True:
                chunk = rfh.read(CHUNK_BYTES)
                if not chunk:
                    break
                wfh.write(chunk)
                digest.update(chunk)
                total += len(chunk)
        got_sha = digest.hexdigest()
        if expected_sha and got_sha != expected_sha:
            raise RuntimeError(f"restore_sha256_mismatch:expected={expected_sha},got={got_sha}")
        mtime_ns = expected_mtime_ns or archive_path.stat().st_mtime_ns
        os.utime(tmp, ns=(mtime_ns, mtime_ns))
        os.replace(tmp, dst)
        _safe_file_chmod(dst, 0o600)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    if remove_archive:
        archive_path.unlink(missing_ok=True)
        _record_archive_event(
            archive_root,
            event="removed_after_restore",
            harness="codex",
            session_id=_extract_codex_session_id(dst),
            archive_rel=rel_arch,
        )

    return {
        "harness": "codex",
        "mode": "apply",
        "archive_path": str(archive_path),
        "restore_target": str(dst),
        "restored_bytes": total,
        "sha256": got_sha,
        "keep_archive": not remove_archive,
    }


def _restore_claude_target(
    meta_path: Path,
    *,
    archive_root: Path,
    claude_home_override: Path | None,
    apply: bool,
    force: bool,
    remove_archive: bool,
) -> dict[str, Any]:
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(meta, dict) or not meta.get("session_id") or not isinstance(meta.get("files"), list):
        raise RuntimeError(f"invalid_archive_meta:{meta_path}")
    proj_slug = _validate_single_segment(str(meta["project_slug"]), label="unsafe_project_slug")
    base_claude = claude_home_override or Path(meta["claude_home"])
    projects_root = base_claude / "projects"
    target_proj = _validate_safe_rel_path(proj_slug, projects_root, label="unsafe_project_slug")

    # Validate EVERY source & destination path, existence, and conflict BEFORE writing a single file!
    planned: list[tuple[dict[str, Any], Path, Path, bool]] = []
    seen_dsts: set[Path] = set()
    for fentry in meta.get("files") or []:
        if not isinstance(fentry, dict):
            raise RuntimeError(f"invalid_archive_meta:{meta_path}")
        src_arch = _validate_safe_rel_path(str(fentry.get("archive_rel") or ""), archive_root, label="unsafe_archive_path")
        dst = _validate_safe_rel_path(str(fentry.get("rel_to_project") or ""), target_proj, label="unsafe_restore_path")
        dst_res = dst.resolve(strict=False)
        if dst_res in seen_dsts:
            raise RuntimeError(f"duplicate_restore_destination:{dst}")
        seen_dsts.add(dst_res)
        if not src_arch.is_file():
            raise FileNotFoundError(f"missing_archive_file:{fentry.get('archive_rel')}")
        if (dst.exists() or dst.is_symlink()) and not force:
            raise FileExistsError(f"target_already_exists:{dst} (pass --force to overwrite)")
        is_compressed = _claude_entry_is_compressed(fentry, src_arch)
        planned.append((fentry, src_arch, dst, is_compressed))

    if not apply:
        return {
            "harness": "claude",
            "mode": "dry_run",
            "session_id": meta["session_id"],
            "file_count": len(planned),
            "restore_root": str(target_proj),
            "keep_archive": not remove_archive,
        }

    # Pre-verify every archived file SHA-256 BEFORE mutating live disk.
    for fentry, src_arch, _, is_compressed in planned:
        ver_sha, _ = _hash_archived_claude_file(src_arch, compressed=is_compressed)
        if fentry.get("sha256") and ver_sha != fentry["sha256"]:
            raise RuntimeError(f"restore_sha256_mismatch:{fentry['rel_to_project']}")

    total_bytes = 0
    for fentry, src_arch, dst, is_compressed in planned:
        dst.parent.mkdir(parents=True, exist_ok=True)
        # Re-validate resolved destination after parent creation against symlink races.
        _validate_safe_rel_path(str(fentry["rel_to_project"]), target_proj, label="unsafe_restore_path")
        tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
        try:
            digest = hashlib.sha256()
            nbytes = 0
            reader_ctx = open_zstd_reader(src_arch) if is_compressed else src_arch.open("rb")
            with reader_ctx as rfh, tmp.open("wb") as wfh:
                while True:
                    chunk = rfh.read(CHUNK_BYTES)
                    if not chunk:
                        break
                    wfh.write(chunk)
                    digest.update(chunk)
                    nbytes += len(chunk)
            if fentry.get("sha256") and digest.hexdigest() != fentry["sha256"]:
                raise RuntimeError(f"restore_sha256_mismatch:{fentry['rel_to_project']}")
            mtime_ns = int(fentry.get("mtime_ns") or src_arch.stat().st_mtime_ns)
            os.utime(tmp, ns=(mtime_ns, mtime_ns))
            os.replace(tmp, dst)
            _safe_file_chmod(dst, int(fentry.get("mode") or 0o600))
            total_bytes += nbytes
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    if remove_archive:
        meta_rel: str | None = None
        try:
            meta_rel = meta_path.resolve(strict=False).relative_to(archive_root.resolve(strict=False)).as_posix()
        except ValueError:
            pass
        for _, src_arch, _, _ in planned:
            src_arch.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)
        _record_archive_event(
            archive_root,
            event="removed_after_restore",
            harness="claude",
            session_id=str(meta["session_id"]),
            archive_rel=meta_rel,
        )

    return {
        "harness": "claude",
        "mode": "apply",
        "session_id": meta["session_id"],
        "file_count": len(planned),
        "restored_bytes": total_bytes,
        "restore_root": str(target_proj),
        "keep_archive": not remove_archive,
    }


def _restore_agy_target(
    tar_zst_path: Path,
    *,
    agy_home_override: Path | None,
    apply: bool,
    force: bool,
    remove_archive: bool,
    archive_root: Path | None = None,
) -> dict[str, Any]:
    # Pass 1: FULL dry-validation over the entire tar+zstd stream (with Zstd EOF drain)
    # BEFORE writing a single file to live disk!
    meta, seen_members = _inspect_agy_archive(tar_zst_path)

    agy_home = agy_home_override or Path(meta["agy_home"])
    files_by_arc: dict[str, dict[str, Any]] = {
        f["arcname"]: f for f in (meta.get("files") or []) if isinstance(f, dict)
    }

    # Validate destination paths and ZERO live conflicts across ALL actual tar members.
    seen_dsts: set[Path] = set()
    for arcname in seen_members:
        dst = _validate_safe_rel_path(arcname, agy_home, label="unsafe_archive_member")
        dst_res = dst.resolve(strict=False)
        if dst_res in seen_dsts:
            raise RuntimeError(f"duplicate_restore_destination:{dst}")
        seen_dsts.add(dst_res)
        if (dst.exists() or dst.is_symlink()) and not force:
            raise FileExistsError(f"target_already_exists:{dst} (pass --force to overwrite)")

    if not apply:
        return {
            "harness": "agy",
            "mode": "dry_run",
            "session_id": meta["session_id"],
            "file_count": len(files_by_arc),
            "restore_root": str(agy_home),
            "keep_archive": not remove_archive,
        }

    # Pass 2: Extract ONLY manifest-validated members atomically.
    restored_count = 0
    total_bytes = 0
    with open_zstd_reader(tar_zst_path) as zfh:
        with tarfile.open(fileobj=zfh, mode="r|") as tf:
            for member in tf:
                if member.isdir():
                    continue
                if not member.isfile():
                    raise RuntimeError(f"unsafe_archive_member_type:{member.name}")
                if member.name == ARCHIVE_META_FILENAME:
                    continue
                fentry = files_by_arc.get(member.name)
                if fentry is None:
                    raise RuntimeError(f"unexpected_archive_members:{member.name}")
                dst = _validate_safe_rel_path(member.name, agy_home, label="unsafe_archive_member")
                if (dst.exists() or dst.is_symlink()) and not force:
                    raise FileExistsError(f"target_already_exists:{dst} (pass --force to overwrite)")
                dst.parent.mkdir(parents=True, exist_ok=True)
                _validate_safe_rel_path(member.name, agy_home, label="unsafe_archive_member")
                tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
                ef = tf.extractfile(member)
                if ef is None:
                    raise RuntimeError(f"unreadable_archive_member:{member.name}")
                try:
                    digest = hashlib.sha256()
                    nbytes = 0
                    with tmp.open("wb") as wfh:
                        while True:
                            chunk = ef.read(CHUNK_BYTES)
                            if not chunk:
                                break
                            wfh.write(chunk)
                            digest.update(chunk)
                            nbytes += len(chunk)
                    if not fentry.get("sha256") or digest.hexdigest() != fentry["sha256"]:
                        raise RuntimeError(f"restore_sha256_mismatch:{member.name}")
                    mtime_ns = (
                        int(fentry["mtime_ns"])
                        if fentry.get("mtime_ns")
                        else int(member.mtime * 1e9)
                    )
                    os.utime(tmp, ns=(mtime_ns, mtime_ns))
                    os.replace(tmp, dst)
                    _safe_file_chmod(dst, int(fentry.get("mode") or 0o600))
                    restored_count += 1
                    total_bytes += nbytes
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise
        _drain_stream(zfh)

    if restored_count != len(files_by_arc):
        raise RuntimeError(
            f"restore_count_mismatch:expected={len(files_by_arc)},restored={restored_count}"
        )

    if remove_archive:
        arch_rel: str | None = None
        if archive_root is not None:
            try:
                arch_rel = tar_zst_path.resolve(strict=False).relative_to(archive_root.resolve(strict=False)).as_posix()
            except ValueError:
                pass
        tar_zst_path.unlink(missing_ok=True)
        _record_archive_event(
            archive_root,
            event="removed_after_restore",
            harness="agy",
            session_id=str(meta["session_id"]),
            archive_rel=arch_rel,
        )

    return {
        "harness": "agy",
        "mode": "apply",
        "session_id": meta["session_id"],
        "file_count": restored_count,
        "restored_bytes": total_bytes,
        "restore_root": str(agy_home),
        "keep_archive": not remove_archive,
    }


def cmd_restore(args: argparse.Namespace) -> int:
    if not has_zstd_support():
        print("ERROR: no Zstd backend available", file=sys.stderr)
        return 2
    home = Path(args.home).expanduser() if args.home else Path.home()
    archive_root = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_root(home)
    matches = _find_restore_targets(args.query, archive_root=archive_root, harness_filter=args.harness)
    if not matches:
        print(f"ERROR: no archived session matched {args.query!r} under {archive_root}", file=sys.stderr)
        return 2
    if len(matches) > 1:
        print(f"ERROR: ambiguous session query {args.query!r} ({len(matches)} matches):", file=sys.stderr)
        for h, sid, p in matches[:10]:
            print(f"  - [{h}] {sid} ({p})", file=sys.stderr)
        return 2

    harness, _, arch_path = matches[0]
    try:
        if harness == "codex":
            res = _restore_codex_target(
                arch_path,
                archive_root=archive_root,
                home=home,
                codex_home_override=Path(args.codex_home).expanduser() if args.codex_home else None,
                apply=args.apply,
                force=args.force,
                remove_archive=args.remove_archive,
            )
        elif harness == "claude":
            res = _restore_claude_target(
                arch_path,
                archive_root=archive_root,
                claude_home_override=Path(args.claude_home).expanduser() if args.claude_home else None,
                apply=args.apply,
                force=args.force,
                remove_archive=args.remove_archive,
            )
        else:
            res = _restore_agy_target(
                arch_path,
                agy_home_override=Path(args.agy_home).expanduser() if args.agy_home else None,
                apply=args.apply,
                force=args.force,
                remove_archive=args.remove_archive,
                archive_root=archive_root,
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        tag = "RESTORED" if args.apply else "DRY-RUN (pass --apply to restore)"
        print(f"[{tag}] {json.dumps(res, ensure_ascii=False)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if not has_zstd_support():
        print("ERROR: no Zstd backend available", file=sys.stderr)
        return 2
    home = Path(args.home).expanduser() if args.home else Path.home()
    archive_root = Path(args.archive_dir).expanduser() if args.archive_dir else default_archive_root(home)
    if not archive_root.is_dir():
        if args.format == "json":
            print(
                json.dumps(
                    {
                        "archive_root": str(archive_root),
                        "checked": 0,
                        "untracked": [],
                        "warnings": [],
                        "errors": [],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"Archive directory does not exist yet: {archive_root}")
        return 0

    active_manifest = _load_active_manifest_records(archive_root)
    checked = 0
    untracked: list[str] = []
    warnings: list[str] = []
    errors: list[str] = []

    if args.harness in {"all", "codex"}:
        active_codex = {
            rel: rec for rel, rec in active_manifest.items() if str(rec.get("harness") or "") == "codex"
        }
        for rel in sorted(active_codex):
            rec = active_codex[rel]
            try:
                fp = _validate_safe_rel_path(rel, archive_root, label="unsafe_manifest_path")
            except RuntimeError as exc:
                errors.append(f"codex verify failed: {rel}: {exc}")
                continue
            if not fp.is_file():
                errors.append(f"missing_archive_file: codex: {rel}")
                continue
            try:
                sha, _ = _sha256_zst_decompressed(fp)
                expected = rec.get("sha256")
                if not isinstance(expected, str) or not expected or sha != expected:
                    errors.append(f"codex sha256 mismatch: {rel}")
                else:
                    checked += 1
            except Exception as exc:
                errors.append(f"codex read failed: {rel}: {exc}")

        codex_dir = archive_root / "codex"
        if codex_dir.is_dir():
            for p in sorted(codex_dir.rglob("*.jsonl.zst")):
                if not p.is_file():
                    continue
                rel = p.relative_to(archive_root).as_posix()
                if rel not in active_codex:
                    untracked.append(rel)
                    warnings.append(f"untracked_archive_file: codex: {rel}")
                    try:
                        _sha256_zst_decompressed(p)
                    except Exception as exc:
                        errors.append(f"codex read failed: {rel}: {exc}")

    if args.harness in {"all", "claude"}:
        active_claude = {
            rel: rec for rel, rec in active_manifest.items() if str(rec.get("harness") or "") == "claude"
        }
        for rel in sorted(active_claude):
            try:
                meta_p = _validate_safe_rel_path(rel, archive_root, label="unsafe_manifest_path")
            except RuntimeError as exc:
                errors.append(f"claude verify failed: {rel}: {exc}")
                continue
            if not meta_p.is_file():
                errors.append(f"missing_archive_file: claude: {rel}")

        tracked_claude_files: set[str] = set()
        claude_dir = archive_root / "claude" / "projects"
        if claude_dir.is_dir():
            for meta_p in sorted(claude_dir.rglob("*.archive.json")):
                if not meta_p.is_file():
                    continue
                meta_rel = meta_p.relative_to(archive_root).as_posix()
                is_tracked_manifest = meta_rel in active_claude
                if not is_tracked_manifest:
                    untracked.append(meta_rel)
                    warnings.append(f"untracked_archive_manifest: claude: {meta_rel}")
                try:
                    meta = json.loads(meta_p.read_text(encoding="utf-8"))
                    if not isinstance(meta, dict) or not isinstance(meta.get("files"), list):
                        errors.append(f"claude verify failed: {meta_p.name}: invalid archive manifest")
                        continue
                    for fentry in meta["files"]:
                        if not isinstance(fentry, dict):
                            errors.append(f"claude verify failed: {meta_p.name}: invalid file entry")
                            continue
                        frel = str(fentry.get("archive_rel") or "")
                        if frel:
                            tracked_claude_files.add(frel)
                        try:
                            fp = _validate_safe_rel_path(frel, archive_root, label="unsafe_archive_path")
                        except RuntimeError as exc:
                            errors.append(f"claude verify failed: {meta_p.name}: {exc}")
                            continue
                        if not fp.is_file():
                            errors.append(f"missing_archive_file: claude: {frel}")
                            continue
                        is_compressed = _claude_entry_is_compressed(fentry, fp)
                        try:
                            sha, _ = _hash_archived_claude_file(fp, compressed=is_compressed)
                        except Exception as exc:
                            errors.append(f"claude read failed: {frel}: {exc}")
                            continue
                        expected = fentry.get("sha256")
                        if not isinstance(expected, str) or not expected or sha != expected:
                            errors.append(f"claude sha256 mismatch: {frel}")
                        else:
                            checked += 1
                except Exception as exc:
                    errors.append(f"claude verify failed: {meta_p.name}: {exc}")

            for p in sorted(claude_dir.rglob("*")):
                if not p.is_file() or p.name.endswith(".archive.json"):
                    continue
                rel = p.relative_to(archive_root).as_posix()
                if rel not in tracked_claude_files:
                    untracked.append(rel)
                    warnings.append(f"untracked_archive_file: claude: {rel}")

    if args.harness in {"all", "agy"}:
        active_agy = {
            rel: rec for rel, rec in active_manifest.items() if str(rec.get("harness") or "") == "agy"
        }
        for rel in sorted(active_agy):
            try:
                fp = _validate_safe_rel_path(rel, archive_root, label="unsafe_manifest_path")
            except RuntimeError as exc:
                errors.append(f"agy verify failed: {rel}: {exc}")
                continue
            if not fp.is_file():
                errors.append(f"missing_archive_file: agy: {rel}")

        agy_dir = archive_root / "agy"
        if agy_dir.is_dir():
            for p in sorted(agy_dir.rglob("*.tar.zst")):
                if not p.is_file():
                    continue
                rel = p.relative_to(archive_root).as_posix()
                is_tracked = rel in active_agy
                if not is_tracked:
                    untracked.append(rel)
                    warnings.append(f"untracked_archive_file: agy: {rel}")
                try:
                    _inspect_agy_archive(p)
                    if is_tracked:
                        checked += 1
                except Exception as exc:
                    errors.append(f"agy verify failed: {p.name}: {exc}")

    out = {
        "archive_root": str(archive_root),
        "checked": checked,
        "untracked": untracked,
        "warnings": warnings,
        "errors": errors,
    }
    if args.format == "json":
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"Verify complete: checked={checked}, warnings={len(warnings)}, errors={len(errors)}")
        for w in warnings[:20]:
            print(f"  WARN: {w}", file=sys.stderr)
        for e in errors[:20]:
            print(f"  ERROR: {e}", file=sys.stderr)
    return 1 if errors else 0


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--home", default=None, help="Override home directory (defaults to current user home)")
    p.add_argument("--archive-dir", default=None, help="Override archive root (default ~/.local/share/session-archive)")
    p.add_argument("--codex-home", default=None, help="Override primary Codex home")
    p.add_argument("--claude-home", default=None, help="Override Claude home")
    p.add_argument("--agy-home", default=None, help="Override AGY home")
    p.add_argument("--harness", choices=("all", "codex", "claude", "agy"), default="all")
    p.add_argument("--format", choices=("text", "json"), default="text")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="Show Hot vs Cold-Eligible vs Archived footprint")
    _add_common_args(p_status)
    p_status.add_argument("--older-than-days", type=_non_negative_finite_float, default=30.0)
    p_status.add_argument("--all-codex-homes", dest="all_codex_homes", action="store_true", default=True)
    p_status.add_argument("--no-all-codex-homes", dest="all_codex_homes", action="store_false")

    p_arch = sub.add_parser("archive", help="Losslessly compress sessions older than N days (dry-run by default)")
    _add_common_args(p_arch)
    p_arch.add_argument("--older-than-days", type=_non_negative_finite_float, default=30.0)
    p_arch.add_argument("--level", type=int, default=10, help="Zstd compression level 1..19 (default: 10)")
    p_arch.add_argument("--threads", type=int, default=2, help="Zstd worker threads 1..4 (default: 2)")
    p_arch.add_argument("--limit", type=int, default=None, help="Optional cap on number of sessions per run")
    p_arch.add_argument("--all-codex-homes", dest="all_codex_homes", action="store_true", default=True)
    p_arch.add_argument("--no-all-codex-homes", dest="all_codex_homes", action="store_false")
    arch_mode = p_arch.add_mutually_exclusive_group()
    arch_mode.add_argument("--dry-run", action="store_true", help="Preview only without writing (default)")
    arch_mode.add_argument("--apply", action="store_true", help="Actually compress, verify, and move to archive")

    p_rest = sub.add_parser("restore", help="Unpack an archived session 1:1 back to its native store")
    _add_common_args(p_rest)
    p_rest.add_argument("query", help="Session ID, unambiguous prefix, or archive file path")
    rest_mode = p_rest.add_mutually_exclusive_group()
    rest_mode.add_argument("--dry-run", action="store_true", help="Preview only without writing (default)")
    rest_mode.add_argument("--apply", action="store_true", help="Actually restore files to native store")
    p_rest.add_argument("--force", action="store_true", help="Overwrite if live target already exists")
    p_rest.add_argument(
        "--remove-archive",
        action="store_true",
        help="Remove archive copy after verified restore (default: keep archive copy)",
    )

    p_ver = sub.add_parser("verify", help="Stream-verify decompression and SHA-256 of archived sessions")
    _add_common_args(p_ver)

    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.command == "status":
        return cmd_status(args)
    if args.command == "archive":
        return cmd_archive(args)
    if args.command == "restore":
        return cmd_restore(args)
    if args.command == "verify":
        return cmd_verify(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
