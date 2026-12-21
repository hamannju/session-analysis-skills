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
) -> dict[str, Any]:
    """Compress `src` -> `dst` (`.zst`) atomically with full round-trip SHA-256 verification."""
    st_before = src.stat()
    orig_sha, orig_bytes = _sha256_file(src)
    if orig_bytes != st_before.st_size:
        raise RuntimeError(f"source_changed_during_hash:{src.name}")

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
        st_after = src.stat()
        if (st_after.st_mtime_ns, st_after.st_size, st_after.st_ino) != (
            st_before.st_mtime_ns,
            st_before.st_size,
            st_before.st_ino,
        ):
            raise RuntimeError(f"source_mutated_during_archive:{src.name}")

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
        }
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _copy_and_verify_single_file(src: Path, dst: Path) -> dict[str, Any]:
    """Copy a tiny metadata file verbatim into archive with SHA-256 verification."""
    st_before = src.stat()
    orig_sha, orig_bytes = _sha256_file(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.parent / f".{dst.name}.{os.getpid()}.tmp.zst"
    try:
        shutil.copyfile(src, tmp)
        _safe_file_chmod(tmp, 0o600)
        ver_sha, ver_bytes = _sha256_file(tmp)
        if ver_sha != orig_sha or ver_bytes != orig_bytes:
            raise RuntimeError(f"copy_verify_mismatch:{src.name}")
        st_after = src.stat()
        if (st_after.st_mtime_ns, st_after.st_size, st_after.st_ino) != (
            st_before.st_mtime_ns,
            st_before.st_size,
            st_before.st_ino,
        ):
            raise RuntimeError(f"source_mutated_during_archive:{src.name}")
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
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    primary = codex_home or (home / ".codex")
    active_homes, _, fw_warnings = discover_codex_homes(
        primary,
        all_codex_homes=all_codex_homes,
    )
    warnings = [str(w.get("message") or "") for w in fw_warnings if w.get("severity") == "warning"]
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    items: list[CandidateItem] = []

    for chome in active_homes:
        if is_blocked_store_path(chome) or has_no_cloud_sentinel(chome):
            continue
        sessions_root = chome / "sessions"
        if not sessions_root.is_dir():
            continue
        for p in sorted(sessions_root.rglob("*.jsonl")):
            if not p.is_file() or p.is_symlink() or is_blocked_file_path(p):
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if st.st_mtime >= cutoff_ts:
                stats["hot_count"] += 1
                stats["hot_bytes"] += st.st_size
                continue
            if p.resolve(strict=False) in open_fds:
                stats["skipped_active"] += 1
                warnings.append(f"Skipped open Codex file: {p.name}")
                continue
            rel = p.relative_to(sessions_root)
            dst = archive_root / "codex" / chome.name / f"{rel.as_posix()}.zst"
            sid = _extract_codex_session_id(p)
            stats["cold_count"] += 1
            stats["cold_bytes"] += st.st_size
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
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    root = (claude_home or (home / ".claude")).expanduser()
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    warnings: list[str] = []
    if not root.is_dir() or is_blocked_store_path(root) or has_no_cloud_sentinel(root):
        return [], stats, warnings
    projects = root / "projects"
    if not projects.is_dir():
        return [], stats, warnings

    items: list[CandidateItem] = []
    for proj_dir in sorted(p for p in projects.iterdir() if p.is_dir()):
        if is_blocked_store_path(proj_dir) or has_no_cloud_sentinel(proj_dir):
            continue
        session_ids: set[str] = set()
        for p in proj_dir.glob("*.jsonl"):
            if p.is_file() and not p.is_symlink() and UUID_RE.fullmatch(p.stem):
                session_ids.add(p.stem.lower())
        for d in proj_dir.iterdir():
            if d.is_dir() and not d.is_symlink() and UUID_RE.fullmatch(d.name):
                session_ids.add(d.name.lower())

        for sid in sorted(session_ids):
            main_file = proj_dir / f"{sid}.jsonl"
            sub_dir = proj_dir / sid
            files: list[Path] = []
            if main_file.is_file() and not main_file.is_symlink():
                files.append(main_file)
            if sub_dir.is_dir() and not sub_dir.is_symlink():
                for sp in sorted(sub_dir.rglob("*")):
                    if sp.is_file() and not sp.is_symlink() and not is_blocked_file_path(sp):
                        files.append(sp)
            if not files:
                continue
            mtimes: list[float] = []
            total_bytes = 0
            any_open = False
            for fp in files:
                try:
                    st = fp.stat()
                except OSError:
                    continue
                mtimes.append(st.st_mtime)
                total_bytes += st.st_size
                if fp.resolve(strict=False) in open_fds:
                    any_open = True
            if not mtimes:
                continue
            max_m = max(mtimes)
            if max_m >= cutoff_ts:
                stats["hot_count"] += 1
                stats["hot_bytes"] += total_bytes
                continue
            if any_open:
                stats["skipped_active"] += 1
                warnings.append(f"Skipped open Claude session: {sid}")
                continue
            dst_manifest = archive_root / "claude" / "projects" / proj_dir.name / f"{sid}.archive.json"
            stats["cold_count"] += 1
            stats["cold_bytes"] += total_bytes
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
                        "has_main": main_file.is_file(),
                        "has_sub_dir": sub_dir.is_dir(),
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
) -> tuple[list[CandidateItem], dict[str, int], list[str]]:
    root = (agy_home or (home / ".gemini" / "antigravity-cli")).expanduser()
    stats = {"hot_count": 0, "hot_bytes": 0, "cold_count": 0, "cold_bytes": 0, "skipped_active": 0}
    warnings: list[str] = []
    if not root.is_dir() or is_blocked_store_path(root) or has_no_cloud_sentinel(root):
        return [], stats, warnings

    conv_dir = root / "conversations"
    brain_root = root / "brain"
    cids: set[str] = set()
    if conv_dir.is_dir():
        for p in conv_dir.glob("*.db"):
            if p.is_file() and not p.is_symlink():
                cids.add(p.stem)
    if brain_root.is_dir():
        for p in brain_root.iterdir():
            if p.is_dir() and not p.is_symlink() and not p.name.startswith("."):
                cids.add(p.name)

    items: list[CandidateItem] = []
    for cid in sorted(cids):
        db_file = conv_dir / f"{cid}.db"
        wal_file = conv_dir / f"{cid}.db-wal"
        shm_file = conv_dir / f"{cid}.db-shm"
        bdir = brain_root / cid

        files: list[Path] = []
        mtimes: list[float] = []
        total_bytes = 0
        any_open = False
        non_empty_wal = False

        if db_file.is_file() and not db_file.is_symlink():
            st = db_file.stat()
            files.append(db_file)
            mtimes.append(st.st_mtime)
            total_bytes += st.st_size
            if db_file.resolve(strict=False) in open_fds:
                any_open = True
            if wal_file.is_file():
                wst = wal_file.stat()
                mtimes.append(wst.st_mtime)
                if wst.st_size > 0:
                    non_empty_wal = True
            if shm_file.is_file():
                mtimes.append(shm_file.stat().st_mtime)

        if bdir.is_dir() and not bdir.is_symlink():
            mtimes.append(bdir.stat().st_mtime)
            for sp in sorted(bdir.rglob("*")):
                if sp.is_file() and not sp.is_symlink() and not is_blocked_file_path(sp):
                    try:
                        sst = sp.stat()
                    except OSError:
                        continue
                    files.append(sp)
                    mtimes.append(sst.st_mtime)
                    total_bytes += sst.st_size
                    if sp.resolve(strict=False) in open_fds:
                        any_open = True

        if not files or not mtimes:
            continue
        max_m = max(mtimes)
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

        ym = datetime.datetime.fromtimestamp(max_m, tz=datetime.timezone.utc).strftime("%Y-%m")
        dst = archive_root / "agy" / ym / f"{cid}.tar.zst"
        stats["cold_count"] += 1
        stats["cold_bytes"] += total_bytes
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
                    "has_db": db_file.is_file(),
                    "has_brain": bdir.is_dir(),
                    "zero_wal": wal_file.is_file() and wal_file.stat().st_size == 0,
                    "zero_shm": shm_file.is_file(),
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
        existing_sha, _ = _sha256_zst_decompressed(dst)
        orig_sha, orig_bytes = _sha256_file(src)
        if existing_sha != orig_sha:
            raise RuntimeError(f"archive_conflict_exists:{dst}")
        comp_bytes = dst.stat().st_size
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

    info = _compress_and_verify_single_file(src, dst, level=level, threads=threads)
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
    _append_manifest_record(archive_root, manifest_entry)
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
    archive_proj.mkdir(parents=True, exist_ok=True)
    _safe_dir_chmod(archive_proj, 0o700)

    files_meta: list[dict[str, Any]] = []
    total_raw = 0
    total_comp = 0
    max_mtime_ns = 0

    for src in item.source_paths:
        rel = src.relative_to(proj_dir)
        should_compress = src.name.endswith(".jsonl") or src.stat().st_size >= CLAUDE_COMPRESS_MIN_BYTES
        if should_compress:
            dst = archive_proj / f"{rel.as_posix()}.zst"
            info = _compress_and_verify_single_file(src, dst, level=level, threads=threads)
        else:
            dst = archive_proj / rel
            info = _copy_and_verify_single_file(src, dst)
        total_raw += info["raw_bytes"]
        total_comp += info["compressed_bytes"]
        if info["mtime_ns"] > max_mtime_ns:
            max_mtime_ns = info["mtime_ns"]
        files_meta.append(
            {
                "rel_to_project": rel.as_posix(),
                "archive_rel": dst.relative_to(archive_root).as_posix(),
                "original_path": str(src.resolve()),
                "compressed": info["compressed"],
                "raw_bytes": info["raw_bytes"],
                "compressed_bytes": info["compressed_bytes"],
                "sha256": info["sha256"],
                "mtime_ns": info["mtime_ns"],
                "mode": info["mode"],
            }
        )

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
    meta_dst = item.archive_target
    tmp_meta = meta_dst.parent / f".{meta_dst.name}.{os.getpid()}.tmp"
    tmp_meta.write_text(json.dumps(session_manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    _safe_file_chmod(tmp_meta, 0o600)
    os.replace(tmp_meta, meta_dst)
    _safe_file_chmod(meta_dst, 0o600)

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

    # All files verified and manifest flushed — now remove originals.
    for src in item.source_paths:
        src.unlink(missing_ok=True)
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
    if dst.exists():
        raise RuntimeError(f"archive_conflict_exists:{dst}")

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
            raise RuntimeError(f"source_changed_during_hash:{src.name}")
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
    expected_hashes = {arcname: (sha, nbytes) for arcname, _, _, sha, nbytes in staged}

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

        # Full round-trip streaming verification of EVERY archived member!
        verified: dict[str, tuple[str, int]] = {}
        with open_zstd_reader(tmp) as zrfh:
            with tarfile.open(fileobj=zrfh, mode="r|") as tf:
                for member in tf:
                    if not member.isfile():
                        continue
                    ef = tf.extractfile(member)
                    if ef is None:
                        continue
                    if member.name == ARCHIVE_META_FILENAME:
                        _ = ef.read()
                        continue
                    d = hashlib.sha256()
                    n = 0
                    while True:
                        chunk = ef.read(CHUNK_BYTES)
                        if not chunk:
                            break
                        d.update(chunk)
                        n += len(chunk)
                    verified[member.name] = (d.hexdigest(), n)

        if verified != expected_hashes:
            raise RuntimeError(
                f"tar_zst_verify_mismatch:{cid}:expected={len(expected_hashes)},verified={len(verified)}"
            )

        # Ensure zero live modifications occurred while archiving.
        for _, src, st_before, _, _ in staged:
            st_after = src.stat()
            if (st_after.st_mtime_ns, st_after.st_size, st_after.st_ino) != (
                st_before.st_mtime_ns,
                st_before.st_size,
                st_before.st_ino,
            ):
                raise RuntimeError(f"source_mutated_during_archive:{src.name}")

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
    _append_manifest_record(
        archive_root,
        {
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
        },
    )

    # Verified 100% lossless — remove original uncompressed files & empty brain dir.
    for _, src, _, _, _ in staged:
        src.unlink(missing_ok=True)
    # Remove empty 0-byte WAL/SHM remnants if DB was archived
    db_wal = agy_home / "conversations" / f"{cid}.db-wal"
    db_shm = agy_home / "conversations" / f"{cid}.db-shm"
    if item.meta.get("has_db"):
        if db_wal.is_file() and db_wal.stat().st_size == 0:
            db_wal.unlink(missing_ok=True)
        if db_shm.is_file() and not (agy_home / "conversations" / f"{cid}.db").exists():
            db_shm.unlink(missing_ok=True)
    if brain_dir.is_dir():
        for dirpath, _, _ in os.walk(brain_dir, topdown=False):
            try:
                Path(dirpath).rmdir()
            except OSError:
                pass

    return {
        "harness": "agy",
        "session_id": cid,
        "status": "archived",
        "file_count": len(staged),
        "raw_bytes": total_raw,
        "compressed_bytes": comp_bytes,
        "archive_path": str(dst),
    }


def _collect_existing_archive_stats(archive_root: Path) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {
        h: {"archived_sessions": 0, "archived_files": 0, "compressed_bytes": 0, "raw_bytes_known": 0}
        for h in ("codex", "claude", "agy")
    }
    if not archive_root.is_dir():
        return out
    codex_dir = archive_root / "codex"
    if codex_dir.is_dir():
        for p in codex_dir.rglob("*.jsonl.zst"):
            if p.is_file():
                out["codex"]["archived_sessions"] += 1
                out["codex"]["archived_files"] += 1
                out["codex"]["compressed_bytes"] += p.stat().st_size
    claude_dir = archive_root / "claude" / "projects"
    if claude_dir.is_dir():
        for p in claude_dir.rglob("*.archive.json"):
            if p.is_file():
                out["claude"]["archived_sessions"] += 1
        for p in claude_dir.rglob("*"):
            if p.is_file() and not p.name.endswith(".archive.json"):
                out["claude"]["archived_files"] += 1
                out["claude"]["compressed_bytes"] += p.stat().st_size
    agy_dir = archive_root / "agy"
    if agy_dir.is_dir():
        for p in agy_dir.rglob("*.tar.zst"):
            if p.is_file():
                out["agy"]["archived_sessions"] += 1
                out["agy"]["archived_files"] += 1
                out["agy"]["compressed_bytes"] += p.stat().st_size

    # Enrich raw_bytes_known from manifest (deduplicated by archive_rel)
    seen_rel: dict[str, tuple[str, int]] = {}
    for rec in _load_manifest_records(archive_root):
        h = str(rec.get("harness") or "")
        rel = str(rec.get("archive_rel") or "")
        if h in out and rel and (archive_root / rel).is_file():
            seen_rel[rel] = (h, int(rec.get("raw_bytes") or 0))
    for h, rb in seen_rel.values():
        out[h]["raw_bytes_known"] += rb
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
            )
        elif h == "claude":
            _, st, warns = _discover_claude_candidates(
                home=home,
                claude_home=Path(args.claude_home).expanduser() if args.claude_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
            )
        else:
            _, st, warns = _discover_agy_candidates(
                home=home,
                agy_home=Path(args.agy_home).expanduser() if args.agy_home else None,
                archive_root=archive_root,
                cutoff_ts=cutoff_ts,
                open_fds=open_fds,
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
    # Try manifest first for exact original path & SHA-256
    rel_arch = None
    try:
        rel_arch = archive_path.resolve().relative_to(archive_root.resolve()).as_posix()
    except ValueError:
        pass
    expected_sha: str | None = None
    expected_mtime_ns: int | None = None
    original_path: Path | None = None

    if rel_arch:
        for rec in reversed(_load_manifest_records(archive_root)):
            if rec.get("archive_rel") == rel_arch:
                expected_sha = rec.get("sha256")
                expected_mtime_ns = rec.get("mtime_ns")
                if rec.get("original_path"):
                    original_path = Path(rec["original_path"])
                break

    if codex_home_override is not None:
        # Derive relative path under codex/<home_label>/...
        parts = archive_path.relative_to(archive_root / "codex").parts
        rel_sessions = Path(*parts[1:])
        dst = codex_home_override / "sessions" / rel_sessions.as_posix().removesuffix(".zst")
    elif original_path is not None:
        dst = original_path
    else:
        parts = archive_path.relative_to(archive_root / "codex").parts
        dst = home / parts[0] / "sessions" / Path(*parts[1:]).as_posix().removesuffix(".zst")

    if dst.exists() and not force:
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
    proj_slug = str(meta["project_slug"])
    base_claude = claude_home_override or Path(meta["claude_home"])
    target_proj = base_claude / "projects" / proj_slug

    planned: list[tuple[dict[str, Any], Path, Path]] = []
    for fentry in meta.get("files") or []:
        src_arch = archive_root / fentry["archive_rel"]
        dst = target_proj / fentry["rel_to_project"]
        if dst.exists() and not force:
            raise FileExistsError(f"target_already_exists:{dst} (pass --force to overwrite)")
        planned.append((fentry, src_arch, dst))

    if not apply:
        return {
            "harness": "claude",
            "mode": "dry_run",
            "session_id": meta["session_id"],
            "file_count": len(planned),
            "restore_root": str(target_proj),
            "keep_archive": not remove_archive,
        }

    total_bytes = 0
    for fentry, src_arch, dst in planned:
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
        try:
            digest = hashlib.sha256()
            nbytes = 0
            with open_binary_maybe_zst(src_arch) as rfh, tmp.open("wb") as wfh:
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
        for _, src_arch, _ in planned:
            src_arch.unlink(missing_ok=True)
        meta_path.unlink(missing_ok=True)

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
) -> dict[str, Any]:
    # Read archive_meta.json first
    meta: dict[str, Any] = {}
    with open_binary_maybe_zst(tar_zst_path) as zfh:
        with tarfile.open(fileobj=zfh, mode="r|") as tf:
            for member in tf:
                if member.isfile() and member.name == ARCHIVE_META_FILENAME:
                    ef = tf.extractfile(member)
                    if ef is not None:
                        meta = json.loads(ef.read().decode("utf-8"))
                    break
    if not meta:
        raise RuntimeError(f"missing_archive_meta:{tar_zst_path}")

    agy_home = agy_home_override or Path(meta["agy_home"])
    files_by_arc: dict[str, dict[str, Any]] = {
        f["arcname"]: f for f in (meta.get("files") or []) if isinstance(f, dict)
    }

    for arcname in files_by_arc:
        # Strict path traversal guard
        rel = Path(arcname)
        if rel.is_absolute() or ".." in rel.parts:
            raise RuntimeError(f"unsafe_archive_member:{arcname}")
        dst = agy_home / rel
        if dst.exists() and not force:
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

    restored_count = 0
    total_bytes = 0
    with open_binary_maybe_zst(tar_zst_path) as zfh:
        with tarfile.open(fileobj=zfh, mode="r|") as tf:
            for member in tf:
                if not member.isfile() or member.name == ARCHIVE_META_FILENAME:
                    continue
                fentry = files_by_arc.get(member.name)
                rel = Path(member.name)
                if rel.is_absolute() or ".." in rel.parts:
                    raise RuntimeError(f"unsafe_archive_member:{member.name}")
                dst = agy_home / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                tmp = dst.parent / f".{dst.name}.{os.getpid()}.restore.tmp"
                ef = tf.extractfile(member)
                if ef is None:
                    continue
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
                    if fentry and fentry.get("sha256") and digest.hexdigest() != fentry["sha256"]:
                        raise RuntimeError(f"restore_sha256_mismatch:{member.name}")
                    mtime_ns = (
                        int(fentry["mtime_ns"])
                        if fentry and fentry.get("mtime_ns")
                        else int(member.mtime * 1e9)
                    )
                    os.utime(tmp, ns=(mtime_ns, mtime_ns))
                    os.replace(tmp, dst)
                    _safe_file_chmod(dst, int((fentry or {}).get("mode") or 0o600))
                    restored_count += 1
                    total_bytes += nbytes
                except Exception:
                    tmp.unlink(missing_ok=True)
                    raise

    if remove_archive:
        tar_zst_path.unlink(missing_ok=True)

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
        print(f"Archive directory does not exist yet: {archive_root}")
        return 0

    manifest_sha: dict[str, str] = {}
    for rec in _load_manifest_records(archive_root):
        rel = rec.get("archive_rel")
        sha = rec.get("sha256")
        if isinstance(rel, str) and isinstance(sha, str) and sha:
            manifest_sha[rel] = sha

    checked = 0
    errors: list[str] = []

    if args.harness in {"all", "codex"} and (archive_root / "codex").is_dir():
        for p in sorted((archive_root / "codex").rglob("*.jsonl.zst")):
            rel = p.relative_to(archive_root).as_posix()
            try:
                sha, _ = _sha256_zst_decompressed(p)
                expected = manifest_sha.get(rel)
                if expected and sha != expected:
                    errors.append(f"codex sha256 mismatch: {rel}")
                checked += 1
            except Exception as exc:
                errors.append(f"codex read failed: {rel}: {exc}")

    if args.harness in {"all", "claude"} and (archive_root / "claude" / "projects").is_dir():
        for meta_p in sorted((archive_root / "claude" / "projects").rglob("*.archive.json")):
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                for fentry in meta.get("files") or []:
                    fp = archive_root / fentry["archive_rel"]
                    sha, _ = _sha256_zst_decompressed(fp) if is_zst_path(fp) else _sha256_file(fp)
                    if fentry.get("sha256") and sha != fentry["sha256"]:
                        errors.append(f"claude sha256 mismatch: {fentry['archive_rel']}")
                    checked += 1
            except Exception as exc:
                errors.append(f"claude verify failed: {meta_p.name}: {exc}")

    if args.harness in {"all", "agy"} and (archive_root / "agy").is_dir():
        for p in sorted((archive_root / "agy").rglob("*.tar.zst")):
            try:
                meta: dict[str, Any] = {}
                actual: dict[str, tuple[str, int]] = {}
                with open_binary_maybe_zst(p) as zfh:
                    with tarfile.open(fileobj=zfh, mode="r|") as tf:
                        for member in tf:
                            if not member.isfile():
                                continue
                            ef = tf.extractfile(member)
                            if ef is None:
                                continue
                            if member.name == ARCHIVE_META_FILENAME:
                                meta = json.loads(ef.read().decode("utf-8"))
                                continue
                            d = hashlib.sha256()
                            n = 0
                            while True:
                                chunk = ef.read(CHUNK_BYTES)
                                if not chunk:
                                    break
                                d.update(chunk)
                                n += len(chunk)
                            actual[member.name] = (d.hexdigest(), n)
                expected = {
                    f["arcname"]: (f["sha256"], int(f["size_bytes"]))
                    for f in (meta.get("files") or [])
                }
                if actual != expected:
                    errors.append(f"agy tar content mismatch: {p.name}")
                checked += 1
            except Exception as exc:
                errors.append(f"agy verify failed: {p.name}: {exc}")

    out = {"archive_root": str(archive_root), "checked": checked, "errors": errors}
    if args.format == "json":
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"Verify complete: checked={checked}, errors={len(errors)}")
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
    p_status.add_argument("--older-than-days", type=float, default=30.0)
    p_status.add_argument("--all-codex-homes", dest="all_codex_homes", action="store_true", default=True)
    p_status.add_argument("--no-all-codex-homes", dest="all_codex_homes", action="store_false")

    p_arch = sub.add_parser("archive", help="Losslessly compress sessions older than N days (dry-run by default)")
    _add_common_args(p_arch)
    p_arch.add_argument("--older-than-days", type=float, default=30.0)
    p_arch.add_argument("--level", type=int, default=10, help="Zstd compression level 1..19 (default: 10)")
    p_arch.add_argument("--threads", type=int, default=2, help="Zstd worker threads 1..4 (default: 2)")
    p_arch.add_argument("--limit", type=int, default=None, help="Optional cap on number of sessions per run")
    p_arch.add_argument("--all-codex-homes", dest="all_codex_homes", action="store_true", default=True)
    p_arch.add_argument("--no-all-codex-homes", dest="all_codex_homes", action="store_false")
    p_arch.add_argument("--dry-run", action="store_true", help="Preview only without writing (default)")
    p_arch.add_argument("--apply", action="store_true", help="Actually compress, verify, and move to archive")

    p_rest = sub.add_parser("restore", help="Unpack an archived session 1:1 back to its native store")
    _add_common_args(p_rest)
    p_rest.add_argument("query", help="Session ID, unambiguous prefix, or archive file path")
    p_rest.add_argument("--dry-run", action="store_true", help="Preview only without writing (default)")
    p_rest.add_argument("--apply", action="store_true", help="Actually restore files to native store")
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
