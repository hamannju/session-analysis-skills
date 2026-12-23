"""Safe read-only I/O, atomic 0600 writes, SQLite WAL-safe RO access, and bundle hashing."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import quote

from .archive import (
    ArchiveCorruptError,
    _prepare_ascii_prefilter_needles,
    open_binary_maybe_zst,
)

try:
    import orjson as _orjson

    HAS_ORJSON = True
except ImportError:  # pragma: no cover - stdlib fallback always supported
    _orjson = None
    HAS_ORJSON = False

DEFAULT_MAX_WORKERS = 6
_T = TypeVar("_T")
_R = TypeVar("_R")


_LONE_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _sanitize_surrogates(obj: Any) -> Any:
    if isinstance(obj, str):
        if _LONE_SURROGATE_RE.search(obj):
            return _LONE_SURROGATE_RE.sub("\ufffd", obj)
        return obj
    if isinstance(obj, list):
        return [_sanitize_surrogates(item) for item in obj]
    if isinstance(obj, dict):
        return {_sanitize_surrogates(k): _sanitize_surrogates(v) for k, v in obj.items()}
    return obj


def loads_json(raw: bytes | bytearray | memoryview | str) -> Any:
    """Fast JSON loader using `orjson` when installed, with 100% stdlib `json` fallback.

    Strips leading UTF-8 BOM transparently, sanitizes lone UTF-16 surrogates (`\\ud800`..`\\udfff`)
    to `\\ufffd` so downstream UTF-8 encoding never crashes, and raises `ValueError` (including
    `json.JSONDecodeError`) on malformed input.
    """
    if isinstance(raw, (bytes, bytearray, memoryview)):
        buf = bytes(raw) if not isinstance(raw, bytes) else raw
        if buf.startswith(b"\xef\xbb\xbf"):
            buf = buf[3:]
        if _orjson is not None:
            try:
                return _orjson.loads(buf)
            except ValueError:
                if b"\\u" not in buf:
                    raise
                return _sanitize_surrogates(json.loads(buf.decode("utf-8")))
        parsed = json.loads(buf.decode("utf-8"))
        return _sanitize_surrogates(parsed) if b"\\u" in buf else parsed
    text = raw.removeprefix("\ufeff")
    if _orjson is not None:
        try:
            return _orjson.loads(text)
        except ValueError:
            if "\\u" not in text and not _LONE_SURROGATE_RE.search(text):
                raise
            return _sanitize_surrogates(json.loads(text))
    parsed = json.loads(text)
    if "\\u" in text or _LONE_SURROGATE_RE.search(text):
        return _sanitize_surrogates(parsed)
    return parsed


def bounded_map(
    fn: Callable[[_T], _R],
    items: Sequence[_T],
    *,
    max_workers: int = DEFAULT_MAX_WORKERS,
) -> list[_R]:
    """Run `fn` over `items` with a hardware-safe bounded thread pool (<= 6 workers default).

    Falls back to sequential execution for 0-1 items or `max_workers <= 1`.
    Preserves input order deterministically.
    """
    if len(items) <= 1 or max_workers <= 1:
        return [fn(item) for item in items]
    workers = min(max_workers, len(items))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))


def file_contains_any_ascii_term(path: Path, terms: Sequence[str]) -> bool:
    """Fast C-speed streaming byte pre-check for `--mode locate` (zero recall loss).

    Uses 2 MiB chunks with boundary overlap so terms straddling chunk edges are never missed.
    Returns True (falling back to full JSON parsing) when any search term is non-ASCII,
    contains quote/backslash metacharacters or `ss` (German `ß` casefold), when the stream
    contains JSON `\\u` escapes, or when the file/archive is unreadable or corrupt (so the
    parser records diagnostics instead of silently hiding the file).
    """
    needles = _prepare_ascii_prefilter_needles(terms)
    if needles is None:
        return True
    overlap = max(len(n) for n in needles) + 16
    tail = b""
    try:
        with open_binary_maybe_zst(path) as handle:
            while True:
                chunk = handle.read(2 * 1024 * 1024)
                if not chunk:
                    return False
                buf = (tail + chunk).lower()
                if b"\\u" in buf:
                    return True
                for needle in needles:
                    if needle in buf:
                        return True
                tail = chunk[-overlap:] if len(chunk) >= overlap else (tail + chunk)[-overlap:]
    except (ArchiveCorruptError, OSError):
        return True


def atomic_write_text(
    path: Path | str,
    text: str,
    *,
    mode: int = 0o600,
) -> dict[str, Any]:
    """Atomically write UTF-8 text to `path` with owner-only `0600` permissions on POSIX.

    On Windows, performs atomic replacement and reports `windows_acl_unverified`
    so callers never silently assume POSIX mode enforcement.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    meta: dict[str, Any] = {
        "path": str(target),
        "bytes": len(text.encode("utf-8")),
        "acl_verified": True,
        "warning": None,
    }

    if os.name == "nt":
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        meta["acl_verified"] = False
        meta["warning"] = "windows_acl_unverified"
        return meta

    # POSIX: create sibling temp file directly with mode 0600 (no world-readable window).
    tmp_path: Path | None = None
    for attempt in range(32):
        candidate = target.parent / f".{target.name}.{os.getpid()}.{attempt}.tmp"
        try:
            fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                mode,
            )
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if tmp_path is None:
        raise RuntimeError(f"Could not allocate temporary output file next to {target}")

    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
        os.chmod(target, mode)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return meta


def compute_bundle_sha256(entrypoint: Path | str) -> str:
    """Compute a deterministic path-framed SHA-256 across `[entrypoint]` + sorted `_common/*.py`.

    Ensures even a 1-byte drift inside `_common/` changes `collector_bundle_sha256`.
    """
    entry_path = Path(entrypoint).resolve()
    files: list[tuple[str, Path]] = [(entry_path.name, entry_path)]
    common_dir = entry_path.parent / "_common"
    if common_dir.is_dir():
        for child in sorted(common_dir.rglob("*.py")):
            if "__pycache__" in child.parts:
                continue
            rel = child.relative_to(entry_path.parent).as_posix()
            files.append((rel, child))

    digest = hashlib.sha256()
    for rel_name, file_path in files:
        data = file_path.read_bytes()
        digest.update(rel_name.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(str(len(data)).encode("ascii"))
        digest.update(b"\x00")
        digest.update(data)
        digest.update(b"\x00")
    return digest.hexdigest()


def is_null_byte_corrupted(raw: bytes) -> bool:
    """Detect Btrfs-crash zero-filled / leading-NUL files cleanly."""
    if not raw:
        return False
    if raw[0] == 0:
        return True
    return all(b == 0 for b in raw)


def read_file_prefix_bytes(path: Path, max_bytes: int = 256) -> bytes:
    """Read up to `max_bytes` from `path` in read-only binary mode (supports `.zst`)."""
    with open_binary_maybe_zst(path) as handle:
        return handle.read(max_bytes)


def _sqlite_ro_uri(path: Path) -> str:
    resolved = path.resolve()
    return f"file:{quote(resolved.as_posix(), safe='/')}?mode=ro"


def _is_wal_without_shm(db_path: Path) -> bool:
    """Return True if `db_path` has SQLite WAL header bytes (18/19 == 2) and no `-shm` file."""
    try:
        with db_path.open("rb") as fh:
            header = fh.read(20)
    except OSError:
        return False
    if len(header) < 20 or not header.startswith(b"SQLite format 3\x00"):
        return False
    if header[18] != 2 and header[19] != 2:
        return False
    return not Path(f"{db_path}-shm").exists()


def open_sqlite_readonly(
    db_path: Path,
    *,
    timeout: float = 2.0,
) -> tuple[sqlite3.Connection | None, Path | None, list[dict[str, Any]]]:
    """Open a SQLite database strictly read-only with live `-wal` visibility.

    NEVER uses `immutable=1` (which would blind live WAL-mode sessions!) and NEVER creates
    `-wal`/`-shm` sidecar files in the original store directory. If the DB header indicates
    WAL mode without an existing `-shm` file, or if the parent directory is read-only
    (`chmod 0o555`) and blocks SQLite from mapping `-shm`, falls back to copying the DB +
    sibling `-wal`/`-shm` into a `0o700` temp directory.

    Returns `(connection_or_none, temp_dir_to_cleanup, diagnostics_warnings)`.
    Caller MUST close `connection` and `shutil.rmtree(temp_dir, ignore_errors=True)`
    when `temp_dir is not None`.
    """
    warnings: list[dict[str, Any]] = []
    if not db_path.is_file():
        return None, None, warnings

    def _connect(target: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(_sqlite_ro_uri(target), uri=True, timeout=timeout)
        conn.execute("PRAGMA query_only = ON")
        # Smoke-read sqlite_master to force WAL/SHM attach now rather than lazily.
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        return conn

    def _open_snapshot(reason: str) -> tuple[sqlite3.Connection | None, Path | None, list[dict[str, Any]]]:
        tmp_dir = Path(tempfile.mkdtemp(prefix="sa-sqlite-ro-"))
        try:
            if os.name != "nt":
                os.chmod(tmp_dir, 0o700)
            snap_db = tmp_dir / db_path.name
            shutil.copy2(db_path, snap_db)
            for suffix in ("-wal", "-shm"):
                sibling = Path(f"{db_path}{suffix}")
                if sibling.is_file():
                    shutil.copy2(sibling, tmp_dir / f"{db_path.name}{suffix}")
            conn = _connect(snap_db)
            warnings.append(
                {
                    "code": "sqlite_ro_snapshot_fallback",
                    "severity": "info",
                    "message": reason,
                }
            )
            return conn, tmp_dir, warnings
        except Exception as snap_exc:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            warnings.append(
                {
                    "code": "sqlite_open_failed",
                    "severity": "warning",
                    "message": f"SQLite read-only open failed ({reason}); snapshot fallback failed ({snap_exc})",
                }
            )
            return None, None, warnings

    if _is_wal_without_shm(db_path):
        return _open_snapshot(
            "Opened read-only SQLite snapshot in temp dir to avoid creating -wal/-shm in WAL-mode source directory"
        )

    try:
        return _connect(db_path), None, warnings
    except sqlite3.OperationalError as exc:
        # Read-only directory (e.g. 0o555 fixture or immutable backup) may block -shm creation.
        return _open_snapshot(
            f"Opened read-only SQLite snapshot in temp dir after direct RO open failed: {exc}"
        )
    except sqlite3.Error as exc:
        warnings.append(
            {
                "code": "sqlite_open_failed",
                "severity": "warning",
                "message": f"SQLite read-only open failed: {exc}",
            }
        )
        return None, None, warnings
