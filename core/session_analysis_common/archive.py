"""Transparent Zstd & cold-archive read helpers + canonical archive layout primitives.

Supports lossless cold-archived sessions (`*.jsonl.zst` for Codex/Claude, `*.tar.zst` for AGY)
stored under `~/.local/share/session-archive` (overridable via `SESSION_ARCHIVE_DIR` or
`--archive-dir`).

Zero mandatory third-party dependencies:
  1. Python 3.14+ stdlib `compression.zstd` (preferred)
  2. Optional `zstandard` package (Python 3.10-3.13)
  3. `zstd` CLI binary fallback (`zstd -dc --no-progress`)

Collectors use ONLY the read-only helpers in this module; archiving and restoring are handled
exclusively by the separate `scripts/session_archive.py` tool.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from .redaction import (
    has_no_cloud_sentinel,
    is_blocked_or_sentinel_path,
    is_blocked_store_path,
)

try:
    from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
except ImportError:
    _stdlib_zstd = None

try:
    import zstandard as _py_zstd  # type: ignore[import-not-found]
except ImportError:
    _py_zstd = None

DEFAULT_ARCHIVE_REL = Path(".local") / "share" / "session-archive"
ARCHIVE_META_FILENAME = "archive_meta.json"
ARCHIVE_SCHEMA_VERSION = 1


class ZstdUnavailableError(OSError):
    """Raised when a `.zst` archive must be read/written but no Zstd backend is installed."""


class ArchiveCorruptError(OSError):
    """Raised when a `.zst` or `.tar.zst` archive is corrupt, truncated, or unreadable."""


def _decompression_error_types() -> tuple[type[BaseException], ...]:
    types: list[type[BaseException]] = [EOFError, tarfile.TarError]
    if _stdlib_zstd is not None and hasattr(_stdlib_zstd, "ZstdError"):
        types.append(_stdlib_zstd.ZstdError)
    if _py_zstd is not None and hasattr(_py_zstd, "ZstdError"):
        types.append(_py_zstd.ZstdError)
    return tuple(types)


def _prepare_ascii_prefilter_needles(terms: Sequence[str]) -> tuple[bytes, ...] | None:
    """Return lowercase ASCII byte needles if raw-byte prefiltering is lossless, else None.

    Returns None (meaning callers MUST fall back to full JSON parsing) if any term:
    - is non-ASCII,
    - contains JSON/quoting metacharacters (`\\`, `"`, `'`), or
    - contains `ss` (German `ß` casefolds to `ss` and would be missed by raw ASCII search).
    """
    cleaned = [t.strip() for t in terms if t and t.strip()]
    if not cleaned:
        return None
    needles: list[bytes] = []
    for t in cleaned:
        if not t.isascii():
            return None
        if "\\" in t or '"' in t or "'" in t:
            return None
        low = t.lower()
        if "ss" in low:
            return None
        needles.append(low.encode("ascii"))
    return tuple(needles)


class _SafeZstdStream:
    """Binary stream adapter converting Zstd/EOF/Tar errors into `ArchiveCorruptError`."""

    def __init__(self, inner: Any, path: Path, *, raw_reader: Any = None) -> None:
        self._inner = inner
        self._path = path
        self._raw_reader = raw_reader
        self.saw_eof = False
        self._err_types = _decompression_error_types()

    def _wrap_call(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        try:
            res = fn(*args, **kwargs)
        except ArchiveCorruptError:
            raise
        except self._err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {self._path.name}: {exc}"
            ) from exc
        if res == b"":
            self.saw_eof = True
        return res

    def read(self, size: int = -1) -> bytes:
        return self._wrap_call(self._inner.read, size)

    def read1(self, size: int = -1) -> bytes:
        fn = getattr(self._inner, "read1", self._inner.read)
        return self._wrap_call(fn, size)

    def readinto(self, b: Any) -> int:
        try:
            n = self._inner.readinto(b)
        except ArchiveCorruptError:
            raise
        except self._err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {self._path.name}: {exc}"
            ) from exc
        if n == 0:
            self.saw_eof = True
        return n

    def readline(self, size: int = -1) -> bytes:
        return self._wrap_call(self._inner.readline, size)

    def readlines(self, hint: int = -1) -> list[bytes]:
        try:
            lines = self._inner.readlines(hint)
        except ArchiveCorruptError:
            raise
        except self._err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {self._path.name}: {exc}"
            ) from exc
        self.saw_eof = True
        return lines

    def __iter__(self) -> _SafeZstdStream:
        return self

    def __next__(self) -> bytes:
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def close(self) -> None:
        try:
            self._inner.close()
        except ArchiveCorruptError:
            raise
        except self._err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {self._path.name}: {exc}"
            ) from exc

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def zstd_backend() -> str:
    """Return active Zstd backend: `'stdlib'`, `'zstandard'`, `'cli'`, or `'none'`."""
    if _stdlib_zstd is not None:
        return "stdlib"
    if _py_zstd is not None:
        return "zstandard"
    if shutil.which("zstd"):
        return "cli"
    return "none"


def has_zstd_support() -> bool:
    return zstd_backend() != "none"


def is_zst_path(path: Path | str) -> bool:
    return Path(path).name.lower().endswith(".zst")


def is_tar_zst_path(path: Path | str) -> bool:
    return Path(path).name.lower().endswith(".tar.zst")


def is_jsonl_or_zst_path(path: Path | str) -> bool:
    low = Path(path).name.lower()
    return low.endswith(".jsonl") or low.endswith(".jsonl.zst")


def strip_jsonl_suffix(name: str) -> str:
    """Strip `.jsonl.zst` or `.jsonl` from a filename or path stem cleanly."""
    if name.endswith(".jsonl.zst"):
        return name[: -len(".jsonl.zst")]
    if name.endswith(".jsonl"):
        return name[: -len(".jsonl")]
    return name


def archive_disabled_by_env() -> bool:
    val = os.environ.get("SESSION_ANALYSIS_NO_ARCHIVE", "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def default_archive_root(home: Path | None = None) -> Path:
    """Return canonical cold-archive root (`~/.local/share/session-archive` by default)."""
    env_override = os.environ.get("SESSION_ARCHIVE_DIR", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    if home is None:
        xdg_data = os.environ.get("XDG_DATA_HOME", "").strip()
        if xdg_data:
            return Path(xdg_data).expanduser() / "session-archive"
    base = home.expanduser() if home is not None else Path.home()
    return base / DEFAULT_ARCHIVE_REL


def resolve_archive_root(
    *,
    store_root: Path | None = None,
    archive_dir: Path | str | None = None,
    no_archive: bool = False,
    home: Path | None = None,
) -> Path | None:
    """Resolve an existing, firewall-safe cold-archive root for read-only collectors.

    Test isolation rule (matching `SidecarIndexCache`):
    When no explicit `archive_dir` / `SESSION_ARCHIVE_DIR` is passed and `store_root` lies
    outside the effective home directory (e.g., pytest `tmp_path`), auto-discovery does NOT
    pull in the developer's real `~/.local/share/session-archive`.
    """
    if no_archive or archive_disabled_by_env():
        return None

    explicit_raw = str(archive_dir).strip() if archive_dir is not None else ""
    env_raw = os.environ.get("SESSION_ARCHIVE_DIR", "").strip()
    if explicit_raw or env_raw:
        cand = Path(explicit_raw or env_raw).expanduser()
        if is_blocked_store_path(cand) or has_no_cloud_sentinel(cand):
            return None
        return cand if cand.is_dir() else None

    base_home = (home.expanduser() if home is not None else Path.home()).resolve(strict=False)
    if store_root is not None:
        try:
            resolved_store = store_root.expanduser().resolve(strict=False)
            if not resolved_store.is_relative_to(base_home):
                return None
            if home is None:
                resolved_tmp = Path(tempfile.gettempdir()).resolve(strict=False)
                if resolved_tmp != base_home and resolved_store.is_relative_to(resolved_tmp):
                    return None
        except OSError:
            return None

    cand = default_archive_root(home=base_home if home is not None else None)
    if is_blocked_store_path(cand) or has_no_cloud_sentinel(cand):
        return None
    return cand if cand.is_dir() else None


@contextlib.contextmanager
def open_zstd_reader(path: Path) -> Iterator[BinaryIO]:
    """Always open `path` as a Zstd-compressed read-only binary stream regardless of suffix.

    Normalizes all decompression/truncation failures across stdlib, `zstandard`, and CLI
    backends into `ArchiveCorruptError` (a subclass of `OSError`).
    """
    backend = zstd_backend()
    if backend == "none":
        raise ZstdUnavailableError(
            f"Cannot read compressed archive {path.name}: install Python 3.14+, `zstandard`, or `zstd` CLI"
        )
    st = path.stat()
    if st.st_size == 0:
        raise ArchiveCorruptError(f"Empty 0-byte zstd archive {path.name}")

    err_types = _decompression_error_types()

    if backend == "stdlib":
        assert _stdlib_zstd is not None
        try:
            with _stdlib_zstd.open(path, mode="rb") as handle:
                stream = _SafeZstdStream(handle, path)
                yield stream  # type: ignore[misc]
        except ArchiveCorruptError:
            raise
        except err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {path.name}: {exc}"
            ) from exc
        return

    if backend == "zstandard":
        assert _py_zstd is not None
        dctx = _py_zstd.ZstdDecompressor()
        raw_fh = path.open("rb")
        stream: _SafeZstdStream | None = None
        reader: Any = None
        body_failed = False
        try:
            reader = dctx.stream_reader(raw_fh, closefd=True)
            buf = io.BufferedReader(reader)
            stream = _SafeZstdStream(buf, path, raw_reader=reader)
            try:
                yield stream  # type: ignore[misc]
            except BaseException:
                body_failed = True
                raise
            finally:
                try:
                    stream.close()
                except ArchiveCorruptError:
                    if not body_failed:
                        raise
            if not body_failed and stream.saw_eof and hasattr(reader, "eof") and not reader.eof:
                raise ArchiveCorruptError(
                    f"Truncated zstd archive {path.name}: stream ended before end-of-frame"
                )
        except ArchiveCorruptError:
            raise
        except err_types as exc:
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {path.name}: {exc}"
            ) from exc
        finally:
            if not raw_fh.closed:
                raw_fh.close()
        return

    if backend == "cli":
        zstd_bin = shutil.which("zstd")
        assert zstd_bin is not None
        if not path.is_file():
            raise FileNotFoundError(str(path))
        proc = subprocess.Popen(
            [zstd_bin, "-dc", "--no-progress", str(path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        stream = _SafeZstdStream(proc.stdout, path)
        early_stop = False
        body_failed = False
        try:
            yield stream  # type: ignore[misc]
        except ArchiveCorruptError:
            body_failed = True
            raise
        except err_types as exc:
            body_failed = True
            raise ArchiveCorruptError(
                f"Corrupt or truncated zstd archive {path.name}: {exc}"
            ) from exc
        except BaseException:
            body_failed = True
            raise
        finally:
            if stream.saw_eof:
                early_stop = False
            else:
                try:
                    # Check if stream still had unread bytes (e.g. fast prefix/header stop)
                    leftover = proc.stdout.read(1) if not proc.stdout.closed else b""
                    early_stop = bool(leftover)
                except (OSError, ValueError):
                    early_stop = False
            try:
                proc.stdout.close()
            except OSError:
                pass
            if early_stop and proc.poll() is None:
                proc.terminate()
            stderr_bytes = b""
            if proc.stderr is not None:
                try:
                    stderr_bytes = proc.stderr.read()
                except OSError:
                    stderr_bytes = b""
                finally:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if not body_failed and not early_stop and proc.returncode not in (0, None):
                msg = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                raise ArchiveCorruptError(
                    f"zstd decompression failed for {path.name}: {msg or proc.returncode}"
                )
        return


@contextlib.contextmanager
def open_binary_maybe_zst(path: Path) -> Iterator[BinaryIO]:
    """Open a regular file or `.zst` compressed file for strictly read-only binary streaming."""
    if not is_zst_path(path):
        with path.open("rb") as handle:
            yield handle
        return
    with open_zstd_reader(path) as handle:
        yield handle


def read_bytes_maybe_zst(path: Path, max_bytes: int | None = None) -> bytes:
    """Read raw or `.zst`-decompressed bytes from `path` (bounded by `max_bytes` if given)."""
    with open_binary_maybe_zst(path) as handle:
        if max_bytes is None:
            return handle.read()
        return handle.read(max_bytes)


@contextlib.contextmanager
def open_zstd_writer(
    path: Path,
    *,
    level: int = 10,
    threads: int = 1,
) -> Iterator[BinaryIO]:
    """Open a binary Zstd writer stream (used ONLY by `scripts/session_archive.py` and tests)."""
    backend = zstd_backend()
    clamped_level = max(1, min(19, int(level)))
    clamped_threads = max(1, min(4, int(threads)))

    if backend == "stdlib":
        assert _stdlib_zstd is not None
        opts: dict[Any, int] = {
            _stdlib_zstd.CompressionParameter.compression_level: clamped_level,
        }
        if clamped_threads > 1:
            opts[_stdlib_zstd.CompressionParameter.nb_workers] = clamped_threads
        with _stdlib_zstd.open(path, mode="wb", options=opts) as handle:
            yield handle  # type: ignore[misc]
            # Python 3.14 ZstdFile writes 0 bytes (no frame header) if write() is never called;
            # emitting an empty write guarantees a valid 9-byte RFC 8878 empty Zstd frame.
            if handle.tell() == 0:
                handle.write(b"")
        return

    if backend == "zstandard":
        assert _py_zstd is not None
        cctx = _py_zstd.ZstdCompressor(level=clamped_level, threads=clamped_threads)
        with path.open("wb") as raw_fh:
            with cctx.stream_writer(raw_fh, closefd=False) as writer:
                yield writer  # type: ignore[misc]
        return

    if backend == "cli":
        zstd_bin = shutil.which("zstd")
        assert zstd_bin is not None
        cmd = [zstd_bin, f"-{clamped_level}", f"-T{clamped_threads}", "--quiet", "-f", "-o", str(path)]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None
        try:
            yield proc.stdin  # type: ignore[misc]
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            stderr_bytes = b""
            if proc.stderr is not None:
                try:
                    stderr_bytes = proc.stderr.read()
                except OSError:
                    stderr_bytes = b""
                finally:
                    try:
                        proc.stderr.close()
                    except OSError:
                        pass
            proc.wait()
            if proc.returncode != 0:
                msg = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
                raise OSError(f"zstd compression failed for {path.name}: {msg or proc.returncode}")
        return

    raise ZstdUnavailableError(
        f"Cannot write compressed archive {path.name}: install Python 3.14+, `zstandard`, or `zstd` CLI"
    )


def discover_codex_archived_sessions(
    archive_root: Path | None,
    codex_home_name: str,
) -> list[Path]:
    """Return sorted archived `*.jsonl.zst` rollouts for `codex_home_name` under `archive_root`."""
    if archive_root is None:
        return []
    sub = archive_root / "codex" / codex_home_name
    if not sub.is_dir() or is_blocked_store_path(sub) or has_no_cloud_sentinel(sub):
        return []
    out: list[Path] = []
    for p in sorted(sub.rglob("*.jsonl.zst")):
        if p.is_file() and not is_blocked_or_sentinel_path(p, stop_at=sub):
            out.append(p)
    return out


def discover_agy_archives(archive_root: Path | None) -> dict[str, Path]:
    """Return `{conversation_id: tar_zst_path}` for archived AGY conversations (newest month wins)."""
    if archive_root is None:
        return {}
    agy_root = archive_root / "agy"
    if not agy_root.is_dir() or is_blocked_store_path(agy_root) or has_no_cloud_sentinel(agy_root):
        return {}
    found: dict[str, Path] = {}
    # Sort reverse chronologically so `YYYY/MM` newer month archives always win over older ones.
    for p in sorted(agy_root.rglob("*.tar.zst"), reverse=True):
        if not p.is_file() or is_blocked_or_sentinel_path(p, stop_at=agy_root):
            continue
        cid = p.name[: -len(".tar.zst")]
        if cid and cid not in found:
            found[cid] = p
    return found


@dataclass(frozen=True)
class AGYArchiveFront:
    """Fast front-loaded read result from an archived AGY `<cid>.tar.zst` bundle."""

    archive_path: Path
    session_id: str
    meta: dict[str, Any]
    transcript_bytes: bytes | None
    swarm_board_bytes: bytes | None
    swarm_roster_bytes: bytes | None
    brain_artifacts: list[dict[str, Any]]


def _norm_tar_name(name: str) -> str:
    clean = name.replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.lstrip("/")


def read_agy_archive_front(
    tar_zst_path: Path,
    session_id: str,
    *,
    need_transcript: bool = True,
    need_swarm: bool = True,
    max_transcript_bytes: int | None = None,
) -> AGYArchiveFront:
    """Stream ONLY the front-loaded metadata/transcript/swarm prefix of an AGY `.tar.zst`.

    When created by `scripts/session_archive.py` (`front_loaded: true`), `archive_meta.json`,
    `transcript.jsonl`, and `.system_generated/swarm/{roster.json,board.jsonl}` sit at the very
    start of the tar stream before `conversations/<cid>.db`, `transcript_full.jsonl`, and media
    files — so readers stop early without decompressing multi-megabyte binary payloads.
    """
    transcript_rel = f"brain/{session_id}/.system_generated/logs/transcript.jsonl"
    board_rel = f"brain/{session_id}/.system_generated/swarm/board.jsonl"
    roster_rel = f"brain/{session_id}/.system_generated/swarm/roster.json"
    front_set = {ARCHIVE_META_FILENAME, transcript_rel, board_rel, roster_rel}

    meta: dict[str, Any] = {}
    transcript_bytes: bytes | None = None
    swarm_board_bytes: bytes | None = None
    swarm_roster_bytes: bytes | None = None
    fallback_artifacts: list[dict[str, Any]] = []
    front_loaded = False

    try:
        with open_binary_maybe_zst(tar_zst_path) as zfh, tarfile.open(fileobj=zfh, mode="r|") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                mname = _norm_tar_name(member.name)
                if front_loaded and mname not in front_set:
                    break
                if mname == ARCHIVE_META_FILENAME:
                    ef = tf.extractfile(member)
                    if ef is not None:
                        try:
                            raw_meta = ef.read(4 * 1024 * 1024)
                            parsed = json.loads(raw_meta.decode("utf-8"))
                            if isinstance(parsed, dict):
                                meta = parsed
                                front_loaded = bool(meta.get("front_loaded"))
                        except (OSError, ValueError, UnicodeError):
                            meta = {}
                    if front_loaded and not need_transcript and not need_swarm:
                        break
                elif mname == transcript_rel and need_transcript:
                    ef = tf.extractfile(member)
                    if ef is not None:
                        transcript_bytes = (
                            ef.read() if max_transcript_bytes is None else ef.read(max_transcript_bytes)
                        )
                elif mname == board_rel and need_swarm:
                    ef = tf.extractfile(member)
                    if ef is not None:
                        swarm_board_bytes = ef.read()
                elif mname == roster_rel and need_swarm:
                    ef = tf.extractfile(member)
                    if ef is not None:
                        swarm_roster_bytes = ef.read()
                elif not front_loaded:
                    # Fallback artifact inventory if archive had no precomputed `brain_artifacts`
                    prefix = f"brain/{session_id}/"
                    if mname.startswith(prefix):
                        tail = mname[len(prefix) :]
                        if "/" not in tail and not tail.startswith("."):
                            ext = Path(tail).suffix.lower()
                            if ext in {".md", ".json", ".html", ".csv", ".txt"}:
                                fallback_artifacts.append(
                                    {
                                        "name": tail,
                                        "bytes": int(member.size),
                                        "mtime_utc": "",
                                    }
                                )
    except ArchiveCorruptError:
        raise
    except (tarfile.TarError, EOFError) as exc:
        raise ArchiveCorruptError(
            f"Corrupt or truncated tar archive {tar_zst_path.name}: {exc}"
        ) from exc

    raw_artifacts = meta.get("brain_artifacts")
    artifacts = (
        [a for a in raw_artifacts if isinstance(a, dict)]
        if isinstance(raw_artifacts, list)
        else fallback_artifacts[:40]
    )
    return AGYArchiveFront(
        archive_path=tar_zst_path,
        session_id=session_id,
        meta=meta,
        transcript_bytes=transcript_bytes,
        swarm_board_bytes=swarm_board_bytes,
        swarm_roster_bytes=swarm_roster_bytes,
        brain_artifacts=artifacts,
    )


def agy_archive_contains_any_ascii_term(
    tar_zst_path: Path,
    session_id: str,
    terms: Sequence[str],
) -> bool:
    """Fast ASCII term pre-check against the front-loaded `transcript.jsonl` of an AGY archive."""
    needles = _prepare_ascii_prefilter_needles(terms)
    if needles is None:
        return True
    try:
        front = read_agy_archive_front(
            tar_zst_path,
            session_id,
            need_transcript=True,
            need_swarm=False,
        )
    except OSError:
        return True
    if not front.transcript_bytes:
        return False
    hay = front.transcript_bytes.lower()
    if b"\\u" in hay:
        return True
    return any(needle in hay for needle in needles)
