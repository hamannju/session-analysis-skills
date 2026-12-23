"""Read-only sidecar SQLite metadata & search index (`~/.cache/session-analysis/index.sqlite`).

Design invariants:
1. Original session stores (`~/.codex`, `~/.claude`, `~/.gemini/antigravity-cli`) remain
   100% read-only; this cache writes ONLY inside `~/.cache/session-analysis/` (0700/0600).
2. Un-overridable Layer-0 privacy firewall: blocked/PII/other-user/sentinel paths are NEVER
   cached or queried from the cache.
3. Redacted-only text storage: any `search_text` stored in the sidecar is Tier-1/2 redacted
   before insertion and capped at `MAX_INDEXED_SEARCH_CHARS` (256 KiB). A `search_truncated`
   flag guarantees zero recall loss: callers fall back to direct scan whenever a match term
   is absent from a truncated cache entry.
4. Exact `(mtime_ns, size_bytes, cache_ver)` validation ensures appended or replaced files
   are automatically re-indexed on the next run.
5. Safe test isolation: paths outside the user's real `$HOME` (e.g. pytest `tmp_path`) are
   never persisted to `~/.cache/session-analysis/index.sqlite` unless an explicit `cache_path`
   is provided.
"""

from __future__ import annotations

import json
import os
import random
import re
import sqlite3
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .redaction import (
    is_blocked_file_path,
    is_blocked_or_sentinel_path,
    is_blocked_store_path,
    redact_record_text,
    sanitize_display_path,
    sanitize_title,
)

CACHE_SCHEMA_VERSION = 3
MAX_INDEXED_SEARCH_CHARS = 262_144  # 256 KiB per file (exact unless search_truncated=1)
DEFAULT_CACHE_REL = Path(".cache") / "session-analysis" / "index.sqlite"
_MAX_PENDING_RETRY_ITEMS = 512

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS file_index (
    harness TEXT NOT NULL,
    path TEXT NOT NULL,
    mtime_ns INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    ino INTEGER NOT NULL DEFAULT 0,
    cache_ver INTEGER NOT NULL,
    session_id TEXT NOT NULL DEFAULT '',
    min_ts_utc TEXT NOT NULL DEFAULT '',
    max_ts_utc TEXT NOT NULL DEFAULT '',
    cwd TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    search_text TEXT NOT NULL DEFAULT '',
    search_truncated INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (harness, path)
);
CREATE INDEX IF NOT EXISTS idx_file_index_harness_range
    ON file_index (harness, max_ts_utc, min_ts_utc);
"""


def default_cache_path() -> Path:
    env_override = os.environ.get("SESSION_ANALYSIS_CACHE_PATH", "").strip()
    if env_override:
        return Path(env_override).expanduser()
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    if xdg:
        return Path(xdg).expanduser() / "session-analysis" / "index.sqlite"
    return Path.home() / DEFAULT_CACHE_REL


def cache_disabled_by_env() -> bool:
    val = os.environ.get("SESSION_ANALYSIS_NO_CACHE", "").strip().lower()
    return val in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class CachedFileEntry:
    harness: str
    path: str
    mtime_ns: int
    size_bytes: int
    session_id: str
    min_ts_utc: str
    max_ts_utc: str
    cwd: str
    title: str
    meta: dict[str, Any]
    search_text: str
    search_truncated: bool
    ino: int = 0

    def matches_all_or_any(self, match_terms: tuple[str, ...] | list[str]) -> bool | None:
        """Return True on definite match, False on definite non-match, None if fallback scan needed."""
        terms = [t.strip().casefold() for t in match_terms if t and t.strip()]
        if not terms:
            return True
        hay = self.search_text.casefold()
        if any(term in hay for term in terms):
            return True
        if self.search_truncated:
            return None  # Must fall back to direct scan for zero recall loss!
        return False


def prepare_redacted_search_text(parts: list[str], *, max_chars: int = MAX_INDEXED_SEARCH_CHARS) -> tuple[str, bool]:
    """Deduplicate, redact, and join text fragments safely for sidecar indexing.

    Returns `(joined_text, truncated_or_suppressed)` where `truncated_or_suppressed` is True
    whenever either `max_chars` was exceeded OR any part triggered Tier-2 suppression.
    """
    out: list[str] = []
    seen: set[str] = set()
    total = 0
    truncated = False
    for raw in parts:
        if not raw or raw in seen:
            continue
        seen.add(raw)
        clean, _, suppression_reason = redact_record_text(raw)
        if suppression_reason is not None:
            truncated = True
        if not clean:
            continue
        if total + len(clean) + 1 > max_chars:
            rem = max_chars - total
            if rem > 0:
                out.append(clean[:rem])
            truncated = True
            break
        out.append(clean)
        total += len(clean) + 1
    return "\n".join(out), truncated


def _is_path_key_hint(key_hint: str) -> bool:
    return any(tok in key_hint for tok in ("path", "dir", "cwd", "file", "root", "home"))


def _looks_like_path_str(val: str) -> bool:
    return val.startswith(("/", "~/", "\\\\")) or bool(_WIN_DRIVE_RE.match(val))


def _sanitize_meta_value(val: Any, *, key_hint: str = "") -> Any:
    if isinstance(val, dict):
        return {k: _sanitize_meta_value(v, key_hint=str(k).lower()) for k, v in val.items()}
    if isinstance(val, list):
        if _is_path_key_hint(key_hint):
            cleaned_list: list[Any] = []
            for item in val:
                if isinstance(item, str):
                    if is_blocked_file_path(item) or is_blocked_store_path(item):
                        continue
                    cleaned_list.append(sanitize_display_path(item))
                else:
                    cleaned_list.append(_sanitize_meta_value(item, key_hint=key_hint))
            return cleaned_list
        return [_sanitize_meta_value(item, key_hint=key_hint) for item in val]
    if isinstance(val, str):
        if _is_path_key_hint(key_hint) or _looks_like_path_str(val):
            if is_blocked_file_path(val) or is_blocked_store_path(val):
                return "[REDACTED:BLOCKED_PATH]"
            return sanitize_display_path(val)
        return sanitize_title(val)
    return val


class SidecarIndexCache:
    """Thread-safe-enough per-process read-only-store sidecar index backed by SQLite WAL."""

    def __init__(
        self,
        *,
        harness: str,
        store_root: Path | None = None,
        cache_path: Path | None = None,
        disabled: bool = False,
    ) -> None:
        self.harness = harness
        self.disabled = disabled or cache_disabled_by_env()
        self.explicit_path = cache_path is not None or bool(
            os.environ.get("SESSION_ANALYSIS_CACHE_PATH", "").strip()
        )
        self.db_path = (cache_path.expanduser() if cache_path is not None else default_cache_path())
        self.conn: sqlite3.Connection | None = None
        self.hits = 0
        self.misses = 0
        self.writes = 0
        self.write_errors = 0
        self._retry_backoff_base = 0.015
        self._pending: list[tuple[Any, ...]] = []

        if self.disabled:
            return

        # Test isolation: never write temp fixture paths into user's real ~/.cache unless explicit.
        if store_root is not None and not self.explicit_path:
            try:
                resolved_root = store_root.expanduser().resolve(strict=False)
                resolved_home = Path.home().resolve(strict=False)
                resolved_tmp = Path(tempfile.gettempdir()).resolve(strict=False)
                if not resolved_root.is_relative_to(resolved_home) or (
                    resolved_tmp != resolved_home and resolved_root.is_relative_to(resolved_tmp)
                ):
                    self.disabled = True
                    return
            except OSError:
                self.disabled = True
                return

        self._open()

    def _open(self) -> None:
        try:
            parent = self.db_path.parent
            parent_existed = parent.exists()
            parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt" and not parent_existed:
                try:
                    os.chmod(parent, 0o700)
                except OSError:
                    pass
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA temp_store = MEMORY")
            conn.execute("PRAGMA busy_timeout = 5000")
            conn.executescript(_SCHEMA_SQL)
            # Clean schema migration from v2 (lacking `ino`) to v3.
            cols = {row[1] for row in conn.execute("PRAGMA table_info(file_index)").fetchall()}
            if "ino" not in cols:
                conn.execute("ALTER TABLE file_index ADD COLUMN ino INTEGER NOT NULL DEFAULT 0")
                conn.execute("DELETE FROM file_index WHERE cache_ver < ?", (CACHE_SCHEMA_VERSION,))
            conn.commit()
            if os.name != "nt":
                for p in (
                    self.db_path,
                    Path(f"{self.db_path}-wal"),
                    Path(f"{self.db_path}-shm"),
                ):
                    if p.exists():
                        try:
                            os.chmod(p, 0o600)
                        except OSError:
                            pass
            self.conn = conn
        except (OSError, sqlite3.Error):
            self.conn = None
            self.disabled = True

    @property
    def active(self) -> bool:
        return not self.disabled and self.conn is not None

    def _allowed_path(self, path: Path) -> str | None:
        if is_blocked_or_sentinel_path(path):
            return None
        try:
            return str(path.expanduser().resolve(strict=False))
        except OSError:
            return None

    def get_many(
        self,
        paths: list[Path],
        *,
        include_search_text: bool = True,
    ) -> dict[str, CachedFileEntry]:
        """Batch-lookup validated cache entries for `paths` (exact mtime_ns + size_bytes + ino match)."""
        if not self.active or not paths:
            return {}
        assert self.conn is not None

        stat_map: dict[str, tuple[int, int, int]] = {}
        for p in paths:
            key = self._allowed_path(p)
            if key is None:
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            stat_map[key] = (st.st_mtime_ns, st.st_size, st.st_ino)

        if not stat_map:
            return {}

        search_col = "search_text" if include_search_text else "'' AS search_text"
        results: dict[str, CachedFileEntry] = {}
        keys = list(stat_map.keys())
        # Chunk SQLite IN clauses safely below SQLITE_MAX_VARIABLE_NUMBER (999).
        chunk_size = 400
        try:
            for start_i in range(0, len(keys), chunk_size):
                batch = keys[start_i : start_i + chunk_size]
                placeholders = ",".join("?" for _ in batch)
                rows = self.conn.execute(
                    f"SELECT path, mtime_ns, size_bytes, ino, cache_ver, session_id, min_ts_utc, "
                    f"max_ts_utc, cwd, title, meta_json, {search_col}, search_truncated "
                    f"FROM file_index WHERE harness = ? AND path IN ({placeholders})",
                    [self.harness, *batch],
                ).fetchall()
                for row in rows:
                    (
                        r_path,
                        r_mtime,
                        r_size,
                        r_ino,
                        r_ver,
                        r_sid,
                        r_min,
                        r_max,
                        r_cwd,
                        r_title,
                        r_meta_json,
                        r_search,
                        r_trunc,
                    ) = row
                    expected = stat_map.get(r_path)
                    if expected is None:
                        continue
                    if (r_mtime, r_size, r_ino) != expected or r_ver != CACHE_SCHEMA_VERSION:
                        continue
                    try:
                        meta = json.loads(r_meta_json) if r_meta_json else {}
                    except ValueError:
                        continue
                    if not isinstance(meta, dict):
                        continue
                    results[r_path] = CachedFileEntry(
                        harness=self.harness,
                        path=r_path,
                        mtime_ns=r_mtime,
                        size_bytes=r_size,
                        ino=r_ino,
                        session_id=r_sid,
                        min_ts_utc=r_min,
                        max_ts_utc=r_max,
                        cwd=r_cwd,
                        title=r_title,
                        meta=meta,
                        search_text=r_search,
                        search_truncated=True if not include_search_text else bool(r_trunc),
                    )
        except sqlite3.Error:
            return {}

        self.hits += len(results)
        self.misses += max(0, len(stat_map) - len(results))
        return results

    def put(
        self,
        path: Path,
        *,
        session_id: str,
        min_ts_utc: str,
        max_ts_utc: str,
        cwd: str = "",
        title: str = "",
        meta: dict[str, Any] | None = None,
        search_parts: list[str] | None = None,
        redacted_search_text: str | None = None,
        search_truncated: bool = False,
        stat_sig: tuple[int, int, int] | None = None,
    ) -> None:
        """Stage a cache upsert for `path` (skipped silently if path is blocked or unreadable).

        Pass `stat_sig=(mtime_ns, size_bytes, ino)` captured BEFORE reading `path` so a concurrent
        append during reading never freezes stale metadata under a newer stat signature.
        """
        if not self.active:
            return
        key = self._allowed_path(path)
        if key is None:
            return
        if stat_sig is not None:
            mtime_ns, size_bytes, ino = stat_sig
        else:
            try:
                st = path.stat()
            except OSError:
                return
            mtime_ns, size_bytes, ino = st.st_mtime_ns, st.st_size, st.st_ino

        if redacted_search_text is not None:
            s_text = redacted_search_text[:MAX_INDEXED_SEARCH_CHARS]
            s_trunc = bool(search_truncated) or (len(redacted_search_text) > MAX_INDEXED_SEARCH_CHARS)
        else:
            s_text, prep_trunc = prepare_redacted_search_text(search_parts or [])
            s_trunc = bool(search_truncated) or prep_trunc

        safe_cwd = sanitize_display_path(cwd) if cwd else ""
        safe_title = sanitize_title(title) if title else ""
        safe_meta = _sanitize_meta_value(meta or {})
        meta_str = json.dumps(safe_meta, ensure_ascii=False, separators=(",", ":"))
        self._pending.append(
            (
                self.harness,
                key,
                mtime_ns,
                size_bytes,
                ino,
                CACHE_SCHEMA_VERSION,
                session_id or "",
                min_ts_utc or "",
                max_ts_utc or "",
                safe_cwd,
                safe_title,
                meta_str,
                s_text,
                1 if s_trunc else 0,
                int(time.time()),
            )
        )
        if len(self._pending) >= 64:
            self.flush()

    def flush(self) -> None:
        if not self.active or not self._pending:
            return
        assert self.conn is not None
        sql = """INSERT INTO file_index (
                    harness, path, mtime_ns, size_bytes, ino, cache_ver,
                    session_id, min_ts_utc, max_ts_utc, cwd, title,
                    meta_json, search_text, search_truncated, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(harness, path) DO UPDATE SET
                    mtime_ns = excluded.mtime_ns,
                    size_bytes = excluded.size_bytes,
                    ino = excluded.ino,
                    cache_ver = excluded.cache_ver,
                    session_id = excluded.session_id,
                    min_ts_utc = excluded.min_ts_utc,
                    max_ts_utc = excluded.max_ts_utc,
                    cwd = excluded.cwd,
                    title = excluded.title,
                    meta_json = excluded.meta_json,
                    search_text = excluded.search_text,
                    search_truncated = excluded.search_truncated,
                    updated_at = excluded.updated_at
                WHERE excluded.mtime_ns > file_index.mtime_ns
                   OR (
                       excluded.mtime_ns = file_index.mtime_ns
                       AND (
                           excluded.size_bytes >= file_index.size_bytes
                           OR excluded.ino != file_index.ino
                       )
                   )
                   OR file_index.cache_ver != excluded.cache_ver"""

        max_retries = 3
        for attempt in range(max_retries + 1):
            try:
                self.conn.executemany(sql, self._pending)
                self.conn.commit()
                self.writes += len(self._pending)
                self._pending.clear()
                return
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                try:
                    if self.conn.in_transaction:
                        self.conn.rollback()
                except sqlite3.Error:
                    pass
                if ("locked" in msg or "busy" in msg) and attempt < max_retries:
                    delay = self._retry_backoff_base * (2**attempt) + random.uniform(
                        0.0, self._retry_backoff_base
                    )
                    time.sleep(delay)
                    continue
                self.write_errors += 1
                if len(self._pending) > _MAX_PENDING_RETRY_ITEMS:
                    self._pending = self._pending[-_MAX_PENDING_RETRY_ITEMS:]
                return
            except sqlite3.Error:
                try:
                    if self.conn.in_transaction:
                        self.conn.rollback()
                except sqlite3.Error:
                    pass
                self.write_errors += 1
                if len(self._pending) > _MAX_PENDING_RETRY_ITEMS:
                    self._pending = self._pending[-_MAX_PENDING_RETRY_ITEMS:]
                return

    def stats(self) -> dict[str, Any]:
        return {
            "enabled": self.active,
            "path": str(self.db_path) if self.active else None,
            "hits": self.hits,
            "misses": self.misses,
            "writes": self.writes,
            "write_errors": self.write_errors,
            "pending": len(self._pending),
        }

    def close(self) -> None:
        self.flush()
        if self.conn is not None:
            try:
                self.conn.close()
            except sqlite3.Error:
                pass
            self.conn = None

    def __enter__(self) -> SidecarIndexCache:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
