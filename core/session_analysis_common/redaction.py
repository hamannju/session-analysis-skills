"""Harmonized Layer-0 + 3-Tier privacy & secret redaction engine.

Layer 0: Hard store/file denylist (PII/HR/lohn/sage/payroll, other users' home
         directories, `.env`, `auth.json`, `.claude.json`, `.no-cloud-analysis`
         sentinels) checked on raw and resolved paths.
Tier 1:  Span-level masking (`[REDACTED:<KIND>]`) preserving surrounding prose,
         including prefix-aware env/JSON/YAML keys, HTTP headers, `Cookie:`,
         `curl -u`, DSN/ODBC passwords, full PEM/PGP private keys, provider
         prefixes (`AKIA`/`ASIA`/`glpat-`/`ghp_`/`sk-`/`xox`/`hf_`/`AIza`/JWT),
         and context-proximal 64-hex secrets (never wiping benign SHA-256 hashes
         or >=64-char file paths).
Tier 2:  Single-record suppression ONLY (never wipes an entire multi-record turn)
         for explicit credential disclosures, `ConvertTo-SecureString`, or
         pasted `.env` blocks.
Tier 3:  Benign technical prose mentioning `token`/`oauth`/`secret`/`cookie`
         without a credential value or disclosure verb is never suppressed.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

REDACTED_RECORD_MARKER = "[REDACTED:SENSITIVE_RECORD]"

# Layer-0 forbidden path tokens (checked on path components and hyphen/underscore segments).
_BLOCKED_STORE_TOKENS = frozenset(
    {
        "pii",
        "hr",
        "lohn",
        "lohnbuchhaltung",
        "sage",
        "sagehr",
        "payroll",
        "personal",
    }
)

_OTHER_USER_HOME_RE = re.compile(r"^(?:/home|/users|[a-z]:/users)/([^/]+)(?:/|$)")
_SHARED_HOME_NAMES = frozenset({"shared", "public", "default"})


from functools import lru_cache


@lru_cache(maxsize=32)
def _current_usernames_cached(
    home_env: str, user_env: str, username_env: str, logname_env: str
) -> frozenset[str]:
    names: set[str] = set()
    try:
        home_name = Path.home().name.lower()
        if home_name and home_name not in {"home", "users", "root"}:
            names.add(home_name)
    except Exception:
        pass
    for raw_val in (user_env, username_env, logname_env):
        val = raw_val.strip().lower()
        if val:
            names.add(val)
    if not names and hasattr(os, "getuid"):
        try:
            import pwd

            pw_name = pwd.getpwuid(os.getuid()).pw_name.strip().lower()
            if pw_name:
                names.add(pw_name)
        except Exception:
            pass
    return frozenset(names)


def _current_usernames() -> frozenset[str]:
    return _current_usernames_cached(
        os.environ.get("HOME", ""),
        os.environ.get("USER", ""),
        os.environ.get("USERNAME", ""),
        os.environ.get("LOGNAME", ""),
    )


def _extra_blocked_tokens() -> frozenset[str]:
    raw = os.environ.get("SESSION_ANALYSIS_DENY_PATH_SEGMENTS", "")
    if not raw.strip():
        return frozenset()
    return frozenset(tok.strip().lower() for tok in raw.split(",") if tok.strip())


def _is_other_user_home_path(normalized: str) -> bool:
    match = _OTHER_USER_HOME_RE.match(normalized)
    if not match:
        return False
    acct = match.group(1).lower()
    if acct in _SHARED_HOME_NAMES:
        return False
    current = _current_usernames()
    # Fail closed: if current user cannot be determined (e.g. minimal root container),
    # treat any `/home/<user>` or `/Users/<user>` path as another user's home.
    return acct not in current

_BLOCKED_EXACT_FILENAMES = frozenset(
    {
        ".env",
        "auth.json",
        ".claude.json",
        "credentials.json",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        ".netrc",
        ".npmrc",
        ".pypirc",
    }
)

_SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".schema")

_SEGMENT_SPLIT_RE = re.compile(r"[^a-z0-9]+")


_BLOCKED_DEFAULT_SUBSTR_RE = re.compile(
    r"pii|hr|lohn|sage|payroll|personal"
)


@lru_cache(maxsize=4096)
def _path_has_blocked_store_token_cached(
    path_str: str,
    extra_env: str,
    user_key: tuple[str, str, str, str],
) -> bool:
    normalized = path_str.replace("\\", "/").lower()
    if _is_other_user_home_path(normalized):
        return True
    if not extra_env and not _BLOCKED_DEFAULT_SUBSTR_RE.search(normalized):
        return False
    blocked = _BLOCKED_STORE_TOKENS | _extra_blocked_tokens()
    for part in normalized.split("/"):
        if not part:
            continue
        if part in blocked:
            return True
        subtokens = [tok for tok in _SEGMENT_SPLIT_RE.split(part) if tok]
        if any(tok in blocked for tok in subtokens):
            return True
    return False


def _path_has_blocked_store_token(path_str: str) -> bool:
    return _path_has_blocked_store_token_cached(
        path_str,
        os.environ.get("SESSION_ANALYSIS_DENY_PATH_SEGMENTS", ""),
        (
            os.environ.get("HOME", ""),
            os.environ.get("USER", ""),
            os.environ.get("USERNAME", ""),
            os.environ.get("LOGNAME", ""),
        ),
    )


def _env_cache_key() -> tuple[str, str, str, str, str]:
    return (
        os.environ.get("SESSION_ANALYSIS_DENY_PATH_SEGMENTS", ""),
        os.environ.get("HOME", ""),
        os.environ.get("USER", ""),
        os.environ.get("USERNAME", ""),
        os.environ.get("LOGNAME", ""),
    )


def is_blocked_store_path(path: Path | str) -> bool:
    """Return True if raw OR resolved path touches a PII/HR or other-user store."""
    raw_str = os.fspath(path)
    if _path_has_blocked_store_token(raw_str):
        return True
    try:
        resolved_str = str(Path(raw_str).expanduser().resolve(strict=False))
    except OSError:
        return True
    return _path_has_blocked_store_token(resolved_str)


def _sentinel_exists(dir_path: Path) -> bool:
    try:
        os.lstat(os.path.join(os.fspath(dir_path), ".no-cloud-analysis"))
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True


def has_no_cloud_sentinel(directory: Path | str) -> bool:
    """Return True if directory (or its resolved target) contains `.no-cloud-analysis`."""
    try:
        p = Path(directory).expanduser()
        if _sentinel_exists(p):
            return True
        resolved = p.resolve(strict=False)
        if resolved != p and _sentinel_exists(resolved):
            return True
    except OSError:
        return True
    return False


def _is_blocked_filename(name: str) -> bool:
    low = name.lower()
    if low in _BLOCKED_EXACT_FILENAMES:
        return True
    return low.startswith(".env.") and not any(low.endswith(s) for s in _SAFE_ENV_SUFFIXES)


def is_blocked_file_path(path: Path | str) -> bool:
    """Return True if a file path (raw OR resolved symlink target) is a forbidden store OR credential file."""
    raw_str = os.fspath(path)
    if _path_has_blocked_store_token(raw_str):
        return True
    raw_path = Path(raw_str)
    if _is_blocked_filename(raw_path.name):
        return True
    try:
        resolved = raw_path.expanduser().resolve(strict=False)
    except OSError:
        return True
    if _path_has_blocked_store_token(os.fspath(resolved)):
        return True
    return _is_blocked_filename(resolved.name)


@lru_cache(maxsize=4096)
def _dir_blocked_or_sentinel_cached(
    dir_str: str,
    stop_str: str,
    env_key: tuple[str, str, str, str, str],
    dir_mtime_ns: int,
) -> bool:
    """Memoized per-directory Layer-0 + `.no-cloud-analysis` ancestor check (keyed on mtime_ns)."""
    del dir_mtime_ns  # Cache invalidation key for immediate directory mutations.
    dir_p = Path(dir_str)
    if _path_has_blocked_store_token(dir_str) or _sentinel_exists(dir_p):
        return True
    try:
        resolved_p = dir_p.resolve(strict=False)
    except OSError:
        return True
    res_str = os.fspath(resolved_p)
    if res_str != dir_str:
        if _path_has_blocked_store_token(res_str) or _sentinel_exists(resolved_p):
            return True

    stop_p = Path(stop_str) if stop_str else None
    if stop_p is not None and (dir_p == stop_p or resolved_p == stop_p):
        return False

    if stop_p is None:
        try:
            home_bound = Path.home().resolve(strict=False)
        except OSError:
            home_bound = None
        if home_bound is not None and (dir_p == home_bound or resolved_p == home_bound):
            return False

    parent = dir_p.parent
    if parent == dir_p:
        return False
    # Check raw parent recursively (each level memoized by its own mtime_ns).
    if _check_dir_chain(parent, stop_str, env_key):
        return True
    if res_str != dir_str:
        res_parent = resolved_p.parent
        if res_parent != resolved_p and res_parent != parent:
            res_stop = os.fspath(stop_p.resolve(strict=False)) if stop_p is not None else ""
            if _check_dir_chain(res_parent, res_stop, env_key):
                return True
    return False


def _check_dir_chain(dir_p: Path, stop_str: str, env_key: tuple[str, str, str, str, str]) -> bool:
    dir_str = os.fspath(dir_p)
    try:
        mtime_ns = os.stat(dir_str).st_mtime_ns
    except FileNotFoundError:
        mtime_ns = -1
    except OSError:
        return True
    return _dir_blocked_or_sentinel_cached(dir_str, stop_str, env_key, mtime_ns)


def is_blocked_or_sentinel_path(path: Path | str, *, stop_at: Path | None = None) -> bool:
    """Return True if `path` is blocked OR it / any ancestor up to `stop_at` has `.no-cloud-analysis`."""
    raw_str = os.fspath(path)
    if _path_has_blocked_store_token(raw_str):
        return True
    raw_p = Path(raw_str).expanduser()
    if _is_blocked_filename(raw_p.name):
        return True

    env_key = _env_cache_key()
    stop_str = os.fspath(Path(stop_at).expanduser()) if stop_at is not None else ""

    # Fast single-lstat check: non-symlink regular files only need their memoized parent dir checked.
    try:
        lst = os.lstat(os.fspath(raw_p))
    except FileNotFoundError:
        lst = None
    except OSError:
        return True

    if lst is not None:
        import stat as _stat

        mode = lst.st_mode
        if _stat.S_ISLNK(mode):
            try:
                resolved_p = raw_p.resolve(strict=False)
            except OSError:
                return True
            if _path_has_blocked_store_token(os.fspath(resolved_p)) or _is_blocked_filename(resolved_p.name):
                return True
            if _check_dir_chain(raw_p.parent, stop_str, env_key):
                return True
            res_dir = resolved_p if resolved_p.is_dir() else resolved_p.parent
            res_stop = os.fspath(Path(stop_str).resolve(strict=False)) if stop_str else ""
            return _check_dir_chain(res_dir, res_stop, env_key)
        if _stat.S_ISDIR(mode):
            return _check_dir_chain(raw_p, stop_str, env_key)
        return _check_dir_chain(raw_p.parent, stop_str, env_key)

    # Path does not exist yet: check parent directory chain + resolved target conservatively.
    if is_blocked_file_path(raw_p):
        return True
    return _check_dir_chain(raw_p.parent, stop_str, env_key)


# --- Tier 1 span-level redaction rules ---

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_HEADER_LINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^\r\n]*"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([\"']?(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?"
    r"(?:Bearer|Basic|Token|Digest|ApiKey|AWS4-HMAC-SHA256)\s+)([^\r\n\"']+)"
)
_CUSTOM_AUTH_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])([\"']?X-(?:API|Auth|Access|Session)-?(?:Key|Token)[\"']?\s*:\s*[\"']?)([^\s\r\n\"']+)"
)
_COOKIE_HEADER_RE = re.compile(r"(?i)(\b(?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_CURL_USER_RE = re.compile(
    r"(?i)(\bcurl\b[^\r\n]{0,512}?\s(?:--user(?:=|\s+)|-u\s*))"
    r"(?:\"(?:[^\"\\\r\n]|\\.){1,256}\"|'(?:[^'\\\r\n]|\\.){1,256}'|[^\s'\"\r\n]{1,256})"
)
_CLI_LONG_PASS_RE = re.compile(
    r"(?i)(\b(?:mysql|psql|sshpass)\b[^\r\n]{0,512}?\s--password(?:=|\s+))"
    r"(?:\"(?:[^\"\\\r\n]|\\.){1,256}\"|'(?:[^'\\\r\n]|\\.){1,256}'|[^\s'\"\r\n]{1,256})"
)
_CLI_SHORT_PASS_RE = re.compile(
    r"(?i)(\b(?:sshpass|mysql)\b[^\r\n]{0,512}?\s(?-i:-p)(?:\s+(?!-)|(?=\S)))"
    r"(?:\"(?:[^\"\\\r\n]|\\.){1,256}\"|'(?:[^'\\\r\n]|\\.){1,256}'|[^\s'\"\r\n]{1,256})"
)
_DSN_CRED_RE = re.compile(
    r"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^/\s:@\"'<>]*:)([^/@\s\"'<>]+)(@)"
)
_ODBC_PASS_RE = re.compile(
    r"(?i)((?:^|[;\s])(?:Password|Pwd)\s*=\s*)([^;\r\n\"']+)"
)

_PROVIDER_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    (re.compile(r"\bgl(?:pat|dt|rt|oas|cbt)-[A-Za-z0-9._-]{12,}\b"), "[REDACTED:GITLAB_TOKEN]"),
    (
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        re.compile(r"\bsk[-_](?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:API_KEY]",
    ),
    (re.compile(r"\bxox[bpaer]-[A-Za-z0-9-]{10,}\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"), "[REDACTED:HF_TOKEN]"),
    (
        re.compile(r"\b(?:AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z._-]{20,})\b"),
        "[REDACTED:GOOGLE_TOKEN]",
    ),
    (
        re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        "[REDACTED:SENDGRID_KEY]",
    ),
    (
        re.compile(r"\b(?:npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b"),
        "[REDACTED:PKG_TOKEN]",
    ),
    (
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"
        ),
        "[REDACTED:JWT]",
    ),
)

_SECRET_KEY_STEM = (
    r"(?:password|passwd|passwort|kennwort|passphrase|pwd|secret|api_?key|access_?key|private_?key|"
    r"client_secret|access_?token|refresh_?token|auth_?token|bearer_?token|"
    r"session_?token|signing_?key|hmac_?key|smtp_?pass(?:word)?|token)"
)

# Anchor directly on `_SECRET_KEY_STEM` (ZERO variable-length prefix in regex!) so scanning
# is strictly linear O(N) with zero NFA backtracking on 200 KB+ benign strings.
# Prefix characters like `SMTP_` before `PASSWORD=` sit immediately before the match and are
# preserved untouched; `_UNQUOTED_KEY_BOUNDARY_CHARS` validates the key boundary in O(1).
_QUOTED_SECRET_ASSIGN_RE = re.compile(
    rf"(?i)({_SECRET_KEY_STEM}[\"']?\s*[:=]\s*)"
    r"(?:(\")((?:[^\"\\\r\n]|\\.){1,512})\"|(')((?:[^'\\\r\n]|\\.){1,512})')"
)

_UNQUOTED_SECRET_ASSIGN_RE = re.compile(
    rf"(?i)({_SECRET_KEY_STEM}\s*[:=]\s*)"
    r"([^\s\"'`,;)}\]\r\n]{4,512})"
)
_KEY_PREFIX_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")
_UNQUOTED_BOUNDARY_CHARS = frozenset(" \t\r\n,;({")

_ENV_LINE_SIMPLE_RE = re.compile(r"(?m)^\s*(?:export\s+)?([A-Za-z][A-Za-z0-9_]{1,96})\s*=\s*[^\s#]+")

_BENIGN_PLACEHOLDER_VALUES = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "empty",
        "unset",
        "redacted",
        "changeme",
        "placeholder",
        "example",
        "test",
        "dummy",
        "xxx",
        "xxxx",
        "***",
        "****",
    }
)

# Context-proximal 64-hex token detection (never catches benign SHA-256 digests or paths).
_HEX64_RE = re.compile(r"(?<![0-9a-fA-F/\\_-])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_HEX_SECRET_CONTEXT_RE = re.compile(
    r"(?i)\b(?:[a-z0-9_]*?(?:key|secret|token|hmac|psk|signing|aes|dpapi|pass(?:word|wd)?|cred(?:ential)?|private))\b"
)
_HEX_BENIGN_HASH_LABEL_RE = re.compile(
    r"(?i)(?:sha[-_]?256|digest|checksum|commit|bundle_sha256|file_sha256|span_sha256|hash)\s*[:=]\s*[\"']?$"
)

# --- Tier 2 single-record suppression rules ---

_DISCLOSURE_PHRASE_RE = re.compile(
    r"(?i)\b(?:passwort|password|kennwort|zugangsdaten|passphrase|"
    r"device[\s_-]?code|einmalpasswort|recovery[\s_-]?key)\s+"
    r"(?:ist|lautet|war|sind|is|was)\b"
)
_CONVERT_SECURE_STRING_RE = re.compile(r"(?i)\bConvertTo-SecureString\b")
_SECRET_STEM_EXACT_RE = re.compile(rf"(?i){_SECRET_KEY_STEM}")


def _is_benign_value(val: str) -> bool:
    stripped = val.strip()
    if not stripped:
        return True
    if stripped.startswith("[REDACTED"):
        return True
    if stripped.startswith("$") or stripped.startswith("${") or stripped.startswith("%"):
        return True
    if stripped.startswith("--"):
        return True
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    low = stripped.lower()
    if low in _BENIGN_PLACEHOLDER_VALUES:
        return True
    if stripped.isdigit() and len(stripped) <= 6:
        return True
    return False


# Single fast pre-screen regex for all provider token prefixes (avoids 10 full-string scans on benign text).
_ANY_PROVIDER_HINT_RE = re.compile(
    r"AKIA|ASIA|AIDA|AROA|gl(?:pat|dt|rt|oas|cbt)-|gh[pousr]_|github_pat_|"
    r"sk[-_]|xox[bpaer]-|hf_|AIza|ya29\.|SG\.|npm_|pypi-|eyJ"
)
_AUTH_OR_COOKIE_HINT_RE = re.compile(r"(?i)authorization|cookie|x-(?:api|auth|access|session)")
_CLI_CRED_HINT_RE = re.compile(r"(?i)\b(?:curl|mysql|psql|sshpass)\b")
_SECRET_STEM_HINT_RE = re.compile(
    r"(?i)password|passwd|passwort|kennwort|passphrase|pwd|secret|token|key|hmac|signing|smtp|zugangsdaten"
)
_HEX64_HINT_RE = re.compile(r"[0-9a-fA-F]{32}")


_SECRET_ASSIGN_NEEDLES: tuple[str, ...] = (
    "pass",
    "pwd",
    "secret",
    "token",
    "key",
    "kennwort",
)
_DISCLOSURE_NEEDLES: tuple[str, ...] = (
    "pass",
    "kennwort",
    "zugangsdaten",
    "device",
    "recovery",
)
_AUTH_COOKIE_NEEDLES: tuple[str, ...] = (
    "authorization",
    "cookie",
    "x-api",
    "x-auth",
    "x-access",
    "x-session",
)
_CLI_CRED_NEEDLES: tuple[str, ...] = ("curl", "mysql", "psql", "sshpass")


def _find_needle_windows(
    low: str,
    needles: tuple[str, ...],
    *,
    before: int = 80,
    after: int = 600,
) -> list[tuple[int, int]]:
    """Locate merged `[start, end)` byte-offset windows around C-speed `str.find` hits."""
    spans: list[tuple[int, int]] = []
    n = len(low)
    for needle in needles:
        pos = low.find(needle)
        while pos != -1:
            spans.append((max(0, pos - before), min(n, pos + len(needle) + after)))
            pos = low.find(needle, pos + len(needle))
    if not spans:
        return []
    spans.sort()
    merged: list[tuple[int, int]] = [spans[0]]
    for s, e in spans[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def _apply_secret_assign_redaction(out: str, low: str) -> tuple[str, int]:
    """Run quoted & unquoted secret assignment redaction strictly on C-found stem windows."""
    count = 0

    def _has_valid_unquoted_boundary(src: str, start: int) -> bool:
        pos = start
        limit = max(0, start - 64)
        while pos > limit and src[pos - 1] in _KEY_PREFIX_CHARS:
            pos -= 1
        if pos == 0:
            return True
        return src[pos - 1] in _UNQUOTED_BOUNDARY_CHARS

    def _redact_chunk(chunk: str) -> str:
        nonlocal count

        def _replace_quoted(match: re.Match[str]) -> str:
            nonlocal count
            prefix = match.group(1)
            if match.group(2) is not None:
                quote, value = match.group(2), match.group(3)
            else:
                quote, value = match.group(4), match.group(5)
            if _is_benign_value(value):
                return match.group(0)
            count += 1
            return f"{prefix}{quote}[REDACTED:SECRET]{quote}"

        res = _QUOTED_SECRET_ASSIGN_RE.sub(_replace_quoted, chunk)

        def _replace_unquoted(match: re.Match[str]) -> str:
            nonlocal count
            if not _has_valid_unquoted_boundary(res, match.start()):
                return match.group(0)
            prefix, value = match.group(1), match.group(2)
            if _is_benign_value(value):
                return match.group(0)
            count += 1
            return f"{prefix}[REDACTED:SECRET]"

        return _UNQUOTED_SECRET_ASSIGN_RE.sub(_replace_unquoted, res)

    if len(out) <= 2048:
        return _redact_chunk(out), count

    windows = _find_needle_windows(low, _SECRET_ASSIGN_NEEDLES)
    if not windows:
        return out, 0
    pieces: list[str] = []
    cursor = 0
    for s, e in windows:
        if s > cursor:
            pieces.append(out[cursor:s])
        pieces.append(_redact_chunk(out[s:e]))
        cursor = e
    if cursor < len(out):
        pieces.append(out[cursor:])
    return "".join(pieces), count


def redact_text(text: str) -> tuple[str, int]:
    """Apply Tier-1 span-level redaction and return `(redacted_text, replacement_count)`."""
    if not text:
        return text, 0

    count = 0
    out = text

    def _sub(pattern: re.Pattern[str], repl: str | object) -> None:
        nonlocal out, count
        out, n = pattern.subn(repl, out)  # type: ignore[arg-type]
        count += n

    if "PRIVATE KEY" in out:
        _sub(_PEM_BLOCK_RE, "[REDACTED:PEM_PRIVATE_KEY]")
        _sub(_PEM_HEADER_LINE_RE, "[REDACTED:PEM_PRIVATE_KEY]")

    has_colon = ":" in out
    has_eq = "=" in out
    low = out.lower()

    if has_colon and any(k in low for k in _AUTH_COOKIE_NEEDLES):
        _sub(_AUTH_HEADER_RE, r"\1[REDACTED:AUTH_HEADER]")
        _sub(_CUSTOM_AUTH_HEADER_RE, r"\1[REDACTED:AUTH_HEADER]")
        _sub(_COOKIE_HEADER_RE, r"\1[REDACTED:COOKIE]")

    if any(k in low for k in _CLI_CRED_NEEDLES) and _CLI_CRED_HINT_RE.search(out):
        _sub(_CURL_USER_RE, r"\1[REDACTED:CLI_CRED]")
        _sub(_CLI_LONG_PASS_RE, r"\1[REDACTED:CLI_CRED]")
        _sub(_CLI_SHORT_PASS_RE, r"\1[REDACTED:CLI_CRED]")
    if "://" in out:
        _sub(_DSN_CRED_RE, r"\1[REDACTED:DSN_PASS]\3")
    if has_eq and ("assword" in low or "pwd" in low):
        _sub(_ODBC_PASS_RE, r"\1[REDACTED:ODBC_PASS]")

    if _ANY_PROVIDER_HINT_RE.search(out):
        for pattern, marker in _PROVIDER_PATTERNS:
            _sub(pattern, marker)

    if (has_colon or has_eq) and any(k in low for k in _SECRET_ASSIGN_NEEDLES):
        # Refresh lowercase view only if earlier Tier-1 substitutions modified `out`.
        cur_low = low if out is text else out.lower()
        out, n_assign = _apply_secret_assign_redaction(out, cur_low)
        count += n_assign

    if len(out) >= 64 and _HEX64_HINT_RE.search(out):
        def _replace_hex64(match: re.Match[str]) -> str:
            nonlocal count
            start, end = match.span()
            before = out[max(0, start - 80) : start]
            if _HEX_BENIGN_HASH_LABEL_RE.search(before):
                return match.group(0)
            window = out[max(0, start - 80) : min(len(out), end + 80)]
            if _HEX_SECRET_CONTEXT_RE.search(window):
                count += 1
                return "[REDACTED:HEX_SECRET]"
            return match.group(0)

        out = _HEX64_RE.sub(_replace_hex64, out)
    return out, count


def sanitize_text(text: str) -> str:
    """Convenience wrapper returning only Tier-1 redacted text."""
    redacted, _ = redact_text(text)
    return redacted


def should_suppress_record(text: str) -> tuple[bool, str | None]:
    """Tier-2 check: return `(True, reason)` ONLY when this single record must be suppressed."""
    if not text:
        return False, None
    low = text.lower()
    if "securestring" in low and _CONVERT_SECURE_STRING_RE.search(text):
        return True, "secure_string_command"
    if any(k in low for k in _DISCLOSURE_NEEDLES) and _DISCLOSURE_PHRASE_RE.search(text):
        return True, "explicit_credential_disclosure"
    if "=" in text and any(k in low for k in _SECRET_ASSIGN_NEEDLES):
        hits = 0
        for m in _ENV_LINE_SIMPLE_RE.finditer(text):
            key_low = m.group(1).lower()
            if any(k in key_low for k in _SECRET_ASSIGN_NEEDLES) and _SECRET_STEM_EXACT_RE.search(key_low):
                hits += 1
                if hits >= 2:
                    return True, "pasted_env_block"
    return False, None


def redact_record_text(text: str) -> tuple[str, int, str | None]:
    """Apply Tier-2 single-record check first, otherwise Tier-1 span redaction.

    Returns `(output_text, redaction_count, suppression_reason)`.
    """
    if not text:
        return text, 0, None
    suppressed, reason = should_suppress_record(text)
    if suppressed:
        return REDACTED_RECORD_MARKER, 1, reason
    redacted, count = redact_text(text)
    return redacted, count, None


def sanitize_title(title: str) -> str:
    """Sanitize a session title via Tier-2/Tier-1 redaction."""
    if not title:
        return ""
    clean, _, _ = redact_record_text(title)
    return clean


def sanitize_display_path(path: Path | str) -> str:
    """Normalize a filesystem path for display without EVER running secret regexes on it.

    Prevents the >=64-char encoded Claude project path mangling bug while still
    blocking Layer-0 PII/HR paths.
    """
    raw = os.fspath(path)
    if is_blocked_store_path(raw):
        return "[REDACTED:BLOCKED_PATH]"
    return raw.replace("\\", "/")
