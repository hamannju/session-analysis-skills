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


def _path_has_blocked_store_token(path_str: str) -> bool:
    normalized = path_str.replace("\\", "/").lower()
    if _is_other_user_home_path(normalized):
        return True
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


def has_no_cloud_sentinel(directory: Path | str) -> bool:
    """Return True if directory (or its resolved target) contains `.no-cloud-analysis`."""
    try:
        p = Path(directory).expanduser()
        if (p / ".no-cloud-analysis").exists():
            return True
        resolved = p.resolve(strict=False)
        if resolved != p and (resolved / ".no-cloud-analysis").exists():
            return True
    except OSError:
        return True
    return False


def is_blocked_file_path(path: Path | str) -> bool:
    """Return True if a file path is a forbidden store OR credential file."""
    if is_blocked_store_path(path):
        return True
    p = Path(path)
    name = p.name.lower()
    if name in _BLOCKED_EXACT_FILENAMES:
        return True
    if name.startswith(".env.") and not any(name.endswith(s) for s in _SAFE_ENV_SUFFIXES):
        return True
    return False


# --- Tier 1 span-level redaction rules ---

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
)
_PEM_HEADER_LINE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[^\r\n]*"
)

_AUTH_HEADER_RE = re.compile(
    r"(?i)(\b(?:Proxy-)?Authorization\s*:\s*"
    r"(?:Bearer|Basic|Token|Digest|ApiKey|AWS4-HMAC-SHA256)\s+)([^\r\n\"']+)"
)
_CUSTOM_AUTH_HEADER_RE = re.compile(
    r"(?i)(\bX-(?:API|Auth|Access|Session)-?(?:Key|Token)\s*:\s*)([^\s\r\n\"']+)"
)
_COOKIE_HEADER_RE = re.compile(r"(?i)(\b(?:Set-)?Cookie\s*:\s*)([^\r\n]+)")
_CURL_USER_RE = re.compile(
    r"(?i)(\bcurl\b[^\r\n]*?\s(?:-u|--user)(?:=|\s+))(['\"]?[^\s'\"]+['\"]?)"
)
_DSN_CRED_RE = re.compile(
    r"(\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^/\s:@\"'<>]+:)([^@\s\"'<>]+)(@)"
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
    r"(?:password|passwd|passphrase|pwd|secret|api_?key|access_?key|private_?key|"
    r"client_secret|access_?token|refresh_?token|auth_?token|bearer_?token|"
    r"session_?token|signing_?key|hmac_?key|smtp_?pass(?:word)?|token)"
)

# Quoted assignments: `"password": "a b"`, `SMTP_PASSWORD="foo bar"`, `secret: 'xyz'`.
# Deliberately prefix-aware (`[A-Za-z0-9_.-]*`) so `SMTP_PASSWORD` / `ENTRA_CLIENT_SECRET` match.
_QUOTED_SECRET_ASSIGN_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_])([\"']?[A-Za-z0-9_.-]*{_SECRET_KEY_STEM}[\"']?\s*[:=]\s*)"
    r"([\"'])((?:[^\"'\\\r\n]|\\.){1,512})\2"
)

# Unquoted env/YAML assignments: `SMTP_PASSWORD=s3cr3t!`, `export API_KEY=abcd1234`.
_UNQUOTED_SECRET_ASSIGN_RE = re.compile(
    rf"(?i)((?:^|[\s,;({{])(?:export\s+)?[A-Za-z0-9_.-]*{_SECRET_KEY_STEM}\s*[:=]\s*)"
    r"([^\s\"'`,;)}\]\r\n]{4,512})"
)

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
_ENV_LINE_ASSIGN_RE = re.compile(
    rf"(?im)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*{_SECRET_KEY_STEM.upper()}[A-Z0-9_]*\s*=\s*\S+"
)
# Also match lowercase/mixed case .env lines with secret stems.
_ENV_LINE_ASSIGN_ICASE_RE = re.compile(
    rf"(?im)^\s*(?:export\s+)?[A-Za-z][A-Za-z0-9_]*{_SECRET_KEY_STEM}[A-Za-z0-9_]*\s*=\s*[^\s#]+"
)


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
_HEX64_HINT_RE = re.compile(r"[0-9a-fA-F]{32}")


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

    if has_colon and _AUTH_OR_COOKIE_HINT_RE.search(out):
        _sub(_AUTH_HEADER_RE, r"\1[REDACTED:AUTH_HEADER]")
        _sub(_CUSTOM_AUTH_HEADER_RE, r"\1[REDACTED:AUTH_HEADER]")
        _sub(_COOKIE_HEADER_RE, r"\1[REDACTED:COOKIE]")

    if "curl" in out or "CURL" in out or "Curl" in out:
        _sub(_CURL_USER_RE, r"\1[REDACTED:CLI_CRED]")
    if "://" in out:
        _sub(_DSN_CRED_RE, r"\1[REDACTED:DSN_PASS]\3")
    if has_eq and ("assword" in out or "wd" in out or "ASSWORD" in out or "WD" in out):
        _sub(_ODBC_PASS_RE, r"\1[REDACTED:ODBC_PASS]")

    if _ANY_PROVIDER_HINT_RE.search(out):
        for pattern, marker in _PROVIDER_PATTERNS:
            _sub(pattern, marker)

    if has_colon or has_eq:
        def _replace_quoted(match: re.Match[str]) -> str:
            nonlocal count
            prefix, quote, value = match.group(1), match.group(2), match.group(3)
            if _is_benign_value(value):
                return match.group(0)
            count += 1
            return f"{prefix}{quote}[REDACTED:SECRET]{quote}"

        out = _QUOTED_SECRET_ASSIGN_RE.sub(_replace_quoted, out)

        def _replace_unquoted(match: re.Match[str]) -> str:
            nonlocal count
            prefix, value = match.group(1), match.group(2)
            if _is_benign_value(value):
                return match.group(0)
            count += 1
            return f"{prefix}[REDACTED:SECRET]"

        out = _UNQUOTED_SECRET_ASSIGN_RE.sub(_replace_unquoted, out)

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
    if "SecureString" in text or "securestring" in text.lower():
        if _CONVERT_SECURE_STRING_RE.search(text):
            return True, "secure_string_command"
    if _DISCLOSURE_PHRASE_RE.search(text):
        return True, "explicit_credential_disclosure"
    if "=" in text:
        env_matches = _ENV_LINE_ASSIGN_ICASE_RE.findall(text)
        if len(env_matches) >= 2:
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


def sanitize_display_path(path: Path | str) -> str:
    """Normalize a filesystem path for display without EVER running secret regexes on it.

    Prevents the >=64-char encoded Claude project path mangling bug while still
    blocking Layer-0 PII/HR paths.
    """
    raw = os.fspath(path)
    if is_blocked_store_path(raw):
        return "[REDACTED:BLOCKED_PATH]"
    return raw.replace("\\", "/")
