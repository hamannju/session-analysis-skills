"""CLI envelope helpers: clean stdout/stderr split, 3-line headers, and safe tool outlines.

Red-Team Rule (Shell-Arg-Ban):
- File tools emit `(tool, kind="file", path, exit_code)`.
- Shell tools emit ONLY `(tool, kind="shell", cmd="<exe> [<allowlisted-subcmd>]", workdir, exit_code)`
  — NEVER raw shell arguments, flags, URLs, or passwords!
- Other tools emit `(tool, kind="other", exit_code)`.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .io_safe import atomic_write_text
from .redaction import sanitize_display_path

_FILE_TOOL_NAMES = frozenset(
    {
        "read",
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "edit",
        "edit_file",
        "multiedit",
        "replace_file_content",
        "multi_replace_file_content",
        "write",
        "write_file",
        "write_to_file",
        "apply_patch",
        "notebookedit",
        "glob",
        "grep",
        "grep_search",
        "find_by_name",
        "list_dir",
    }
)

_SHELL_TOOL_NAMES = frozenset(
    {
        "bash",
        "shell",
        "shell_command",
        "exec_command",
        "run_command",
    }
)

# Strictly allowlisted subcommands for common developer CLIs — NEVER includes arbitrary args.
_ALLOWLISTED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "git": frozenset(
        {
            "status",
            "diff",
            "log",
            "show",
            "add",
            "commit",
            "push",
            "pull",
            "fetch",
            "merge",
            "rebase",
            "checkout",
            "switch",
            "branch",
            "worktree",
            "stash",
            "tag",
            "clone",
            "init",
            "rev-parse",
            "ls-files",
            "ls-remote",
            "grep",
        }
    ),
    "cargo": frozenset(
        {
            "build",
            "check",
            "test",
            "nextest",
            "clippy",
            "fmt",
            "run",
            "deny",
            "machete",
            "tree",
            "clean",
            "update",
            "doc",
        }
    ),
    "uv": frozenset({"run", "sync", "pip", "venv", "pytest", "python", "tool", "lock", "build"}),
    "glab": frozenset({"mr", "repo", "api", "ci", "issue", "auth"}),
    "npm": frozenset({"test", "run", "install", "ci", "build", "lint"}),
    "docker": frozenset({"build", "run", "ps", "compose", "logs", "inspect", "exec", "pull"}),
    "systemctl": frozenset({"status", "restart", "reload", "start", "stop", "is-active"}),
    "pytest": frozenset(),
}

_ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_TIMEOUT_DURATION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?[smhdSMHD]?$")
_MAX_SHELL_SCAN_CHARS = 2048
_MAX_TOKENS_PER_SEGMENT = 16
_MAX_TOKEN_CHARS = 256

# Setup/preamble builtins skipped when chained before a substantive command (`cd /repo && pytest`).
_PREAMBLE_BUILTINS = frozenset(
    {"cd", "set", "export", "unset", "source", ".", "umask", "pushd", "popd", "ulimit", "shopt", "true"}
)

# Wrapper binaries whose own flags/arguments precede the real command.
_WRAPPER_FLAGS_WITH_VALUE: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-C", "-h", "-p", "-r", "-t", "-U", "-D"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "ionice": frozenset({"-c", "--class", "-n", "--classdata", "-p", "-P", "-u"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "nohup": frozenset(),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "time": frozenset({"-f", "-o"}),
}

# Safe allowlisted runner executables surfaced after `uv run` (NEVER arbitrary user scripts!).
_UV_RUN_SAFE_RUNNERS = frozenset(
    {
        "pytest",
        "python",
        "python3",
        "ruff",
        "mypy",
        "pyright",
        "maturin",
        "pre-commit",
        "black",
        "flake8",
        "uvicorn",
        "fastapi",
        "alembic",
        "dbt",
        "airflow",
    }
)
_UV_RUN_FLAGS_WITH_VALUE = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--project",
        "--directory",
        "--package",
        "--extra",
        "--group",
        "--only-group",
        "--no-group",
        "--env-file",
        "--index",
        "--default-index",
        "--find-links",
    }
)


def _iter_shell_segments(command: str) -> Iterator[tuple[list[str], bool]]:
    """Quote-aware, length-bounded shell tokenizer yielding `(pipe_head_tokens, is_ambiguous)`.

    Scans at most `_MAX_SHELL_SCAN_CHARS` characters and extracts at most `_MAX_TOKENS_PER_SEGMENT`
    tokens per statement segment. Never splits on `;`, `\\n`, `&&`, `||`, or `|` inside single
    quotes, double quotes, backticks, or `$(...)` command substitutions. Signals `is_ambiguous=True`
    on unclosed quotes/substitutions so callers fail closed to `"<shell>"`.
    """
    n = len(command)
    limit = min(n, _MAX_SHELL_SCAN_CHARS)
    truncated = n > _MAX_SHELL_SCAN_CHARS

    tokens: list[str] = []
    cur: list[str] = []
    in_token = False
    in_single = False
    in_double = False
    in_backtick = False
    subst_depth = 0
    double_subst_depth = 0
    in_pipe_tail = False

    def _flush_token() -> None:
        nonlocal in_token
        if in_token:
            if not in_pipe_tail and len(tokens) < _MAX_TOKENS_PER_SEGMENT:
                tokens.append("".join(cur))
            cur.clear()
            in_token = False

    def _append_char(ch: str) -> None:
        nonlocal in_token
        in_token = True
        if not in_pipe_tail and len(tokens) < _MAX_TOKENS_PER_SEGMENT and len(cur) < _MAX_TOKEN_CHARS:
            cur.append(ch)

    i = 0
    while i < limit:
        ch = command[i]

        if in_single:
            if ch == "'":
                in_single = False
            else:
                _append_char(ch)
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < limit:
                _append_char(command[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < limit and command[i + 1] == "(":
                double_subst_depth += 1
                _append_char("$")
                _append_char("(")
                i += 2
                continue
            if double_subst_depth > 0 and ch == ")":
                double_subst_depth -= 1
                _append_char(ch)
                i += 1
                continue
            if ch == '"' and double_subst_depth == 0:
                in_double = False
                i += 1
                continue
            _append_char(ch)
            i += 1
            continue

        if in_backtick:
            if ch == "\\" and i + 1 < limit:
                _append_char(command[i + 1])
                i += 2
                continue
            if ch == "`":
                in_backtick = False
            else:
                _append_char(ch)
            i += 1
            continue

        # Outside quotes, check command-substitution nesting `$(...)`.
        if subst_depth > 0:
            if ch == "\\" and i + 1 < limit:
                _append_char(command[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = True
                in_token = True
                i += 1
                continue
            if ch == '"':
                in_double = True
                in_token = True
                i += 1
                continue
            if ch == "`":
                in_backtick = True
                in_token = True
                i += 1
                continue
            if ch == "$" and i + 1 < limit and command[i + 1] == "(":
                subst_depth += 1
                _append_char("$")
                _append_char("(")
                i += 2
                continue
            if ch == ")":
                subst_depth -= 1
            _append_char(ch)
            i += 1
            continue

        # Top-level unquoted shell syntax.
        if ch == "\\" and i + 1 < limit:
            nxt = command[i + 1]
            if nxt == "\n":
                # Line continuation
                i += 2
                continue
            _append_char(nxt)
            i += 2
            continue

        if ch == "'":
            in_single = True
            in_token = True
            i += 1
            continue

        if ch == '"':
            in_double = True
            in_token = True
            i += 1
            continue

        if ch == "`":
            in_backtick = True
            in_token = True
            i += 1
            continue

        if ch == "$" and i + 1 < limit and command[i + 1] == "(":
            subst_depth += 1
            _append_char("$")
            _append_char("(")
            i += 2
            continue

        if ch == "#" and not in_token:
            while i < limit and command[i] not in ("\n", "\r"):
                i += 1
            continue

        if ch in (";", "\n", "\r"):
            _flush_token()
            if tokens:
                yield tokens, False
                tokens = []
            in_pipe_tail = False
            i += 1
            continue

        if ch == "&" and i + 1 < limit and command[i + 1] == "&":
            _flush_token()
            if tokens:
                yield tokens, False
                tokens = []
            in_pipe_tail = False
            i += 2
            continue

        if ch == "|":
            if i + 1 < limit and command[i + 1] == "|":
                _flush_token()
                if tokens:
                    yield tokens, False
                    tokens = []
                in_pipe_tail = False
                i += 2
                continue
            _flush_token()
            in_pipe_tail = True
            i += 1
            continue

        if ch.isspace():
            _flush_token()
            i += 1
            continue

        _append_char(ch)
        i += 1

    unclosed = in_single or in_double or in_backtick or subst_depth > 0 or double_subst_depth > 0
    if unclosed:
        if truncated and tokens:
            # Scan limit hit inside a later argument after the command token was cleanly closed.
            yield tokens, True
        else:
            yield [], True
        return

    _flush_token()
    if tokens:
        yield tokens, False


def _summarize_tokens(tokens: list[str]) -> tuple[str, bool]:
    """Return `(summary, is_preamble_builtin)` for a single tokenized shell command."""
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_PREFIX_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok.replace("\\", "/")).lower()
        if base in _WRAPPER_FLAGS_WITH_VALUE:
            value_flags = _WRAPPER_FLAGS_WITH_VALUE[base]
            idx += 1
            while idx < len(tokens):
                cur = tokens[idx]
                if cur == "--":
                    idx += 1
                    break
                if cur.startswith("-"):
                    idx += 2 if (cur in value_flags and "=" not in cur) else 1
                    continue
                if base == "env" and _ENV_PREFIX_RE.match(cur):
                    idx += 1
                    continue
                break
            # `timeout` has a mandatory positional DURATION token right before the command.
            if base == "timeout" and idx < len(tokens) and _TIMEOUT_DURATION_RE.match(tokens[idx]):
                idx += 1
            continue
        break

    if idx >= len(tokens):
        return "<shell>", True

    exe = os.path.basename(tokens[idx].replace("\\", "/")).strip()
    if not exe or _ENV_PREFIX_RE.match(exe):
        return "<shell>", True
    exe = re.sub(r"[^A-Za-z0-9._+-]", "", exe)[:48] or "<shell>"
    exe_low = exe.lower()
    if exe_low in _PREAMBLE_BUILTINS:
        return exe, True

    allowed_subs = _ALLOWLISTED_SUBCOMMANDS.get(exe_low)
    if allowed_subs:
        scan = idx + 1
        while scan < len(tokens) and scan <= idx + 5:
            cand = tokens[scan]
            if cand.startswith("-"):
                scan += 2 if cand in {"-C", "-c", "--manifest-path", "--prefix", "-p"} else 1
                continue
            cand_low = cand.lower()
            if cand_low in allowed_subs:
                if exe_low == "uv" and cand_low == "run":
                    runner_scan = scan + 1
                    while runner_scan < len(tokens) and runner_scan <= scan + 12:
                        rtok = tokens[runner_scan]
                        if rtok == "--":
                            runner_scan += 1
                            continue
                        if rtok.startswith("-"):
                            runner_scan += (
                                2 if (rtok in _UV_RUN_FLAGS_WITH_VALUE and "=" not in rtok) else 1
                            )
                            continue
                        rbase = os.path.basename(rtok.replace("\\", "/")).lower()
                        if rbase in _UV_RUN_SAFE_RUNNERS:
                            return f"{exe} run {rbase}", False
                        break
                return f"{exe} {cand_low}", False
            break

    return exe, False


def summarize_shell_command(command: str | list[str] | None) -> str:
    """Reduce any shell command string to `<exe_basename> [<allowlisted_subcmd>]` ONLY.

    Skips shell setup preambles (`cd ... &&`, `set -euo pipefail;`, `export X=... &&`),
    strips wrapper prefixes (`env`, `sudo`, `timeout 30`, `nohup`), and guarantees
    ZERO raw flags, paths, URLs, credentials, or arbitrary arguments ever appear.
    """
    if not command:
        return "<shell>"
    if isinstance(command, list):
        tokens = [str(tok) for tok in command if str(tok).strip()]
        if not tokens:
            return "<shell>"
        summary, _ = _summarize_tokens(tokens)
        return summary

    fallback: str | None = None
    for tokens, is_ambiguous in _iter_shell_segments(command):
        if is_ambiguous:
            if tokens:
                summary, is_preamble = _summarize_tokens(tokens)
                if not is_preamble and summary != "<shell>":
                    return summary
            return "<shell>"
        if not tokens:
            continue
        summary, is_preamble = _summarize_tokens(tokens)
        if fallback is None and summary != "<shell>":
            fallback = summary
        if not is_preamble:
            return summary
    return fallback or "<shell>"


def _extract_file_path(tool_input: Any) -> str | None:
    if not isinstance(tool_input, dict):
        return None
    for key in (
        "file_path",
        "path",
        "Path",
        "TargetFile",
        "AbsolutePath",
        "notebook_path",
        "DirectoryPath",
        "SearchPath",
    ):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return sanitize_display_path(val.strip())
    return None


def _extract_workdir(tool_input: Any) -> str | None:
    if not isinstance(tool_input, dict):
        return None
    for key in ("workdir", "cwd", "Cwd"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            return sanitize_display_path(val.strip())
    return None


def summarize_tool_call(
    tool_name: str,
    tool_input: Any = None,
    *,
    exit_code: int | None = None,
) -> dict[str, Any]:
    """Produce a safe, compact, shell-arg-free tool outline entry."""
    name = (tool_name or "unknown").strip()
    low = name.lower()

    if low in _SHELL_TOOL_NAMES:
        raw_cmd: str | list[str] | None = None
        if isinstance(tool_input, dict):
            for key in ("command", "cmd", "CommandLine"):
                val = tool_input.get(key)
                if isinstance(val, (str, list)):
                    raw_cmd = val
                    break
        elif isinstance(tool_input, str):
            raw_cmd = tool_input
        entry: dict[str, Any] = {
            "tool": name,
            "kind": "shell",
            "cmd": summarize_shell_command(raw_cmd),
        }
        workdir = _extract_workdir(tool_input)
        if workdir:
            entry["workdir"] = workdir
        if exit_code is not None:
            entry["exit_code"] = exit_code
        return entry

    if low in _FILE_TOOL_NAMES:
        entry = {"tool": name, "kind": "file"}
        path = _extract_file_path(tool_input)
        if path:
            entry["path"] = path
        if exit_code is not None:
            entry["exit_code"] = exit_code
        return entry

    entry = {"tool": name, "kind": "other"}
    if exit_code is not None:
        entry["exit_code"] = exit_code
    return entry


def build_pagination(
    *,
    total_records: int,
    page: int | None = None,
    page_size: int | None = None,
    offset: int | None = None,
    limit: int | None = None,
) -> dict[str, Any]:
    """Build the unified cross-harness pagination block (page/page_size AND offset/limit)."""
    eff_limit = max(1, int(limit if limit is not None else (page_size if page_size is not None else 25)))
    if offset is not None:
        eff_offset = max(0, int(offset))
        eff_page = (eff_offset // eff_limit) + 1
    else:
        eff_page = max(1, int(page if page is not None else 1))
        eff_offset = (eff_page - 1) * eff_limit
    total = max(0, int(total_records))
    total_pages = max(1, (total + eff_limit - 1) // eff_limit)
    has_more = (eff_offset + eff_limit) < total
    next_offset = (eff_offset + eff_limit) if has_more else None
    return {
        "page": eff_page,
        "page_size": eff_limit,
        "offset": eff_offset,
        "limit": eff_limit,
        "next_offset": next_offset,
        "total_records": total,
        "total_pages": total_pages,
        "has_more": has_more,
    }


def build_summary_lines(
    *,
    harness: str,
    mode: str,
    status: str,
    window_label: str,
    matched_count: int,
    top_ids: list[str],
    warnings_count: int,
    output_path: Path | None = None,
    bytes_written: int | None = None,
    siblings_not_scanned: list[str] | None = None,
    next_command: str | None = None,
) -> list[str]:
    """Format the canonical compact 3-line summary header."""
    size_part = ""
    if output_path is not None:
        kb = (bytes_written or 0) / 1024.0
        size_part = f" file={output_path} ({kb:.1f} KB)"
    line1 = f"[{harness}|{mode}|{status}] window={window_label} matched={matched_count}{size_part}"

    top_str = ", ".join(top_ids[:3]) if top_ids else "none"
    sib_part = ""
    if siblings_not_scanned:
        sib_part = f" | siblings_not_scanned={len(siblings_not_scanned)}({','.join(siblings_not_scanned)})"
    line2 = f"top: {top_str} | warnings={warnings_count}{sib_part}"

    line3 = f"NEXT: {next_command}" if next_command else "NEXT: (no follow-up command required)"
    return [line1, line2, line3]


def _write_stream_text(stream: Any, text: str) -> None:
    """Write UTF-8 text to a CLI stream safely even under CP1252 or BrokenPipeError."""
    if not text:
        return
    try:
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
        if enc and enc != "utf8" and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError, ValueError):
        pass

    try:
        stream.write(text)
        stream.flush()
    except UnicodeEncodeError:
        try:
            buf = getattr(stream, "buffer", None)
            if buf is not None:
                stream.flush()
                buf.write(text.encode("utf-8", errors="replace"))
                buf.flush()
            else:
                target_enc = getattr(stream, "encoding", None) or "ascii"
                safe = text.encode(target_enc, errors="replace").decode(target_enc, errors="replace")
                stream.write(safe)
                stream.flush()
        except BrokenPipeError:
            return
    except BrokenPipeError:
        return


def emit_cli_output(
    *,
    payload_text: str,
    output_path: Path | None,
    summary_lines: list[str],
    mode_is_json_stdout: bool = True,
) -> dict[str, Any] | None:
    """Enforce the clean stream contract:

    - With `--output <file>`: atomically write `0600` file and print the 3-line header to stdout.
    - Without `--output`: print pure payload to stdout and print the 3-line header to stderr
      (so `json.loads(stdout)` never breaks!).
    """
    if output_path is not None:
        meta = atomic_write_text(output_path, payload_text)
        # Recompute size in line1 if caller didn't know exact byte count beforehand.
        lines = list(summary_lines)
        if lines and " file=" not in lines[0]:
            kb = meta["bytes"] / 1024.0
            lines[0] = f"{lines[0]} file={output_path} ({kb:.1f} KB)"
        _write_stream_text(sys.stdout, "\n".join(lines) + ("\n" if lines else ""))
        return meta

    out_text = payload_text + ("\n" if payload_text and not payload_text.endswith("\n") else "")
    _write_stream_text(sys.stdout, out_text)

    if mode_is_json_stdout and summary_lines:
        _write_stream_text(sys.stderr, "\n".join(summary_lines) + "\n")
    return None


def dump_compact_json(payload: dict[str, Any], *, pretty: bool = True) -> str:
    """Serialize JSON cleanly with UTF-8 preserved."""
    if pretty:
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"


_VALID_READ_KINDS = frozenset({"user", "assistant", "tool", "error", "swarm"})
_KIND_ALIASES: dict[str, str] = {
    "user": "user",
    "user_message": "user",
    "user_input": "user",
    "prompt": "user",
    "assistant": "assistant",
    "agent": "assistant",
    "agent_message": "assistant",
    "planner_response": "assistant",
    "tool": "tool",
    "tool_call": "tool",
    "tool_use": "tool",
    "tool_outline": "tool",
    "error": "error",
    "error_message": "error",
    "swarm": "swarm",
    "swarm_message": "swarm",
}


def normalize_record_kind(raw_kind: str) -> str:
    """Map harness-specific record kind strings to canonical filter buckets."""
    low = (raw_kind or "").strip().lower()
    return _KIND_ALIASES.get(low, low)


def parse_kinds_filter(raw_kinds: list[str] | None) -> frozenset[str] | None:
    """Parse repeatable/comma-separated `--kinds` values into canonical buckets."""
    if not raw_kinds:
        return None
    out: set[str] = set()
    invalid: list[str] = []
    for item in raw_kinds:
        for part in str(item).split(","):
            tok = part.strip().lower()
            if not tok:
                continue
            mapped = _KIND_ALIASES.get(tok)
            if mapped is None or mapped not in _VALID_READ_KINDS:
                invalid.append(tok)
            else:
                out.add(mapped)
    if invalid:
        allowed = ", ".join(sorted(_VALID_READ_KINDS))
        raise ValueError(f"Unknown --kinds value(s): {', '.join(invalid)}. Allowed: {allowed}")
    return frozenset(out) if out else None


def compile_match_predicate(
    terms: list[str] | tuple[str, ...],
    *,
    use_regex: bool = False,
) -> Any:
    """Return a fast case-insensitive match predicate `(text: str) -> bool` (literal or regex)."""
    cleaned = [t.strip() for t in terms if t and t.strip()]
    if not cleaned:
        return lambda _text: True
    if use_regex:
        try:
            patterns = tuple(re.compile(t, re.IGNORECASE) for t in cleaned)
        except re.error as exc:
            raise ValueError(f"Invalid --regex pattern: {exc}") from exc
        return lambda text: any(p.search(text) is not None for p in patterns)
    lowered = tuple(t.casefold() for t in cleaned)
    return lambda text: any(needle in text.casefold() for needle in lowered)


def format_read_records_text(
    *,
    harness: str,
    session_id: str,
    records: list[dict[str, Any]],
    pagination: dict[str, Any],
    title: str = "",
    status: str = "complete",
    next_command: str | None = None,
) -> str:
    """Render paginated `--mode read` records as compact, LLM-friendly plain text."""
    total = int(pagination.get("total_records", len(records)))
    off = int(pagination.get("offset", 0))
    shown_end = off + len(records)
    range_str = f"{off + 1}-{shown_end}/{total}" if records else f"0/{total}"
    title_part = f" | {title}" if title else ""
    lines = [f"[{harness}|read|{status}] session={session_id} records={range_str}{title_part}"]
    for rec in records:
        ts = str(
            rec.get("timestamp_utc")
            or rec.get("ts_utc")
            or rec.get("timestamp")
            or rec.get("ts")
            or "-"
        )
        if len(ts) >= 19 and "T" in ts:
            ts = ts[:19].replace("T", " ")
        kind = str(rec.get("kind") or rec.get("role") or rec.get("type") or "record").upper()
        line_no = rec.get("line") or rec.get("line_no") or rec.get("step_index")
        loc = f" L{line_no}" if line_no is not None else ""
        text = str(rec.get("text") or rec.get("content") or rec.get("message") or "").strip()
        tools = rec.get("tools") or rec.get("tool_outline") or []
        tool_bits: list[str] = []
        if isinstance(tools, list):
            for t in tools:
                if not isinstance(t, dict):
                    continue
                tname = str(t.get("tool") or "tool")
                detail = t.get("cmd") or t.get("path") or ""
                ec = t.get("exit_code")
                ec_part = f"(rc={ec})" if ec is not None else ""
                tool_bits.append(f"{tname}:{detail}{ec_part}" if detail else f"{tname}{ec_part}")
        if not text and tool_bits:
            lines.append(f"[{ts}{loc}] {kind}: " + "; ".join(tool_bits))
        else:
            lines.append(f"[{ts}{loc}] {kind}: {text}")
            if tool_bits:
                lines.append("  tools: " + "; ".join(tool_bits))
    if next_command:
        lines.append(f"NEXT: {next_command}")
    return "\n".join(lines) + "\n"


def format_locate_text(
    *,
    harness: str,
    items: list[dict[str, Any]],
    total_matched: int,
    status: str,
    window_label: str,
    next_command: str | None = None,
) -> str:
    """Render locate candidates or timeline items as compact, LLM-friendly plain text."""
    lines = [
        f"[{harness}|locate|{status}] window={window_label} matched={total_matched} shown={len(items)}"
    ]
    for item in items:
        h = str(item.get("harness") or harness)
        sid = str(item.get("session_id") or item.get("conversation_id") or "")
        ts = str(
            item.get("last_ts_utc")
            or item.get("event_time_max")
            or item.get("last_hit_utc")
            or item.get("last_event_utc")
            or "-"
        )
        if len(ts) >= 19 and "T" in ts:
            ts = ts[:19].replace("T", " ")
        hits = item.get("hit_count")
        if hits is None:
            hits = item.get("match_hits")
        hit_part = f" hits={hits}" if hits not in (None, 0) else ""
        cls = str(item.get("classification") or "")
        cls_part = f" [{cls}]" if cls and cls not in {"interactive_tui", "claude_session"} else ""
        storage = str(item.get("storage") or "live")
        st_part = " [zst]" if storage == "archived_zst" else ""
        title = str(item.get("title") or "").strip()
        cwd = str(item.get("cwd") or "").strip()
        tail = title or cwd
        tail_part = f" | {tail}" if tail else ""
        lines.append(f"- [{h}] {sid} ({ts}){hit_part}{cls_part}{st_part}{tail_part}")
    if next_command:
        lines.append(f"NEXT: {next_command}")
    return "\n".join(lines) + "\n"
