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
import shlex
import sys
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
        "write_stdin",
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

_ENV_PREFIX_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_COMPOUND_SPLIT_RE = re.compile(r"(?:&&|\|\||[;\r\n])+")
_TIMEOUT_DURATION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?[smhdSMHD]?$")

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


def _tokenize_shell_segment(segment: str) -> list[str]:
    # Take the head of any pipe chain inside this statement segment.
    pipe_head = segment.split("|", 1)[0].strip()
    if not pipe_head:
        return []
    try:
        return shlex.split(pipe_head)
    except ValueError:
        return pipe_head.split()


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

    segments = [seg.strip() for seg in _COMPOUND_SPLIT_RE.split(command) if seg.strip()]
    if not segments:
        return "<shell>"

    fallback: str | None = None
    for seg in segments:
        tokens = _tokenize_shell_segment(seg)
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
            for key in ("command", "cmd", "CommandLine", "chars"):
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
    return {
        "page": eff_page,
        "page_size": eff_limit,
        "offset": eff_offset,
        "limit": eff_limit,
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
        for line in lines:
            print(line, file=sys.stdout)
        return meta

    sys.stdout.write(payload_text)
    if payload_text and not payload_text.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()

    if mode_is_json_stdout:
        for line in summary_lines:
            print(line, file=sys.stderr)
    return None


def dump_compact_json(payload: dict[str, Any], *, pretty: bool = True) -> str:
    """Serialize JSON cleanly with UTF-8 preserved."""
    if pretty:
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
