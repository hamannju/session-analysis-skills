"""Zero-recall-loss pre-filtering & Codex multi-home PII firewall primitives."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .redaction import has_no_cloud_sentinel, is_blocked_store_path

# Built-in explicit allowlist for `--all-codex-homes` — NEVER auto-scan arbitrary `~/.codex*`!
ALLOWED_CODEX_SIBLING_NAMES: tuple[str, ...] = (
    ".codex",
    ".codex-local",
    ".codex-deepseek",
    ".codex-pstack",
    ".codex-qwen4",
)


def load_user_codex_sibling_allowlist(
    config_path: Path | None = None,
) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
    """Load optional extra allowlisted Codex sibling names from `~/.config/session-analysis/codex-homes.json`.

    Every configured directory still passes through the un-overridable Layer-0 PII/sentinel firewall.
    """
    cfg = config_path or (Path.home() / ".config" / "session-analysis" / "codex-homes.json")
    if not cfg.is_file():
        return (), []
    warnings: list[dict[str, Any]] = []
    try:
        raw = json.loads(cfg.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warnings.append(
            {
                "code": "invalid_codex_homes_config",
                "severity": "warning",
                "message": f"Ignoring unreadable codex-homes config {cfg.name}: {exc}",
            }
        )
        return (), warnings
    entries = raw.get("allowed_codex_siblings") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        return (), warnings
    valid: list[str] = []
    for item in entries:
        if isinstance(item, str):
            name = item.strip()
            # Strictly accept bare directory basenames starting with `.codex` (never paths/slashes).
            if name.startswith(".codex") and "/" not in name and "\\" not in name and ".." not in name:
                valid.append(name)
    return tuple(dict.fromkeys(valid)), warnings


def should_enable_prefilter(
    *,
    explicit_now: bool,
    start_utc: datetime,
    wall_now: datetime | None = None,
) -> bool:
    """Enable `mtime` / SQLite lower-bound pre-filtering ONLY when wall-clock assumptions hold.

    Automatically disables pre-filtering whenever `--now` is explicitly passed or
    when `start_utc > wall_now` (guarantees 100% deterministic pytest & synthetic fixture safety).
    """
    if explicit_now:
        return False
    now_dt = (wall_now or datetime.now(tz=timezone.utc)).astimezone(timezone.utc)
    if start_utc.astimezone(timezone.utc) > now_dt:
        return False
    return True


def sqlite_path_contained(rollout_path: Path, codex_home: Path) -> bool:
    """Ensure a rollout_path from SQLite stays strictly inside `codex_home` and off the PII denylist."""
    if is_blocked_store_path(rollout_path):
        return False
    try:
        resolved_rollout = rollout_path.expanduser().resolve(strict=False)
        resolved_home = codex_home.expanduser().resolve(strict=False)
    except OSError:
        return False
    if is_blocked_store_path(resolved_rollout):
        return False
    return resolved_rollout.is_relative_to(resolved_home)


def discover_codex_homes(
    primary_home: Path,
    *,
    all_codex_homes: bool = False,
    extra_homes: list[Path] | None = None,
    config_path: Path | None = None,
) -> tuple[list[Path], list[str], list[dict[str, Any]]]:
    """Resolve Codex home directories under a strict allowlist + un-overridable PII firewall.

    Supports optional extra allowlist entries from `~/.config/session-analysis/codex-homes.json`
    (still subject to Layer-0 PII/sentinel checks) and reports non-allowlisted safe `.codex-*`
    siblings via an `unclassified_codex_siblings` info warning without ever scanning them.

    Returns `(active_homes, siblings_not_scanned_names, diagnostics_warnings)`.
    """
    warnings: list[dict[str, Any]] = []
    primary_resolved = primary_home.expanduser().resolve(strict=False)
    user_allowlist, cfg_warnings = load_user_codex_sibling_allowlist(config_path)
    warnings.extend(cfg_warnings)
    effective_allowlist = tuple(dict.fromkeys((*ALLOWED_CODEX_SIBLING_NAMES, *user_allowlist)))
    allowlist_set = set(effective_allowlist)

    def _check_safe(candidate: Path, *, explicit: bool) -> bool:
        if is_blocked_store_path(candidate):
            warnings.append(
                {
                    "code": "blocked_codex_home_pii_firewall",
                    "severity": "warning" if explicit else "info",
                    "message": f"Blocked Codex home by PII/HR firewall: {candidate.name}",
                }
            )
            return False
        if has_no_cloud_sentinel(candidate):
            warnings.append(
                {
                    "code": "blocked_codex_home_sentinel",
                    "severity": "warning" if explicit else "info",
                    "message": f"Skipped Codex home due to .no-cloud-analysis sentinel: {candidate.name}",
                }
            )
            return False
        return True

    active: list[Path] = []
    seen_resolved: set[Path] = set()

    if _check_safe(primary_home, explicit=True):
        active.append(primary_home.expanduser())
        seen_resolved.add(primary_resolved)

    # Extra explicitly passed `--codex-home` values still pass through the un-overridable firewall.
    for extra in extra_homes or []:
        exp = extra.expanduser()
        res = exp.resolve(strict=False)
        if res in seen_resolved:
            continue
        if _check_safe(exp, explicit=True):
            active.append(exp)
            seen_resolved.add(res)

    # Check allowlisted siblings under `primary_home.parent` (never auto-scan unknown dirs!).
    parent = primary_home.expanduser().parent
    siblings_not_scanned: list[str] = []
    for sibling_name in effective_allowlist:
        cand = parent / sibling_name
        if not cand.is_dir():
            continue
        cand_res = cand.resolve(strict=False)
        if cand_res in seen_resolved:
            continue
        if not _check_safe(cand, explicit=False):
            continue
        if all_codex_homes:
            active.append(cand)
            seen_resolved.add(cand_res)
        else:
            # Report only existing siblings that contain sessions or history so noise stays low.
            if (cand / "sessions").is_dir() or (cand / "history.jsonl").is_file():
                siblings_not_scanned.append(sibling_name)

    # Report non-allowlisted (but firewall-safe) `.codex-*` dirs as unclassified WITHOUT scanning.
    unclassified: list[str] = []
    try:
        if parent.is_dir():
            for child in sorted(parent.iterdir(), key=lambda p: p.name):
                name = child.name
                if not name.startswith(".codex-") or name in allowlist_set:
                    continue
                if not child.is_dir():
                    continue
                child_res = child.resolve(strict=False)
                if child_res in seen_resolved:
                    continue
                if is_blocked_store_path(child) or has_no_cloud_sentinel(child):
                    continue
                if (child / "sessions").is_dir() or (child / "history.jsonl").is_file():
                    unclassified.append(name)
    except OSError:
        pass

    if unclassified:
        warnings.append(
            {
                "code": "unclassified_codex_siblings",
                "severity": "info",
                "message": (
                    "Unclassified Codex sibling dir(s) not scanned: "
                    + ", ".join(unclassified)
                    + " (add to ~/.config/session-analysis/codex-homes.json or pass --extra-codex-home)"
                ),
                "siblings": unclassified,
            }
        )

    return active, siblings_not_scanned, warnings
