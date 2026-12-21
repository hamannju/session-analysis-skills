#!/usr/bin/env python3
"""Governance & portability verifier for `session-analysis-skills`.

Checks:
1. `scripts/sync_shared_core.py --check` (zero drift between `core/` and `_common/`).
2. `agentskills.io` / `scripts/quick_validate_skill.py` frontmatter rules
   on all 4 skills (strictly allowed YAML keys only, no vendor frontmatter!).
3. Lean `SKILL.md` budget (`<= 65` lines) & no hardcoded private keywords.
4. Optional `--check-host`: verifies canonical Linux symlink roots and absence of stale mirrors.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_FRONTMATTER_KEYS = frozenset(
    {"name", "description", "license", "allowed-tools", "metadata"}
)
ALL_SKILLS = (
    "agy-session-analysis",
    "codex-session-analysis",
    "claude-session-analysis",
    "session-analysis",
)
FORBIDDEN_PRIVATE_STRINGS: tuple[str, ...] = ()
MAX_SKILL_LINES = 65


def validate_skill_dir(skill_dir: Path) -> list[str]:
    errors: list[str] = []
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        return [f"{skill_dir.name}: missing SKILL.md"]

    text = skill_md.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) > MAX_SKILL_LINES:
        errors.append(
            f"{skill_dir.name}: SKILL.md has {len(lines)} lines (budget <= {MAX_SKILL_LINES})"
        )

    m = re.match(r"^---\n(.*?)\n---", text, re.DOTALL)
    if not m:
        return [f"{skill_dir.name}: invalid or missing YAML frontmatter"]
    try:
        fm = yaml.safe_load(m.group(1))
    except yaml.YAMLError as exc:
        return [f"{skill_dir.name}: YAML parse error: {exc}"]
    if not isinstance(fm, dict):
        return [f"{skill_dir.name}: frontmatter must be a mapping"]

    extra_keys = set(fm.keys()) - ALLOWED_FRONTMATTER_KEYS
    if extra_keys:
        errors.append(
            f"{skill_dir.name}: disallowed vendor frontmatter key(s): {sorted(extra_keys)}"
        )
    if fm.get("name") != skill_dir.name:
        errors.append(
            f"{skill_dir.name}: frontmatter name {fm.get('name')!r} != dir name {skill_dir.name!r}"
        )
    desc = str(fm.get("description") or "").strip()
    if not desc:
        errors.append(f"{skill_dir.name}: empty description")
    if len(desc) > 1024:
        errors.append(f"{skill_dir.name}: description exceeds 1024 chars ({len(desc)})")

    # Check for forbidden private keywords across all skill files.
    for path in sorted(skill_dir.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        content_low = path.read_text(encoding="utf-8", errors="replace").lower()
        for bad in FORBIDDEN_PRIVATE_STRINGS:
            if bad in content_low:
                errors.append(
                    f"{path.relative_to(REPO_ROOT)}: contains forbidden private keyword {bad!r}"
                )
    return errors


def check_host_mirrors() -> list[str]:
    errors: list[str] = []
    home = Path.home()
    roots = (
        Path(os.environ.get("CODEX_HOME") or (home / ".codex")) / "skills",
        Path(os.environ.get("AGENTS_HOME") or (home / ".agents")) / "skills",
        Path(os.environ.get("CLAUDE_HOME") or (home / ".claude")) / "skills",
    )
    for skill in ALL_SKILLS:
        expected = (REPO_ROOT / "skills" / skill).resolve()
        for root in roots:
            link = root / skill
            if not link.is_symlink() or link.resolve() != expected:
                errors.append(f"host mirror mismatch: {link} != {expected}")

    stale = (
        home / ".gemini" / "config" / "skills" / "agy-session-analysis",
        home / ".gemini" / "config" / "skills" / "claude-session-analysis",
        (Path(os.environ.get("CLAUDE_HOME") or (home / ".claude")) / "skills" / "codex-activity-report"),
    )
    for item in stale:
        if item.is_symlink() or item.exists():
            errors.append(f"stale mirror still present: {item}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-host",
        action="store_true",
        help="Also verify installed Linux user symlinks and absence of stale mirrors.",
    )
    args = parser.parse_args()

    errors: list[str] = []

    sync_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "sync_shared_core.py"), "--check"],
        capture_output=True,
        text=True,
    )
    if sync_proc.returncode != 0:
        errors.append(f"sync_shared_core --check failed:\n{sync_proc.stderr.strip()}")

    for skill in ALL_SKILLS:
        errors.extend(validate_skill_dir(REPO_ROOT / "skills" / skill))

    if args.check_host:
        errors.extend(check_host_mirrors())

    if errors:
        print("GOVERNANCE CHECK FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"GOVERNANCE CHECK OK ({len(ALL_SKILLS)} skills validated, shared core synced"
        + (", host mirrors verified" if args.check_host else "")
        + ")"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
