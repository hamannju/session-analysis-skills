# Session Analysis Skills

Multi-harness session-analysis skills and shared privacy/CLI core for **Codex CLI**, **Claude Code**, and **Antigravity CLI (AGY)**.

*(Previously distributed as `codex-session-analysis-skill`; the `skills/codex-session-analysis/` path remains unchanged for existing installers.)*

## Included Skills

- [`skills/codex-session-analysis`](skills/codex-session-analysis/SKILL.md) — standalone (Linux + Windows), Union-Pre-Filter (`<2s`), `--all-codex-homes` PII firewall, `--mode locate|evidence|read`, `--schema {2.2,3.0}`, lossless 30d+ zstd archive reader.
- [`skills/claude-session-analysis`](skills/claude-session-analysis/SKILL.md) — Union-Pre-Filter, byte-prefix fast-skip, nested `workflows/` + `journal.jsonl`, Btrfs-`\x00` hygiene, hardened paginated reader (`appended_only`, `$HOME`-project-scope, `--include-tool-outline`).
- [`skills/agy-session-analysis`](skills/agy-session-analysis/SKILL.md) — 4-class taxonomy (`interactive_tui`, `top_level_non_tui`, `subagent`, `headless_batch`), `$HOME`-leak-free project scoping, `ERROR_MESSAGE` + `.system_generated/swarm/` support, strict `--sources`, `--mode read`.
- [`skills/session-analysis`](skills/session-analysis/SKILL.md) — multi-harness coordinator (Linux) with parallel `scripts/session_timeline.py` runner and deduplicated Git commits across all three tools.

## Shared Core & Privacy Architecture

Shared redaction/privacy guardrails, safe read-only I/O (`orjson` fast-path with stdlib `json` fallback + bounded `ThreadPoolExecutor`), DST-strict windowing, prefiltering, read-only-store sidecar SQLite index (`~/.cache/session-analysis/index.sqlite`), and shell-arg-free tool-outline extraction live in [`core/session_analysis_common/`](core/session_analysis_common/) and are deterministically synced into every skill's `scripts/_common/` directory:

```bash
uv run --no-project python scripts/sync_shared_core.py --check
```

The repository contains no captured sessions or generated activity reports.

## Cold Session Archive (`30d+`, Lossless Zstd)

Older sessions (`> 30` days) can be losslessly compressed into `~/.local/share/session-archive` (`.jsonl.zst` for Codex/Claude, front-loaded `.tar.zst` for AGY) while remaining 100% readable by all three collectors and `session_timeline.py`:

```bash
python3 scripts/session_archive.py status
python3 scripts/session_archive.py archive --older-than-days 30           # dry-run preview
python3 scripts/session_archive.py archive --older-than-days 30 --apply   # SHA-256 verified lossless archive
python3 scripts/session_archive.py restore <session-id-or-prefix> --apply # 1:1 restore for native --resume
python3 scripts/session_archive.py verify                                 # full decompression + SHA-256 audit
```

Optional user-level systemd timer templates are included in [`systemd/`](systemd/).

## Install

### All Skills (Linux, canonical symlinks into `~/.codex`, `~/.agents`, `~/.claude`)

```bash
git clone https://github.com/hamannju/session-analysis-skills.git
cd session-analysis-skills
./scripts/install_user_skills.sh --prune-stale
./scripts/install_user_skills.sh --check --prune-stale
```

### Standalone Codex Skill (Windows)

```powershell
.\scripts\install_user_skills.ps1
```

### Via Codex `$skill-installer`

```text
https://github.com/hamannju/session-analysis-skills/tree/main/skills/codex-session-analysis
```

*(Any of the four skill subdirectories under `skills/` can be installed the same way.)*

## Validate & Test

Requirements: Git, Python 3.10+, and [`uv`](https://docs.astral.sh/uv/).

```bash
./scripts/validate.sh
```

Or run the checks individually:

```bash
uv run pytest
uv run python scripts/verify_governance.py
```
