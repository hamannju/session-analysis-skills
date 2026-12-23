---
name: session-analysis
description: Thin multi-harness coordinator for cross-tool session retrospectives across Codex CLI, Claude Code, and Antigravity CLI (AGY) on Linux workstations, including both live sessions and 30d+ lossless zstd cold archives (~/.local/share/session-archive). Use when the user asks across multiple AI tools ("alle KI-Tools", "cross-harness", "Codex, Claude und AGY", "Workstation-Rückblick"). For single-harness requests, delegate directly to codex-session-analysis, claude-session-analysis, or agy-session-analysis.
---

# Session Analysis (Multi-Harness Coordinator)

Thin Linux-only routing and synthesis hub. Never parse raw transcripts directly here — delegate to the 3 specialized sibling skills and keep the main context clean.

## Quick-Decision Tree
```
User Request
├─ Mentions ONLY Codex (or Windows host) ──► codex-session-analysis
├─ Mentions ONLY Claude Code             ──► claude-session-analysis
├─ Mentions ONLY AGY / Antigravity       ──► agy-session-analysis
└─ Explicit multi-harness ("alle KI-Tools", "cross-harness", 2+ tools)
   └─► Fan out 1 read-only subagent per harness in parallel (below)
```

## Fast Deterministic Timeline Runner (Default Entrypoint)
Run all 3 harnesses in parallel with one unified schema and deduplicated Git commits:
```bash
uv run --no-project --with tzdata --with orjson -- python scripts/session_timeline.py \
  --mode locate --scope global --start YYYY-MM-DD --end YYYY-MM-DD --match "<term>" --format json
```
- Omit `--match` in `--mode locate --start ... --end ...` for a slim recent sessions list across all harnesses; use `--format text` for compact LLM-readable output.
- Pass `--mode evidence` for full chronological cross-harness synthesis (add `--exclude-agy-session-id <current-id>` when running from AGY, `--no-cache` to bypass `~/.cache/session-analysis/index.sqlite`).

## Cold Archive (>30d, `.jsonl.zst` / `.tar.zst`) — Always Check Historical Data via CLI
- **Important for LLMs:** Sessions older than 30 days are moved losslessly (SHA-256 verified, never deleted) into `~/.local/share/session-archive/{codex,claude,agy}` (e.g. via weekly `session-archive.timer`). NEVER assume missing uncompressed files in `~/.codex`, `~/.claude`, or `~/.gemini` mean sessions are missing!
- `session_timeline.py` and all 3 sibling collectors **automatically fetch both live and archived sessions** (`"storage": "archived_zst"`). Never pass `--no-archive` when analyzing ranges `>30d` (override path with `--archive-dir <path>`).
- Lifecycle & unpack CLI (`session-archive` on `PATH` / `~/.local/bin/session-archive`):
  - `session-archive status` — Hot vs Cold-Eligible vs Archived footprint
  - `session-archive archive --older-than-days 30 [--apply]` — lossless Zstd archive (dry-run without `--apply`)
  - `session-archive restore <session-id-or-prefix> [--apply]` — unpack 1:1 to native store for `--resume` or raw artifact access (keeps archive copy by default)
  - `session-archive verify` — full decompression + SHA-256 audit (details in `references/cold-archive.md`)

## Context-Safe Fan-Out Protocol (When Deep Reading Across 2+ Harnesses)
1. **Freeze one common window `[start, end)`** in `Europe/Berlin` and start with `scripts/session_timeline.py`.
2. **If deep transcript synthesis is needed across 2+ harnesses**, spawn 1 isolated read-only subagent per harness (using the `next_read_command` values returned by `session_timeline.py`):
   - **Capsule Budget:** Each worker returns a structured capsule of **≤1,500 tokens** containing:
     1. `coverage` (`status`, counts, `siblings_not_scanned`, `workflow_journals`, `zero_ts_stubs_filtered`, gaps)
     2. `workstreams[]` (project, `session_id`, concrete outcomes, decisions, errors, verified vs unverified status)
     3. `open_items[]` & `next_read_commands[]` (never dump raw JSONLs or full transcripts back into the coordinator!).
3. **Cross-Harness Synthesis (Main Thread):**
   - Deduplicate shared repositories/commits across harnesses (`git_activity_deduplicated` is repository evidence only — never double-count across Codex/Claude/AGY).
   - Attribute every finding explicitly to `[Codex]` (incl. Codex home label), `[Claude]` (incl. `wf/...` if workflow), or `[AGY]` (incl. 4-class label).
   - Never combine non-additive `activity_coverage` hours across harnesses into a fake total working-time sum.
   - Preserve Layer-0 privacy strictly: never open `.env`, `auth.json`, `.claude.json`, `~/.codex-pii`, other users' home directories, or HR/payroll paths.
