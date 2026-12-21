# `session-analysis-skills`

Repository for multi-harness session-analysis skills across **Codex CLI**, **Claude Code**, and **Antigravity CLI (AGY)**:

- `skills/codex-session-analysis/`
- `skills/claude-session-analysis/`
- `skills/agy-session-analysis/`
- `skills/session-analysis/`

## Non-Negotiable Rules
1. **Shared core single source of truth:** Always edit files in `core/session_analysis_common/`, then run:
   ```bash
   uv run --no-project python scripts/sync_shared_core.py
   ```
   Never edit `skills/*/scripts/_common/*.py` directly.
2. **Governance & tests before push:** Run:
   ```bash
   ./scripts/validate.sh
   ```
3. **Never touch read-only session stores:** All extractors must succeed on `0o555`/`0o444` stores without creating WAL/SHM files inside session homes. Sidecar cache lives only under `~/.cache/session-analysis/` (or `$SESSION_ANALYSIS_CACHE_DIR`).
4. **No raw secrets or personal transcripts:** Never commit real session logs, activity reports, tokens, or host-specific paths into the repository.
