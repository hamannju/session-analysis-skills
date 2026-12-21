# Cold Session Archive (`>30d`, Lossless Zstd)

Older sessions (`> 30` days by default) can be losslessly compressed into `~/.local/share/session-archive` (override via `SESSION_ARCHIVE_DIR` or `--archive-dir <path>`). Nothing is deleted: every archive file is round-trip SHA-256 verified against the original before the uncompressed copy is removed, and every session can be restored 1:1 back to its native store.

## Archive Layout

| Harness | Live Store (`<= 30d`) | Cold Archive (`> 30d`, `~/.local/share/session-archive/`) |
|---|---|---|
| **Codex CLI** | `~/.codex*/sessions/YYYY/MM/DD/*.jsonl` | `codex/<home_label>/YYYY/MM/DD/*.jsonl.zst` |
| **Claude Code** | `~/.claude/projects/<slug>/<uuid>.jsonl` + `<uuid>/**` | `claude/projects/<slug>/<uuid>.jsonl.zst` + `<uuid>/**/*.jsonl.zst` + `<uuid>.archive.json` |
| **AGY** | `~/.gemini/antigravity-cli/{conversations/<id>.db,brain/<id>/}` | `agy/YYYY-MM/<id>.tar.zst` (front-loaded: `archive_meta.json`, `transcript.jsonl`, `swarm/*` first; `conversations/<id>.db` last) |

- Live metadata files (`history.jsonl`, `state_*.sqlite`, `conversation_summaries.db`) stay untouched in their native directories.
- Source `mtime` timestamps are preserved on archive files so Union-Pre-Filter and the sidecar index (`~/.cache/session-analysis/index.sqlite`) skip out-of-window archives without decompressing them.
- Layer-0 Privacy Firewall applies identically: `~/.codex-pii`, `.no-cloud-analysis`, HR/payroll paths, `.env`, `auth.json`, and `.claude.json` are never archived or scanned.

## Transparent Reading in Collectors

All 3 modes (`locate`, `read`, `evidence`) in every collector and in `session_timeline.py` read live and cold-archived sessions seamlessly:
- Default behavior: automatically discovers `~/.local/share/session-archive` when scanning stores under `$HOME`.
- Override path: `--archive-dir /path/to/archive` (or `SESSION_ARCHIVE_DIR=/path/to/archive`).
- Disable archive scanning: `--no-archive` (or `SESSION_ANALYSIS_NO_ARCHIVE=1`).
- Backend priority (zero mandatory third-party deps): Python 3.14+ stdlib `compression.zstd` -> optional `zstandard` -> `zstd` CLI (`zstd -dc`).
- Archived records are tagged `"storage": "archived_zst"`. If a session exists both live (e.g. after `restore`) and in the archive, collectors automatically prefer the live copy without duplicates.

## Unpacking / Restoring & Lifecycle CLI (`session-archive`)

Use `session-archive` (symlinked at `~/.local/bin/session-archive` -> `scripts/session_archive.py`):

```bash
# 1. Inspect Hot (<=30d) vs Cold-Eligible (>30d) vs Archived sizes
session-archive status

# 2. Preview archiving sessions older than 30 days (dry-run by default)
session-archive archive --older-than-days 30

# 3. Execute lossless SHA-256-verified archiving
session-archive archive --older-than-days 30 --apply

# 4. Preview / execute 1:1 restore back to the native store (for native --resume)
session-archive restore <session-id-or-prefix>
session-archive restore <session-id-or-prefix> --apply

# 5. Full stream-decompression + SHA-256 integrity audit of all archives
session-archive verify
```

- `restore --apply` preserves the archive backup by default (pass `--remove-archive` only if you want to remove the `.zst` copy after verified restore) and refuses to overwrite existing live files unless `--force` is given.

## Weekly Automation (Linux `systemd --user` Timer)

Optional weekly background archiving (runs gently at `Nice=15`, `IOSchedulingClass=idle`, `CPUQuota=200%`):

- `~/.config/systemd/user/session-archive.service` runs `~/.local/bin/session-archive archive --older-than-days 30 --level 10 --threads 2 --apply`
- `~/.config/systemd/user/session-archive.timer` triggers Sundays at `03:30` (`Persistent=true`)
- Inspect status via `systemctl --user status session-archive.timer` and `journalctl --user -u session-archive.service -n 50`.

## Manual Unpack Fallback (Zero Python Required)

```bash
# Codex or Claude single JSONL file:
zstd -d -o <target>.jsonl <archive>.jsonl.zst

# AGY conversation bundle:
tar --zstd -xf ~/.local/share/session-archive/agy/YYYY-MM/<conv-id>.tar.zst \
  -C ~/.gemini/antigravity-cli --exclude=archive_meta.json
```
