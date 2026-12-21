# Optional JSON Contract Reference — `claude-session-analysis`

> Optional maintainer reference. Runtime agents do not need to read this file — all summary keys and `NEXT:` commands are emitted directly by the CLI.

- **Schema version:** `2.0` (`collector_version: 2.0.0`).
- **Modes:** `locate` (slim `<30 KB`, omits `turns` and `source_manifest`) | `evidence` (full T0-fenced turn index + `source_manifest`) | `read` (direct `--session-id` OR hash-verified `--evidence <file>`).
- **Provenance:** `collector.script_sha256` + `collector.collector_bundle_sha256`; `source_manifest[].file` uses `sanitize_display_path` (never secret-mangled).
- **Workflows & Btrfs hygiene:** Nested workflow agents are namespaced `wf/<wf_id>/<agent_id>`; `journal.jsonl` files are parsed separately into `harness_extensions.workflow_journals`; zero-filled Btrfs crash files are counted in `null_byte_corrupted_files` without forcing `status="partial"`.
- **Reader:** Tolerates `appended_only_during_read`, enforces 3-Tier redaction (no benign SHA-256 turn wipes), supports `$HOME`-launched project-scope sessions, and defaults to `--include-tool-outline` with Shell-Arg-Ban (`--text-only` to omit).
