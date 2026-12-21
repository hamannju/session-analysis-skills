# Optional JSON Contract Reference — `codex-session-analysis`

> Optional maintainer reference. Runtime agents do not need to read this file — all summary keys and `NEXT:` commands are emitted directly by the CLI.

- **Schema versions:** `3.0` (default for `--mode locate`, slim `<30 KB` + unified `summary`/`next_commands` envelope) and `2.2` (default for `--mode evidence`/`read`, backward-compatible with legacy callers).
- **Modes:** `locate` | `evidence` | `read`.
- **Provenance:** `collector.script_sha256` (entrypoint) and `collector.collector_bundle_sha256` (path-framed SHA-256 over entrypoint + `_common/*.py`).
- **Multi-home:** `--all-codex-homes` scans allowlisted sibling homes (`.codex`, `.codex-local`, `.codex-deepseek`, `.codex-pstack`, `.codex-qwen4`, plus optional `~/.config/session-analysis/codex-homes.json`) under an un-overridable Layer-0 PII/HR/`.no-cloud-analysis` firewall. Single-home runs report `diagnostics.siblings_not_scanned`; non-allowlisted safe siblings surface as `diagnostics.unclassified_siblings`.
- **Sidecar Index Cache:** Optional read-only-store SQLite index under `~/.cache/session-analysis/index.sqlite` (`0700`/`0600`), keyed on `(mtime_ns, size_bytes)` with Tier-1/2 redacted text and zero-recall-loss fallback; bypass with `--no-cache`.
- **Reader (`--mode read`):** Paginated `records[]` (`kind: user|assistant|tool`), unified `pagination` (`page`/`page_size`/`offset`/`limit`/`total_records`/`total_pages`/`has_more`), lazy 3-Tier privacy redaction, default-on `--include-tool-outline` with Shell-Arg-Ban (opt-out `--text-only`).
