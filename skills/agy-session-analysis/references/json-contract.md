# Optional JSON Contract Reference — `agy-session-analysis`

> Optional maintainer reference. Runtime agents do not need to read this file — all summary keys and `NEXT:` commands are emitted directly by the CLI.

- **Schema version:** `2.0` (`collector_version: 2.0.0`).
- **Modes:** `locate` (slim `<30 KB`, ranked `locator.candidates[]`) | `evidence` (full inventory, batch clusters, artifacts, swarm, scoped history/git) | `read` (paginated `transcript.jsonl` + `.system_generated/swarm/board.jsonl` reader with Shell-Arg-Ban tool outline).
- **4-Class Taxonomy:** `interactive_tui`, `top_level_non_tui`, `subagent` (all nesting depths), `headless_batch` (generic `batch:<agent>:<workspace>:<hash>` clustering).
- **Fields:** Always uses `workspace_paths` (resolved local paths from `workspace_uris`), `zero_ts_stubs_filtered`, `error_count`/`error_previews` (`ERROR_MESSAGE`), and `swarm` (`.system_generated/swarm/`).
- **Valid `--sources`:** `history,summaries,transcripts,subagents,batch,artifacts,swarm,git` (unknown source fails hard with exit `2`).
