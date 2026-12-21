#!/usr/bin/env bash

set -euo pipefail

script_dir=$(
  cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd
)
repo_root=$(
  cd -- "${script_dir}/.." && pwd
)

codex_root="${CODEX_HOME:-${HOME}/.codex}"
default_validator="${codex_root}/skills/.system/skill-creator/scripts/quick_validate.py"
bundled_validator="${script_dir}/quick_validate_skill.py"

if [[ -n "${SKILL_VALIDATOR:-}" ]]; then
  validator="${SKILL_VALIDATOR}"
elif [[ -n "${SKILL_CREATOR_DIR:-}" ]]; then
  validator="${SKILL_CREATOR_DIR}/scripts/quick_validate.py"
elif [[ -f "${default_validator}" ]]; then
  validator="${default_validator}"
else
  validator="${bundled_validator}"
fi

if [[ ! -f "${validator}" ]]; then
  echo "error: skill validator not found: ${validator}" >&2
  echo "set SKILL_VALIDATOR=/absolute/path/to/quick_validate.py" >&2
  exit 1
fi

for skill in codex-session-analysis claude-session-analysis agy-session-analysis session-analysis; do
  uv run --with pyyaml python "${validator}" "${repo_root}/skills/${skill}"
done

uv run --with pyyaml python "${repo_root}/scripts/sync_shared_core.py" --check
uv run --with pyyaml python "${repo_root}/scripts/verify_governance.py"

for cli in \
  "${repo_root}/skills/codex-session-analysis/scripts/extract_codex_session_evidence.py" \
  "${repo_root}/skills/claude-session-analysis/scripts/extract_claude_session_evidence.py" \
  "${repo_root}/skills/agy-session-analysis/scripts/extract_agy_session_evidence.py" \
  "${repo_root}/skills/session-analysis/scripts/session_timeline.py" \
  "${repo_root}/scripts/session_archive.py"; do
  uv run --with tzdata python "${cli}" --help >/dev/null
done

uv run --with pytest --with tzdata --with pyyaml --with orjson pytest -q "${repo_root}/tests"

git -C "${repo_root}" diff --check
