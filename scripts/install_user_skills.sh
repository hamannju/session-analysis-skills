#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/install_user_skills.sh [--check] [--prune-stale] [--without-coordinator]

Install or verify the session-analysis skills for the current Linux user across
the 3 canonical symlink roots:
  $CODEX_HOME/skills   (default: $HOME/.codex/skills)
  $AGENTS_HOME/skills  (default: $HOME/.agents/skills)
  $CLAUDE_HOME/skills  (default: $HOME/.claude/skills)
  $HOME/.local/bin/session-archive -> scripts/session_archive.py

Options:
  --check                Verify symlinks without modifying anything.
  --prune-stale          Also remove legacy/asymmetric symlinks:
                         - ~/.gemini/config/skills/{agy,claude}-session-analysis
                         - ~/.claude/skills/codex-activity-report (dangling legacy)
  --without-coordinator  Skip installing the thin Linux multi-harness coordinator `session-analysis`.
  -h, --help             Show this help.
EOF
}

mode=install
prune_stale=false
with_coordinator=true

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      mode=check
      shift
      ;;
    --prune-stale)
      prune_stale=true
      shift
      ;;
    --without-coordinator)
      with_coordinator=false
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd -- "${script_dir}/.." && pwd -P)

skills=(agy-session-analysis codex-session-analysis claude-session-analysis)
if [[ "${with_coordinator}" == true ]]; then
  skills+=(session-analysis)
fi

home_dir=${HOME:?HOME is not set}
roots=(
  "${CODEX_HOME:-${home_dir}/.codex}/skills"
  "${AGENTS_HOME:-${home_dir}/.agents}/skills"
  "${CLAUDE_HOME:-${home_dir}/.claude}/skills"
)

install_or_check_one() {
  local target=$1
  local source=$2
  local target_parent
  target_parent=$(dirname -- "${target}")

  if [[ -L "${target}" ]]; then
    local resolved
    resolved=$(readlink -f -- "${target}" 2>/dev/null || true)
    if [[ "${resolved}" == "${source}" ]]; then
      printf 'OK: %s -> %s\n' "${target}" "${source}"
      return 0
    fi
  fi

  if [[ "${mode}" == check ]]; then
    echo "error: ${target} is not linked to ${source}" >&2
    return 1
  fi

  mkdir -p -- "${target_parent}"
  if [[ -e "${target}" || -L "${target}" ]]; then
    if [[ -d "${target}" && ! -L "${target}" ]]; then
      # Safely move legacy non-symlink directory into timestamped backup before linking.
      local backup_root="${home_dir}/.local/state/session-analysis-backups"
      mkdir -p -- "${backup_root}"
      chmod 700 "${backup_root}" || true
      local ts
      ts=$(date +%Y%m%d-%H%M%S)
      local base
      base=$(basename -- "${target}")
      local backup_path="${backup_root}/${base}-${ts}-$$"
      mv -- "${target}" "${backup_path}"
      printf 'Backed up legacy directory: %s -> %s\n' "${target}" "${backup_path}"
    else
      rm -f -- "${target}"
    fi
  fi

  ln -s -- "${source}" "${target}"
  if [[ "$(readlink -f -- "${target}")" != "${source}" ]]; then
    echo "error: symlink verification failed for ${target}" >&2
    return 1
  fi
  printf 'Installed: %s -> %s\n' "${target}" "${source}"
}

errors=0
for skill in "${skills[@]}"; do
  src="${repo_root}/skills/${skill}"
  if [[ ! -f "${src}/SKILL.md" ]]; then
    echo "error: missing skill source ${src}/SKILL.md" >&2
    exit 1
  fi
  src=$(cd -- "${src}" && pwd -P)
  for root in "${roots[@]}"; do
    if ! install_or_check_one "${root}/${skill}" "${src}"; then
      errors=$((errors + 1))
    fi
  done
done

archive_cli_src="${repo_root}/scripts/session_archive.py"
if [[ -f "${archive_cli_src}" ]]; then
  archive_cli_src=$(cd -- "$(dirname -- "${archive_cli_src}")" && pwd -P)/$(basename -- "${archive_cli_src}")
  if ! install_or_check_one "${home_dir}/.local/bin/session-archive" "${archive_cli_src}"; then
    errors=$((errors + 1))
  fi
fi

stale_targets=(
  "${home_dir}/.gemini/config/skills/agy-session-analysis"
  "${home_dir}/.gemini/config/skills/claude-session-analysis"
  "${CLAUDE_HOME:-${home_dir}/.claude}/skills/codex-activity-report"
)

if [[ "${prune_stale}" == true ]]; then
  for stale in "${stale_targets[@]}"; do
    if [[ -L "${stale}" ]]; then
      if [[ "${mode}" == check ]]; then
        echo "error: stale symlink still present: ${stale}" >&2
        errors=$((errors + 1))
      else
        rm -f -- "${stale}"
        printf 'Pruned stale symlink: %s\n' "${stale}"
      fi
    fi
  done
fi

if [[ "${errors}" -gt 0 ]]; then
  exit 1
fi
