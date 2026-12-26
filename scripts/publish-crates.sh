#!/usr/bin/env bash
# Publishes all 24 FerroAuth workspace crates to crates.io in strict topological order.
#
# Usage:
#   ./scripts/publish-crates.sh [--dry-run] [--start-from <crate>] [--version <ver>]
#                               [--delay <secs>] [--rate-limit-wait <secs>] [--allow-dirty]
#
# Authentication:
#   Run `cargo login` beforehand or export CARGO_REGISTRY_TOKEN in your environment.
#   This script never accepts or prints registry tokens.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

DRY_RUN=0
START_FROM=""
VERSION=""
DELAY_SECONDS=25
RATE_LIMIT_WAIT=615
ALLOW_DIRTY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --start-from) START_FROM="${2:?missing crate name}"; shift 2 ;;
    --version) VERSION="${2:?missing version}"; shift 2 ;;
    --delay) DELAY_SECONDS="${2:?missing seconds}"; shift 2 ;;
    --rate-limit-wait) RATE_LIMIT_WAIT="${2:?missing seconds}"; shift 2 ;;
    --allow-dirty) ALLOW_DIRTY=1; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  VERSION="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' Cargo.toml)"
  if [[ -z "$VERSION" ]]; then
    echo "Could not determine workspace version from Cargo.toml; pass --version." >&2
    exit 1
  fi
fi

# Exact 7-layer acyclic publication order (all normal AND dev dependencies flow strictly upward)
CRATES=(
  "0:ferro-auth-core"
  "0:ferro-auth-crypto"
  "0:ferro-auth-utils"
  "1:ferro-auth-access"
  "1:ferro-auth-i18n"
  "1:ferro-auth-telemetry"
  "1:ferro-auth-oauth2"
  "1:ferro-auth-client"
  "1:ferro-auth-adapters"
  "2:ferro-auth-cimd"
  "2:ferro-auth-social-providers"
  "3:ferro-auth"
  "4:ferro-auth-plugins-auth"
  "4:ferro-auth-plugins-org"
  "4:ferro-auth-plugins-web"
  "5:ferro-auth-api-key"
  "5:ferro-auth-passkey"
  "5:ferro-auth-stripe"
  "5:ferro-auth-sso"
  "5:ferro-auth-oauth-provider"
  "6:ferro-auth-scim"
  "6:ferro-auth-mcp"
  "7:ferro-auth-cli"
  "7:ferro-auth-server"
)

if [[ -n "$START_FROM" ]]; then
  found=0
  for item in "${CRATES[@]}"; do
    [[ "${item#*:}" == "$START_FROM" ]] && found=1 && break
  done
  if [[ $found -eq 0 ]]; then
    echo "Unknown crate passed to --start-from: $START_FROM" >&2
    exit 2
  fi
fi

is_published() {
  local crate="$1"
  local ver="$2"
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' \
    -A "ferro-auth-release-script (https://github.com/signsecure/ferro-auth)" \
    "https://crates.io/api/v1/crates/${crate}/${ver}" || echo "000")"
  [[ "$code" == "200" ]]
}

EXTRA_ARGS=()
[[ $ALLOW_DIRTY -eq 1 ]] && EXTRA_ARGS+=("--allow-dirty")

TOTAL="${#CRATES[@]}"
STARTED=1
[[ -n "$START_FROM" ]] && STARTED=0
PUBLISHED=0
SKIPPED=0

echo "=== FerroAuth crates.io Publication Plan (v${VERSION}) ==="
echo "Mode: $([[ $DRY_RUN -eq 1 ]] && echo 'DRY RUN (no uploads)' || echo 'LIVE PUBLISH')"
echo "Total crates: ${TOTAL}"
echo ""

idx=0
for item in "${CRATES[@]}"; do
  idx=$((idx + 1))
  layer="${item%%:*}"
  name="${item#*:}"

  if [[ $STARTED -eq 0 ]]; then
    if [[ "$name" == "$START_FROM" ]]; then
      STARTED=1
    else
      printf "[%2d/%d] [SKIP --start-from] Layer %s: %s\n" "$idx" "$TOTAL" "$layer" "$name"
      SKIPPED=$((SKIPPED + 1))
      continue
    fi
  fi

  if [[ $DRY_RUN -eq 1 ]]; then
    printf "[%2d/%d] [DRY-RUN] Layer %s: %s@%s\n" "$idx" "$TOTAL" "$layer" "$name" "$VERSION"
    file_count="$(cargo package --list -p "$name" "${EXTRA_ARGS[@]}" | wc -l | tr -d ' ')"
    echo "        files=${file_count}"
    if [[ "$layer" == "0" ]]; then
      cargo publish --dry-run -p "$name" "${EXTRA_ARGS[@]}"
    else
      cargo package --no-verify --exclude-lockfile -p "$name" "${EXTRA_ARGS[@]}"
    fi
    continue
  fi

  if is_published "$name" "$VERSION"; then
    printf "[%2d/%d] [ALREADY LIVE] Layer %s: %s@%s\n" "$idx" "$TOTAL" "$layer" "$name" "$VERSION"
    SKIPPED=$((SKIPPED + 1))
    continue
  fi

  attempt=0
  index_retries=0
  while true; do
    attempt=$((attempt + 1))
    printf "[%2d/%d] [PUBLISHING] Layer %s: %s@%s (attempt %d)\n" "$idx" "$TOTAL" "$layer" "$name" "$VERSION" "$attempt"

    set +e
    output="$(cargo publish -p "$name" "${EXTRA_ARGS[@]}" 2>&1)"
    status=$?
    set -e
    echo "$output"

    if [[ $status -eq 0 ]]; then
      printf "[%2d/%d] [PUBLISHED] %s@%s\n" "$idx" "$TOTAL" "$name" "$VERSION"
      PUBLISHED=$((PUBLISHED + 1))
      break
    fi

    if echo "$output" | grep -qiE 'already uploaded|already exists'; then
      printf "[%2d/%d] [ALREADY LIVE] %s@%s\n" "$idx" "$TOTAL" "$name" "$VERSION"
      SKIPPED=$((SKIPPED + 1))
      break
    fi

    if echo "$output" | grep -qiE '429 Too Many Requests|rate limit|try again after'; then
      echo "crates.io rate limit hit for ${name}; waiting ${RATE_LIMIT_WAIT}s before retrying..." >&2
      sleep "$RATE_LIMIT_WAIT"
      continue
    fi

    if echo "$output" | grep -qiE 'failed to select a version|no matching package named' && [[ $index_retries -lt 6 ]]; then
      index_retries=$((index_retries + 1))
      echo "Waiting 30s for crates.io sparse index propagation (retry ${index_retries}/6)..." >&2
      sleep 30
      continue
    fi

    echo "cargo publish failed for ${name} (exit ${status})" >&2
    exit "$status"
  done

  if [[ $idx -lt $TOTAL && $DELAY_SECONDS -gt 0 ]]; then
    echo "        Waiting ${DELAY_SECONDS}s for crates.io index propagation..."
    sleep "$DELAY_SECONDS"
  fi
done

echo ""
if [[ $DRY_RUN -eq 1 ]]; then
  echo "Dry-run complete: all ${TOTAL} crates packaged cleanly (Layer 0 leaves verified with cargo publish --dry-run)."
else
  echo "Done: published=${PUBLISHED}, skipped=${SKIPPED}, total=${TOTAL}."
fi
