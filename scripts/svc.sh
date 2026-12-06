#!/usr/bin/env bash
# Run ONE service's standalone compose file against the shared network.
#   scripts/svc.sh data/redis           # up -d
#   scripts/svc.sh observability/langfuse logs -f
#   scripts/svc.sh deploy/guardrails/nemo-guardrails  build
#   scripts/svc.sh gateway/apisix
#   scripts/svc.sh nginx

set -euo pipefail
cd "$(dirname "$0")/.."

svc="${1:?usage: scripts/svc.sh <deploy-subdir> [docker compose args...]}"
shift || true
[ $# -eq 0 ] && set -- up -d

net="cyber-next-genai-network"
if ! docker network inspect "$net" >/dev/null 2>&1; then
  # labelled like compose would, so the main docker-compose.yml adopts it without warnings
  docker network create \
    --label com.docker.compose.project=cyber-next-genai \
    --label com.docker.compose.network=cyber-next-genai-network "$net" >/dev/null
fi

export COMPOSE_IGNORE_ORPHANS=true
exec docker compose --env-file .env -f "deploy/${svc}/docker-compose.yml" "$@"
