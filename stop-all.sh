#!/usr/bin/env bash
# Stops PromptWall's console and backend services. Data in PostgreSQL is kept.
#
# Usage: ./stop-all.sh [--remove-data]
#   --remove-data  also delete the PostgreSQL volume: every workspace, key, policy,
#                  learned pattern and audit log is permanently lost.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

printf '\033[36m==> Stopping console\033[0m\n'
docker compose -f frontend/docker-compose.yml down

printf '\033[36m==> Stopping backend\033[0m\n'
if [ "${1:-}" = "--remove-data" ]; then
  printf '\033[33mDeleting the PostgreSQL volume (all PromptWall data).\033[0m\n'
  docker compose -f backend/docker-compose.yml down -v
  echo; printf '\033[32mPromptWall stopped and its data deleted.\033[0m\n'
else
  docker compose -f backend/docker-compose.yml down
  echo; printf '\033[32mPromptWall stopped. Data is kept; start again with ./start-all.sh\033[0m\n'
fi
