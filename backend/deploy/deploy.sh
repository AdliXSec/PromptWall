#!/usr/bin/env bash
# Installs one commit of main on this server and goes back to the previous one if it does not work.
#   backend/deploy/deploy.sh            newest main
#   backend/deploy/deploy.sh <commit>   that commit
# GitHub Actions runs it over SSH with a key that can run nothing else, so the commit arrives in
# SSH_ORIGINAL_COMMAND: treat it as untrusted text.
set -euo pipefail

main() {
  local root request target previous
  root="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/../.." && pwd)"
  cd "$root"
  request="${1:-${SSH_ORIGINAL_COMMAND:-}}"

  exec 9>"$root/.git/deploy.lock"
  flock -w 900 9 || { echo "Another deployment is still running." >&2; exit 1; }

  git fetch --quiet origin main
  if [ -z "$request" ]; then
    target="$(git rev-parse origin/main)"
  elif [[ "$request" =~ ^[0-9a-f]{40}$ ]] && git merge-base --is-ancestor "$request" origin/main 2>/dev/null; then
    target="$request"
  else
    echo "Refused: not a commit of main." >&2
    exit 1
  fi
  previous="$(git rev-parse HEAD)"

  # Before anything changes. Without a good copy the installation stops here.
  if [ "$(docker inspect --format '{{.State.Running}}' promptwall-backend-postgres-1 2>/dev/null)" = true ]; then
    bash backend/deploy/backup.sh deploy || { echo "The database could not be saved. Nothing was changed." >&2; exit 1; }
  fi

  if docker image inspect promptwall-backend:latest >/dev/null 2>&1; then
    docker tag promptwall-backend:latest promptwall-backend:previous
  fi

  echo "==> Installing ${target:0:7} (was ${previous:0:7})"
  git checkout --quiet --force --detach "$target"
  export APP_COMMIT="$target"  # /health reports it
  if compose build backend && start && works "$target"; then
    docker image prune --force >/dev/null
    docker builder prune --force --keep-storage 5GB >/dev/null 2>&1 || true
    echo "==> Running ${target:0:7}"
    health
    return
  fi

  echo "==> ${target:0:7} does not work." >&2
  { mkdir -p "$HOME/promptwall-logs" && chmod 700 "$HOME/promptwall-logs"; } || true  # never stop before going back
  compose logs --no-color --tail 200 backend > "$HOME/promptwall-logs/last-failure.log" 2>&1 || true
  if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
    # Started by GitHub Actions, whose log anyone can read: server logs hold visitors' addresses.
    echo "The server's log is not shown here. On the server: cat ~/promptwall-logs/last-failure.log" >&2
  else
    tail -n 40 "$HOME/promptwall-logs/last-failure.log" >&2 || true
  fi
  if docker image inspect promptwall-backend:previous >/dev/null 2>&1; then
    echo "==> Going back to ${previous:0:7}" >&2
    git checkout --quiet --force --detach "$previous"
    docker tag promptwall-backend:previous promptwall-backend:latest
    start && works "" >&2 || echo "The previous version does not start either." >&2
  fi
  exit 1
}

compose() {
  docker compose --project-directory backend -f backend/docker-compose.yml -f backend/docker-compose.prod.yml "$@"
}

# --wait also waits for the health checks, which include loading the models.
start() {
  compose up --detach --no-build --remove-orphans --wait --wait-timeout 300 &&
    compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1
}

# Running is not enough: it must also tell attacks from normal questions.
works() { # commit
  local intent=
  [ -f backend/deploy/smoke.sh ] || return 0  # going back to a version from before this check
  [ -d backend/models/intent-v3 ] && intent=1
  EXPECT_INTENT="$intent" bash backend/deploy/smoke.sh http://127.0.0.1:8000 "$1"
}

health() {
  curl --silent --show-error --max-time 10 http://127.0.0.1:8000/health
  echo
}

main "$@"
exit
