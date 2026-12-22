#!/usr/bin/env bash
# Starts PromptWall: the backend service (API + PostgreSQL) and the console service.
#
# Each service lives in its own folder with its own Dockerfile, docker-compose.yml and .env:
#   backend/   API, OpenAI-compatible proxy and PostgreSQL   (config: backend/.env)
#   frontend/  web console (nginx)                           (config: frontend/.env)
# Missing .env files are created from .env.example; an empty ADMIN_API_KEY or
# POSTGRES_PASSWORD is generated. Existing values are never replaced.
#
# Usage: ./start-all.sh [--no-build]
set -euo pipefail
cd "$(dirname "$0")"

NETWORK=promptwall
BUILD=--build
[ "${1:-}" = "--no-build" ] && BUILD=

step() { printf '\033[36m==> %s\033[0m\n' "$1"; }
fail() { printf '\033[31mERROR: %s\033[0m\n' "$1" >&2; exit 1; }

secret_urlsafe() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }
secret_hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

env_get() { # file name
  grep -E "^[[:space:]]*$2[[:space:]]*=" "$1" | tail -n 1 | cut -d= -f2- | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' || true
}

env_set() { # file name value
  if grep -qE "^[[:space:]]*$2[[:space:]]*=" "$1"; then
    sed -i.bak -E "s|^[[:space:]]*$2[[:space:]]*=.*|$2=$3|" "$1" && rm -f "$1.bak"
  else
    printf '%s=%s\n' "$2" "$3" >> "$1"
  fi
}

init_env() { # service_dir
  if [ ! -f "$1/.env" ]; then
    cp "$1/.env.example" "$1/.env"
    echo "    created $1/.env from .env.example"
  fi
}

start_service() { # dir label
  step "Starting $2"
  # shellcheck disable=SC2086
  docker compose -f "$1/docker-compose.yml" up -d --wait $BUILD \
    || fail "$2 did not start. Logs: docker compose -f $1/docker-compose.yml logs"
}

# --- 1. Docker ---------------------------------------------------------------------
step "Checking Docker"
docker info --format '{{.ServerVersion}}' >/dev/null 2>&1 \
  || fail "Docker is not running. Start Docker and run this script again."

# --- 2. Configuration -----------------------------------------------------------------
step "Checking configuration"
init_env backend
init_env frontend
if [ -z "$(env_get backend/.env ADMIN_API_KEY)" ]; then
  env_set backend/.env ADMIN_API_KEY "$(secret_urlsafe)"
  echo "    generated ADMIN_API_KEY in backend/.env"
fi
if [ -z "$(env_get backend/.env POSTGRES_PASSWORD)" ]; then
  env_set backend/.env POSTGRES_PASSWORD "$(secret_hex)"
  echo "    generated POSTGRES_PASSWORD in backend/.env"
fi

# --- 3. Shared network ------------------------------------------------------------------
if ! docker network inspect "$NETWORK" >/dev/null 2>&1; then
  step "Creating Docker network '$NETWORK'"
  docker network create "$NETWORK" >/dev/null
fi

# --- 4. Services (backend first: the console forwards to it) ------------------------------
start_service backend "backend (API + PostgreSQL)"
start_service frontend "console"

# --- 5. Summary -------------------------------------------------------------------------
CONSOLE_PORT="$(env_get frontend/.env CONSOLE_PORT)"; CONSOLE_PORT="${CONSOLE_PORT:-8088}"
BACKEND_PORT="$(env_get backend/.env BACKEND_PORT)"; BACKEND_PORT="${BACKEND_PORT:-8000}"

echo
printf '\033[32mPromptWall is running\033[0m\n'
echo "  Console     http://localhost:$CONSOLE_PORT"
echo "  API / proxy http://localhost:$BACKEND_PORT   (docs: http://localhost:$BACKEND_PORT/docs)"
if [ "$(env_get backend/.env MULTI_TENANT)" = "true" ]; then
  echo "  Mode        hosted (SaaS): customers sign up for their own workspace"
  echo "  Sign-up     http://localhost:$CONSOLE_PORT/#/signup"
  echo "  Operator key $(env_get backend/.env ADMIN_API_KEY)"
  echo "              (backend/.env ADMIN_API_KEY: manages workspaces via /api/v1/platform/...,"
  echo "               it cannot open a workspace console; sign in there with a pw_admin_ key)"
else
  echo "  Mode        self-hosted: one workspace"
  echo "  Admin key   $(env_get backend/.env ADMIN_API_KEY)"
  echo "              (from backend/.env; paste it into the console when asked)"
fi
echo
echo "Stop with ./stop-all.sh"
