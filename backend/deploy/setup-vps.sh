#!/usr/bin/env bash
# First-time setup of an Ubuntu server for the PromptWall backend. Safe to run again.
#   bash backend/deploy/setup-vps.sh https://<console-address> [api-domain]
# Without a domain it uses <server-ip>.sslip.io, a free name that points to the IP inside it.
set -euo pipefail

CONSOLE="${1:-}"
DOMAIN="${2:-}"
ROOT="$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)"
ENV_FILE="$ROOT/backend/.env"

step() { printf '\n==> %s\n' "$1"; }
secret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
env_get() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1; }
env_set() {
  if grep -q "^$1=" "$ENV_FILE"; then sed -i "s|^$1=.*|$1=$2|" "$ENV_FILE"; else printf '%s=%s\n' "$1" "$2" >> "$ENV_FILE"; fi
}

if [[ ! "$CONSOLE" =~ ^https://[A-Za-z0-9.-]+$ ]]; then
  echo "Usage: bash $0 https://<console-address> [api-domain]   (no slash at the end)" >&2
  exit 1
fi

step "Docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh
fi
sudo usermod -aG docker "$USER"
sudo docker network inspect promptwall >/dev/null 2>&1 || sudo docker network create promptwall >/dev/null
sudo docker compose version

step "Swap (2 GB, a safety net while building)"
if [ "$(swapon --show --noheadings | wc -l)" -eq 0 ]; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi

step "Settings in backend/.env"
if [ ! -f "$ENV_FILE" ]; then
  cp "$ROOT/backend/.env.example" "$ENV_FILE"
  env_set MULTI_TENANT true
  env_set SEMANTIC_THREADS 2
  env_set INTENT_THREADS 2
fi
chmod 600 "$ENV_FILE"
mkdir -p "$ROOT/backend/models"  # not in git; the trained model is uploaded here
[ -n "$(env_get ADMIN_API_KEY)" ] || env_set ADMIN_API_KEY "$(secret)"
[ -n "$(env_get POSTGRES_PASSWORD)" ] || env_set POSTGRES_PASSWORD "$(secret)"
IP=""
for site in https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip; do
  IP="$(curl -4 -fs --retry 2 --max-time 10 "$site" | tr -d '[:space:]')" || true
  [[ "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
  IP=""
done
[ -n "$IP" ] || { echo "Could not find this server's public IP. Check the internet connection and run this again." >&2; exit 1; }
[ -n "$DOMAIN" ] || DOMAIN="$(env_get API_DOMAIN)"
[ -n "$DOMAIN" ] || DOMAIN="${IP//./-}.sslip.io"
env_set API_DOMAIN "$DOMAIN"
env_set CORS_ORIGINS "$CONSOLE"
echo "API address:      https://$DOMAIN"
echo "Allowed console:  $CONSOLE"

step "Key for GitHub Actions"
mkdir -p ~/.ssh && chmod 700 ~/.ssh
touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys
if grep -q 'promptwall-github-actions$' ~/.ssh/authorized_keys; then
  echo "Already there. To replace it, delete its line in ~/.ssh/authorized_keys and run this again."
else
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  ssh-keygen -q -t ed25519 -N '' -C promptwall-github-actions -f "$TMP/key"
  # "restrict" + "command": this key can start a deployment and nothing else.
  printf 'restrict,command="bash %s" %s\n' "$ROOT/backend/deploy/deploy.sh" "$(cat "$TMP/key.pub")" >> ~/.ssh/authorized_keys
  echo "Add these on GitHub: Settings > Secrets and variables > Actions."
  echo
  echo "Variable VPS_HOST:  $IP"
  echo "Variable VPS_USER:  $USER"
  echo "Variable VPS_HOST_KEY:"
  cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub
  echo
  echo "Secret VPS_SSH_KEY (all lines; shown only now, do not send it to anyone):"
  cat "$TMP/key"
fi

step "Done"
[ -f "$ROOT/backend/models/intent-v3/model.onnx" ] || echo "Still missing: the trained model in backend/models/intent-v3 (see DEPLOY.md)."
echo "Log out and in again, then run: bash $ROOT/backend/deploy/deploy.sh"
