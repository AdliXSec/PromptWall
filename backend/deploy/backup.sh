#!/usr/bin/env bash
# Saves the PromptWall database on this server and keeps the newest 14 copies.
# deploy.sh runs it before every installation. DEPLOY.md shows how to run it daily and how to
# restore a copy.
#   backend/deploy/backup.sh [label]
set -euo pipefail

DIR="${PROMPTWALL_BACKUPS:-$HOME/promptwall-backups}"
KEEP=14
CONTAINER=promptwall-backend-postgres-1
LABEL="${1:-manual}"
[[ "$LABEL" =~ ^[a-z0-9-]+$ ]] || { echo "The label may only hold a-z, 0-9 and -." >&2; exit 1; }

umask 077  # the copies hold everybody's audit logs
mkdir -p "$DIR"
file="$DIR/$(date -u +%Y%m%dT%H%M%SZ)-$LABEL.dump"
trap 'rm -f "$file.part"' EXIT
docker exec "$CONTAINER" pg_dump -U promptwall -d promptwall --format=custom > "$file.part"
# Reading the list of contents back catches a cut-off file.
docker exec -i "$CONTAINER" pg_restore --list < "$file.part" > /dev/null
mv "$file.part" "$file"

# The names start with the time, so sorting by name puts the oldest first.
find "$DIR" -maxdepth 1 -name '*.dump' | sort | head -n "-$KEEP" | xargs -r -d '\n' rm -f --
echo "Database saved: $file ($(du -h "$file" | cut -f1))"
