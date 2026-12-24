#!/usr/bin/env bash
# Runs the real deploy.sh, smoke.sh and backup.sh through good and bad installations. Only docker,
# curl and flock are stand-ins, so it needs no Docker and takes a few seconds.
#   bash test/deploy/deploy_test.sh
SRC="$(cd "$(dirname "$0")/../../backend/deploy" && pwd)"
set -uo pipefail
FAILED=0
T="$(mktemp -d)"; mkdir -p "$T/bin" "$T/home" "$T/st"
export ST="$T/st" SRV="$T/srv" HOME="$T/home" GIT_CONFIG_GLOBAL="$T/gc"
git config --global user.name t; git config --global user.email t@example.invalid; git config --global core.autocrlf false; git config --global advice.detachedHead false; git config --global init.defaultBranch main
cat > "$T/bin/flock" <<'S'
#!/bin/bash
exit 0
S
# "image" = the behaviour file v of the commit it was built from + APP_COMMIT
cat > "$T/bin/docker" <<'S'
#!/bin/bash
echo "$*" >> "$ST/calls"
case "$*" in
  "inspect --format"*) [ -f "$ST/run" ] && echo true || exit 1;;
  "image inspect "*) f="$ST/img-${3##*:}"; [ -f "$f" ];;
  "tag "*) cp "$ST/img-${2##*:}" "$ST/img-${3##*:}";;
  *" build backend") b=$(cat "$SRV/v"); [ "$b" = nobuild ] && exit 1; echo "$b $APP_COMMIT" > "$ST/img-latest";;
  *" up "*) read -r b _ < "$ST/img-latest"; cp "$ST/img-latest" "$ST/run"; [ "$b" != nostart ];;
  *pg_dump*) [ -f "$ST/dumpfail" ] && { echo part; exit 1; }; echo DUMP;;
  *pg_restore*) grep -q DUMP;;
  *" logs "*) echo "visitor 198.51.100.7";;
esac
S
cat > "$T/bin/curl" <<'S'
#!/bin/bash
read -r b c < "$ST/run"
case "$*" in
  *public/analyze*) d=BLOCK; case "$*" in *Sunday*) d=ALLOW;; esac; [ "$b" = blind ] && d=ALLOW; echo "{\"decision\":\"$d\",\"verdict\":\"$d\"}";;
  *) echo "{\"status\":\"ok\",\"commit\":\"$c\",\"public_playground\":true,\"semantic\":{\"status\":\"ready\"},\"intent_model\":{\"status\":\"ready\"}}";;
esac
S
chmod +x "$T/bin"/*; export PATH="$T/bin:$PATH"
git init -q "$T/origin"; cd "$T/origin" || exit 1; mkdir -p backend/deploy
commit() { echo "$1" > v; git add -A; git commit -qm "$1"; git rev-parse HEAD; }
old=$(echo old > v; git add -A; git commit -qm old; git rev-parse HEAD)          # before these scripts existed
cp "$SRC"/{deploy,smoke,backup}.sh backend/deploy/; good1=$(commit good); blind=$(commit blind); nostart=$(commit nostart); nobuild=$(commit nobuild); good2=$(commit good2)
git clone -q "$T/origin" "$SRV"; cd "$SRV" || exit 1; mkdir -p backend/models/intent-v3
run() { SSH_ORIGINAL_COMMAND="$1" bash "$SRV/backend/deploy/deploy.sh" > "$T/out" 2>&1; echo $?; }
now() { cat "$ST/run"; }
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got '$2', want '$3'"; cat "$T/out"; FAILED=1; fi; }
git checkout -q "$good1"
check "first install" "$(run "$good1")" 0; check "  runs it" "$(now)" "good $good1"; check "  no backup without a database" "$(ls "$HOME/promptwall-backups" 2>/dev/null | wc -l)" 0
check "starts but does not block attacks" "$(run "$blind")" 1; check "  went back" "$(now)" "good $good1"; check "  checkout went back" "$(git -C "$SRV" rev-parse HEAD)" "$good1"
check "  visitor address not in the public log" "$(grep -c 198.51 "$T/out")" 0; check "  but kept on the server" "$(grep -c 198.51 "$HOME/promptwall-logs/last-failure.log")" 1
check "does not start" "$(run "$nostart")" 1; check "  went back" "$(now)" "good $good1"
check "does not build" "$(run "$nobuild")" 1; check "  went back" "$(now)" "good $good1"
touch "$ST/dumpfail"; n=$(grep -c ' up ' "$ST/calls"); check "backup fails" "$(run "$good2")" 1; check "  nothing touched" "$(now) $(grep -c ' up ' "$ST/calls")" "good $good1 $n"; check "  no half file left" "$(find "$HOME/promptwall-backups" -name '*.part' | wc -l)" 0; rm "$ST/dumpfail"
check "update" "$(run "$good2")" 0; check "  runs it" "$(now)" "good2 $good2"
check "not on main" "$(run 0123456789012345678901234567890123456789)" 1; check "injection" "$(run "$good1; touch $T/pwned")" 1; check "  not executed" "$(ls "$T/pwned" 2>/dev/null)" ""
git -C "$SRV" checkout -qf "$old"; cp "$SRC/deploy.sh" "$T/d.sh"; mkdir -p "$SRV/backend/deploy"; cp "$T/d.sh" "$SRV/backend/deploy/deploy.sh"
check "bad version on a server from before these scripts" "$(run "$blind")" 1; check "  went back" "$(now)" "good2 $good2"; check "  without a false alarm" "$(grep -c 'does not start either' "$T/out")" 0
for i in $(seq 1 20); do echo DUMP > "$HOME/promptwall-backups/20200101T0000$(printf %02d "$i")Z-old.dump"; done
bash "$SRC/backup.sh" test >/dev/null; check "keeps 14 backups" "$(ls "$HOME/promptwall-backups" | wc -l)" 14; check "  the newest stays" "$(ls "$HOME/promptwall-backups" | tail -1 | grep -c -- '-test.dump')" 1
rm -rf "$T"
exit $FAILED
