#!/usr/bin/env bash
# Custos nightly backup — host tooling, never run by the app (§2 no workers).
#
# Unit (§13): pg_dump + keyring + pepper, age-encrypted, copied off-box.
# Everything host-specific comes from an env file (CUSTOS_BACKUP_ENV, default
# /etc/custos/backup.env) — see deploy/backup/README.md. No secret material is
# ever printed; the plaintext dump exists only inside a 0700 temp dir that is
# removed on exit, success or failure.
set -euo pipefail

ENV_FILE="${CUSTOS_BACKUP_ENV:-/etc/custos/backup.env}"
# shellcheck source=/dev/null
[ -r "$ENV_FILE" ] || { echo "backup: env file $ENV_FILE missing" >&2; exit 1; }
. "$ENV_FILE"

: "${CUSTOS_STACK_DIR:?set CUSTOS_STACK_DIR in $ENV_FILE}"
: "${BACKUP_DIR:?set BACKUP_DIR in $ENV_FILE}"
: "${AGE_RECIPIENT:?set AGE_RECIPIENT (age public key) in $ENV_FILE}"
SECRETS_DIR="${SECRETS_DIR:-$CUSTOS_STACK_DIR/secrets}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
OFFBOX_TARGET="${OFFBOX_TARGET:-}"
# optional dedicated key for the off-box leg (a backup push key, not a login key)
OFFBOX_SSH_KEY="${OFFBOX_SSH_KEY:-}"
OFFBOX_SSH_PORT="${OFFBOX_SSH_PORT:-22}"

for tool in docker age rsync tar sha256sum; do
  command -v "$tool" >/dev/null || { echo "backup: $tool not installed" >&2; exit 1; }
done
[ -d "$CUSTOS_STACK_DIR" ] || { echo "backup: stack dir missing" >&2; exit 1; }
[ -r "$SECRETS_DIR/keyring" ] && [ -r "$SECRETS_DIR/pepper" ] || {
  echo "backup: keyring/pepper not readable in $SECRETS_DIR" >&2; exit 1; }
mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"

compose() { docker compose --project-directory "$CUSTOS_STACK_DIR" -f "$CUSTOS_STACK_DIR/$COMPOSE_FILE" "$@"; }
DB="$(compose ps -q db)"
APP="$(compose ps -q app)"
# only the db is required: a crashed app must never block the backup itself
[ -n "$DB" ] || { echo "backup: db container not running" >&2; exit 1; }

TS="$(date -u +%Y%m%dT%H%M%SZ)"
# sweep plaintext left by a run that died before its EXIT trap (SIGKILL, power
# loss); the age threshold keeps a concurrently running backup's work dir
find "$BACKUP_DIR" -maxdepth 1 -name '.work-*' -mmin +720 -exec rm -rf {} +
# the plaintext dump/keyring/pepper live on the BACKUP volume's filesystem,
# not in /tmp (which may be a small tmpfs): same disk as the encrypted output
WORK="$(mktemp -d "$BACKUP_DIR/.work-XXXXXX")"; chmod 700 "$WORK"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

# pg_dump runs INSIDE the db container: client and server versions match by
# construction, and the local socket needs no password on the command line.
docker exec "$DB" pg_dump -U custos -Fc custos > "$WORK/dump"
[ -s "$WORK/dump" ] || { echo "backup: empty dump" >&2; exit 1; }
cp "$SECRETS_DIR/keyring" "$WORK/keyring"
cp "$SECRETS_DIR/pepper" "$WORK/pepper"
chmod 600 "$WORK/keyring" "$WORK/pepper"
DUMP_SHA="$(sha256sum "$WORK/dump" | cut -d' ' -f1)"
DUMP_SIZE="$(stat -c %s "$WORK/dump")"
printf '{"ts":"%s","dump_sha256":"%s","dump_size":%s}\n' "$TS" "$DUMP_SHA" "$DUMP_SIZE" > "$WORK/manifest.json"

OUT="$BACKUP_DIR/custos-backup-$TS.tar.age"
# never leave a half-written file under the final name: encrypt to .partial,
# then rename only on success
tar -cf - -C "$WORK" dump keyring pepper manifest.json | age -r "$AGE_RECIPIENT" -o "$OUT.partial"
chmod 600 "$OUT.partial"
mv "$OUT.partial" "$OUT"
AGE_SHA="$(sha256sum "$OUT" | cut -d' ' -f1)"
AGE_SIZE="$(stat -c %s "$OUT")"

OFFBOX=no
if [ -n "$OFFBOX_TARGET" ]; then
  RSYNC_RSH="ssh -p $OFFBOX_SSH_PORT -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
  if [ -n "$OFFBOX_SSH_KEY" ]; then
    RSYNC_RSH="$RSYNC_RSH -i $OFFBOX_SSH_KEY -o IdentitiesOnly=yes"
  fi
  rsync -a --checksum --chmod=F600 -e "$RSYNC_RSH" "$OUT" "$OFFBOX_TARGET"
  OFFBOX=yes
fi

# The stamp is written by the HOST, never by the app — and only AFTER the
# off-box copy succeeded: a stamp that predates a failed push would tell the
# console "backed up" while the only copy is on the box that might die.
STAMP="$WORK/backup-stamp.json"
printf '{"ts":"%s","sha256":"%s","size":%s,"offbox":"%s"}\n' "$TS" "$AGE_SHA" "$AGE_SIZE" "$OFFBOX" > "$STAMP"
chmod 600 "$STAMP"
if [ -n "$APP" ]; then
  # rename inside the container: docker cp truncates in place, and the app
  # must never read a half-written stamp
  docker cp "$STAMP" "$APP:/var/lib/custos/backup-stamp.json.tmp"
  docker exec -u 0 "$APP" sh -c 'chown 10001:10001 /var/lib/custos/backup-stamp.json.tmp && mv /var/lib/custos/backup-stamp.json.tmp /var/lib/custos/backup-stamp.json'
else
  echo "backup: app container not running; stamp not written" >&2
fi

# Retention prunes only after the copy is safely elsewhere (or when no
# off-box target is configured at all — then local copies are the only ones).
# Interrupted runs also leave .partial archives: prune those too, older than
# a day so a concurrent run's in-flight file survives.
find "$BACKUP_DIR" -maxdepth 1 \( -name 'custos-backup-*.tar.age' -mtime "+$RETENTION_DAYS" -o -name 'custos-backup-*.tar.age.partial' -mmin +1440 \) -delete

echo "backup ok ts=$TS size=$AGE_SIZE offbox=$OFFBOX sha256=$AGE_SHA"
