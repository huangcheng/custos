#!/usr/bin/env bash
# Restore drill (§13, spec rev 52): prove a backup actually restores.
#
#   scripts/restore_drill.sh <custos-backup-*.tar.age> <age-identity-file>
#
# CUSTOS_DRILL_DIR overrides where the plaintext work dir lives (default
# $TMPDIR or /tmp, which may be a small tmpfs — point it at a real disk for
# production-sized dumps).
#
# Decrypts into a 0700 temp dir, spins a THROWAWAY compose stack on a random
# port (never a production DSN), restores the dump into its fresh database,
# writes the backed-up keyring + pepper, starts the app, and opens one sealed
# field through the real vault code — the §13 verification without operator
# credentials. Exits non-zero on any failure; the temp dir (plaintext dump,
# keyring, pepper) is removed on exit, success or failure.
set -euo pipefail
cd "$(dirname "$0")/.."

BACKUP="${1:?usage: restore_drill.sh <backup.tar.age> <age-identity>}"
IDENTITY="${2:?usage: restore_drill.sh <backup.tar.age> <age-identity>}"
[ -r "$BACKUP" ] || { echo "drill: backup not readable" >&2; exit 1; }
[ -r "$IDENTITY" ] || { echo "drill: identity not readable" >&2; exit 1; }
for tool in docker age tar sha256sum curl python3; do
  command -v "$tool" >/dev/null || { echo "drill: $tool not installed" >&2; exit 1; }
done

RUN_DIR="$(mktemp -d "${CUSTOS_DRILL_DIR:-${TMPDIR:-/tmp}}/custos-drill-XXXXXX")"
chmod 700 "$RUN_DIR"
PROJECT="custos-drill-$$"
export E2E_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
COMPOSE=(docker compose -p "$PROJECT" --env-file "$RUN_DIR/env" -f deploy/docker-compose.yml)
cleanup() {
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$RUN_DIR"
}
trap cleanup EXIT

echo "== decrypt"
# validate the member list BEFORE extracting: a tar can carry ../ paths, and
# this script runs as whoever invoked it
MEMBERS="$(age -d -i "$IDENTITY" "$BACKUP" | tar -tf - | sort | tr '\n' ' ')"
[ "$MEMBERS" = "dump keyring manifest.json pepper " ] || {
  echo "drill: unexpected archive members: $MEMBERS" >&2; exit 1; }
age -d -i "$IDENTITY" "$BACKUP" | tar -xf - --no-same-owner -C "$RUN_DIR"
for f in dump keyring pepper manifest.json; do
  [ -s "$RUN_DIR/$f" ] || { echo "drill: backup missing $f" >&2; exit 1; }
done
WANT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["dump_sha256"])' "$RUN_DIR/manifest.json")"
GOT="$(sha256sum "$RUN_DIR/dump" | cut -d' ' -f1)"
[ "$WANT" = "$GOT" ] || { echo "drill: dump sha mismatch (manifest $WANT, got $GOT)" >&2; exit 1; }
echo "   dump sha ok"

echo "== throwaway stack"
mkdir -p "$RUN_DIR/secrets"
cp "$RUN_DIR/keyring" "$RUN_DIR/secrets/keyring"
cp "$RUN_DIR/pepper" "$RUN_DIR/secrets/pepper"
PW="$(python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(18)).rstrip(b"=").decode())')"
printf 'postgresql+asyncpg://custos:%s@db:5432/custos\n' "$PW" > "$RUN_DIR/secrets/database-url"
chmod 600 "$RUN_DIR/secrets/"*
# the app image runs as uid 10001; the secrets dir must be readable as that uid
docker run --rm --user 0 -v "$RUN_DIR/secrets:/s" alpine:3 \
  sh -c 'chown 10001:10001 /s /s/* && chmod 600 /s/* && chmod 755 /s' >/dev/null
cat > "$RUN_DIR/env" <<EOF
CUSTOS_DB_PASSWORD=$PW
CUSTOS_SECRETS_DIR=$RUN_DIR/secrets
CUSTOS_TRUSTED_PROXIES=172.16.0.0/12
CUSTOS_PORT=$E2E_PORT
CUSTOS_ALLOWED_ORIGINS=http://localhost:$E2E_PORT
CUSTOS_WEBAUTHN_RP_ID=localhost
EOF

# db first: the dump carries the schema AND alembic_version, so the app must
# not create its own schema before the restore lands.
"${COMPOSE[@]}" up -d db >/dev/null 2>&1
for i in $(seq 1 60); do
  docker exec "$PROJECT-db-1" pg_isready -U custos -h 127.0.0.1 >/dev/null 2>&1 && break
  sleep 1
done
docker exec "$PROJECT-db-1" pg_isready -U custos -h 127.0.0.1 >/dev/null 2>&1 || {
  echo "drill: db never became ready" >&2; exit 1; }
docker exec -i "$PROJECT-db-1" pg_restore -U custos -d custos --no-owner --no-privileges < "$RUN_DIR/dump"
echo "   dump restored"
"${COMPOSE[@]}" up -d --build app >/dev/null 2>&1
for i in $(seq 1 90); do
  curl -fsS -m 2 "http://127.0.0.1:$E2E_PORT/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS -m 5 "http://127.0.0.1:$E2E_PORT/healthz" >/dev/null

echo "== open one sealed field through the vault"
docker exec -i "$PROJECT-app-1" /app/.venv/bin/python - <<'PYEOF'
import asyncio

from sqlalchemy import select

from custos.config import load_settings
from custos.crypto import Vault, parse_keyring
from custos.db.models import Field, Item
from custos.db.session import make_engine, make_session_maker


async def main() -> None:
    settings = load_settings()
    vault = Vault(parse_keyring(settings.keyring_raw))
    engine = make_engine(settings)
    maker = make_session_maker(engine)
    async with maker() as session:
        row = (
            await session.execute(
                select(Field, Item.name)
                .join(Item, Item.id == Field.item_id)
                .where(Field.secret.is_(True))
                .order_by(Field.id)
                .limit(1)
            )
        ).first()
        if row is None:
            raise SystemExit("drill: no sealed field in the restored vault")
        field, item_name = row
        plain = vault.open("field", str(field.id), field.ciphertext, field.key_version)
        if not plain:
            raise SystemExit("drill: opened an empty value")
        print(f"DRILL PASS: opened {item_name}/{field.name} (sealed, k{field.key_version}, {len(plain)} bytes)")
    await engine.dispose()


asyncio.run(main())
PYEOF
echo "== drill complete (throwaway stack removed)"
