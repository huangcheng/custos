#!/usr/bin/env bash
# e2e.sh — API + admin + remote-MCP end-to-end gate (design §11).
# Throwaway postgres + app via compose; fake secrets generated per run.
# Keys are minted through the REAL admin flow (setup → login →
# POST /api/admin/keys); revocation goes through DELETE /api/admin/keys.
set -euo pipefail
cd "$(dirname "$0")/.."

LOG_DIR="/tmp/custos-e2e"
# refuse a squatted log root (shared guard; see scripts/e2e_common.sh)
. scripts/e2e_common.sh
harden_log_dir "$LOG_DIR"
RUN_DIR="$(mktemp -d "$LOG_DIR/run-XXXXXX")"
PROJECT="custos-e2e-$$"
export E2E_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
COMPOSE=(docker compose -p "$PROJECT" --env-file "$RUN_DIR/env" -f deploy/docker-compose.yml)

cleanup() {
  if [ "${E2E_KEEP:-}" = "1" ]; then
    echo "E2E_KEEP=1: stack and run dir preserved ($RUN_DIR)" >&2
    return
  fi
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  if [ "${E2E_FAILED:-0}" = "1" ]; then
    echo "run artifacts preserved: $RUN_DIR" >&2
  else
    rm -rf "$RUN_DIR"
  fi
}
trap cleanup EXIT

fail() { E2E_FAILED=1; echo "E2E FAIL: $1 (artifacts: $RUN_DIR; E2E_KEEP=1 keeps the stack)" >&2; exit 1; }
trap 'E2E_FAILED=1' ERR

echo "== generate throwaway secrets"
make_secrets_dir "$RUN_DIR"
python3 - "$RUN_DIR" <<'PYEOF'
import base64, os, secrets, sys
run = sys.argv[1]
b64url = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
pw = b64url(secrets.token_bytes(18))
with open(f"{run}/secrets/keyring", "w") as f: f.write(f"k1:{b64url(secrets.token_bytes(32))}\n")
with open(f"{run}/secrets/pepper", "w") as f: f.write(b64url(secrets.token_bytes(32)) + "\n")
with open(f"{run}/secrets/database-url", "w") as f:
    f.write(f"postgresql+asyncpg://custos:{pw}@db:5432/custos\n")
for name in ("keyring", "pepper", "database-url"):
    os.chmod(f"{run}/secrets/{name}", 0o600)
# the app container runs as uid 10001: hand ownership over (Linux hosts
# enforce it; Docker Desktop ignores it). Best-effort via a one-shot container.
import subprocess
try:
    subprocess.run(
        ["docker", "run", "--rm", "--user", "0", "-v", f"{run}/secrets:/s",
         "alpine:3", "sh", "-c", "chown 10001:10001 /s /s/* && chmod 600 /s/* && chmod 755 /s"],
        check=True, capture_output=True,
    )
except subprocess.CalledProcessError as exc:
    sys.exit(f"secrets chown failed: {exc.stderr.decode(errors='replace')}")
with open(f"{run}/env", "w") as f:
    f.write(f"CUSTOS_DB_PASSWORD={pw}\nCUSTOS_SECRETS_DIR={run}/secrets\n"
            f"CUSTOS_TRUSTED_PROXIES=172.16.0.0/12\nCUSTOS_PORT={os.environ['E2E_PORT']}\n"
            f"CUSTOS_ALLOWED_ORIGINS=http://127.0.0.1:{os.environ['E2E_PORT']}\n"
            f"CUSTOS_WEBAUTHN_RP_ID=127.0.0.1\n")
PYEOF

echo "== start stack"
"${COMPOSE[@]}" up -d --build > "$RUN_DIR/compose.log" 2>&1 || fail "compose up (see $RUN_DIR/compose.log)"
BASE="http://127.0.0.1:$E2E_PORT"
for i in $(seq 1 60); do
  curl -fsS -m 2 "$BASE/healthz" >/dev/null 2>&1 && break
  sleep 1
  [ "$i" = 60 ] && fail "app did not become healthy"
done

echo "== operator setup (real flow)"
SETUP_CODE=$(docker exec "$PROJECT-app-1" sh -c 'cat /var/lib/custos/setup-code 2>/dev/null || true')
if [ -z "$SETUP_CODE" ]; then fail "setup-code file not provisioned"; fi
curl -fsS -m 10 -X POST "$BASE/api/auth/setup" -H 'content-type: application/json' \
  -d "{\"username\":\"operator\",\"password\":\"cu-test-e2e-password\",\"setup_code\":\"$SETUP_CODE\"}" \
  > /dev/null || fail "setup"
# second setup -> 403
S2=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/auth/setup" \
  -H 'content-type: application/json' \
  -d "{\"username\":\"x\",\"password\":\"cu-test-e2e-password\",\"setup_code\":\"$SETUP_CODE\"}")
[ "$S2" = "403" ] || fail "second setup should 403, got $S2"

echo "== operator login + device hand-off"
LOGIN=$(curl -fsS -m 10 -c "$RUN_DIR/cookies" -X POST "$BASE/api/auth/login" \
  -H 'content-type: application/json' \
  -d '{"username":"operator","password":"cu-test-e2e-password"}')
CSRF=$(printf '%s' "$LOGIN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf_token"])')
DEV=$(curl -fsS -m 10 -X POST "$BASE/api/auth/device" -H 'user-agent: e2e-cli')
DCODE=$(printf '%s' "$DEV" | python3 -c 'import json,sys; print(json.load(sys.stdin)["device_code"])')
APPR=$(curl -fsS -m 10 -b "$RUN_DIR/cookies" -X POST "$BASE/api/auth/device/approve" \
  -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
  -d "{\"device_code\":\"$DCODE\"}")
TCODE=$(printf '%s' "$APPR" | python3 -c 'import json,sys; print(json.load(sys.stdin)["transfer_code"])')
EXCH=$(curl -fsS -m 10 -X POST "$BASE/api/auth/device-exchange" -H 'content-type: application/json' \
  -d "{\"device_code\":\"$DCODE\",\"transfer_code\":\"$TCODE\"}")
printf '%s' "$EXCH" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "csrf_token" in d and len(d["csrf_token"])==43' || fail "device exchange"
# Attempt-cap + re-approval semantics are verified in-process against the real
# DB (the shared 10/min/IP unauth bucket would otherwise throttle the rapid
# exchange attempts; the HTTP happy path above already proved the wire flow).
if ! docker exec -i "$PROJECT-app-1" /app/.venv/bin/python - <<'PYEOF'
import asyncio
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy import select
from custos.config import load_settings
from custos.db.models import OperatorSession
from custos.operator.device import mint_device, approve_device, exchange_device
from custos.operator.sessions import create_session
from custos.errors import AppError

async def main():
    s = load_settings()
    engine = create_async_engine(s.database_url)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as sess:
        row, _ = await create_session(sess)
        await sess.commit()
        sid = row.id
    async with maker() as sess:
        code, _ = await mint_device(sess, ip="203.0.113.99", user_agent="e2e")
        await sess.commit()
    async with maker() as sess:
        row = await sess.get(OperatorSession, sid)
        transfer, _deadline = await approve_device(sess, row, code)
        await sess.commit()
    # re-approval rejected
    async with maker() as sess:
        row = await sess.get(OperatorSession, sid)
        try:
            await approve_device(sess, row, code)
            raise SystemExit("re-approval should fail")
        except AppError as e:
            assert e.code == "conflict", e.code
    # 5 wrong attempts burn the row; 6th (correct) is dead
    for _ in range(5):
        async with maker() as sess:
            try:
                await exchange_device(sess, maker, code, "wrong")
                raise SystemExit("wrong transfer should fail")
            except AppError:
                pass
            await sess.commit()
    async with maker() as sess:
        try:
            await exchange_device(sess, maker, code, transfer)
            raise SystemExit("6th attempt should be dead")
        except AppError:
            pass
    await engine.dispose()
    print("DEVICE-CAP-OK")

asyncio.run(main())
PYEOF
then fail "device attempt-cap"; fi

echo "== mint agent keys through the real admin flow"
step_up() {
  curl -fsS -m 10 -b "$RUN_DIR/cookies" -X POST "$BASE/api/auth/step-up" \
    -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
    -d '{"password":"cu-test-e2e-password"}' \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["step_up_token"])'
}
# rev 39: mint trusts the login — session only, no step-up header
mint_key() { # label
  curl -fsS -m 10 -b "$RUN_DIR/cookies" -X POST "$BASE/api/admin/keys" \
    -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
    -d "{\"label\":\"$1\"}"
}
# rev 38: every key has full access — no mode/scopes anywhere. The three keys
# are identical; the distinct names only let assertions prove cross-key reach.
KEY1_JSON=$(mint_key e2e-first) || fail "mint first"
KEY2_JSON=$(mint_key e2e-second) || fail "mint second"
KEY3_JSON=$(mint_key e2e-third) || fail "mint third"
python3 - "$RUN_DIR/tokens.json" "$KEY1_JSON" "$KEY2_JSON" "$KEY3_JSON" <<'PYEOF'
import json, sys
path, first, second, third = sys.argv[1:5]
first, second, third = json.loads(first), json.loads(second), json.loads(third)
with open(path, "w") as f:
    json.dump({"first": first["token"], "second": second["token"],
               "third": third["token"], "first_key_id": first["key_id"]}, f)
PYEOF
# session-only gate: an operator token can never mint keys (403 before state).
# Token mint itself trusts the login (rev 39): session alone.
CO_JSON=$(curl -fsS -m 10 -b "$RUN_DIR/cookies" -X POST "$BASE/api/admin/tokens" \
  -H "x-csrf-token: $CSRF" -H 'content-type: application/json' \
  -d "{\"label\":\"e2e-co\",\"allow_sensitive\":true,\"expires_at\":\"$(python3 -c 'from datetime import UTC,datetime,timedelta; print((datetime.now(UTC)+timedelta(days=7)).isoformat())')\"}")
CO=$(printf '%s' "$CO_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
# a sensitive mint now needs no step-up: pin that it stays attributable
TAUDIT_MINT=$(curl -fsS -m 10 "$BASE/api/admin/audit?action=token.mint" \
  -H "Authorization: Bearer $CO")
printf '%s' "$TAUDIT_MINT" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert any(x["ok"] and x["detail"].get("allow_sensitive") for x in d["items"]), \
    "token.mint audit must record allow_sensitive"
' || fail "token.mint audit row must record allow_sensitive"
S=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/admin/keys" \
  -H "Authorization: Bearer $CO" -H 'content-type: application/json' \
  -d '{"label":"x"}')
[ "$S" = "403" ] || fail "token mint must 403 session_required, got $S"
# mirror the negative for POST /tokens: with step-up gone, letting an
# allow_sensitive token mint another token is the top escalation path
S=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -X POST "$BASE/api/admin/tokens" \
  -H "Authorization: Bearer $CO" -H 'content-type: application/json' \
  -d "{\"label\":\"x\",\"allow_sensitive\":true,\"expires_at\":\"$(python3 -c 'from datetime import UTC,datetime,timedelta; print((datetime.now(UTC)+timedelta(days=1)).isoformat())')\"}")
[ "$S" = "403" ] || fail "token-mints-token must 403 session_required, got $S"
# masked admin get + audit read via the operator token
MASKED=$(curl -fsS -m 10 "$BASE/api/admin/items" -H "Authorization: Bearer $CO")
printf '%s' "$MASKED" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert "items" in d' || fail "admin list"
AUDIT=$(curl -fsS -m 10 "$BASE/api/admin/audit?action=key.mint" -H "Authorization: Bearer $CO")
printf '%s' "$AUDIT" | python3 -c '
import json, sys
d = json.load(sys.stdin)
minted = {x["detail"].get("key_id") for x in d["items"]}
expected = {json.loads(a)["key_id"] for a in sys.argv[1:4]}
assert expected <= minted, (expected, minted)
' "$KEY1_JSON" "$KEY2_JSON" "$KEY3_JSON" || fail "key.mint audit rows"

echo "== revealable credentials (rev 37)"
RW_KEY_ID_EARLY=$(printf '%s' "$KEY1_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["key_id"])')
# assert both the status AND the closed error code of an explicit capture
assert_err() { # $1 = "<body>\n<status>", $2 = expected status, $3 = expected code
  printf '%s' "$1" | python3 -c '
import json, sys
body, status = sys.stdin.read().rsplit("\n", 1)
assert status == sys.argv[1], f"status {status} != {sys.argv[1]}: {body}"
assert json.loads(body)["code"] == sys.argv[2], body
' "$2" "$3"
}
# the session alone reveals (rev 39: no step-up) -> the exact minted token
REVEALED=$(curl -fsS -m 10 -b "$RUN_DIR/cookies" \
  "$BASE/api/admin/keys/$RW_KEY_ID_EARLY/reveal" -H "x-csrf-token: $CSRF")
printf '%s' "$REVEALED" | python3 -c '
import json, sys
d = json.load(sys.stdin)
minted = json.loads(sys.argv[1])
assert d["token"] == minted["token"], "revealed token differs from minted"
assert d["key_id"] == minted["key_id"]
' "$KEY1_JSON" || fail "key reveal round-trip"
# the reveal is audited (allow_sensitive token reads the audit)
RAUDIT=$(curl -fsS -m 10 "$BASE/api/admin/audit?action=key.reveal" -H "Authorization: Bearer $CO")
printf '%s' "$RAUDIT" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert any(x["ok"] and x["detail"].get("key_id") == sys.argv[1] for x in d["items"]), "key.reveal audit row"
' "$RW_KEY_ID_EARLY" || fail "key.reveal audit row"
# credential reveal is session-only: even an allow_sensitive token -> 403
CO_KEY_ID=$(printf '%s' "$CO_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["key_id"])')
_R=$(curl -s -m 10 -w '\n%{http_code}' \
  "$BASE/api/admin/tokens/$CO_KEY_ID/reveal" -H "Authorization: Bearer $CO")
assert_err "$_R" 403 session_required || fail "token reveal via bearer must be 403 session_required, got $_R"
_R=$(curl -s -m 10 -w '\n%{http_code}' \
  "$BASE/api/admin/keys/$RW_KEY_ID_EARLY/reveal" -H "Authorization: Bearer $CO")
assert_err "$_R" 403 session_required || fail "key reveal via bearer must be 403 session_required, got $_R"
# operator-token reveal round-trip (session alone, rev 39)
TREVEALED=$(curl -fsS -m 10 -b "$RUN_DIR/cookies" \
  "$BASE/api/admin/tokens/$CO_KEY_ID/reveal" \
  -H "x-csrf-token: $CSRF")
printf '%s' "$TREVEALED" | python3 -c '
import json, sys
assert json.load(sys.stdin)["token"] == sys.argv[1], "token reveal round-trip"
' "$CO" || fail "token reveal round-trip"
# the token reveal is audited under its OWN action (not key.reveal)
TAUDIT=$(curl -fsS -m 10 "$BASE/api/admin/audit?action=token.reveal" -H "Authorization: Bearer $CO")
printf '%s' "$TAUDIT" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert any(x["ok"] and x["detail"].get("key_id") == sys.argv[1] for x in d["items"]), "token.reveal audit row"
' "$CO_KEY_ID" || fail "token.reveal audit row"

echo "== assertions"
E2E_COOKIE_JAR="$RUN_DIR/cookies" E2E_CSRF="$CSRF" \
  uv run python - "$BASE" "$RUN_DIR/tokens.json" <<'PYEOF'
import json, subprocess, sys, tempfile, os
import httpx

base, tokens_path = sys.argv[1], sys.argv[2]
tokens = json.load(open(tokens_path))
first = {"Authorization": f"Bearer {tokens['first']}"}
second = {"Authorization": f"Bearer {tokens['second']}"}
third = {"Authorization": f"Bearer {tokens['third']}"}
c = httpx.Client(base_url=base, timeout=15)

def check(cond, msg):
    if not cond:
        print(f"ASSERT FAIL: {msg}", file=sys.stderr); sys.exit(1)

# The shell already logged in and holds the cookie jar + CSRF token; reuse them
# rather than opening a second session (which would race the login limiter).
_cookies = {}
with open(os.environ["E2E_COOKIE_JAR"]) as fh:
    for line in fh:
        if not line.strip():
            continue
        # curl writes HttpOnly cookies as "#HttpOnly_<domain>\t...": the '#'
        # is a prefix on the DOMAIN field, not a comment
        row = line[len("#HttpOnly_"):] if line.startswith("#HttpOnly_") else line
        if row.startswith("#"):
            continue
        parts = row.split("\t")
        if len(parts) == 7:
            _cookies[parts[5]] = parts[6].strip()
_cookie_header = "; ".join(f"{k}={v}" for k, v in _cookies.items())
_csrf = os.environ["E2E_CSRF"]
_admin = httpx.Client(base_url=base, timeout=15)
_admin.cookies.update(_cookies)

def admin_headers():
    return {**_admin_headers_base()}

def _admin_headers_base():
    return {"Cookie": _cookie_header}

def admin_step_up():
    """Session + a fresh single-use step-up token, as the admin plane requires."""
    r = _admin.post("/api/auth/step-up", headers={"x-csrf-token": _csrf},
                    json={"password": "cu-test-e2e-password"})
    check(r.status_code == 200, f"step-up for admin assertions ({r.status_code})")
    return {"Cookie": _cookie_header, "x-csrf-token": _csrf,
            "x-step-up-token": r.json()["step_up_token"]}

# create as read-write agent over REST
r = c.post("/api/items", headers=first, json={"name": "e2e-item", "notes": "n", "fields": [
    {"name": "API_KEY", "secret": True, "value": "cu-test.e2e-secret"},
    {"name": "URL", "secret": False, "value": "https://example.invalid"},
]})
check(r.status_code == 201, "create 201")
etag = r.headers["etag"]
ok = c.put("/api/items/e2e-item", headers={**first, "If-Match": etag},
           json={"notes": "n", "fields": [
               {"name": "API_KEY", "secret": True, "value": "cu-test.e2e-secret"},
               {"name": "URL", "secret": False, "value": "https://example.invalid"}]})
check(ok.status_code == 200 and ok.headers["etag"] == '"2"', "if-match positive")

# every key has full access (rev 38): a second key reads AND writes the
# first key's item; a genuinely missing item still 404s
a = c.get("/api/items/e2e-item", headers=third)
check(a.status_code == 200, "any key reads any item")
w = c.put("/api/items/e2e-item", headers=third,
          json={"notes": "cross-key", "fields": []})
check(w.status_code == 200, "any key writes any item")
m = c.get("/api/items/never-existed", headers=first)
check(m.status_code == 404, "missing item still 404")

# a fresh key can create too (no read-only class exists any more)
r = c.post("/api/items", headers=second, json={"name": "e2e-ro", "fields": []})
check(r.status_code == 201, "any key creates items")

# If-Match conflict
r = c.put("/api/items/e2e-item", headers={**first, "If-Match": '"99"'},
          json={"notes": "", "fields": []})
check(r.status_code == 409, "if-match 409")

# hostile env value round-trips through eval without execution
hostile = "'; touch /tmp/custos-e2e-pwn; echo '"
r = c.patch("/api/items/e2e-item", headers=first, json={"fields": [
    {"name": "HOSTILE", "secret": True, "value": hostile}]})
check(r.status_code == 200, "patch hostile")
env_resp = c.get("/api/items/e2e-item/env", headers=first)
check(env_resp.status_code == 200, "env 200")
env_out = env_resp.text
with tempfile.TemporaryDirectory() as td:
    marker = f"{td}/pwn"
    script = env_out.replace("/tmp/custos-e2e-pwn", marker) + '\nprintf %s "$HOSTILE"'
    res = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
    check(res.stdout == hostile.replace("/tmp/custos-e2e-pwn", marker), "eval round-trip")
    check(not os.path.exists(marker), "no execution")

# soft-delete hides; upsert on deleted -> 409
r = c.delete("/api/items/e2e-item", headers=first)
check(r.status_code == 204, "delete 204")
check(c.get("/api/items/e2e-item", headers=first).status_code == 404, "deleted hidden")
r = c.put("/api/items/e2e-item?upsert=1", headers=first, json={"notes": "", "fields": []})
check(r.status_code == 409, "upsert-on-deleted 409")

# caps: 413 on oversize value
r = c.post("/api/items", headers=first, json={"name": "e2e-big", "fields": [
    {"name": "K", "secret": False, "value": "x" * (16 * 1024 + 1)}]})
check(r.status_code == 413, "value cap 413")

# uniform 401
r1 = c.get("/api/items", headers={"Authorization": "Bearer garbage"})
r2 = c.get("/api/items", headers={"Authorization": "Bearer cu-000000000000." + "A" * 43})
check(r1.status_code == r2.status_code == 401 and r1.content == r2.content, "uniform 401")

# --- assertions §11 names that no earlier block covered -------------------

# restore recovers a soft-deleted item for agents (the containment reversal).
# Create + delete first so the restore has something to act on.
r = c.post("/api/items", headers=first, json={"name": "e2e-restore", "notes": "", "fields": [
    {"name": "K", "secret": True, "value": "cu-test.restore-v1"}]})
check(r.status_code == 201, "create for restore")
check(c.delete("/api/items/e2e-restore", headers=first).status_code == 204, "soft-delete for restore")
check(c.get("/api/items/e2e-restore", headers=first).status_code == 404, "deleted item hidden")
r = c.post("/api/admin/items/e2e-restore/restore", headers=admin_step_up())
check(r.status_code == 200, f"restore 200 (got {r.status_code}: {r.text[:120]})")
r = c.get("/api/items/e2e-restore", headers=first)
check(r.status_code == 200, "restored item visible to agents again")

# history survives a field overwrite AND an item soft-delete
c.post("/api/items", headers=first, json={"name": "e2e-hist", "notes": "", "fields": [
    {"name": "K", "secret": True, "value": "cu-test.hist-v1"}]})
c.put("/api/items/e2e-hist", headers=first, json={"notes": "", "fields": [
    {"name": "K", "secret": True, "value": "cu-test.hist-v2"}]})
hist = c.get("/api/admin/items/e2e-hist/history", headers=admin_headers())
check(hist.status_code == 200 and len(hist.json()["items"]) >= 1, "history survives overwrite")
check("cu-test.hist-v1" not in hist.text, "history metadata carries no value")
c.delete("/api/items/e2e-hist", headers=first)
hist2 = c.get("/api/admin/items/e2e-hist/history", headers=admin_headers())
check(hist2.status_code == 200 and len(hist2.json()["items"]) >= 1,
      "history survives the item soft-delete")

# rev 41 split: mutations keep the step-up, secret reads do not.
# (Gate-before-materialisation with a CORRUPT field is covered by
# tests/test_admin_items.py::test_hazardous_gate_fires_before_materialisation;
# nothing in this script is corrupted.)
_r = c.post("/api/admin/items/e2e-hist/restore",
            headers={**admin_headers(), "x-csrf-token": _csrf})
check(_r.status_code == 401 and _r.json().get("code") == "step_up_required",
      f"restore without a step-up is 401 step_up_required (got {_r.status_code}: {_r.text[:100]})")
_r = c.get("/api/admin/items/e2e-hist/reveal", headers=admin_headers())
check(_r.status_code == 200 and "cu-test.hist-v2" in _r.text,
      "session-only reveal returns the value with no step-up (rev 41)")
# with the prompt gone the audit row is the only record of who read a value
_aud = c.get("/api/admin/audit?action=reveal&item=e2e-hist", headers=admin_headers())
check(_aud.status_code == 200 and any(
    x.get("ok") and x.get("actor_kind") == "operator_session"
    for x in _aud.json()["items"]),
      "the session-only reveal is audited with the operator identity (rev 41)")

# the four item caps each yield 413 over HTTP
for label, body, want in [
    ("value cap", {"name": "e2e-cap1", "fields": [
        {"name": "K", "secret": False, "value": "x" * (16 * 1024 + 1)}]}, 413),
    ("notes cap", {"name": "e2e-cap2", "notes": "n" * (4 * 1024 + 1), "fields": []}, 413),
    ("field count", {"name": "e2e-cap3", "fields": [
        {"name": f"F{i}", "secret": False, "value": "v"} for i in range(33)]}, 413),
]:
    r = c.post("/api/items", headers=first, json=body)
    check(r.status_code == want, f"{label} -> {want}, got {r.status_code}")

print("REST ASSERTIONS OK")
PYEOF
echo "== remote MCP path (real client over Streamable HTTP)"
uv run python - "$BASE" "$RUN_DIR/tokens.json" <<'PYEOF'
import anyio, json, sys
import httpx2
from contextlib import AsyncExitStack
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

base, tokens_path = sys.argv[1], sys.argv[2]
tokens = json.load(open(tokens_path))

def check(cond, msg):
    if not cond:
        print(f"ASSERT FAIL: {msg}", file=sys.stderr); sys.exit(1)

class _HttpTransportCM:
    def __init__(self, token):
        self.token = token

    async def __aenter__(self):
        self._stack = AsyncExitStack()
        await self._stack.__aenter__()
        http = await self._stack.enter_async_context(httpx2.AsyncClient(
            base_url=base, headers={"Authorization": f"Bearer {self.token}"}))
        return await self._stack.enter_async_context(
            streamable_http_client(f"{base}/mcp", http_client=http))

    async def __aexit__(self, *exc):
        return await self._stack.__aexit__(*exc)


async def with_client(token, fn):
    async with Client(_HttpTransportCM(token)) as client:
        return await fn(client)

async def main():
    async def flow(client):
        r = await client.call_tool("custos_put_item", {
            "name": "e2e-mcp", "notes": "", "fields": [
                {"name": "K", "secret": True, "value": "cu-test.mcp-e2e"}]})
        check(not r.is_error, "mcp upsert create")
        g = await client.call_tool("custos_get_item", {"name": "e2e-mcp"})
        check("cu-test.mcp-e2e" in str(g.content), "mcp get round-trip")
        r = await client.call_tool("custos_put_item", {
            "name": "e2e-mcp", "notes": "x", "fields": [
                {"name": "K", "secret": True, "value": "cu-test.mcp-e2e-2"}]})
        check(not r.is_error, "mcp upsert replace")
        listing = await client.call_tool("custos_list_items", {})
        check("e2e-mcp" in str(listing.content), "mcp list")
        d = await client.call_tool("custos_delete_item", {"name": "e2e-mcp"})
        check(not d.is_error, "mcp delete")
    await with_client(tokens["first"], flow)

    # every key has full authority via MCP too (rev 38)
    async def second_flow(client):
        r = await client.call_tool("custos_put_item",
                                   {"name": "e2e-mcp-second", "notes": "", "fields": []})
        check(not r.is_error, "second key writes via MCP")
    await with_client(tokens["second"], second_flow)
    print("MCP ASSERTIONS OK")

anyio.run(main)
PYEOF
echo "== revoke bites on the next MCP request (real admin revoke)"
BEFORE_AUTHFAIL=$(docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM auth_events WHERE kind='agent_auth' AND NOT ok;")
BEFORE_AUDITFAIL=$(docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM audit WHERE action='auth.failure' AND ok=false;")
RW_KEY_ID=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["first_key_id"])' "$RUN_DIR/tokens.json")
# rev 39 split: mint/reveal are session-only, revoke KEEPS the step-up —
# prove the negative half for both credential kinds, with the closed code
# (a bare 401 could also be a dead session and would prove nothing)
_REV=$(curl -s -m 10 -w '\n%{http_code}' -b "$RUN_DIR/cookies" \
  -X DELETE "$BASE/api/admin/keys/$RW_KEY_ID" -H "x-csrf-token: $CSRF")
assert_err "$_REV" 401 step_up_required \
  || fail "key revoke without step-up must be 401 step_up_required, got $_REV"
CO_REVOKE_ID="$CO_KEY_ID"  # same token, one extraction (defined above)
_REV=$(curl -s -m 10 -w '\n%{http_code}' -b "$RUN_DIR/cookies" \
  -X DELETE "$BASE/api/admin/tokens/$CO_REVOKE_ID" -H "x-csrf-token: $CSRF")
assert_err "$_REV" 401 step_up_required \
  || fail "token revoke without step-up must be 401 step_up_required, got $_REV"
SU=$(step_up)
REV=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -b "$RUN_DIR/cookies" \
  -X DELETE "$BASE/api/admin/keys/$RW_KEY_ID" \
  -H "x-csrf-token: $CSRF" -H "x-step-up-token: $SU")
[ "$REV" = "204" ] || fail "admin revoke, got $REV"
uv run python - "$BASE" "$RUN_DIR/tokens.json" <<'PYEOF'
import anyio, json, sys
import httpx2
base, tokens_path = sys.argv[1], sys.argv[2]
tokens = json.load(open(tokens_path))
async def main():
    async with httpx2.AsyncClient(base_url=base,
            headers={"Authorization": f"Bearer {tokens['first']}"}) as http:
        r = await http.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                                          "method": "tools/list", "params": {}})
        if r.status_code != 401:
            print(f"ASSERT FAIL: revoked key got {r.status_code}", file=sys.stderr)
            sys.exit(1)
    print("REVOCATION OK")
anyio.run(main)
PYEOF
AFTER_AUTHFAIL=$(docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM auth_events WHERE kind='agent_auth' AND NOT ok;")
[ "$AFTER_AUTHFAIL" -gt "$BEFORE_AUTHFAIL" ] || fail "MCP gate auth-failure ledger delta"
AFTER_AUDITFAIL=$(docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM audit WHERE action='auth.failure' AND ok=false;")
[ "$AFTER_AUDITFAIL" -gt "$BEFORE_AUDITFAIL" ] || fail "MCP gate auth.failure audit delta"

echo "== audit rows exist for the specific writes/auth performed"
docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM audit WHERE item_name='e2e-item' AND action IN ('create','put','patch','delete');" \
  | grep -qv '^0$' || fail "e2e-item write audit rows"
docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM audit WHERE item_name='e2e-mcp' AND action IN ('create','put','delete');" \
  | grep -qv '^0$' || fail "e2e-mcp write audit rows"
docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM auth_events WHERE kind='agent_auth' AND NOT ok;" \
  | grep -qv '^0$' || fail "auth failure ledger rows"
# MCP-path auth failure verified by the before/after deltas above
# admin-plane write masking: no secret value in any admin item response
MASKED_ITEM=$(curl -fsS -m 10 "$BASE/api/admin/items/e2e-mcp" -H "Authorization: Bearer $CO")
if printf '%s' "$MASKED_ITEM" | grep -q 'cu-test.mcp-e2e'; then
  fail "masked admin get leaked a secret"
fi
# key.revoke audited through the real flow
docker exec "$PROJECT-db-1" psql -U custos -d custos -tAc \
  "SELECT count(*) FROM audit WHERE action='key.revoke';" \
  | grep -qv '^0$' || fail "key.revoke audit row"

echo "== backup stamp endpoint (rev 52): null without a stamp, age with one, null when malformed"
S=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "$BASE/api/admin/backup")
[ "$S" = "401" ] || fail "backup endpoint must require admin auth, got $S"
B0=$(curl -fsS -m 10 "$BASE/api/admin/backup" -H "Authorization: Bearer $CO")
printf '%s' "$B0" | grep -q '"stamp": *null' || fail "backup endpoint without a stamp must read null"
TS=$(date -u +%Y%m%dT%H%M%SZ)
SHA=$(python3 -c "print('a'*64)")
docker exec -i "$PROJECT-app-1" sh -c "printf '{\"ts\":\"$TS\",\"sha256\":\"$SHA\",\"size\":1234}\n' > /var/lib/custos/backup-stamp.json"
B1=$(curl -fsS -m 10 "$BASE/api/admin/backup" -H "Authorization: Bearer $CO")
printf '%s' "$B1" | grep -q "\"sha256\": *\"$SHA\"" || fail "backup stamp sha not echoed"
AGE=$(printf '%s' "$B1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["stamp"]["age_seconds"])')
[ "$AGE" -ge 0 ] && [ "$AGE" -le 120 ] || fail "fresh stamp age must be ~0, got $AGE"
# a stale stamp reports its real age (the console's warn/fail branches read it)
OLD_TS=$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.UTC)-datetime.timedelta(hours=30)).strftime("%Y%m%dT%H%M%SZ"))')
docker exec -i "$PROJECT-app-1" sh -c "printf '{\"ts\":\"$OLD_TS\",\"sha256\":\"$SHA\",\"size\":1234}\n' > /var/lib/custos/backup-stamp.json"
AGE_OLD=$(curl -fsS -m 10 "$BASE/api/admin/backup" -H "Authorization: Bearer $CO" | python3 -c 'import json,sys; print(json.load(sys.stdin)["stamp"]["age_seconds"])')
[ "$AGE_OLD" -ge 107000 ] && [ "$AGE_OLD" -le 109000 ] || fail "30h stamp age wrong: $AGE_OLD"
# malformed in three shapes: not JSON, bad sha, bad size — all null, all 200
for BAD in 'not json' "{\"ts\":\"$TS\",\"sha256\":\"zz\",\"size\":1234}" "{\"ts\":\"$TS\",\"sha256\":\"$SHA\",\"size\":0}"; do
  docker exec -i "$PROJECT-app-1" sh -c "printf '%s\n' '$BAD' > /var/lib/custos/backup-stamp.json"
  CODE=$(curl -s -m 10 -o "$RUN_DIR/backup-bad.json" -w '%{http_code}' "$BASE/api/admin/backup" -H "Authorization: Bearer $CO")
  [ "$CODE" = "200" ] || fail "malformed stamp must stay 200, got $CODE"
  grep -q '"stamp": *null' "$RUN_DIR/backup-bad.json" || fail "malformed stamp must read null"
done
docker exec -i "$PROJECT-app-1" sh -c 'rm -f /var/lib/custos/backup-stamp.json'

echo "E2E PASS (log dir: $LOG_DIR)"