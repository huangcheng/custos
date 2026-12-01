# Custos backups (host tooling, §13 / spec rev 52)

The app never backs itself up (§2: no workers). This directory ships the host
side: one script, two systemd units. Everything host-specific lives in an env
file on the host — nothing here names a machine.

## What one backup contains

`pg_dump -Fc` (run **inside** the db container, so client and server versions
match) + the **keyring** (every version — append-only) + the **pepper**, tarred
with a manifest and **age-encrypted** to a recipient you control. The dump is
sensitive: it carries cleartext item names, notes, plain fields and the audit
ledger. Encrypt before it leaves the box; treat the `.age` like the keyring.

**The age identity must live off-box too.** A backup whose only decryption key
sits on the box it protects is not a backup. Keep the identity on a second
host you control and on your own device; the runbook below says which is which.

**What age does and does not give you.** Recipient encryption is confidential
and tamper-evident (the ciphertext authenticates), but the recipient key is
public by design: anyone holding it can *encrypt* a fake backup to you.
Provenance comes from the push channel (ssh to a host you control) and from
the drill — the manifest's dump sha is checked on restore, and a planted
archive would have to carry a coherent dump + keyring + pepper to pass it.
Treat an unexpected `.age` file as untrusted until the drill opens it.

## Install (generic shape)

```sh
# 1. tooling
install -d /usr/local/lib/custos
install -m 755 deploy/backup/custos-backup.sh /usr/local/lib/custos/
install -m 644 deploy/backup/README.md /usr/local/lib/custos/
install -m 644 deploy/backup/custos-backup.service /etc/systemd/system/
install -m 644 deploy/backup/custos-backup.timer /etc/systemd/system/

# 2. an age keypair (once). Public key → the encrypting host; identity →
#    OFF-BOX hosts and your own device, 0600, never in a repo.
age-keygen -o /root/.config/custos-backup/identity.txt   # on the encrypting host
# copy identity.txt to the restore host(s) and your device; keep the public
# key (the "age1…" line) for the env file below.

# 3. env file (0600)
install -d /etc/custos
cat > /etc/custos/backup.env <<'EOF'
CUSTOS_STACK_DIR=<compose project dir>
SECRETS_DIR=<compose project dir>/secrets
BACKUP_DIR=<local dir for encrypted copies>
AGE_RECIPIENT=age1<public key>
OFFBOX_TARGET=<user@host:/dir/>     # optional but strongly recommended
OFFBOX_SSH_KEY=<path to a dedicated push key>   # optional; else the default ssh identity
OFFBOX_SSH_PORT=22                              # the off-box host's ssh port
RETENTION_DAYS=14
EOF
chmod 600 /etc/custos/backup.env

# 4. run once by hand, then enable the timer
/usr/local/lib/custos/custos-backup.sh
systemctl daemon-reload
systemctl enable --now custos-backup.timer
```

The script exits non-zero on any failure; `journalctl -u custos-backup` is the
alert channel, and the console's Maintenance card shows the last stamp's age
(ok < 26 h, warn < 50 h, fail older or none). The stamp (`backup-stamp.json` in
the app's data dir) is written by this script, never by the app — only the host
knows whether the encrypted and off-box copies succeeded.

## Restore drill — run at every release

```sh
scripts/restore_drill.sh <path-to-custos-backup-*.tar.age> <path-to-age-identity>
```

Spins a throwaway stack, decrypts, restores the dump, writes the keyring and
pepper, starts the app, and opens one sealed field through the vault — the
§13 verification without operator credentials. It never touches a production
DSN (the stack is a fresh compose project on a random port). A backup that has
never been restored is a hope, not a backup. The plaintext work dir defaults
to `$TMPDIR`/`/tmp`; set `CUSTOS_DRILL_DIR` to a real disk for
production-sized dumps (tmpfs may be too small).

## Full restore (real incident)

1. Load the dump into a fresh database; restore the pepper and a keyring
   containing **every version the dump references** (the backup's keyring copy
   is append-only for exactly this reason).
2. Start; startup validation refuses missing versions (§4) — never silent.
3. Verify by reading one known item (the drill does this automatically).
4. **Post-restore credential reset is mandatory** (§13): an older dump
   resurrects revoked keys/tokens and consumed recovery codes — revoke every
   agent key and operator token in the restored database (or rotate the
   pepper), invalidate sessions, re-issue recovery codes, audit the reset.
