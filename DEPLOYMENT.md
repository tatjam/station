# Deployment and secret migration (local fish, server bash)

This guide assumes:

- your local shell is fish;
- the server shell is bash;
- `encryption.key` already exists in the repo root;
- `cargo build --release` has already produced `target/release/station`;
- you are willing to discard the existing vault contents.

Commands marked **local** run on the build machine and use fish. Commands marked
**server** run on the deployed machine and use bash. The server examples assume
the app lives in `$HOME/station`; adjust `APP_DIR` if needed.

## Important warnings

- Keep a secure offline copy of `encryption.key`. Losing it means losing the
  ability to decrypt `.env`, the chisel secrets, and to rebuild the binary.
- Do not commit `encryption.key` and do not copy it to the server when deploying
  only the built binary.
- Changing `LOGIN_PASSWORD` changes the vault encryption key. Because this guide
  deletes the vault, that is intentional here.
- After the first new vault upload, do not change `LOGIN_PASSWORD` again unless
  you preserve or re-encrypt the vault.

## 1. Back up the encryption key (local)

```fish
set -g BACKUP_DIR ~/station-offline-backup
mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
cp -p encryption.key "$BACKUP_DIR/station-encryption.key"
```

Keep this backup offline and access-restricted.

## 2. Generate the new `LOGIN_PASSWORD` hash (local)

```fish
python3 -m venv /tmp/argon2-venv
/tmp/argon2-venv/bin/pip install -q argon2-cffi

/tmp/argon2-venv/bin/python -c '
from getpass import getpass
from argon2 import PasswordHasher

password = getpass("New station login password: ")
if password != getpass("Repeat password: "):
    raise SystemExit("passwords do not match")

print(PasswordHasher(
    time_cost=3,
    memory_cost=19456,
    parallelism=1,
).hash(password))
'
```

Save the plaintext password in a password manager. Copy the printed PHC string,
which starts with `$argon2id$v=19$...`.

## 3. Stop the old service and back up secrets (server)

Stop the existing station service using its process manager.

Back up the current plaintext files. If possible, copy these backups off the
server and delete the server-side plaintext copies after migration.

```bash
APP_DIR="$HOME/station"
cd "$APP_DIR"

mkdir -p ~/station-secrets-backup
chmod 700 ~/station-secrets-backup
cp -p .env ~/station-secrets-backup/.env.old

set -a
. ./.env
set +a

cp -p "$CHISEL_KEY" ~/station-secrets-backup/chisel.key.old
cp -p "$CHISEL_AUTHFILE" ~/station-secrets-backup/users.json.old
```

## 4. Put the new password hash in `.env` (server)

With the service stopped and `.env` still plaintext:

```bash
cd "$APP_DIR"
nano .env
```

Replace the `LOGIN_PASSWORD` line with the new PHC string. Use single quotes
because the hash contains `$` characters:

```dotenv
LOGIN_PASSWORD='$argon2id$v=19$m=19456,t=3,p=1$...'
```

Confirm there is exactly one `LOGIN_PASSWORD` line:

```bash
grep -c '^LOGIN_PASSWORD=' .env
```

If `.env` was already encrypted earlier, decrypt it first with the new binary
and leave it plaintext until the chisel and secret steps below have been
completed:

```bash
./station decrypt-file .env
# edit .env; do not re-encrypt until section 7
```

## 5. Regenerate the chisel server key and credentials (server)

Do this after updating `.env` and before encrypting it. The service must be
stopped. Load the paths from the still-plaintext `.env`:

```bash
cd "$APP_DIR"

set -a
. ./.env
set +a
```

Generate a completely new chisel server key. Chisel writes a new `ck-...` key
and exits; the station code accepts this key format.

```bash
rm -f "$CHISEL_KEY.new"
"$CHISEL_CMD" server --keygen "$CHISEL_KEY.new"
chmod 600 "$CHISEL_KEY.new"
mv "$CHISEL_KEY.new" "$CHISEL_KEY"
```

If `CHISEL_CMD` is not directly executable, invoke the chisel binary explicitly
instead, for example:

```bash
chisel server --keygen "$CHISEL_KEY.new"
```

Generate two new random chisel passwords and rewrite the auth file. The old
`chisel.json` had empty passwords for both users. The `chisel` user keeps full
access; `socks` remains restricted to SOCKS5.

```bash
chisel_pass="$(openssl rand -hex 24)"
socks_pass="$(openssl rand -hex 24)"

printf '{\n  "chisel:%s": [""],\n  "socks:%s": ["socks"]\n}\n' \
    "$chisel_pass" "$socks_pass" > "$CHISEL_AUTHFILE.new"
chmod 600 "$CHISEL_AUTHFILE.new"
mv "$CHISEL_AUTHFILE.new" "$CHISEL_AUTHFILE"

printf 'chisel:%s\nsocks:%s\n' "$chisel_pass" "$socks_pass"
```

Store both printed credentials in your password manager. They are not shown
again unless you print the auth file.

If the station was previously killed or crashed, remove stale decrypted chisel
temporary directories while the service is stopped:

```bash
ls -ld /dev/shm/.station-chisel-* 2>/dev/null
rm -rf /dev/shm/.station-chisel-*
```

## 6. Deploy the binary (local, then server)

From the build machine:

```fish
scp target/release/station server:/tmp/station.new
```

If you built with a musl target, use
`target/x86_64-unknown-linux-musl/release/station` instead.

On the server, with the service stopped:

```bash
cd "$APP_DIR"
chmod 755 /tmp/station.new
mv /tmp/station.new ./station
```

## 7. Encrypt `.env` and chisel secrets (server)

The binary contains the same build-time key as `encryption.key`. Run:

```bash
cd "$APP_DIR"

set -a
. ./.env
set +a

./station encrypt-file .env "$CHISEL_KEY" "$CHISEL_AUTHFILE"
```

Expected output:

```text
Encrypted .env
Encrypted <chisel key path>
Encrypted <chisel authfile path>
```

Verify all files carry the `STNENC01` magic header and are private:

```bash
for f in .env "$CHISEL_KEY" "$CHISEL_AUTHFILE"; do
    printf '%s: ' "$f"
    head -c 8 "$f"
    echo
done

chmod 600 .env "$CHISEL_KEY" "$CHISEL_AUTHFILE"
```

Remove the plaintext backup copies from the server once the offline copies are
safe.

## 8. Migrate the database (server/third-party DB client)

Connect with your external DB client and run:

```sql
BEGIN;

-- Required schema migration for the current auth code
ALTER TABLE login_stats
    ADD COLUMN IF NOT EXISTS last_failed_at TIMESTAMPTZ;

INSERT INTO login_stats (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;

UPDATE login_stats
SET failed_attempts = 0,
    last_failed_at = NULL
WHERE id = 1;

-- Existing vault contents are intentionally discarded
DELETE FROM vault;

-- Invalidate sessions so old cookies cannot survive the password change
DELETE FROM tower_sessions.session;

COMMIT;
```

`tower-sessions-sqlx-store` creates schema `tower_sessions` with table
`session`. Confirm the table exists in your DB client first if your deployment
is different.

## 9. Start the service and verify (server)

Start station using its normal process manager and check the logs for:

- successful DB connection;
- no warnings that `.env` or chisel secrets are stored in plaintext;
- no chisel startup errors;
- no vault migration errors.

Log in with the new password. Because the vault was cleared, there is no legacy
vault data to migrate. Upload a test file through the site, then verify via the
DB client:

```sql
SELECT name, encode(substring(data FROM 1 FOR 8), 'escape') AS magic
FROM vault;
```

The new row should show `STNENC02`. Download the same file and confirm it
decrypts correctly.

On startup, the chisel server log prints its new fingerprint:

```text
server: Fingerprint <new-fingerprint>
```

Update any chisel clients with the new credentials, and pin the new fingerprint
if your client uses `--fingerprint`:

```bash
chisel client --auth 'chisel:<new-password>' --fingerprint '<new-fingerprint>' ...
```

The `socks` client should use the `socks:<new-password>` credential instead.

## 10. Rollback notes

- Before the first login/upload on the new binary: restore the old binary and
  old secrets from backup. The `login_stats` schema addition is harmless.
- After uploading a new vault file: rows are `STNENC02` and old binaries cannot
  read them. Clear `vault` again before reverting, or keep using the new binary.
- Deleting `tower_sessions` only logs users out; it does not delete application
  data.
