# Deployment and secret migration (fish shell)

This guide assumes:

- you use the fish shell;
- `encryption.key` already exists in the repo root;
- `cargo build --release` has already produced `target/release/station`;
- you are willing to discard the existing vault contents.

Commands marked **local** run on the build machine; commands marked **server**
run on the deployed machine. Replace `APP_DIR` with the server app path, for
example `/home/tatjam/station`.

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

```fish
set -g APP_DIR /home/tatjam/station
cd "$APP_DIR"

mkdir -p ~/station-secrets-backup
chmod 700 ~/station-secrets-backup
cp -p .env ~/station-secrets-backup/.env.old
```

The chisel paths are stored in `.env`. Read them without sourcing `.env`:

```fish
function dotenv_get --argument-names key file
    set -l line (string match -r -- "^$key=.*" < "$file" | tail -n 1)
    if test -z "$line"
        return 1
    end
    set -l value (string replace -r -- "^$key=" "" $line)
    string trim --chars "'\"" -- $value
end

set -g chisel_key (dotenv_get CHISEL_KEY .env)
set -g chisel_auth (dotenv_get CHISEL_AUTHFILE .env)

cp -p "$chisel_key" ~/station-secrets-backup/chisel.key.old
cp -p "$chisel_auth" ~/station-secrets-backup/users.json.old
```

The `dotenv_get` helper is defined for the current fish session. If you open a
new shell before encrypting secrets, re-run the helper definition above.

## 4. Put the new password hash in `.env` (server)

With the service stopped and `.env` still plaintext:

```fish
cd "$APP_DIR"
nano .env
```

Replace the `LOGIN_PASSWORD` line with the new PHC string. Use single quotes
because the hash contains `$` characters:

```dotenv
LOGIN_PASSWORD='$argon2id$v=19$m=19456,t=3,p=1$...'
```

Confirm there is exactly one `LOGIN_PASSWORD` line:

```fish
grep -c '^LOGIN_PASSWORD=' .env
```

If `.env` was already encrypted earlier, decrypt it first with the new binary
and leave it plaintext until the chisel and secret steps below have been
completed:

```fish
./station decrypt-file .env
# edit .env; do not re-encrypt until section 7
```

## 5. Regenerate the chisel server key and credentials (server)

Do this after updating `.env` and before encrypting it. The service must be
stopped. Load the paths from the still-plaintext `.env`:

```fish
cd "$APP_DIR"

function dotenv_get --argument-names key file
    set -l line (string match -r -- "^$key=.*" < "$file" | tail -n 1)
    if test -z "$line"
        return 1
    end
    set -l value (string replace -r -- "^$key=" "" $line)
    string trim --chars "'\"" -- $value
end

set -g chisel_cmd (dotenv_get CHISEL_CMD .env)
set -g chisel_key (dotenv_get CHISEL_KEY .env)
set -g chisel_auth (dotenv_get CHISEL_AUTHFILE .env)
```

Generate a completely new chisel server key. Chisel writes a new `ck-...` chunk
and exits; the station code accepts this key format.

```fish
rm -f "$chisel_key.new"
$chisel_cmd server --keygen "$chisel_key.new"
chmod 600 "$chisel_key.new"
mv "$chisel_key.new" "$chisel_key"
```

If `$chisel_cmd` is not directly executable in fish, invoke the chisel binary
explicitly instead, for example:

```fish
chisel server --keygen "$chisel_key.new"
```

Generate two new random chisel passwords and rewrite the auth file. The old
`chisel.json` had empty passwords for both users. The `chisel` user keeps full
access; `socks` remains restricted to SOCKS5.

```fish
set -g chisel_pass (openssl rand -hex 24)
set -g socks_pass (openssl rand -hex 24)

printf '{\n  "chisel:%s": [""],\n  "socks:%s": ["socks"]\n}\n' "$chisel_pass" "$socks_pass" > "$chisel_auth.new"
chmod 600 "$chisel_auth.new"
mv "$chisel_auth.new" "$chisel_auth"

printf 'chisel:%s\nsocks:%s\n' "$chisel_pass" "$socks_pass"
```

Store both printed credentials in your password manager. They are not shown
again unless you print the auth file.

If the station was previously killed or crashed, remove stale decrypted chisel
temporary directories while the service is stopped:

```fish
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

```fish
cd "$APP_DIR"
chmod 755 /tmp/station.new
mv /tmp/station.new ./station
```

## 7. Encrypt `.env` and chisel secrets (server)

The binary contains the same build-time key as `encryption.key`. Run:

```fish
cd "$APP_DIR"
set -g chisel_key (dotenv_get CHISEL_KEY .env)
set -g chisel_auth (dotenv_get CHISEL_AUTHFILE .env)

./station encrypt-file .env "$chisel_key" "$chisel_auth"
```

Expected output:

```text
Encrypted .env
Encrypted <chisel key path>
Encrypted <chisel authfile path>
```

Verify all files carry the `STNENC01` magic header and are private:

```fish
for f in .env "$chisel_key" "$chisel_auth"
    printf '%s: ' "$f"
    head -c 8 "$f"
    echo
end

chmod 600 .env "$chisel_key" "$chisel_auth"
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
DELETE FROM tower_sessions;

COMMIT;
```

Confirm the session table name in your DB client first; the default
`tower-sessions-sqlx-store` table is normally `tower_sessions`.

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

```fish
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
