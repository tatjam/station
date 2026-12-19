# Deployment and secret migration

This guide assumes:

- `encryption.key` already exists in the repo root
- `cargo build --release --target x86_64-unknown-linux-musl` has already produced `target/x86_64-unknown-linux-musl/release/station`
- You are willing to discard the existing vault contents (optional!)
- After the first new vault upload, do not change `LOGIN_PASSWORD` again unless you preserve or re-encrypt the vault.

# Generate the `LOGIN_PASSWORD` hash (local)

```bash
cd extra
uv run password_hasher.py
```

(Remember to save the plaintext in a password manager!)

# Generate the .env

Create a copy of testing.env, and modify all the values to your actual deployment. Notably:
- DB_PASSWORD is stored in plaintext
- LOGIN_PASSWORD is the hash generated previously. Place it between single quotes `'like-this'`.
- SMTP_PASSWORD is stored in plaintext

# Encrypt the .env

Note, this will overwrite the `.env` file with the encrypted version using the private key in the binary!

```bash
./station encrypt-file /path/to/.env
```

# Generate chisel key and credentials

Use chisel binary to generate a private key:

```bash
chisel server --keygen chisel.key
chmod 600 chisel.key
```

Generate two new chisel passwords and rewrite the auth file. The `chisel` user keeps full access and `socks` remains restricted to SOCKS5. The file must look like

```json
{
  "chisel:password": [""],
  "socks:another-password": ["socks"]
}
```

# Encrypt the chisel key and credentials

```bash
./station encrypt-file /path/to/chisel.json
./station encrypt-file /path/to/chisel.key
```

# Deploy the binary and encrypted secrets

```bash
scp target/x86_64-unknown-linux-musl/release/station server:/path/to/station
scp /path/to/chisel.json server:/path/to/chisel.json
scp /path/to/chisel.key server:/path/to/chisel.key
scp /path/to/.env server:/path/to/.env
# (ssh into the server)
chmod 700 /path/to/station
chmod 600 /path/to/chisel.json
chmod 600 /path/to/chisel.key
chmod 600 /path/to/.env
```

(Also deploy the chisel binary, usually just copy it directly. This one is not as critical as it contains no secrets).

# Database migration

Connect to the DB and run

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

-- WARNING: Disable the next line if you want to keep the vault and have station
-- opportunistically encrypt it.
DELETE FROM vault;

-- Invalidate sessions
DELETE FROM tower_sessions.session;

COMMIT;
```

# Verify data is stored encrypted

Start station using its normal process manager and check the logs for:

- successful DB connection;
- no warnings that `.env` or chisel secrets are stored in plaintext;
- no chisel startup errors;
- no vault migration errors.

(You can also check all files to see they are encrypted blobs).

Log in with the new password. Because the vault was cleared, there is no legacy
vault data to migrate. Upload a non-critical test file through the site, then verify via the DB client:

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

