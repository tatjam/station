My personal station website, made with Rust and a very lightweight HTMX, Pico.css frontend.

Rust code is under GPL3, HTML files are released to the public domain. The stylesheet is based on a comment on Pico.css issues by Paul-Louis Pröve [(Link)](https://github.com/picocss/pico/discussions/482#discussioncomment-9043725).

See [DEPLOYMENT.md](DEPLOYMENT.md) for the deployment and secret/password migration procedure (fish locally, bash on the server).

## At-rest encryption

Secrets are encrypted with ChaCha20-Poly1305 using a 256-bit key that is baked
into the binary at build time. The key is read from (in order):

1. `STATION_ENCRYPTION_KEY` (64 hex characters)
2. `STATION_ENCRYPTION_KEY_FILE` (path to a 64-hex or 32-byte raw key)
3. `encryption.key` in the repo root (gitignored; 64 hex characters)

Release builds fail if no key is provided. Debug builds without a key use a
generated key under `target/dev-encryption.key`. **Do not commit the key.**

Encrypt and decrypt secret files with the same binary:

```sh
./station encrypt-file .env
./station decrypt-file .env
```

Of course, because the key is stored in the binary, the encrypted files are still critical
to keep well protected and rotate in case of leak. This merely prevents trivial `.env` scrappers
from getting credentials or atleast slows them down a bit.

The server transparently decrypts `.env` (or `.env.enc`) in memory and decrypts
the chisel key/auth JSON to a private `/dev/shm` directory for chisel (removed
on exit/restart).

Vault database files use a separate key derived from the login password with
Argon2id, bound to the salt in the stored `LOGIN_PASSWORD` hash. The derived key
exists only in server memory after login: logging out or restarting the server
requires logging in again before the vault can be unlocked. Plaintext and older
build-key-encrypted vault rows are migrated to the password-derived key after a
successful login. Changing `LOGIN_PASSWORD` changes the vault key, so decrypt or
migrate existing vault files before rotating the password.
