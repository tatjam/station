My personal station website, made with Rust and a very lightweight HTMX, Pico.css frontend.

Rust code is under GPL3, HTML files are released to the public domain. The stylesheet is based on a comment on Pico.css issues by Paul-Louis Pröve [(Link)](https://github.com/picocss/pico/discussions/482#discussioncomment-9043725).

## At-rest encryption

Secrets are encrypted with ChaCha20-Poly1305 using a 256-bit key that is baked
into the binary at build time. The key is read from (in order):

1. `STATION_ENCRYPTION_KEY` (64 hex characters)
2. `STATION_ENCRYPTION_KEY_FILE` (path to a 64-hex or 32-byte raw key)
3. `encryption.key` in the repo root (gitignored; 64 hex characters)

Release builds fail if no key is provided. Debug builds without a key use a
generated key under `target/dev-encryption.key`. **Do not commit the key.**

Encrypt secret files in place on the server with the same binary:

```sh
./station encrypt-file .env chisel.key user.json
```

The server transparently decrypts `.env` (or `.env.enc`) in memory, decrypts
the chisel key/auth JSON to a private `/dev/shm` directory for chisel (removed
on exit/restart), and encrypts vault database uploads at rest. Existing plaintext
vault rows are encrypted on startup. Use `decrypt-file` to reverse the operation
for editing.
