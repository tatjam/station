// Copyright (C) 2026 tatjam
// SPDX-License-Identifier: GPL-3.0-or-later

use std::env;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::crypto;

/// Find and load `.env` (or `.env.enc`), transparently decrypting it in memory.
/// Plaintext `.env` files are still supported for development and migration.
pub fn load_dotenv() -> Result<(), String> {
    let mut dir = env::current_dir().map_err(|e| format!("cannot determine cwd: {}", e))?;
    let mut env_path: Option<PathBuf> = None;

    loop {
        for name in [".env.enc", ".env"] {
            let candidate = dir.join(name);
            if candidate.is_file() {
                env_path = Some(candidate);
                break;
            }
        }
        if env_path.is_some() || !dir.pop() {
            break;
        }
    }

    let Some(path) = env_path else {
        return Ok(());
    };

    let raw = fs::read(&path).map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    let plaintext = if crypto::is_encrypted(&raw) {
        crypto::decrypt(&raw).map_err(|e| format!("failed to decrypt {}: {}", path.display(), e))?
    } else {
        eprintln!(
            "warning: {} is stored in plaintext; encrypt it with `station encrypt-file {}`",
            path.display(),
            path.display()
        );
        Zeroizing::new(raw)
    };

    dotenvy::from_read(Cursor::new(plaintext.as_slice()))
        .map_err(|e| format!("failed to parse {}: {}", path.display(), e))?;
    Ok(())
}
