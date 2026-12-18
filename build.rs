// Copyright (C) 2026 tatjam
// SPDX-License-Identifier: GPL-3.0-or-later

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const KEY_LEN: usize = 32;

fn decode_key(raw: &[u8]) -> Result<[u8; KEY_LEN], String> {
    if raw.len() == KEY_LEN {
        return Ok(raw.try_into().unwrap());
    }

    let text = std::str::from_utf8(raw).map_err(|_| "key file is not valid UTF-8".to_string())?;
    let text = text.trim();
    if text.len() != KEY_LEN * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "key must be {} raw bytes or {} hex characters",
            KEY_LEN,
            KEY_LEN * 2
        ));
    }

    let mut key = [0u8; KEY_LEN];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (i, pair) in pairs.iter().enumerate() {
        let pair = std::str::from_utf8(pair.as_slice()).unwrap();
        key[i] = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
    }
    Ok(key)
}

fn read_key_file(path: &Path) -> Result<[u8; KEY_LEN], String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {}: {}", path.display(), e))?;
    decode_key(&raw)
}

fn generate_dev_key(path: &Path) -> Result<[u8; KEY_LEN], String> {
    let mut key = [0u8; KEY_LEN];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .map_err(|e| format!("failed to generate development key: {}", e))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("failed to create {}: {}", path.display(), e))?;
    file.write_all(&key)
        .map_err(|e| format!("failed to write {}: {}", path.display(), e))?;
    Ok(key)
}

fn main() {
    println!("cargo:rerun-if-env-changed=STATION_ENCRYPTION_KEY");
    println!("cargo:rerun-if-env-changed=STATION_ENCRYPTION_KEY_FILE");
    println!("cargo:rerun-if-changed=encryption.key");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let key = if let Ok(hex_key) = env::var("STATION_ENCRYPTION_KEY") {
        decode_key(hex_key.as_bytes())
            .unwrap_or_else(|e| panic!("invalid STATION_ENCRYPTION_KEY: {}", e))
    } else if let Ok(key_file) = env::var("STATION_ENCRYPTION_KEY_FILE") {
        let path = PathBuf::from(key_file);
        println!("cargo:rerun-if-changed={}", path.display());
        read_key_file(&path).unwrap_or_else(|e| panic!("invalid encryption key: {}", e))
    } else {
        let key_path = manifest_dir.join("encryption.key");
        if key_path.exists() {
            read_key_file(&key_path).unwrap_or_else(|e| panic!("invalid encryption key: {}", e))
        } else if env::var("PROFILE").as_deref() == Ok("debug") {
            // Allow `cargo check/test` in a fresh checkout without the key.
            // Release builds must be given the real key so it gets baked in.
            let dev_path = manifest_dir.join("target").join("dev-encryption.key");
            fs::create_dir_all(dev_path.parent().unwrap()).unwrap();
            let key = if dev_path.exists() {
                read_key_file(&dev_path).unwrap_or_else(|e| panic!("invalid dev key: {}", e))
            } else {
                generate_dev_key(&dev_path).unwrap_or_else(|e| panic!("{}", e))
            };
            println!(
                "cargo:warning=No encryption.key found; using development key at {}",
                dev_path.display()
            );
            key
        } else {
            panic!(
                "No at-rest encryption key found. Create {} (64 hex characters), \
                 or set STATION_ENCRYPTION_KEY / STATION_ENCRYPTION_KEY_FILE. \
                 Do not commit the key.",
                key_path.display()
            );
        }
    };

    let out_key = out_dir.join("encryption_key.bin");
    fs::write(&out_key, key).expect("failed to write build encryption key");
    #[cfg(unix)]
    fs::set_permissions(&out_key, fs::Permissions::from_mode(0o600)).ok();
}
