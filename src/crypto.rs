// Copyright (C) 2026 tatjam
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Magic header identifying files encrypted by this application.
const MAGIC: &[u8; 8] = b"STNENC01";
const AAD: &[u8] = b"station-at-rest-v1";
const TAG_LEN: usize = 16;
const KEY_LEN: usize = 32;

/// 256-bit key baked into the binary by build.rs (never committed to git).
static KEY_BYTES: [u8; KEY_LEN] = *include_bytes!(concat!(env!("OUT_DIR"), "/encryption_key.bin"));

#[derive(Debug)]
pub enum CryptoError {
    Rng,
    Encrypt,
    Decrypt,
    NotEncrypted,
    Malformed,
    Io(io::Error),
    InvalidKey(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::Rng => write!(f, "failed to obtain random bytes"),
            CryptoError::Encrypt => write!(f, "failed to encrypt data"),
            CryptoError::Decrypt => write!(f, "failed to decrypt data (wrong key or corrupted)"),
            CryptoError::NotEncrypted => write!(f, "file is not encrypted"),
            CryptoError::Malformed => write!(f, "encrypted file is malformed"),
            CryptoError::Io(e) => write!(f, "I/O error: {}", e),
            CryptoError::InvalidKey(e) => write!(f, "invalid encryption key: {}", e),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<io::Error> for CryptoError {
    fn from(e: io::Error) -> Self {
        CryptoError::Io(e)
    }
}

fn cipher() -> Result<LessSafeKey, CryptoError> {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &KEY_BYTES)
        .map_err(|_| CryptoError::InvalidKey("key length rejected by ring".to_string()))?;
    Ok(LessSafeKey::new(unbound))
}

pub fn is_encrypted(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

pub fn encrypt(plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let key = cipher()?;
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill(&mut nonce_bytes).map_err(|_| CryptoError::Rng)?;

    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(AAD), &mut in_out)
        .map_err(|_| CryptoError::Encrypt)?;

    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + in_out.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

pub fn decrypt(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if !is_encrypted(data) {
        return Err(CryptoError::NotEncrypted);
    }
    let rest = &data[MAGIC.len()..];
    if rest.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
    let nonce_arr: [u8; NONCE_LEN] = nonce_bytes.try_into().unwrap();
    let nonce = Nonce::assume_unique_for_key(nonce_arr);

    let key = cipher()?;
    let mut in_out = ciphertext.to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::from(AAD), &mut in_out)
        .map_err(|_| CryptoError::Decrypt)?;
    let len = plaintext.len();
    in_out.truncate(len);
    Ok(Zeroizing::new(in_out))
}

/// Read a file, decrypting it in memory if it carries the encryption header.
/// Plaintext files are still accepted so existing deployments can migrate
/// gradually.
pub fn read_file_maybe_encrypted(path: &Path) -> Result<(Zeroizing<Vec<u8>>, bool), CryptoError> {
    let data = fs::read(path)?;
    if is_encrypted(&data) {
        Ok((decrypt(&data)?, true))
    } else {
        Ok((Zeroizing::new(data), false))
    }
}

fn temp_path_for(path: &Path) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(parent.join(format!(".{}.tmp.{}.{}", name, std::process::id(), nonce)))
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = temp_path_for(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(mode);
    let mut file = opts.open(&tmp)?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Encrypt a file in place with an atomic replace. Files that are already
/// encrypted are left untouched.
pub fn encrypt_file_in_place(path: &Path) -> Result<bool, CryptoError> {
    let data = fs::read(path)?;
    if is_encrypted(&data) {
        return Ok(false);
    }
    let encrypted = encrypt(&data)?;
    write_atomic(path, &encrypted, 0o600)?;
    Ok(true)
}

/// Decrypt a file in place with an atomic replace.
pub fn decrypt_file_in_place(path: &Path) -> Result<(), CryptoError> {
    let data = fs::read(path)?;
    let plaintext = decrypt(&data)?;
    write_atomic(path, &plaintext, 0o600)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_detection() {
        let plaintext = b"secret payload \x00\xff";
        let encrypted = encrypt(plaintext).unwrap();
        assert!(is_encrypted(&encrypted));
        assert_ne!(&encrypted[..], &plaintext[..]);
        let decrypted = decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], plaintext);

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(decrypt(&tampered).is_err());

        assert!(decrypt(plaintext).is_err());
    }

    #[test]
    fn nonce_differs_between_encryptions() {
        let a = encrypt(b"same").unwrap();
        let b = encrypt(b"same").unwrap();
        assert_ne!(a, b);
    }
}
