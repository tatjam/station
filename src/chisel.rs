// Copyright (C) 2026 tatjam
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::any,
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use tokio::{
    process::{Child, Command},
    sync::Mutex,
};
use tracing::warn;

use crate::crypto;
use crate::state::AppState;

/// Decrypted chisel secrets only live in a private (.0700) directory, preferably
/// on tmpfs, and are removed when the child is replaced or the server exits.
struct SecretGuard {
    dir: PathBuf,
}

impl Drop for SecretGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct RunningChisel {
    child: Child,
    _secrets: Option<SecretGuard>,
}

#[derive(Clone)]
pub struct ChiselConfig {
    url: String,
    client: Client<HttpConnector, Body>,
    proc: Arc<Mutex<RunningChisel>>,
}

fn write_secret_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn make_secret_dir() -> io::Result<PathBuf> {
    let root = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = root.join(format!(".station-chisel-{}-{}", std::process::id(), nonce));
    DirBuilder::new().mode(0o700).create(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

impl ChiselConfig {
    async fn start_chisel() -> Result<(Child, SecretGuard), std::io::Error> {
        let cmd = dotenvy::var("CHISEL_CMD").unwrap();
        let key_path = dotenvy::var("CHISEL_KEY").unwrap();
        let port = dotenvy::var("CHISEL_PORT")
            .unwrap()
            .parse::<u16>()
            .expect("Invalid CHISEL_PORT");
        let auth_path = dotenvy::var("CHISEL_AUTHFILE").unwrap();

        let (key_bytes, key_encrypted) = crypto::read_file_maybe_encrypted(Path::new(&key_path))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !key_encrypted {
            warn!("Chisel key {} is stored in plaintext", key_path);
        }
        let (auth_bytes, auth_encrypted) = crypto::read_file_maybe_encrypted(Path::new(&auth_path))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !auth_encrypted {
            warn!("Chisel auth file {} is stored in plaintext", auth_path);
        }

        let dir = make_secret_dir()?;
        let guard = SecretGuard { dir: dir.clone() };

        let mut secret_cmd = Command::new(cmd);
        // Do not leak decrypted .env secrets (DB/SMTP passwords etc.) into the
        // chisel child process environment.
        secret_cmd.env_clear();
        if let Ok(path) = std::env::var("PATH") {
            secret_cmd.env("PATH", path);
        }
        let mut args: Vec<String> = vec![
            "server".to_string(),
            "--socks5".to_string(),
            "--host".to_string(),
            "127.0.0.1".to_string(),
            "--port".to_string(),
            port.to_string(),
        ];

        // Chisel accepts an inline `ck-...` key via CHISEL_KEY_FILE, avoiding a
        // plaintext key file. PEM keys still require a file, so use tmpfs.
        let key_text = std::str::from_utf8(&key_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chisel key is not UTF-8"))?;
        let key_trimmed = key_text.trim();
        if key_trimmed.starts_with("ck-") {
            secret_cmd.env("CHISEL_KEY_FILE", key_trimmed);
        } else {
            let key_file = dir.join("chisel.key");
            write_secret_file(&key_file, &key_bytes)?;
            args.push("--keyfile".to_string());
            args.push(key_file.to_string_lossy().into_owned());
        }

        // Chisel only supports an authfile path and watches it for reloads, so
        // keep the decrypted copy in the private directory for the child's life.
        let auth_file = dir.join("users.json");
        write_secret_file(&auth_file, &auth_bytes)?;
        args.push("--authfile".to_string());
        args.push(auth_file.to_string_lossy().into_owned());

        secret_cmd.args(&args);
        let child = secret_cmd.spawn()?;
        Ok((child, guard))
    }

    pub async fn new() -> Self {
        let client = Client::builder(TokioExecutor::new()).build_http();
        let url = dotenvy::var("CHISEL_URL").unwrap();
        url.parse::<Uri>().expect("Invalid CHISEL_URL");

        let (child, guard) = Self::start_chisel()
            .await
            .expect("Failed to start chisel (are CHISEL_KEY/CHISEL_AUTHFILE valid?)");

        ChiselConfig {
            url,
            client,
            proc: Arc::new(Mutex::new(RunningChisel {
                child,
                _secrets: Some(guard),
            })),
        }
    }

    pub async fn start_chisel_if_stopped(self: &ChiselConfig) {
        let mut runtime = self.proc.clone().lock_owned().await;
        if runtime.child.try_wait().is_ok_and(|f| f.is_none()) {
            return;
        }
        warn!("Chisel was killed, restarting");
        match Self::start_chisel().await {
            Ok((child, guard)) => {
                *runtime = RunningChisel {
                    child,
                    _secrets: Some(guard),
                };
            }
            Err(e) => warn!("Failed to restart chisel: {e}"),
        }
    }
}

pub fn router() -> Router<AppState> {
    Router::new().fallback(any(proxy))
}

async fn proxy(State(state): State<AppState>, mut req: Request) -> Response {
    // Only forward websocket upgrades to the chisel server. Everything else
    // (e.g. chisel's own /health and /version endpoints) stays hidden behind
    // a plain 404, shrinking the unauthenticated surface to just the tunnel.
    let is_upgrade = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !is_upgrade {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    }

    let upgrade = hyper::upgrade::on(&mut req);

    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let uri = format!("{}{}", state.chisel.url.trim_end_matches('/'), path);
    *req.uri_mut() = uri.parse().expect("Invalid CHISEL_URL");
    req.headers_mut().remove(header::HOST);

    state.chisel.start_chisel_if_stopped().await;

    match state.chisel.client.request(req).await {
        Ok(mut res) => {
            if res.status() == StatusCode::SWITCHING_PROTOCOLS {
                let backend_upgrade = hyper::upgrade::on(&mut res);
                tokio::spawn(async move {
                    if let (Ok(client_io), Ok(backend_upgrade_io)) =
                        (upgrade.await, backend_upgrade.await)
                    {
                        let (mut client_io, mut backend_io) =
                            (TokioIo::new(client_io), TokioIo::new(backend_upgrade_io));
                        let _ =
                            tokio::io::copy_bidirectional(&mut client_io, &mut backend_io).await;
                    }
                });
            }
            res.map(Body::new)
        }
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}
