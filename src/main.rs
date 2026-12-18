// Copyright (C) 2026 tatjam
// SPDX-License-Identifier: GPL-3.0-or-later

mod auth;
mod chisel;
mod config;
mod crypto;
mod inventory;
mod mail;
mod state;
mod vault;

use std::net::SocketAddr;
use std::path::Path;

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use tower_sessions::Session;
use tracing::info;

use crate::state::AppState;

const LOGIN_HTML: &str = include_str!("../res/login.html");
const INVENTORY_HTML: &str = include_str!("../res/inventory.html");
const VAULT_HTML: &str = include_str!("../res/vault.html");
const STYLE_CSS: &str = include_str!("../res/style.css");

// Sane limit could likely be removed
const VAULT_MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("encrypt-file") | Some("encrypt") => {
            run_file_command(&args[2..], true);
            return;
        }
        Some("decrypt-file") | Some("decrypt") => {
            run_file_command(&args[2..], false);
            return;
        }
        Some("--help") | Some("-h") => {
            print_usage();
            return;
        }
        _ => {}
    }

    if let Err(e) = config::load_dotenv() {
        eprintln!("Failed to load environment: {}", e);
        std::process::exit(1);
    }

    if dotenvy::var("LOG_PLAIN").is_ok() {
        tracing_subscriber::fmt().with_ansi(false).init();
    } else {
        tracing_subscriber::fmt().with_ansi(true).init();
    }

    let shared_state = AppState::new().await;

    if let Err(e) = vault::encrypt_existing(&shared_state.pool).await {
        tracing::error!("Failed to encrypt existing vault data: {}", e);
    }

    let open_routes = Router::new()
        .route("/", get(home_page))
        .route(
            "/login",
            get(|| html_page(LOGIN_HTML)).post(auth::login_handler),
        )
        .route("/style.css", get(|| css_file(STYLE_CSS)))
        .nest("/tunnel", chisel::router());

    let auth_routes = Router::new()
        .route("/vault", get(|| html_page(VAULT_HTML)))
        .route("/api/vault/list", get(vault::list))
        .route("/api/vault/download/{id}", get(vault::download))
        .route(
            "/api/vault/upload",
            post(vault::upload).layer(DefaultBodyLimit::max(VAULT_MAX_UPLOAD_BYTES)),
        )
        .route("/inventory", get(|| html_page(INVENTORY_HTML)))
        .route("/logout", post(auth::logout_handler))
        .route("/api/inventory/search", get(inventory::search_handler))
        .route(
            "/api/inventory/categories",
            get(inventory::category_list_handler),
        )
        .route(
            "/api/inventory/footprints",
            get(inventory::footprint_list_handler),
        )
        .route(
            "/api/inventory/stage/{id}",
            post(inventory::staging_handler),
        )
        .route(
            "/api/inventory/unstage/{id}",
            post(inventory::unstaging_handler),
        )
        .route(
            "/api/inventory/confirm-stage",
            post(inventory::confirm_stage_handler),
        )
        .route(
            "/api/inventory/download-backup",
            get(inventory::download_backup_handler),
        )
        .route_layer(middleware::from_fn(auth::auth_guard));

    let session_layer = shared_state.setup_session_store().await;

    let app = Router::new()
        .merge(open_routes)
        .merge(auth_routes)
        .with_state(shared_state)
        .layer(session_layer)
        .layer(middleware::from_fn(security_headers));

    let host = dotenvy::var("HOST").unwrap();
    let listener = tokio::net::TcpListener::bind(host).await.unwrap();

    info!("Listening on {}", listener.local_addr().unwrap());

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}

async fn home_page(session: Session) -> impl IntoResponse {
    if auth::is_auth(session).await {
        Redirect::to("/inventory").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn html_page(html: &'static str) -> impl IntoResponse {
    Html(html)
}

/// Security headers applied to every response
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn css_file(css: &'static str) -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css")], css)
}

fn print_usage() {
    eprintln!(
        "Usage: station [encrypt-file|decrypt-file <path>...]\n\n\
         With no command, starts the server and decrypts secrets in memory."
    );
}

fn run_file_command(paths: &[String], encrypt: bool) {
    if paths.is_empty() {
        print_usage();
        std::process::exit(2);
    }

    let mut failed = false;
    for path in paths {
        let path = Path::new(path);
        let result = if encrypt {
            crypto::encrypt_file_in_place(path).map(|changed| {
                if changed {
                    println!("Encrypted {}", path.display());
                } else {
                    println!("Already encrypted {}", path.display());
                }
            })
        } else {
            crypto::decrypt_file_in_place(path).map(|_| println!("Decrypted {}", path.display()))
        };

        if let Err(e) = result {
            eprintln!("Failed to process {}: {}", path.display(), e);
            failed = true;
        }
    }

    if failed {
        std::process::exit(1);
    }
}
