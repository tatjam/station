use crate::state::AppState;
use argon2::{Argon2, PasswordVerifier};
use axum::{
    Form,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use chrono::{Duration, Utc};
use maud::html;
use serde::Deserialize;
use std::net::SocketAddr;
use tower_sessions::Session;
use tracing::{error, info, warn};
use zeroize::{Zeroize, Zeroizing};

const AUTH_SESSION_NAME: &str = "auth";
const FAILED_EMAIL_COOLDOWN_SECS: i64 = 86400;
// Login throttling: once THROTTLE_THRESHOLD failures accumulate, attempts are
// rejected without verification until THROTTLE_WINDOW passed since the last
// failure. Each new failure refreshes the window, so sustained attacks stay
// locked out.
const THROTTLE_THRESHOLD: i32 = 5;
const THROTTLE_WINDOW_MINUTES: i64 = 15;
const THROTTLE_SLEEP_SECS: u64 = 2;

#[derive(Deserialize)]
pub struct LoginCredentials {
    pub password: String,
}

#[derive(sqlx::FromRow)]
struct LoginStats {
    failed_attempts: i32,
    last_failed_at: Option<chrono::DateTime<Utc>>,
    last_reset_at: Option<chrono::DateTime<Utc>>,
}

fn get_real_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    // X-Real-IP is used by alwaysdata, other reverse proxies may use other values!
    headers
        .get("X-Real-IP")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| addr.ip().to_string())
}

async fn get_stats(state: &AppState) -> Option<LoginStats> {
    sqlx::query_as::<_, LoginStats>(
        "SELECT failed_attempts, last_failed_at, last_reset_at
         FROM login_stats WHERE id = 1",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(|e| tracing::error!("Failed to get login stats: {}", e))
    .ok()
}

/// Global throttle gate, checked before password verification so that
/// rejected attempts never pay for an Argon2 evaluation. The counter is
/// global (single-user app), which also makes it immune to X-Real-IP spoofing.
async fn is_throttled(state: &AppState) -> bool {
    // Fail open on DB errors: a database hiccup should not lock the owner out
    match get_stats(state).await {
        Some(stats) => {
            stats.failed_attempts >= THROTTLE_THRESHOLD
                && stats.last_failed_at.is_some_and(|t| {
                    Utc::now().signed_duration_since(t) < Duration::minutes(THROTTLE_WINDOW_MINUTES)
                })
        }
        None => false,
    }
}

fn login_failed_response() -> Response {
    html! {
        div.alert.alert-danger role="alert" style="color: red; margin-top: 10px;" {
            strong { "You shall not pass!" }
        }
    }
    .into_string()
    .into_response()
}

fn auth_redirect(request: &Request) -> Response {
    if request.headers().contains_key("HX-Request") {
        // htmx swaps responses into the current page, so a redirect must be
        // signalled through a header instead of a 303
        ([("HX-Redirect", "/login")], "").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

pub async fn auth_guard(
    State(state): State<AppState>,
    session: Session,
    request: Request,
    next: Next,
) -> Response {
    let auth = session
        .get::<bool>(AUTH_SESSION_NAME)
        .await
        .unwrap_or_default()
        .unwrap_or(false);

    if auth {
        let path = request.uri().path();
        let needs_vault_key = path == "/vault" || path.starts_with("/api/vault/");
        if needs_vault_key && state.vault_key().is_none() {
            // A server restart drops the in-memory vault key; force a re-login
            // rather than serving vault requests without the user's password.
            warn!("Vault requested without an unlocked key; requiring re-login");
            session.delete().await.ok();
            return auth_redirect(&request);
        }
        next.run(request).await
    } else {
        auth_redirect(&request)
    }
}

pub async fn is_auth(session: Session) -> bool {
    session
        .get::<bool>(AUTH_SESSION_NAME)
        .await
        .unwrap_or_default()
        .unwrap_or(false)
}

pub async fn login_handler(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: Session,
    Form(mut creds): Form<LoginCredentials>,
) -> Response {
    let ip = get_real_ip(&headers, addr);

    if is_throttled(&state).await {
        warn!("Throttled login attempt from {}", ip);
        // Keep the rejected response slow, so it does not stand out
        // timing-wise from a real verification attempt
        tokio::time::sleep(std::time::Duration::from_secs(THROTTLE_SLEEP_SECS)).await;
        return login_failed_response();
    }

    let pass_valid = Argon2::default()
        .verify_password(
            creds.password.as_bytes(),
            &state.password_hash.password_hash(),
        )
        .is_ok();

    if pass_valid {
        let vault_key = match state.derive_vault_key(&creds.password) {
            Ok(key) => key,
            Err(e) => {
                error!("Failed to derive vault key: {}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR, "Session error").into_response();
            }
        };
        creds.password.zeroize();

        if let Err(e) = session.cycle_id().await {
            error!("Failed to cycle session id: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Session error").into_response();
        }
        if let Err(e) = session.insert(AUTH_SESSION_NAME, true).await {
            error!("Failed to store session auth flag: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, "Session error").into_response();
        }

        let migration_key = Zeroizing::new(*vault_key);
        state.set_vault_key(vault_key);
        let pool = state.pool.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::vault::migrate_with_key(&pool, &migration_key).await {
                error!("Failed to migrate vault encryption: {}", e);
            }
        });

        info!("Successful login from {}", ip);

        // Grab stats before reset for the email
        let stats = get_stats(&state).await;

        // Reset failed attempts
        sqlx::query(
            "UPDATE login_stats SET failed_attempts = 0, last_failed_at = NULL, last_reset_at = NOW() WHERE id = 1",
        )
        .execute(&state.pool)
        .await
        .ok();

        // Send email in background
        let mail = state.mail.clone();
        tokio::task::spawn_blocking(move || {
            info!("Sending email notification of new login");
            let failed_since = stats.as_ref().map(|s| s.failed_attempts).unwrap_or(0);
            let last_login = stats
                .as_ref()
                .and_then(|s| s.last_reset_at)
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "never".to_string());

            mail.send(
                "New login to station detected",
                format!(
                    "New successful login at {} UTC from IP {}.\n\nFailed attempts since last login ({}): {}",
                    Utc::now().format("%Y-%m-%d %H:%M:%S"),
                    ip,
                    last_login,
                    failed_since
                ),
            );
        });

        let mut resp_headers = axum::http::HeaderMap::new();
        resp_headers.insert("HX-Redirect", "/inventory".parse().unwrap());
        (resp_headers, "").into_response()
    } else {
        creds.password.zeroize();
        warn!("Failed login attempt from {}", ip);

        let new_count = sqlx::query_scalar::<_, i32>(
            "UPDATE login_stats SET failed_attempts = failed_attempts + 1, last_failed_at = NOW() WHERE id = 1 RETURNING failed_attempts"
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or(1);

        // This atomically updates the cooldown, so even if thousands of request arrive at once, they only send a single email
        let should_email = sqlx::query_scalar::<_, i32>(
            "UPDATE login_stats 
             SET last_failed_email_sent_at = NOW() 
             WHERE id = 1 AND (last_failed_email_sent_at IS NULL OR EXTRACT(EPOCH FROM (NOW() - last_failed_email_sent_at)) > $1)
             RETURNING id"
        )
        .bind(FAILED_EMAIL_COOLDOWN_SECS)
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten()
        .is_some();

        if should_email {
            let mail = state.mail.clone();
            tokio::task::spawn_blocking(move || {
                warn!("Sending email notification of failed login");
                mail.send(
                    "Failed login attempt on station",
                    format!(
                        "Failed login attempt at {} UTC from IP {}.\n\nTotal failed attempts since last successful login: {}",
                        Utc::now().format("%Y-%m-%d %H:%M:%S"),
                        ip,
                        new_count
                    ),
                );
            });
        } else {
            warn!("Skipping sending email notification of failed login");
        }

        login_failed_response()
    }
}

pub async fn logout_handler(State(state): State<AppState>, session: Session) -> impl IntoResponse {
    state.clear_vault_key();
    session.delete().await.ok();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("HX-Redirect", "/login".parse().unwrap());
    (headers, "").into_response()
}
