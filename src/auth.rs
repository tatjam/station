use crate::state::AppState;
use argon2::{Argon2, PasswordVerifier};
use axum::{
    Form,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use chrono::Utc;
use maud::html;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tower_sessions::Session;
use tracing::{error, info, warn};
use zeroize::{Zeroize, Zeroizing};

const AUTH_SESSION_NAME: &str = "auth";
const FAILED_EMAIL_COOLDOWN_SECS: i64 = 86400;
// Login throttling: each client IP gets a fixed window of attempts. The
// check-and-reserve step is atomic, so concurrent requests cannot all slip
// through while the failed-attempt counter is below the threshold.
const THROTTLE_THRESHOLD: u32 = 5;
const THROTTLE_WINDOW: Duration = Duration::from_secs(15 * 60);
const THROTTLE_SLEEP: Duration = Duration::from_secs(2);
const MAX_THROTTLE_ENTRIES: usize = 4096;
// Bound memory used by Argon2 even when many clients try to log in at once.
const MAX_CONCURRENT_VERIFICATIONS: usize = 2;

#[derive(Clone, Copy)]
struct ThrottleEntry {
    failures: u32,
    started: Instant,
    last_seen: Instant,
}

struct LoginLimiter {
    entries: Mutex<HashMap<String, ThrottleEntry>>,
}

impl LoginLimiter {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically reserve one verification attempt for `ip`.
    fn reserve(&self, ip: &str) -> bool {
        self.reserve_at(ip, Instant::now())
    }

    fn reserve_at(&self, ip: &str, now: Instant) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());

        // Keep a spoofed-header flood from growing memory without bound.
        if entries.len() >= MAX_THROTTLE_ENTRIES {
            entries
                .retain(|_, entry| now.saturating_duration_since(entry.started) < THROTTLE_WINDOW);
            if entries.len() >= MAX_THROTTLE_ENTRIES {
                if let Some(oldest) = entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen)
                    .map(|(ip, _)| ip.clone())
                {
                    entries.remove(&oldest);
                }
            }
        }

        if let Some(entry) = entries.get_mut(ip) {
            if now.saturating_duration_since(entry.started) >= THROTTLE_WINDOW {
                *entry = ThrottleEntry {
                    failures: 1,
                    started: now,
                    last_seen: now,
                };
                return true;
            }

            entry.last_seen = now;
            if entry.failures >= THROTTLE_THRESHOLD {
                return false;
            }
            entry.failures += 1;
            true
        } else {
            entries.insert(
                ip.to_string(),
                ThrottleEntry {
                    failures: 1,
                    started: now,
                    last_seen: now,
                },
            );
            true
        }
    }

    fn reset(&self, ip: &str) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ip);
    }
}

static LOGIN_LIMITER: LazyLock<LoginLimiter> = LazyLock::new(LoginLimiter::new);
static LOGIN_VERIFY_SLOTS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_VERIFICATIONS));

#[derive(Deserialize)]
pub struct LoginCredentials {
    pub password: String,
}

#[derive(sqlx::FromRow)]
struct LoginStats {
    failed_attempts: i32,
    last_reset_at: Option<chrono::DateTime<Utc>>,
}

fn get_real_ip(headers: &HeaderMap, addr: SocketAddr) -> String {
    // X-Real-IP is used by alwaysdata, other reverse proxies may use other values!
    headers
        .get("X-Real-IP")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| addr.ip().to_string())
}

async fn get_stats(state: &AppState) -> Option<LoginStats> {
    sqlx::query_as::<_, LoginStats>(
        "SELECT failed_attempts, last_reset_at
         FROM login_stats WHERE id = 1",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(|e| tracing::error!("Failed to get login stats: {}", e))
    .ok()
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

    // Limit concurrent Argon2 work first, so a login flood cannot exhaust
    // memory just by waiting on the limiter.
    let _verify_slot = match LOGIN_VERIFY_SLOTS.try_acquire() {
        Ok(slot) => slot,
        Err(_) => {
            warn!(
                "Login concurrency limit reached; rejecting attempt from {}",
                ip
            );
            tokio::time::sleep(THROTTLE_SLEEP).await;
            return login_failed_response();
        }
    };

    if !LOGIN_LIMITER.reserve(&ip) {
        warn!("Throttled login attempt from {}", ip);
        // Keep the rejected response slow, so it does not stand out
        // timing-wise from a real verification attempt
        tokio::time::sleep(THROTTLE_SLEEP).await;
        return login_failed_response();
    }

    let pass_valid = Argon2::default()
        .verify_password(
            creds.password.as_bytes(),
            &state.password_hash.password_hash(),
        )
        .is_ok();

    if pass_valid {
        LOGIN_LIMITER.reset(&ip);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_is_atomic_per_ip() {
        let limiter = LoginLimiter::new();
        let start = Instant::now();

        for _ in 0..THROTTLE_THRESHOLD {
            assert!(limiter.reserve_at("192.0.2.1", start));
        }
        assert!(!limiter.reserve_at("192.0.2.1", start));
        // Another client is unaffected by the first client's lockout.
        assert!(limiter.reserve_at("192.0.2.2", start));
    }

    #[test]
    fn limiter_window_and_success_reset() {
        let limiter = LoginLimiter::new();
        let start = Instant::now();

        for _ in 0..THROTTLE_THRESHOLD {
            assert!(limiter.reserve_at("192.0.2.1", start));
        }
        assert!(!limiter.reserve_at(
            "192.0.2.1",
            start + THROTTLE_WINDOW - Duration::from_secs(1)
        ));
        assert!(limiter.reserve_at("192.0.2.1", start + THROTTLE_WINDOW));

        limiter.reset("192.0.2.1");
        assert!(limiter.reserve_at("192.0.2.1", start + THROTTLE_WINDOW));
    }
}
