use std::fmt::Display;

use axum::{
    extract::{Multipart, Path, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse},
};
use maud::{Markup, html};
use sqlx::{Pool, Postgres, QueryBuilder};
use tracing::{error, info, warn};
use zeroize::Zeroizing;

use crate::crypto;
use crate::state::AppState;

#[derive(sqlx::FromRow)]
struct VaultEntry {
    name: String,
    modified_at: chrono::NaiveDateTime,
}

pub fn handle_generic_vault_error<E: Display>(e: E) -> Html<String> {
    error!("Error while processing vault API call: {}", e);
    Html(
        html! {
            article {
                "Error while processing, try again later."
            }
        }
        .into_string(),
    )
}

pub async fn list(State(state): State<AppState>) -> impl IntoResponse {
    info!("Performing vault query");

    let mut db_conn = match state.pool.acquire().await {
        Ok(conn) => conn,
        Err(e) => {
            return handle_generic_vault_error(e);
        }
    };

    let results = match sqlx::query_as::<_, VaultEntry>("SELECT name, modified_at FROM vault")
        .fetch_all(db_conn.as_mut())
        .await
    {
        Ok(rows) => rows,
        Err(e) => return handle_generic_vault_error(e),
    };

    let response = html! {
        table class="striped" {
            @for result in &results {
                (html_table_row(&result.name, result.modified_at))
            }
        }
    }
    .into_string();

    Html(response)
}

pub async fn download(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    info!("Performing vault download for {}", id);

    let key = match state.vault_key() {
        Some(key) => key,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                "Vault is locked; please log in again",
            )
                .into_response();
        }
    };

    let mut db_conn = match state.pool.acquire().await {
        Ok(conn) => conn,
        Err(e) => {
            return handle_generic_vault_error(e).into_response();
        }
    };

    let mut query = QueryBuilder::new("SELECT data FROM vault WHERE name = ");
    query.push_bind(&id);

    let result = match query
        .build_query_scalar::<Vec<u8>>()
        .fetch_one(db_conn.as_mut())
        .await
    {
        Ok(results) => results,
        Err(e) => {
            return handle_generic_vault_error(e).into_response();
        }
    };

    let plaintext = if crypto::is_vault_encrypted(&result) {
        match crypto::decrypt_vault(&key, &result) {
            Ok(plaintext) => plaintext,
            Err(e) => return handle_generic_vault_error(e).into_response(),
        }
    } else {
        // Legacy plaintext or build-key-encrypted row: decrypt if needed, then
        // opportunistically re-encrypt with the password-derived key.
        let original = result;
        let legacy = if crypto::is_encrypted(&original) {
            match crypto::decrypt(&original) {
                Ok(plaintext) => plaintext,
                Err(e) => return handle_generic_vault_error(e).into_response(),
            }
        } else {
            warn!("Vault file {} is stored in plaintext; migrating", id);
            Zeroizing::new(original.clone())
        };
        match crypto::encrypt_vault(&key, &legacy) {
            Ok(reencrypted) => {
                if let Err(e) =
                    sqlx::query("UPDATE vault SET data = $1 WHERE name = $2 AND data = $3")
                        .bind(reencrypted)
                        .bind(&id)
                        .bind(&original)
                        .execute(&state.pool)
                        .await
                {
                    warn!("Failed to migrate vault file {}: {}", id, e);
                }
            }
            Err(e) => warn!("Failed to re-encrypt vault file {}: {}", id, e),
        }
        legacy
    };

    let disposition = format!("attachment; filename=\"{}\"", safe_download_name(&id));

    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_DISPOSITION, disposition.as_str()),
        ],
        plaintext.to_vec(),
    )
        .into_response()
}

pub async fn upload(State(state): State<AppState>, mut multipart: Multipart) -> impl IntoResponse {
    let key = match state.vault_key() {
        Some(key) => key,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                "Vault is locked; please log in again",
            )
                .into_response();
        }
    };

    let field_maybe = match multipart.next_field().await {
        Ok(field_maybe) => field_maybe,
        Err(e) => {
            return handle_generic_vault_error(e).into_response();
        }
    };

    let field = match field_maybe {
        Some(field) => field,
        None => {
            return handle_generic_vault_error("Field not received").into_response();
        }
    };

    if field.name().unwrap_or_default() != "file" {
        return handle_generic_vault_error("Invalid field received").into_response();
    }

    let id = match field.file_name() {
        Some(file_name) => file_name.to_string(),
        None => {
            return handle_generic_vault_error("Missing file name field").into_response();
        }
    };

    let file_bytes = match field.bytes().await {
        Ok(bytes) => bytes,
        Err(e) => {
            return handle_generic_vault_error(e).into_response();
        }
    };

    info!("Performing vault upload for {}", id);

    let encrypted = match crypto::encrypt_vault(&key, file_bytes.as_ref()) {
        Ok(encrypted) => encrypted,
        Err(e) => return handle_generic_vault_error(e).into_response(),
    };

    let mut db_conn = match state.pool.acquire().await {
        Ok(conn) => conn,
        Err(e) => {
            return handle_generic_vault_error(e).into_response();
        }
    };

    let mut query = QueryBuilder::new("INSERT INTO vault (name, data) VALUES (");
    query.push_bind(&id);
    query.push(", ");
    query.push_bind(encrypted.as_slice());
    query.push(") ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, modified_at = NOW()");

    if let Err(e) = query.build().execute(db_conn.as_mut()).await {
        return handle_generic_vault_error(e).into_response();
    }

    let response = html! {
        "Successfully uploaded"
    }
    .into_string();

    Html(response).into_response()
}

/// Migrate plaintext rows and legacy build-key-encrypted rows to the
/// password-derived vault key. Runs after a successful login, when the key is
/// available in memory.
pub async fn migrate_with_key(pool: &Pool<Postgres>, key: &[u8; 32]) -> Result<(), String> {
    let rows = sqlx::query_as::<_, (String, Vec<u8>)>("SELECT name, data FROM vault")
        .fetch_all(pool)
        .await
        .map_err(|e| format!("failed to read vault entries: {}", e))?;

    for (name, data) in rows {
        if crypto::is_vault_encrypted(&data) {
            continue;
        }
        let plaintext = if crypto::is_encrypted(&data) {
            crypto::decrypt(&data)
                .map_err(|e| format!("failed to decrypt legacy vault entry {}: {}", name, e))?
        } else {
            Zeroizing::new(data.clone())
        };
        let encrypted = crypto::encrypt_vault(key, &plaintext)
            .map_err(|e| format!("failed to encrypt vault entry {}: {}", name, e))?;
        let result = sqlx::query("UPDATE vault SET data = $1 WHERE name = $2 AND data = $3")
            .bind(encrypted)
            .bind(&name)
            .bind(&data)
            .execute(pool)
            .await
            .map_err(|e| format!("failed to update vault entry {}: {}", name, e))?;
        if result.rows_affected() > 0 {
            info!(
                "Migrated vault file {} to password-derived encryption",
                name
            );
        }
    }

    Ok(())
}

/// Strip characters that make download filenames awkward or unsafe
/// (quotes, control characters, path separators, non-ASCII header bytes)
fn safe_download_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        .collect();
    let trimmed = cleaned.trim_matches([' ', '.']);
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn html_table_row(result: &str, modified_at: chrono::NaiveDateTime) -> Markup {
    html! {
        tr {
            th scope="row" { (result) }
            td { (modified_at.format("%Y-%m-%d %H:%M:%S").to_string()) }
            td {
                a href={"/api/vault/download/" (result)} download style="display: contents;"
                {
                    button {
                        "Download"
                    }
                }
            }
        }
    }
}
