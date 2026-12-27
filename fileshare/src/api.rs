use std::{path::PathBuf, sync::Arc};

use axum::{
    body::Body,
    extract::{FromRequestParts, Path, Query, State},
    http::{header, request::Parts, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::StreamExt;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::{
    crypto::{chunk_count, random, ChunkCipher, MasterKey, Wrapped, CHUNK, TAG},
    db,
};

const DEFAULT_TTL: i64 = 24 * 3600;
const MAX_TTL: i64 = 30 * 24 * 3600;
const MAX_DOWNLOADS: i64 = 1000;

pub struct AppState {
    pub pool: SqlitePool,
    pub master: MasterKey,
    pub files_dir: PathBuf,
    pub base_url: String,
    pub max_upload: u64,
}

type Shared = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/files", post(upload))
        .route("/files/{id}", delete(delete_file))
        .route("/files/{id}/links", post(create_link))
        .route("/links/{id}", delete(revoke_link))
        // Without the explicit HEAD handler, HEAD would run `download` and spend a download.
        .route("/d/{token}", get(download).head(|| async { StatusCode::METHOD_NOT_ALLOWED }))
        .with_state(state)
}

pub struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        eprintln!("internal error: {:#}", e.into());
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

const NOT_FOUND: ApiError = ApiError(StatusCode::NOT_FOUND, "not found");

/// Authenticated uploader (`Authorization: Bearer <key>`).
struct Owner(i64);

impl FromRequestParts<Arc<AppState>> for Owner {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<AppState>) -> Result<Self, ApiError> {
        let denied = || ApiError(StatusCode::UNAUTHORIZED, "invalid API key");
        let key = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(denied)?;
        sqlx::query_scalar("SELECT id FROM api_keys WHERE key_hash = ? AND revoked = 0")
            .bind(db::hash(key))
            .fetch_optional(&s.pool)
            .await?
            .map(Owner)
            .ok_or_else(denied)
    }
}

#[derive(Deserialize)]
struct LinkOpts {
    ttl_seconds: Option<i64>,
    max_downloads: Option<i64>,
}

impl LinkOpts {
    fn validate(&self) -> Result<(i64, i64), ApiError> {
        let ttl = self.ttl_seconds.unwrap_or(DEFAULT_TTL);
        let max = self.max_downloads.unwrap_or(1);
        if !(1..=MAX_TTL).contains(&ttl) || !(1..=MAX_DOWNLOADS).contains(&max) {
            return Err(ApiError(StatusCode::BAD_REQUEST, "ttl_seconds or max_downloads out of range"));
        }
        Ok((ttl, max))
    }
}

#[derive(Serialize)]
struct LinkInfo {
    file_id: String,
    link_id: String,
    url: String,
    expires_at: i64,
    max_downloads: i64,
}

async fn insert_link(s: &AppState, file_id: String, ttl: i64, max: i64) -> Result<LinkInfo, ApiError> {
    let link_id = db::hex(&random::<16>()?);
    let token = URL_SAFE_NO_PAD.encode(random::<32>()?);
    let expires_at = db::now() + ttl;
    sqlx::query("INSERT INTO links (id, file_id, token_hash, expires_at, max_downloads) VALUES (?,?,?,?,?)")
        .bind(&link_id)
        .bind(&file_id)
        .bind(db::hash(&token))
        .bind(expires_at)
        .bind(max)
        .execute(&s.pool)
        .await?;
    let url = format!("{}/d/{token}", s.base_url);
    Ok(LinkInfo { file_id, link_id, url, expires_at, max_downloads: max })
}

#[derive(Deserialize)]
struct UploadQuery {
    name: String,
    ttl_seconds: Option<i64>,
    max_downloads: Option<i64>,
}

/// Removes a partial upload on any early exit, including client disconnect.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn upload(
    Owner(owner): Owner,
    State(s): Shared,
    Query(q): Query<UploadQuery>,
    body: Body,
) -> Result<(StatusCode, Json<LinkInfo>), ApiError> {
    let (ttl, max) = LinkOpts { ttl_seconds: q.ttl_seconds, max_downloads: q.max_downloads }.validate()?;
    if q.name.is_empty() || q.name.len() > 255 || q.name.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid name"));
    }

    let id = db::hex(&random::<16>()?);
    let key = Zeroizing::new(random::<32>()?);
    let chunks = ChunkCipher::new(&key, &id)?;
    let tmp = TempFile(s.files_dir.join(format!("{id}.tmp")));
    let mut out = tokio::fs::File::create(&tmp.0).await?;

    // Plaintext stays in memory only; at most about one chunk plus one network frame.
    let mut buf = Zeroizing::new(Vec::new());
    let (mut size, mut index) = (0u64, 0u64);
    let mut stream = body.into_data_stream();
    while let Some(part) = stream.next().await {
        let part = part.map_err(|_| ApiError(StatusCode::BAD_REQUEST, "upload interrupted"))?;
        size += part.len() as u64;
        if size > s.max_upload {
            return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "file too large"));
        }
        buf.extend_from_slice(&part);
        let mut used = 0;
        // Strictly greater: the final chunk must be sealed with the "last" flag.
        while buf.len() - used > CHUNK {
            out.write_all(&chunks.seal(index, false, &buf[used..used + CHUNK])?).await?;
            used += CHUNK;
            index += 1;
        }
        buf.drain(..used);
    }
    out.write_all(&chunks.seal(index, true, &buf)?).await?;
    out.sync_all().await?;

    let w = s.master.wrap(&id, &key)?;
    tokio::fs::rename(&tmp.0, s.files_dir.join(&id)).await?;
    sqlx::query("INSERT INTO files (id, owner, name, size, kem_ct, key_ct) VALUES (?,?,?,?,?,?)")
        .bind(&id)
        .bind(owner)
        .bind(&q.name)
        .bind(size as i64)
        .bind(w.kem_ct)
        .bind(w.key_ct)
        .execute(&s.pool)
        .await?;
    Ok((StatusCode::CREATED, Json(insert_link(&s, id, ttl, max).await?)))
}

async fn create_link(
    Owner(owner): Owner,
    State(s): Shared,
    Path(id): Path<String>,
    Json(opts): Json<LinkOpts>,
) -> Result<(StatusCode, Json<LinkInfo>), ApiError> {
    let (ttl, max) = opts.validate()?;
    let found: Option<i64> = sqlx::query_scalar("SELECT 1 FROM files WHERE id = ? AND owner = ?")
        .bind(&id)
        .bind(owner)
        .fetch_optional(&s.pool)
        .await?;
    found.ok_or(NOT_FOUND)?;
    Ok((StatusCode::CREATED, Json(insert_link(&s, id, ttl, max).await?)))
}

async fn revoke_link(Owner(owner): Owner, State(s): Shared, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    let r = sqlx::query("UPDATE links SET revoked = 1 WHERE id = ? AND file_id IN (SELECT id FROM files WHERE owner = ?)")
        .bind(id)
        .bind(owner)
        .execute(&s.pool)
        .await?;
    if r.rows_affected() == 0 {
        return Err(NOT_FOUND);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_file(Owner(owner): Owner, State(s): Shared, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    let r = sqlx::query("DELETE FROM files WHERE id = ? AND owner = ?")
        .bind(&id)
        .bind(owner)
        .execute(&s.pool)
        .await?;
    if r.rows_affected() == 0 {
        return Err(NOT_FOUND);
    }
    // `id` matched a row we generated, so it is safe to use as a file name.
    tokio::fs::remove_file(s.files_dir.join(&id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn download(State(s): Shared, Path(token): Path<String>) -> Result<Response, ApiError> {
    let id = db::claim_download(&s.pool, &token, db::now()).await?.ok_or(NOT_FOUND)?;
    let (name, size, kem_ct, key_ct): (String, i64, Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT name, size, kem_ct, key_ct FROM files WHERE id = ?")
            .bind(&id)
            .fetch_one(&s.pool)
            .await?;
    let key = s.master.unwrap(&id, &Wrapped { kem_ct, key_ct })?;
    let chunks = ChunkCipher::new(&key, &id)?;
    let mut file = tokio::fs::File::open(s.files_dir.join(&id)).await?;
    let size = size as u64;

    // Each chunk is authenticated before it is sent. A bad chunk aborts the transfer,
    // and the client sees fewer bytes than Content-Length.
    let stream = async_stream::try_stream! {
        let count = chunk_count(size);
        for index in 0..count {
            let last = index + 1 == count;
            let len = if last { size - index * CHUNK as u64 } else { CHUNK as u64 };
            let mut sealed = vec![0; len as usize + TAG];
            file.read_exact(&mut sealed).await?;
            let plain = chunks.open(index, last, &sealed).map_err(std::io::Error::other)?;
            yield axum::body::Bytes::from(plain);
        }
    };
    let stream: std::pin::Pin<Box<dyn futures_util::Stream<Item = std::io::Result<axum::body::Bytes>> + Send>> =
        Box::pin(stream);

    let ascii = name.replace(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)), "_");
    let disposition = format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{}",
        utf8_percent_encode(&name, NON_ALPHANUMERIC)
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
            (header::CONTENT_LENGTH, size.to_string()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}
