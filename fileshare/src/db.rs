//! SQLite metadata. Tokens and API keys are stored only as SHA-256 hashes.
use std::path::Path;

use anyhow::Result;
use sha2::{Digest, Sha256};
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    SqlitePool,
};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS api_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    key_hash BLOB NOT NULL UNIQUE,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES api_keys(id),
    name TEXT NOT NULL,
    size INTEGER NOT NULL,
    kem_ct BLOB NOT NULL,
    key_ct BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    id TEXT PRIMARY KEY,
    file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    expires_at INTEGER NOT NULL,
    max_downloads INTEGER NOT NULL,
    downloads INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);";

pub fn hash(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock before 1970")
        .as_secs() as i64
}

pub async fn open(path: &Path) -> Result<SqlitePool> {
    let opts = SqliteConnectOptions::new().filename(path).create_if_missing(true).foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(4).connect_with(opts).await?;
    sqlx::raw_sql(SCHEMA).execute(&pool).await?;
    Ok(pool)
}

/// Returns the new plaintext key; it cannot be recovered later.
pub async fn create_api_key(pool: &SqlitePool, name: &str) -> Result<String> {
    let key = hex(&crate::crypto::random::<32>()?);
    sqlx::query("INSERT INTO api_keys (name, key_hash) VALUES (?, ?)")
        .bind(name)
        .bind(hash(&key))
        .execute(pool)
        .await?;
    Ok(key)
}

pub async fn revoke_api_key(pool: &SqlitePool, name: &str) -> Result<bool> {
    let r = sqlx::query("UPDATE api_keys SET revoked = 1 WHERE name = ?").bind(name).execute(pool).await?;
    Ok(r.rows_affected() == 1)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Atomically spends one download. One statement, so concurrent requests cannot overshoot.
pub async fn claim_download(pool: &SqlitePool, token: &str, now: i64) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "UPDATE links SET downloads = downloads + 1
         WHERE token_hash = ? AND revoked = 0 AND expires_at > ? AND downloads < max_downloads
         RETURNING file_id",
    )
    .bind(hash(token))
    .bind(now)
    .fetch_optional(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup(max: i64) -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("t.db")).await.unwrap();
        create_api_key(&pool, "a").await.unwrap();
        sqlx::raw_sql("INSERT INTO files VALUES ('f', 1, 'n', 0, x'00', x'00')").execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO links (id, file_id, token_hash, expires_at, max_downloads) VALUES ('l','f',?,100,?)")
            .bind(hash("t"))
            .bind(max)
            .execute(&pool)
            .await
            .unwrap();
        (dir, pool)
    }

    #[tokio::test]
    async fn expires_by_time() {
        let (_d, p) = setup(10).await;
        assert!(claim_download(&p, "t", 99).await.unwrap().is_some());
        assert!(claim_download(&p, "t", 100).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn expires_by_count_under_concurrency() {
        let (_d, p) = setup(3).await;
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let p = p.clone();
                tokio::spawn(async move { claim_download(&p, "t", 0).await.unwrap().is_some() })
            })
            .collect();
        let mut ok = 0;
        for t in tasks {
            ok += t.await.unwrap() as u32;
        }
        assert_eq!(ok, 3);
    }

    #[tokio::test]
    async fn revoked_link_is_dead() {
        let (_d, p) = setup(10).await;
        sqlx::query("UPDATE links SET revoked = 1").execute(&p).await.unwrap();
        assert!(claim_download(&p, "t", 0).await.unwrap().is_none());
    }
}
