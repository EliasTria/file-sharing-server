use std::sync::Arc;

use axum::{body::Body, http::Request, Router};
use fileshare::{api, crypto::MasterKey, db};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

struct App {
    router: Router,
    key: String,
    other_key: String,
    dir: tempfile::TempDir,
}

async fn app() -> App {
    let dir = tempfile::tempdir().unwrap();
    let files_dir = dir.path().join("files");
    std::fs::create_dir(&files_dir).unwrap();
    let pool = db::open(&dir.path().join("meta.db")).await.unwrap();
    let key = db::create_api_key(&pool, "a").await.unwrap();
    let other_key = db::create_api_key(&pool, "b").await.unwrap();
    let state = Arc::new(api::AppState {
        pool,
        master: MasterKey::from_seed([5; 64]),
        files_dir,
        base_url: String::new(),
        max_upload: 1_000_000,
    });
    App { router: api::router(state), key, other_key, dir }
}

impl App {
    async fn send(&self, method: &str, uri: &str, key: Option<&str>, body: Vec<u8>) -> (u16, Result<Vec<u8>, axum::Error>) {
        let mut req = Request::builder().method(method).uri(uri).header("content-type", "application/json");
        if let Some(k) = key {
            req = req.header("authorization", format!("Bearer {k}"));
        }
        let res = self.router.clone().oneshot(req.body(Body::from(body)).unwrap()).await.unwrap();
        let status = res.status().as_u16();
        (status, res.into_body().collect().await.map(|b| b.to_bytes().to_vec()))
    }

    async fn upload(&self, data: &[u8], max: u32) -> Value {
        let uri = format!("/files?name=a.bin&max_downloads={max}");
        let (status, body) = self.send("POST", &uri, Some(&self.key), data.to_vec()).await;
        assert_eq!(status, 201);
        serde_json::from_slice(&body.unwrap()).unwrap()
    }

    async fn get(&self, url: &Value) -> (u16, Result<Vec<u8>, axum::Error>) {
        self.send("GET", url.as_str().unwrap(), None, vec![]).await
    }
}

#[tokio::test]
async fn roundtrip_across_chunk_boundaries() {
    let app = app().await;
    for size in [0, 1, 65535, 65536, 65537, 200_000] {
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let link = app.upload(&data, 1).await;
        let (status, body) = app.get(&link["url"]).await;
        assert_eq!((status, body.unwrap()), (200, data));
    }
}

#[tokio::test]
async fn download_limit_and_head() {
    let app = app().await;
    let link = app.upload(b"secret", 2).await;
    let url = link["url"].as_str().unwrap();
    assert_eq!(app.send("HEAD", url, None, vec![]).await.0, 405);
    assert_eq!(app.get(&link["url"]).await.0, 200);
    assert_eq!(app.get(&link["url"]).await.0, 200);
    assert_eq!(app.get(&link["url"]).await.0, 404);
}

#[tokio::test]
async fn auth_and_ownership() {
    let app = app().await;
    let link = app.upload(b"x", 1).await;
    let file = format!("/files/{}", link["file_id"].as_str().unwrap());
    let revoke = format!("/links/{}", link["link_id"].as_str().unwrap());
    assert_eq!(app.send("POST", "/files?name=a", None, vec![]).await.0, 401);
    assert_eq!(app.send("POST", "/files?name=a", Some("nope"), vec![]).await.0, 401);
    let other = Some(app.other_key.as_str());
    assert_eq!(app.send("DELETE", &revoke, other, vec![]).await.0, 404);
    assert_eq!(app.send("DELETE", &file, other, vec![]).await.0, 404);
    assert_eq!(app.send("POST", &format!("{file}/links"), other, b"{}".to_vec()).await.0, 404);
}

#[tokio::test]
async fn create_revoke_delete() {
    let app = app().await;
    let first = app.upload(b"x", 5).await;
    let file = format!("/files/{}", first["file_id"].as_str().unwrap());
    let key = Some(app.key.as_str());
    let (status, body) = app.send("POST", &format!("{file}/links"), key, b"{\"ttl_seconds\":60}".to_vec()).await;
    assert_eq!(status, 201);
    let second: Value = serde_json::from_slice(&body.unwrap()).unwrap();

    let revoke = format!("/links/{}", first["link_id"].as_str().unwrap());
    assert_eq!(app.send("DELETE", &revoke, key, vec![]).await.0, 204);
    assert_eq!(app.get(&first["url"]).await.0, 404);
    assert_eq!(app.send("DELETE", &file, key, vec![]).await.0, 204);
    assert_eq!(app.get(&second["url"]).await.0, 404);
}

#[tokio::test]
async fn rejects_bad_input_and_leaves_no_partials() {
    let app = app().await;
    let key = Some(app.key.as_str());
    assert_eq!(app.send("POST", "/files?name=../x", key, vec![]).await.0, 400);
    assert_eq!(app.send("POST", "/files?name=a&ttl_seconds=0", key, vec![]).await.0, 400);
    assert_eq!(app.send("POST", "/files?name=a", key, vec![0; 1_000_001]).await.0, 413);
    assert_eq!(std::fs::read_dir(app.dir.path().join("files")).unwrap().count(), 0);
}

#[tokio::test]
async fn tampered_file_is_not_served() {
    let app = app().await;
    let link = app.upload(b"important", 1).await;
    let path = app.dir.path().join("files").join(link["file_id"].as_str().unwrap());
    let mut bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.windows(9).any(|w| w == b"important"));
    bytes[0] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    assert!(app.get(&link["url"]).await.1.is_err());
}
