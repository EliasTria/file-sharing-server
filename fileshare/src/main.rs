use std::{env, path::PathBuf, sync::Arc};

use anyhow::{bail, Result};
use fileshare::{api, crypto::MasterKey, db};

fn var(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_owned())
}

#[tokio::main]
async fn main() -> Result<()> {
    let data = PathBuf::from(var("DATA_DIR", "data"));
    let files_dir = data.join("files");
    std::fs::create_dir_all(&files_dir)?;
    let pool = db::open(&data.join("meta.db")).await?;

    let args: Vec<String> = env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => {}
        ["create-key", name] => {
            println!("{}", db::create_api_key(&pool, name).await?);
            return Ok(());
        }
        ["revoke-key", name] => {
            if !db::revoke_api_key(&pool, name).await? {
                bail!("no such key");
            }
            return Ok(());
        }
        _ => bail!("usage: fileshare [create-key NAME | revoke-key NAME]"),
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM files").fetch_one(&pool).await?;
    let key_file = env::var("KEY_FILE").map(PathBuf::from).unwrap_or_else(|_| data.join("kem.seed"));
    let bind = var("BIND", "127.0.0.1:8080");
    let state = Arc::new(api::AppState {
        pool,
        master: MasterKey::load(&key_file, count == 0)?,
        files_dir,
        base_url: var("BASE_URL", "http://localhost:8080").trim_end_matches('/').to_owned(),
        max_upload: var("MAX_UPLOAD_BYTES", "104857600").parse()?,
    });

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    eprintln!("listening on {bind}");
    axum::serve(listener, api::router(state)).with_graceful_shutdown(shutdown()).await?;
    Ok(())
}

async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("signal handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}
