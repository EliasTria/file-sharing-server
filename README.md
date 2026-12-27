# fileshare

Encrypted file-sharing server in Rust. Upload a file, get a link that expires by time or download count.

All commands run from the project folder: `cd fileshare`

## Features

- Per-file AES-256-GCM key, wrapped with ML-KEM-768
- Streaming encryption in 64 KiB chunks; tampering, reordering and truncation are rejected
- Expiring, revocable links with atomic download limits
- API keys for uploaders; keys and link tokens stored only as SHA-256 hashes
- `axum`, SQLite (`sqlx`), Docker

## Quick start (Docker)

```sh
docker build -t fileshare .
docker run --rm -v fs-data:/data -v fs-keys:/keys fileshare create-key me   # prints the API key once
docker run -d --name fs -p 127.0.0.1:8080:8080 -v fs-data:/data -v fs-keys:/keys fileshare
```

Stop with `docker stop fs`, restart with `docker start fs`.

### GitHub Codespaces

Add this to the `docker run -d` command, before the image name, so links work outside the Codespace:

```sh
-e BASE_URL="https://${CODESPACE_NAME}-8080.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
```

Then set port 8080 to **Public** in the Ports tab.

## Run without Docker

```sh
cargo run --release -- create-key me
cargo run --release
```

## Usage

```sh
KEY=your-api-key

# Upload (defaults: 24 h, 1 download). URL-encode the name if it has spaces or symbols.
curl -H "Authorization: Bearer $KEY" --data-binary @photo.jpg \
  "http://localhost:8080/files?name=photo.jpg&ttl_seconds=3600&max_downloads=3"

# Download
curl -OJ "<url>"
```

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/files?name=&ttl_seconds=&max_downloads=` | Yes | Upload (raw body), returns a link |
| `POST` | `/files/{file_id}/links` | Yes | New link; JSON `{"ttl_seconds":600,"max_downloads":1}` |
| `DELETE` | `/links/{link_id}` | Yes | Revoke a link |
| `DELETE` | `/files/{file_id}` | Yes | Delete a file and its links |
| `GET` | `/d/{token}` | No | Download |

Auth header: `Authorization: Bearer <key>`. Limits: TTL up to 30 days, up to 1000 downloads.

Revoke an API key: run `fileshare revoke-key <name>` (existing links stay valid).

## Configuration

| Variable | Default (Cargo) | Docker image |
|---|---|---|
| `DATA_DIR` | `data` | `/data` |
| `KEY_FILE` | `$DATA_DIR/kem.seed` | `/keys/kem.seed` |
| `BIND` | `127.0.0.1:8080` | `0.0.0.0:8080` |
| `BASE_URL` | `http://localhost:8080` | same |
| `MAX_UPLOAD_BYTES` | `104857600` (100 MiB) | same |

## Tests

```sh
cargo test
```

Unit tests cover crypto and expiry logic; integration tests cover the API.

## Security notes

- Protects files if the disk or database is stolen **without** the key file.
- Does not protect against a compromised server. This is not end-to-end encryption.
- The server holds both ML-KEM keys, so ML-KEM adds no practical security over a symmetric master key.
- TLS must be terminated in front of the server.
- File names and sizes are stored unencrypted.
- A download counts when it starts, including failed transfers and link-preview bots.
- Not included: rate limiting, quotas, purge of expired files, key rotation.

**Losing the key file means losing every file. Back it up.**