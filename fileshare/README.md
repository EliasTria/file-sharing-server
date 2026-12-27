# fileshare

Encrypted file sharing: axum + SQLite + ML-KEM-768 + AES-256-GCM.

## Run (Docker, GitHub Codespaces)

```sh
docker build -t fileshare .
docker volume create fs-data && docker volume create fs-keys
docker run --rm -v fs-data:/data -v fs-keys:/keys fileshare create-key me   # prints API key once
docker run --rm -p 127.0.0.1:8080:8080 -v fs-data:/data -v fs-keys:/keys \
  -e BASE_URL="https://${CODESPACE_NAME}-8080.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}" fileshare
```

Outside Codespaces: `-e BASE_URL=http://localhost:8080`.
Forwarded ports are private by default. For outside recipients set port 8080 to Public.

## Run (Cargo)

```sh
cargo run --release -- create-key me
cargo run --release
```

## Use

```sh
KEY=...   # from create-key
curl -H "Authorization: Bearer $KEY" --data-binary @photo.jpg \
  "http://localhost:8080/files?name=photo.jpg&ttl_seconds=3600&max_downloads=3"
curl -OJ "<url from response>"
curl -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"ttl_seconds":600,"max_downloads":1}' http://localhost:8080/files/<file_id>/links
curl -X DELETE -H "Authorization: Bearer $KEY" http://localhost:8080/links/<link_id>
curl -X DELETE -H "Authorization: Bearer $KEY" http://localhost:8080/files/<file_id>
```

| Env | Default |
|---|---|
| `DATA_DIR` | `data` |
| `KEY_FILE` | `$DATA_DIR/kem.seed` |
| `BIND` | `127.0.0.1:8080` |
| `BASE_URL` | `http://localhost:8080` |
| `MAX_UPLOAD_BYTES` | `104857600` (100 MiB) |

## Test

```sh
cargo test
```

## Security model

- Protects: stolen disk/DB **without** the key file. Tokens and API keys stored hashed.
- Does not protect: compromised server, or theft of data + key file together.
- ML-KEM adds no practical security here: the server holds both halves, so a symmetric master key would do. Useful as a PQC exercise.
- Plaintext over the wire unless TLS terminates in front (Codespaces forwarding does).
- File names and sizes are not encrypted.
- A download is counted when it starts; failed transfers still count. Link-preview bots can spend one.
- Not included: rate limiting, storage quotas, automatic purge of expired files, key rotation.

Lose the key file = lose every file. Back it up.
