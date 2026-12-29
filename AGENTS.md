# AGENTS.md — `github.com/crushthenet/aura-server`

Server management daemon (`aurad`), CLI (`aura`), and typed Go client (`pkg/client`) with an integrated Docker + Caddy + SQLite deployment engine.

## Core Rules

1. **Public Repo Hygiene:** Never commit secrets, `.env` files, `*.db` files, or private keys.
2. **Reuse `aura-core`:** Use `aura-core/platform/logger`, `aura-core/platform/config`, `aura-core/platform/db`, `aura-core/webkit`, and `aura-core/webkit/middleware`.
3. **Dependency-Light:** Shell out to the `docker` CLI (`internal/docker`) and talk to Caddy's local HTTP admin API (`internal/proxy`) using stdlib `net/http`. Use pure-Go `modernc.org/sqlite`.
4. **Safe Cutover Invariant:** Persist intent to SQLite before external side effects. Never drop a healthy live route when a build, readiness probe, or Caddy apply fails.
5. **Sync-Ready Local State:** Every resource uses globally unique IDs, UTC RFC3339 timestamps, monotonic `desired_revision` / `applied_revision`, and a durable SQLite event outbox.
6. **Verification Gate:** Run `go vet ./...`, `go build ./...`, and `go test -race -count=1 ./...` after changes.
