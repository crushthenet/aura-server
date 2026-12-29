# Aura Server — Workspace Integration Notes

Recorded from the live Aura Stack workspace (`/home/cal/Documents/antigravity/aura-stack/`).

## 1. Sibling Modules & Boundaries

| Module | Path | Version | Integration Role |
| :--- | :--- | :--- | :--- |
| `github.com/crushthenet/aura-core` | `../aura-core` | `v0.1.0` | Direct dependency: `platform/logger`, `platform/config`, `platform/db`, `webkit`, `webkit/middleware` |
| `github.com/crushthenet/aura-deploy` | `../aura-deploy` | `v0.2.0` | Kept completely intact for existing Dokku & Aura Inspector workflows (its packages are `internal/`, not imported) |
| `github.com/crushthenet/bosun` | `../bosun` | `v0.1.0` | Existing VPS diagnostic CLI (`--json` envelope); kept intact |
| `aura-capn` (Ops Capn) | `../aura-capn` | *(placeholder)* | Empty directory at Milestone 1; `aura-server` delivers `pkg/client`, `api/openapi.yaml`, and contract fixtures so integration can proceed independently |

## 2. Authentication & Identity Conventions

- Management API runs on a private Unix domain socket by default (`aurad --socket <path>`, mode `0600`) with optional loopback dev binding (`127.0.0.1:<port>`). Never bind to `0.0.0.0` in Milestone 1.
- Every API caller authenticates with a **scoped Bearer token** (`Authorization: Bearer aura_tok_...`), stored as a SHA-256 hash in SQLite (`api_tokens`), bound to a server-side `principal` identity and explicit scopes (`read`, `deploy`, `rollback`, `admin`).
- All mutating endpoints (`POST`) require an `Idempotency-Key` header. Reusing the same `(principal, key, method, path, payload_sha256)` returns the stored response; reusing a key with a different payload returns `409 IDEMPOTENCY_CONFLICT`.

## 3. Telemetry, Events & Error Conventions

- Structured logging via `aura-core/platform/logger` (`log/slog`, JSON in prod, text in dev).
- Durable per-server event outbox in SQLite (`events` table) with monotonic integer IDs, streamed via `GET /v1/events` (SSE) with `Last-Event-ID` resumption.
- Stable JSON error envelope:
  ```json
  {
    "error": {
      "code": "READINESS_TIMEOUT",
      "message": "Release did not become ready within 60 seconds.",
      "request_id": "..."
    }
  }
  ```

## 4. Command Conventions

- `aurad` — Single-host daemon owning SQLite state, `/v1/*` API, job serialization, `internal/deploy`, Docker CLI adapter, Caddy admin API adapter, and startup reconciliation.
- `aura` — Thin CLI consuming `pkg/client` (same typed Go SDK Ops Capn will import).
- Local dev & integration resources are labeled with `aura.dev_instance=<id>` so teardown only touches resources owned by the current dev instance.
