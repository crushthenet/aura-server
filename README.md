# Aura Server

Local-first Go server management daemon (`aurad`), CLI (`aura`), optional fleet control plane (`aura-control`), and typed Go client (`pkg/client`) with an integrated Docker + Caddy + SQLite deployment engine.

## Capabilities

- **Safe Releases & Lifecycle:** Dockerfile builds (`aura.yaml` + `Dockerfile`), zero-downtime Caddy cutover, health-checked rollouts, instant rollbacks, private per-app Docker networks, named volumes, workers, and `stop`/`start`/`restart`.
- **Restricted SSH Git Push:** Deploy keys + `git-shell` + `git-dispatch` for `git push aura main`.
- **Encrypted Config Revisions:** AES-256-GCM encrypted env vars with key-only audit history (`GET /v1/apps/{id}/config/revisions`) and one-step rollback (`POST /v1/apps/{id}/config/rollback`).
- **Managed Postgres Services:** Dokku-style `aura postgres create|list|info|link|unlink|start|stop|restore|destroy` — private Docker-networked Postgres containers (no exposed host ports), named volumes, `pg_isready` health checks, automatic encrypted `DATABASE_URL` injection + network linking, and `pg_dump -Fc` snapshots embedded in encrypted backups with non-destructive restore drills.
- **Custom Domains & On-Demand TLS:** App-agnostic TXT + A/CNAME verification, `/internal/tls-ask` authorization, `/ctrl` admin path blocking on custom domains, and instant revocation.
- **Encrypted Backups & Off-Host Storage:** Consistent SQLite `VACUUM INTO` + secret-free blueprint `.tar.gz.enc` bundles, non-destructive restore drills, and Bunny.net or pure-stdlib S3-compatible (AWS S3, R2, DO Spaces, MinIO) off-host storage configured via `/v1/backups/storage`.
- **VPS Install & Hardening:** `aura install --apply`, `aura harden --apply` (UFW + safe `sshd -t` drop-in), `aura doctor --security`, and `aura access verify`.
- **Fleet Control Plane (`aura-control`):** Multi-server registration with per-server token isolation, optimistic concurrency (`409 STALE_REVISION`), drift review blocking, and migration planning.

## Prerequisites

- Go 1.26+
- Docker with BuildKit enabled (`docker version`)
- Git

## Quickstart (Local Demo)

```sh
make test
make dev-up
./bin/aura apps create hello
./bin/aura deploy hello --source ./examples/hello
curl -fsS -H 'Host: hello.localhost' http://127.0.0.1:8080/
./bin/aura releases list hello
./bin/aura logs hello --tail 50
make test-integration
make dev-down
```

### Equivalent Commands Without Make

```sh
go vet ./... && go test -race -count=1 ./internal/... ./pkg/...
go build -o bin/aurad ./cmd/aurad && go build -o bin/aura ./cmd/aura
docker run -d --name aura-caddy-local --network host \
  --label aura.managed=true --label aura.dev_instance=local \
  caddy:2-alpine caddy run --resume --environ
./bin/aurad --data-dir .aura-dev --dev-instance local --caddy-admin http://127.0.0.1:2019 --proxy-http 127.0.0.1:8080
```

## Documentation

- [docs/integration.md](docs/integration.md) — Workspace integration, auth, and event conventions
- [api/openapi.yaml](api/openapi.yaml) — OpenAPI 3.1 contract for `/v1/*`
- [AGENTS.md](AGENTS.md) — Repository guardrails and verification gate
