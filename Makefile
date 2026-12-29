DEV_DIR ?= .aura-dev
DEV_INSTANCE ?= local
CADDY_NAME ?= aura-caddy-$(DEV_INSTANCE)
CADDY_ADMIN ?= http://127.0.0.1:2019
PROXY_HTTP ?= 127.0.0.1:8080

.PHONY: build test test-integration dev-up dev-down dev-purge

build:
	mkdir -p bin
	go build -o bin/aurad ./cmd/aurad
	go build -o bin/aura ./cmd/aura
	go build -o bin/aura-control ./cmd/control

test:
	go vet ./...
	go test -race -count=1 ./internal/... ./pkg/...

test-integration: build
	go test -v -race -count=1 -tags integration ./tests/integration/...

dev-up: build
	mkdir -p $(DEV_DIR)
	@if ! docker ps --format '{{.Names}}' | grep -q '^$(CADDY_NAME)$$'; then \
		docker rm -f $(CADDY_NAME) >/dev/null 2>&1 || true; \
		docker run -d --name $(CADDY_NAME) --network host \
			--label aura.managed=true --label aura.dev_instance=$(DEV_INSTANCE) \
			caddy:2-alpine caddy run --resume --environ; \
	fi
	@if [ ! -f $(DEV_DIR)/aurad.pid ] || ! kill -0 $$(cat $(DEV_DIR)/aurad.pid) 2>/dev/null; then \
		./bin/aurad --data-dir $(DEV_DIR) --dev-instance $(DEV_INSTANCE) \
			--caddy-admin $(CADDY_ADMIN) --proxy-http $(PROXY_HTTP) \
			>$(DEV_DIR)/aurad.log 2>&1 & echo $$! > $(DEV_DIR)/aurad.pid; \
		sleep 1; \
	fi
	@echo "Dev stack running. Socket: $(DEV_DIR)/aurad.sock  Proxy: http://$(PROXY_HTTP)"

dev-down:
	@if [ -f $(DEV_DIR)/aurad.pid ]; then \
		kill $$(cat $(DEV_DIR)/aurad.pid) 2>/dev/null || true; \
		rm -f $(DEV_DIR)/aurad.pid; \
	fi
	@ids=$$(docker ps -aq --filter "label=aura.dev_instance=$(DEV_INSTANCE)"); \
	if [ -n "$$ids" ]; then docker rm -f $$ids >/dev/null; fi
	@echo "Stopped dev instance '$(DEV_INSTANCE)'. SQLite state preserved in $(DEV_DIR)."

dev-purge: dev-down
	rm -rf $(DEV_DIR)
