package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/crushthenet/aura-core/platform/config"
	"github.com/crushthenet/aura-core/platform/logger"
	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/control"
	"github.com/crushthenet/aura-server/internal/state"
)

func main() {
	_ = config.LoadDotEnv()

	var (
		dataDir = flag.String("data-dir", config.String("CONTROL_DATA_DIR", ".aura-control"), "Directory for control SQLite DB (when not using Neon/Postgres)")
		addr    = flag.String("addr", config.String("CONTROL_ADDR", "127.0.0.1:8090"), "HTTP listen address")
		admin   = flag.String("admin-token", config.String("CONTROL_ADMIN_TOKEN", ""), "Operator admin bearer token (auto-generated in dev if empty)")
	)
	flag.Parse()

	log := logger.NewFromEnv(config.String("APP_ENV", "dev"), config.String("LOG_LEVEL", "info"))
	ctx := context.Background()

	store, err := control.OpenSQLite(ctx, filepath.Join(*dataDir, "control.db"))
	if err != nil {
		log.Error("failed to open control store", slog.Any("error", err))
		os.Exit(1)
	}
	defer store.Close()

	adminTok := *admin
	if adminTok == "" {
		tokPath := filepath.Join(*dataDir, "admin.token")
		if raw, err := os.ReadFile(tokPath); err == nil {
			adminTok = string(raw)
		} else {
			adminTok, _ = state.GenerateToken()
			_ = os.WriteFile(tokPath, []byte(adminTok), 0o600)
			log.Info("generated control admin token", "token_file", tokPath)
		}
	}

	webSrv := webkit.New(webkit.Config{
		Addr:            *addr,
		Logger:          log,
		ShutdownTimeout: 10 * time.Second,
	})
	control.NewServer(store, adminTok).RegisterRoutes(webSrv)

	log.Info("aura-control listening", "addr", *addr)
	if err := webSrv.Run(ctx); err != nil {
		log.Error("aura-control exited", slog.Any("error", err))
		os.Exit(1)
	}
}
