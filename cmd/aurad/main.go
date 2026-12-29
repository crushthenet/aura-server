package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/crushthenet/aura-core/platform/config"
	"github.com/crushthenet/aura-core/platform/logger"
	"github.com/crushthenet/aura-core/webkit"
	"github.com/crushthenet/aura-server/internal/api"
	"github.com/crushthenet/aura-server/internal/deploy"
	"github.com/crushthenet/aura-server/internal/docker"
	"github.com/crushthenet/aura-server/internal/events"
	"github.com/crushthenet/aura-server/internal/jobs"
	"github.com/crushthenet/aura-server/internal/policy"
	"github.com/crushthenet/aura-server/internal/proxy"
	"github.com/crushthenet/aura-server/internal/services"
	"github.com/crushthenet/aura-server/internal/state"
)

func main() {
	_ = config.LoadDotEnv()

	var (
		dataDir       = flag.String("data-dir", config.String("AURA_DATA_DIR", ".aura-dev"), "Directory for SQLite DB, sources, and Unix socket")
		socketPath    = flag.String("socket", config.String("AURA_SOCKET", ""), "Unix domain socket path (default <data-dir>/aurad.sock)")
		serverName    = flag.String("server-name", config.String("AURA_SERVER_NAME", "dev-01"), "Server display name")
		devInstance   = flag.String("dev-instance", config.String("AURA_DEV_INSTANCE", "local"), "Dev instance label for safe teardown")
		caddyAdminURL = flag.String("caddy-admin", config.String("AURA_CADDY_ADMIN", "http://127.0.0.1:2019"), "Caddy local admin API URL")
		proxyHTTPAddr = flag.String("proxy-http", config.String("AURA_PROXY_HTTP", "127.0.0.1:8080"), "Caddy public HTTP listen address")
		tlsEnabled    = flag.Bool("tls-enabled", false, "Enable Caddy automatic & on-demand HTTPS")
		tlsHTTPSAddr  = flag.String("tls-https-addr", config.String("AURA_TLS_HTTPS_ADDR", ":443"), "Caddy public HTTPS listen address")
		tlsAskAddr    = flag.String("tls-ask-addr", config.String("AURA_TLS_ASK_ADDR", "127.0.0.1:2020"), "Private loopback address for Caddy on-demand TLS ask endpoint")
		tlsInternalCA = flag.Bool("tls-internal-ca", false, "Use Caddy internal CA issuer for local/staging TLS tests")
		tokenFile     = flag.String("bootstrap-token-file", config.String("AURA_TOKEN_FILE", ""), "File to write initial admin token on first boot (default <data-dir>/dev.token)")
	)
	flag.Parse()

	log := logger.NewFromEnv(config.String("APP_ENV", "dev"), config.String("LOG_LEVEL", "info"))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Error("failed to create data dir", slog.Any("error", err))
		os.Exit(1)
	}

	dbPath := filepath.Join(*dataDir, "aurad.db")
	store, err := state.Open(ctx, dbPath)
	if err != nil {
		log.Error("failed to open sqlite store", slog.Any("error", err))
		os.Exit(1)
	}
	defer store.Close()

	srvRec, err := store.EnsureServer(ctx, "", *serverName, *devInstance)
	if err != nil {
		log.Error("failed to initialize server record", slog.Any("error", err))
		os.Exit(1)
	}

	// Bootstrap an initial admin token if none exist yet.
	tokCount, err := store.CountActiveTokens(ctx)
	if err != nil {
		log.Error("failed to count tokens", slog.Any("error", err))
		os.Exit(1)
	}
	if tokCount == 0 {
		rawTok, err := state.GenerateToken()
		if err != nil {
			log.Error("failed to generate bootstrap token", slog.Any("error", err))
			os.Exit(1)
		}
		if _, err := store.CreateAPIToken(ctx, "operator", rawTok, []string{policy.ScopeAdmin}); err != nil {
			log.Error("failed to persist bootstrap token", slog.Any("error", err))
			os.Exit(1)
		}
		tf := *tokenFile
		if tf == "" {
			tf = filepath.Join(*dataDir, "dev.token")
		}
		if err := os.WriteFile(tf, []byte(rawTok+"\n"), 0o600); err != nil {
			log.Error("failed to write bootstrap token file", slog.Any("error", err))
			os.Exit(1)
		}
		log.Info("bootstrapped initial admin API token", "principal", "operator", "token_file", tf)
	}

	secretBox, err := state.OpenOrCreateSecretBox(filepath.Join(*dataDir, "master.key"))
	if err != nil {
		log.Error("failed to initialize secret box", slog.Any("error", err))
		os.Exit(1)
	}

	rt := docker.NewCLIRuntime()
	px := proxy.NewCaddyClient(*caddyAdminURL, *proxyHTTPAddr)
	if *tlsEnabled {
		px.WithTLS(proxy.TLSConfig{
			Enabled:    true,
			HTTPSAddr:  *tlsHTTPSAddr,
			AskURL:     "http://" + *tlsAskAddr + "/internal/tls-ask",
			InternalCA: *tlsInternalCA,
		})
	}
	if *tlsAskAddr != "" {
		askSrv := &http.Server{
			Addr:              *tlsAskAddr,
			Handler:           api.NewTLSAskHandler(store),
			ReadHeaderTimeout: 3 * time.Second,
		}
		go func() {
			if err := askSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Warn("tls-ask listener exited", slog.Any("error", err))
			}
		}()
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = askSrv.Shutdown(shutCtx)
		}()
	}
	bus := events.NewBus(store)
	coord := jobs.NewCoordinator(1)

	engine := deploy.NewEngine(deploy.Config{
		ServerID:    srvRec.ID,
		DevInstance: *devInstance,
		DataDir:     *dataDir,
		SecretBox:   secretBox,
		Limits:      policy.DefaultLimits(),
		Logger:      log,
	}, store, rt, px, bus, coord)

	if err := engine.ReconcileOnStartup(ctx); err != nil {
		log.Error("startup reconciliation failed", slog.Any("error", err))
		os.Exit(1)
	}

	sock := *socketPath
	if sock == "" {
		sock = filepath.Join(*dataDir, "aurad.sock")
	}
	tf := *tokenFile
	if tf == "" {
		tf = filepath.Join(*dataDir, "dev.token")
	}
	auraBin := config.String("AURA_BIN", "aura")

	webSrv := webkit.New(webkit.Config{
		Logger:          log,
		ReadyCheck:      store.Ping,
		ShutdownTimeout: 10 * time.Second,
	})
	svcMgr := services.NewManager(services.Config{
		ServerID:    srvRec.ID,
		DevInstance: *devInstance,
		SecretBox:   secretBox,
		Logger:      log,
	}, store, rt, bus)

	apiHandler := api.NewHandler(srvRec.ID, *dataDir, store, engine, rt, bus, log)
	apiHandler.ConfigureM2(secretBox, auraBin, sock, tf)
	apiHandler.ConfigureServices(svcMgr)
	apiHandler.RegisterRoutes(webSrv)
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		log.Error("failed to listen on unix socket", "socket", sock, slog.Any("error", err))
		os.Exit(1)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		log.Warn("chmod unix socket failed", slog.Any("error", err))
	}
	defer os.Remove(sock)

	log.Info("aurad listening", "server_id", srvRec.ID, "socket", sock, "caddy_admin", *caddyAdminURL, "proxy_http", *proxyHTTPAddr)
	if err := webSrv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(os.Stderr, "aurad exited: %v\n", err)
		os.Exit(1)
	}
	coord.Wait()
}
