package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	// Embed the IANA database so a ring timezone such as Asia/Kolkata resolves
	// even on a minimal container image.
	_ "time/tzdata"

	"github.com/openpatch/server/internal/config"
	"github.com/openpatch/server/internal/httpapi"
	"github.com/openpatch/server/internal/migrate"
	"github.com/openpatch/server/internal/store"
	"github.com/openpatch/server/internal/version"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	command := ""
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	if command == "healthcheck" {
		os.Exit(runHealthcheck())
	}
	if command == "version" || command == "--version" || command == "-v" {
		fmt.Println(version.String())
		return
	}
	if command == "--screenshot" {
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: openpatch-server --screenshot <file.png>")
			os.Exit(2)
		}
		os.Exit(runScreenshot(os.Args[2]))
	}

	cfg := config.Load()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	st, err := connectWithRetry(ctx, cfg.DatabaseURL, cfg.NodeStaleAfter, cfg.DatabaseMaxConns, logger)
	if err != nil {
		logger.Error("database unavailable", "error", err)
		os.Exit(1)
	}
	defer st.Close()

	dir := cfg.MigrationsDir
	if dir == "" {
		dir = migrate.FindDir("/migrations", "../migrations", "./migrations", "migrations", "server/migrations")
	}

	if command == "migrate" {
		if dir == "" {
			logger.Error("migrations directory not found; set MIGRATIONS_DIR")
			os.Exit(1)
		}
		applied, err := migrate.Apply(ctx, st.Pool(), dir)
		if err != nil {
			logger.Error("migration failed", "error", err)
			os.Exit(1)
		}
		logger.Info("migrations complete", "directory", dir, "applied", applied)
		return
	}

	if cfg.MigrateOnStart {
		if dir == "" {
			logger.Error("MIGRATE_ON_START is set but no migrations directory was found")
			os.Exit(1)
		}
		applied, err := migrate.Apply(ctx, st.Pool(), dir)
		if err != nil {
			logger.Error("migration failed", "error", err)
			os.Exit(1)
		}
		logger.Info("schema ready", "directory", dir, "applied", applied)
	} else {
		logger.Warn("MIGRATE_ON_START is off; assuming the schema already exists")
	}

	if cfg.BootstrapEmail != "" && cfg.BootstrapPassword != "" {
		created, err := st.EnsureBootstrapAdmin(ctx, cfg.BootstrapEmail, cfg.BootstrapEmail, cfg.BootstrapPassword)
		if err != nil {
			logger.Error("bootstrap administrator failed", "error", err)
			os.Exit(1)
		}
		if created {
			logger.Info("bootstrap administrator created", "email", cfg.BootstrapEmail)
		}
	}

	if cfg.AdminToken == "" && cfg.BootstrapEmail == "" {
		logger.Warn("no admin token and no bootstrap account configured; admin API calls fall back to local development mode")
	}
	if cfg.AdminToken == "change-me-admin-token" {
		logger.Warn("OPENPATCH_ADMIN_TOKEN is still the documented placeholder; rotate it before exposing the API")
	}
	if strings.Contains(cfg.DatabaseURL, "openpatch_dev_change_me") {
		logger.Warn("DATABASE_URL still uses the development password; rotate it before production")
	}
	if cfg.MasterKey == "" {
		logger.Warn("OPENPATCH_MASTER_KEY is empty; AD bind passwords cannot be sealed and directory sign-in stays disabled")
	}

	go staleNodeWorker(ctx, st, cfg.NodeStaleAfter, logger)

	api, err := httpapi.New(cfg, st, logger)
	if err != nil {
		logger.Error("server initialization failed", "error", err)
		os.Exit(1)
	}
	api.StartBackgroundWorkers(ctx)
	server := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// Optional TLS with client-certificate verification. Agents present the
	// certificate issued at enrollment; the verifier rejects serials that were
	// revoked or rotated. Admin sessions still work because client certs are
	// optional, so a browser or desktop console is not locked out.
	useTLS := cfg.TLSCertFile != "" && cfg.TLSKeyFile != ""
	if useTLS {
		if cfg.ClientCA != "" {
			caPEM, err := os.ReadFile(cfg.ClientCA)
			if err != nil {
				logger.Error("read client CA", "error", err)
				os.Exit(1)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				logger.Error("client CA file contains no certificates", "path", cfg.ClientCA)
				os.Exit(1)
			}
			server.TLSConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
				ClientCAs:  pool,
				ClientAuth: tls.VerifyClientCertIfGiven,
				VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
					if len(rawCerts) == 0 {
						return nil
					}
					cert, err := x509.ParseCertificate(rawCerts[0])
					if err != nil {
						return err
					}
					checkCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					revoked, err := st.CertificateIsRevoked(checkCtx, cert.SerialNumber.String())
					if err != nil {
						return err
					}
					if revoked {
						return errors.New("client certificate has been revoked")
					}
					return nil
				},
			}
		}
	}

	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			logger.Info("openpatch server listening with TLS", "addr", cfg.Addr, "client_ca", cfg.ClientCA != "")
			if err := server.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
			return
		}
		logger.Info("openpatch server listening", "addr", cfg.Addr)
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown requested")
	case err := <-errCh:
		logger.Error("server stopped", "error", err)
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer shutdownCancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
}

func connectWithRetry(ctx context.Context, databaseURL string, staleAfter time.Duration, maxConns int, logger *slog.Logger) (*store.Store, error) {
	var lastErr error
	for attempt := 1; attempt <= 20; attempt++ {
		st, err := store.New(ctx, databaseURL, staleAfter, maxConns)
		if err == nil {
			logger.Info("database connected", "attempt", attempt)
			return st, nil
		}
		lastErr = err
		logger.Warn("database not ready", "attempt", attempt, "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return nil, fmt.Errorf("after retries: %w", lastErr)
}

func staleNodeWorker(ctx context.Context, st *store.Store, staleAfter time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			workerCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
			changed, err := st.MarkStaleNodesOffline(workerCtx, staleAfter)
			cancel()
			if err != nil {
				logger.Warn("stale node sweep failed", "error", err)
				continue
			}
			if changed > 0 {
				logger.Info("marked stale nodes offline", "count", changed)
			}
		}
	}
}

func runHealthcheck() int {
	addr := os.Getenv("OPENPATCH_ADDR")
	if addr == "" {
		addr = ":3000"
	}
	host := "127.0.0.1"
	port := strings.TrimPrefix(addr, ":")
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		port = addr[idx+1:]
		if idx > 0 {
			host = addr[:idx]
		}
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	response, err := client.Get(fmt.Sprintf("http://%s:%s/healthz", host, port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck: status", response.StatusCode)
		return 1
	}
	return 0
}
