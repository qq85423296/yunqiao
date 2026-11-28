package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"yunqiao/internal/manager"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "yunqiao-manager: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	config := manager.Config{}
	flag.StringVar(&config.Addr, "addr", "", "manager HTTP listen address")
	flag.StringVar(&config.PublicURL, "public-url", "", "externally reachable manager base URL")
	flag.StringVar(&config.RelayAddr, "relay-addr", "", "frps address advertised to connectors")
	flag.StringVar(&config.DBPath, "db-path", "", "SQLite database path")
	flag.StringVar(&config.FRPSBinary, "frps-binary", "", "absolute path to verified official frps")
	flag.StringVar(&config.WorkDir, "work-dir", "", "private manager work directory")
	flag.StringVar(&config.PluginAddr, "plugin-addr", "", "loopback Server Plugin listen address")
	flag.StringVar(&config.TLSCertFile, "tls-cert-file", "", "HTTPS and frps TLS certificate")
	flag.StringVar(&config.TLSKeyFile, "tls-key-file", "", "HTTPS and frps TLS private key")
	flag.StringVar(&config.TLSCAFile, "tls-ca-file", "", "CA PEM sent to connectors")
	flag.StringVar(&config.TLSServerName, "tls-server-name", "", "frps TLS server name")
	flag.IntVar(&config.BindPortStart, "bind-port-start", 0, "first per-device frps bind port")
	flag.IntVar(&config.VhostPortStart, "vhost-http-port-start", 0, "first per-device HTTP vhost port")
	flag.IntVar(&config.AdminPortStart, "admin-port-start", 0, "first loopback frps Admin port")
	flag.IntVar(&config.FrpcAdminPortStart, "frpc-admin-port-start", 0, "first connector frpc Admin port")
	flag.IntVar(&config.RemotePortStart, "remote-port-start", 0, "first per-device remote port range")
	flag.IntVar(&config.RemoteRangeSize, "remote-port-range-size", 0, "ports in each per-device remote range")
	flag.IntVar(&config.MaxInstances, "max-instances", 0, "maximum device relay instances")
	flag.IntVar(&config.LongPollMaxSeconds, "long-poll-max-seconds", 0, "maximum long-poll hold seconds")
	flag.BoolVar(&config.SkipEngineStart, "skip-engine-start", false, "serve UI/API without starting real frps")
	flag.BoolVar(&config.DevInsecure, "dev-insecure", false, "development only: allow non-loopback HTTP and disable TLS requirements")
	adminTokenFlag := flag.String("admin-token", "", "administrator bearer token (prefer YUNQIAO_ADMIN_TOKEN)")
	dbSecretFlag := flag.String("db-secret", "", "database encryption key (prefer YUNQIAO_DB_SECRET)")
	flag.Parse()

	adminToken := *adminTokenFlag
	if adminToken == "" {
		adminToken = os.Getenv("YUNQIAO_ADMIN_TOKEN")
	}
	if strings.TrimSpace(adminToken) == "" || strings.IndexFunc(adminToken, unicode.IsSpace) >= 0 {
		return fmt.Errorf("-admin-token or YUNQIAO_ADMIN_TOKEN must provide a non-empty token without whitespace")
	}
	config.DBSecret = *dbSecretFlag
	if config.DBSecret == "" {
		config.DBSecret = os.Getenv("YUNQIAO_DB_SECRET")
	}
	config.ApplyDefaults()
	if err := config.Validate(); err != nil {
		return err
	}
	if config.DevInsecure {
		log.Printf("yunqiao-manager: WARNING: development insecure mode is enabled; management HTTP and frp data may be unencrypted; do not use for production")
	}
	service, err := manager.NewService(config)
	if err != nil {
		return fmt.Errorf("start manager service: %w", err)
	}
	logger := log.New(os.Stderr, "yunqiao-manager: ", log.LstdFlags|log.LUTC)
	server := &http.Server{
		Addr: config.Addr, Handler: service.Handler(adminToken),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 150 * time.Second, IdleTimeout: 90 * time.Second,
		MaxHeaderBytes: 1 << 20, ErrorLog: logger,
	}
	serveErrors := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s", config.Addr)
		if config.TLSCertFile != "" {
			serveErrors <- server.ListenAndServeTLS(config.TLSCertFile, config.TLSKeyFile)
		} else {
			serveErrors <- server.ListenAndServe()
		}
	}()
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	select {
	case err := <-serveErrors:
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = service.Close(closeCtx)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve manager HTTP: %w", err)
		}
		return nil
	case <-signalCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		serverErr := server.Shutdown(shutdownCtx)
		serviceErr := service.Close(shutdownCtx)
		if serverErr != nil {
			return fmt.Errorf("shut down manager HTTP: %w", serverErr)
		}
		if serviceErr != nil {
			return fmt.Errorf("shut down manager services: %w", serviceErr)
		}
		return nil
	}
}
