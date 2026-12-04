package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode"

	"yunqiao/internal/buildinfo"
	"yunqiao/internal/manager"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "yunqiao-manager: %v\n", err)
		os.Exit(1)
	}
}

func startManagerUpdateHealth(ctx context.Context, server *http.Server, config manager.Config) (io.Closer, error) {
	if config.TLSCertFile != "" {
		certificate, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load manager TLS certificate: %w", err)
		}
		tlsConfig := server.TLSConfig
		if tlsConfig == nil {
			tlsConfig = &tls.Config{}
		} else {
			tlsConfig = tlsConfig.Clone()
		}
		tlsConfig.Certificates = []tls.Certificate{certificate}
		server.TLSConfig = tlsConfig
	}
	return buildinfo.ServeHealth(ctx, buildinfo.RoleManager)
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
	showVersion := flag.Bool("version", false, "print signed-release metadata as JSON and exit")
	flag.Parse()
	if *showVersion {
		return buildinfo.PrintVersion(os.Stdout, buildinfo.RoleManager)
	}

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
	closeService := func() error {
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return service.Close(closeCtx)
	}
	logger := log.New(os.Stderr, "yunqiao-manager: ", log.LstdFlags|log.LUTC)
	server := &http.Server{
		Addr: config.Addr, Handler: service.Handler(adminToken),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 150 * time.Second, IdleTimeout: 90 * time.Second,
		MaxHeaderBytes: 1 << 20, ErrorLog: logger,
	}
	listener, err := net.Listen("tcp", config.Addr)
	if err != nil {
		_ = closeService()
		return fmt.Errorf("listen for manager HTTP: %w", err)
	}
	signalCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	health, err := startManagerUpdateHealth(signalCtx, server, config)
	if err != nil {
		_ = listener.Close()
		_ = closeService()
		return fmt.Errorf("prepare manager TLS and update health: %w", err)
	}
	serveErrors := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s", listener.Addr())
		if config.TLSCertFile != "" {
			serveErrors <- server.ServeTLS(listener, "", "")
		} else {
			serveErrors <- server.Serve(listener)
		}
	}()
	select {
	case err := <-serveErrors:
		healthErr := health.Close()
		serviceErr := closeService()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return errors.Join(fmt.Errorf("serve manager HTTP: %w", err), healthErr, serviceErr)
		}
		if healthErr != nil {
			return fmt.Errorf("close manager update health: %w", healthErr)
		}
		if serviceErr != nil {
			return fmt.Errorf("close manager services: %w", serviceErr)
		}
		return nil
	case <-signalCtx.Done():
		healthErr := health.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		serverErr := server.Shutdown(shutdownCtx)
		serviceErr := closeService()
		if serverErr != nil {
			return errors.Join(fmt.Errorf("shut down manager HTTP: %w", serverErr), healthErr, serviceErr)
		}
		if healthErr != nil {
			return fmt.Errorf("close manager update health: %w", healthErr)
		}
		if serviceErr != nil {
			return fmt.Errorf("shut down manager services: %w", serviceErr)
		}
		return nil
	}
}
