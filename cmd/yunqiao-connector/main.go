package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"yunqiao/internal/connector"
	"yunqiao/internal/engine"
	platform "yunqiao/internal/platform/windows"
	"yunqiao/internal/webui"
	connectorweb "yunqiao/web/connector"
)

func main() {
	if err := platform.Run(context.Background(), runWithContext); err != nil {
		fmt.Fprintf(os.Stderr, "yunqiao-connector: %v\n", err)
		os.Exit(1)
	}
}

func runWithContext(parent context.Context) error {
	defaultName, err := os.Hostname()
	if err != nil || defaultName == "" {
		defaultName = "yunqiao-connector"
	}
	addr := flag.String("addr", "127.0.0.1:37001", "connector local HTTP listen address")
	dataDir := flag.String("data-dir", "", "private connector data directory (required)")
	managerURL := flag.String("manager-url", "", "manager base URL used for initial pairing")
	enrollmentID := flag.String("enrollment-id", "", "one-time enrollment ID")
	enrollmentSecret := flag.String("enrollment-secret", "", "one-time enrollment secret (prefer YUNQIAO_ENROLLMENT_SECRET)")
	attemptID := flag.String("attempt-id", "", "optional idempotent pairing attempt ID")
	name := flag.String("name", defaultName, "connector device name")
	platform := flag.String("platform", runtime.GOOS, "connector device platform")
	arch := flag.String("arch", runtime.GOARCH, "connector device architecture")
	frpcBinary := flag.String("frpc-binary", "", "absolute path to the verified official frpc binary")
	gatewaySocket := flag.String("gateway-socket", "", "optional Unix socket for the fnOS application gateway")
	flag.Parse()

	if strings.TrimSpace(*dataDir) == "" {
		return fmt.Errorf("-data-dir is required")
	}
	secret := *enrollmentSecret
	if secret == "" {
		secret = os.Getenv("YUNQIAO_ENROLLMENT_SECRET")
	}
	var applier connector.Applier
	if *frpcBinary != "" {
		applier, err = engine.NewConnectorApplier(*frpcBinary, filepath.Join(*dataDir, "engine"))
		if err != nil {
			return fmt.Errorf("configure official frpc: %w", err)
		}
	}
	agent, err := connector.NewAgent(connector.AgentConfig{
		DataDir: *dataDir, ManagerURL: *managerURL, EnrollmentID: *enrollmentID,
		EnrollmentSecret: secret, AttemptID: *attemptID, Name: *name,
		Platform: *platform, Arch: *arch, Version: connector.CurrentAgentVersion, Applier: applier,
	})
	if err != nil {
		return fmt.Errorf("configure connector: %w", err)
	}
	// Start deliberately succeeds while unbound; the local HTTP API accepts pair.
	if err := agent.Start(context.Background()); err != nil {
		return fmt.Errorf("start connector: %w", err)
	}
	logger := log.New(os.Stderr, "yunqiao-connector: ", log.LstdFlags|log.LUTC)
	apiHandler := agent.Handler()
	uiHandler := webui.Handler(connectorweb.Files)
	const gatewayPrefix = "/app/yunqiao-connector"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The fnOS unified gateway forwards the full prefixed path to the socket,
		// so API routes must be reachable under /app/yunqiao-connector as well.
		if rest := strings.TrimPrefix(r.URL.Path, gatewayPrefix); rest != r.URL.Path && (rest == "" || strings.HasPrefix(rest, "/")) {
			if rest == "" {
				rest = "/"
			}
			r.URL.Path = rest
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		uiHandler.ServeHTTP(w, r)
	})
	server := &http.Server{
		Addr: *addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 1 << 20, ErrorLog: logger,
	}
	signalCtx, stopSignals := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	serveErrors := make(chan error, 1)
	if *gatewaySocket != "" {
		if !filepath.IsAbs(*gatewaySocket) {
			return fmt.Errorf("gateway socket must use an absolute path")
		}
		if err := os.MkdirAll(filepath.Dir(*gatewaySocket), 0700); err != nil {
			return fmt.Errorf("create gateway socket directory: %w", err)
		}
		if info, err := os.Stat(*gatewaySocket); err == nil {
			if info.Mode()&os.ModeSocket == 0 {
				return fmt.Errorf("refusing to replace a non-socket gateway path")
			}
			if err := os.Remove(*gatewaySocket); err != nil {
				return fmt.Errorf("remove stale gateway socket: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect gateway socket: %w", err)
		}
		listener, err := net.Listen("unix", *gatewaySocket)
		if err != nil {
			return fmt.Errorf("listen for fnOS gateway: %w", err)
		}
		if err := os.Chmod(*gatewaySocket, 0600); err != nil {
			listener.Close()
			return fmt.Errorf("restrict gateway socket: %w", err)
		}
		defer os.Remove(*gatewaySocket)
		go func() { serveErrors <- server.Serve(listener) }()
	}
	go func() {
		logger.Printf("listening on %s", *addr)
		serveErrors <- server.ListenAndServe()
	}()
	select {
	case err := <-serveErrors:
		closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = agent.Close(closeCtx)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve connector HTTP: %w", err)
		}
		return nil
	case <-signalCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		serverErr := server.Shutdown(shutdownCtx)
		agentErr := agent.Close(shutdownCtx)
		if serverErr != nil {
			return fmt.Errorf("shut down connector HTTP: %w", serverErr)
		}
		if agentErr != nil {
			return fmt.Errorf("shut down connector engine: %w", agentErr)
		}
		return nil
	}
}
