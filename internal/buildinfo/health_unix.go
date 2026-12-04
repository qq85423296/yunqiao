//go:build unix

package buildinfo

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type updateHealthResponse struct {
	Info
	LaunchID string `json:"launch_id"`
	Ready    bool   `json:"ready"`
}

type unixUpdateHealth struct {
	info       Info
	launchID   string
	socketPath string
	socketInfo os.FileInfo
	listener   *net.UnixListener
	server     *http.Server
	serveDone  chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

func listenUpdateHealth(ctx context.Context, config healthConfig, info Info) (io.Closer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateHealthParent(config.socketPath); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(config.socketPath); err == nil {
		return nil, fmt.Errorf("refusing to replace an existing update health socket path")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect update health socket path: %w", err)
	}

	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("listen for private update health: %w", err)
	}
	// The net package otherwise unlinks by path without an identity check. This
	// server removes only the exact socket inode observed after creation.
	listener.SetUnlinkOnClose(false)
	socketInfo, err := inspectCreatedSocket(config.socketPath)
	if err != nil {
		return failCreatedHealth(listener, config.socketPath, socketInfo, err)
	}
	if err := os.Chmod(config.socketPath, 0600); err != nil {
		return failCreatedHealth(listener, config.socketPath, socketInfo, fmt.Errorf("restrict update health socket: %w", err))
	}
	currentInfo, err := inspectCreatedSocket(config.socketPath)
	if err != nil {
		return failCreatedHealth(listener, config.socketPath, socketInfo, err)
	}
	if !os.SameFile(socketInfo, currentInfo) || currentInfo.Mode().Perm() != 0600 {
		return failCreatedHealth(listener, config.socketPath, socketInfo, fmt.Errorf("update health socket identity or mode changed during setup"))
	}

	health := &unixUpdateHealth{
		info: info, launchID: config.launchID, socketPath: config.socketPath,
		socketInfo: currentInfo, listener: listener, serveDone: make(chan struct{}),
	}
	health.server = &http.Server{
		Handler:           http.HandlerFunc(health.serveHTTP),
		ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	go func() {
		_ = health.server.Serve(listener)
		close(health.serveDone)
	}()
	go func() {
		select {
		case <-ctx.Done():
		case <-health.serveDone:
		}
		_ = health.Close()
	}()
	return health, nil
}

func validateHealthParent(socketPath string) error {
	parent := filepath.Dir(socketPath)
	info, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect update health parent directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return fmt.Errorf("update health parent must be a non-symlink 0700 directory")
	}
	if !ownedByCurrentUID(info) {
		return fmt.Errorf("update health parent must be owned by the current process UID")
	}
	return nil
}

func ownedByCurrentUID(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	status, ok := info.Sys().(*syscall.Stat_t)
	return ok && status.Uid == uint32(os.Getuid())
}

func inspectCreatedSocket(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect created update health socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 || !ownedByCurrentUID(info) {
		return info, fmt.Errorf("created update health path is not a socket owned by the current process UID")
	}
	return info, nil
}

func failCreatedHealth(listener *net.UnixListener, path string, info os.FileInfo, cause error) (io.Closer, error) {
	_ = listener.Close()
	if info != nil {
		if current, err := os.Lstat(path); err == nil && os.SameFile(info, current) {
			_ = os.Remove(path)
		}
	}
	return nil, cause
}

func (h *unixUpdateHealth) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/health" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	presented := r.Header.Get("X-Yunqiao-Launch-ID")
	if subtle.ConstantTimeCompare([]byte(presented), []byte(h.launchID)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(updateHealthResponse{Info: h.info, LaunchID: h.launchID, Ready: true})
}

// Close stops the listener and HTTP connections before unlinking the socket.
// If another file has replaced the path, the replacement is deliberately kept.
func (h *unixUpdateHealth) Close() error {
	h.closeOnce.Do(func() {
		var errs []error
		if err := h.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		if err := h.server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
		<-h.serveDone
		current, err := os.Lstat(h.socketPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			errs = append(errs, fmt.Errorf("inspect update health socket during close: %w", err))
		case !os.SameFile(h.socketInfo, current):
			errs = append(errs, fmt.Errorf("update health socket was replaced; leaving the replacement intact"))
		default:
			if err := os.Remove(h.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove owned update health socket: %w", err))
			}
		}
		h.closeErr = errors.Join(errs...)
	})
	return h.closeErr
}
