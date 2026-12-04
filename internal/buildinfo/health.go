package buildinfo

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	updateHealthSocketEnvironment = "YUNQIAO_UPDATE_HEALTH_SOCKET"
	updateLaunchIDEnvironment     = "YUNQIAO_UPDATE_LAUNCH_ID"
)

type healthConfig struct {
	socketPath string
	launchID   string
}

// ServeHealth starts the supervisor-only Unix health endpoint when both update
// environment variables are present. With neither present it returns an
// idempotent no-op closer, preserving ordinary development and production
// launches. Partial or malformed configuration always fails closed.
func ServeHealth(ctx context.Context, role string) (io.Closer, error) {
	config, enabled, err := healthConfigFromEnvironment()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return noopCloser{}, nil
	}
	if ctx == nil {
		return nil, fmt.Errorf("update health context is required")
	}
	info, err := validatedCurrent(role)
	if err != nil {
		return nil, err
	}
	return listenUpdateHealth(ctx, config, info)
}

func healthConfigFromEnvironment() (healthConfig, bool, error) {
	socketPath, socketSet := os.LookupEnv(updateHealthSocketEnvironment)
	launchID, launchSet := os.LookupEnv(updateLaunchIDEnvironment)
	if !socketSet && !launchSet {
		return healthConfig{}, false, nil
	}
	if !socketSet || !launchSet || socketPath == "" || launchID == "" {
		return healthConfig{}, false, fmt.Errorf("both %s and %s must be set", updateHealthSocketEnvironment, updateLaunchIDEnvironment)
	}
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath || strings.ContainsRune(socketPath, '\x00') {
		return healthConfig{}, false, fmt.Errorf("%s must be a canonical absolute Unix socket path", updateHealthSocketEnvironment)
	}
	if len(launchID) != 64 {
		return healthConfig{}, false, fmt.Errorf("%s must be 64 hexadecimal characters", updateLaunchIDEnvironment)
	}
	decoded, err := hex.DecodeString(launchID)
	if err != nil || len(decoded) != 32 {
		return healthConfig{}, false, fmt.Errorf("%s must be 64 hexadecimal characters", updateLaunchIDEnvironment)
	}
	return healthConfig{socketPath: socketPath, launchID: launchID}, true, nil
}

type noopCloser struct{}

func (noopCloser) Close() error { return nil }
