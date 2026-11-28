package controlplane

import (
	"context"
	"fmt"
)

// Backup creates a consistent snapshot of the full manager database. It does
// not return database contents or plaintext credentials to the caller.
func (s *Service) Backup(ctx context.Context, destination string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return "", fmt.Errorf("backup requires a persistent SQLite control plane")
	}
	return s.store.Backup(ctx, destination)
}
