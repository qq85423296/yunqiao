package persist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Backup creates a consistent online SQLite snapshot using VACUUM INTO.
// Encrypted fields remain encrypted; no plaintext credential is exposed.
func (s *Store) Backup(ctx context.Context, destination string) (string, error) {
	if s == nil || s.db == nil {
		return "", fmt.Errorf("persistent store is not open")
	}
	if destination == "" || !filepath.IsAbs(destination) {
		return "", fmt.Errorf("backup destination must be an absolute path")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(filepath.Dir(destination), ".backup-*.db.tmp")
	if err != nil {
		return "", err
	}
	temporaryPath := temporary.Name()
	if err := temporary.Close(); err != nil {
		return "", err
	}
	if err := os.Remove(temporaryPath); err != nil {
		return "", err
	}
	defer os.Remove(temporaryPath)
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", temporaryPath); err != nil {
		return "", fmt.Errorf("create SQLite online backup: %w", err)
	}
	if err := os.Chmod(temporaryPath, 0600); err != nil {
		return "", err
	}
	hash, err := fileSHA256(temporaryPath)
	if err != nil {
		return "", err
	}
	if err := os.Rename(temporaryPath, destination); err != nil {
		return "", fmt.Errorf("replace backup destination: %w", err)
	}
	return hash, nil
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}
