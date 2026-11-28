package frp

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	maxOfficialBinarySize = 64 << 20
	maxArchiveMembers     = 64
)

// ArchiveLock pins an official release archive, not a hash of an extracted binary.
type ArchiveLock struct {
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	ArchiveName string `json:"archive_name"`
	SHA256      string `json:"sha256"`
	SourceURL   string `json:"source_url"`
}

var officialArchives = map[string]ArchiveLock{
	"linux/amd64": {
		GOOS: "linux", GOARCH: "amd64",
		ArchiveName: "frp_0.72.0_linux_amd64.tar.gz",
		SHA256:      "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
		SourceURL:   "https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_amd64.tar.gz",
	},
	"linux/arm64": {
		GOOS: "linux", GOARCH: "arm64",
		ArchiveName: "frp_0.72.0_linux_arm64.tar.gz",
		SHA256:      "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
		SourceURL:   "https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_arm64.tar.gz",
	},
}

// OfficialArchive returns the immutable supply-chain lock for a supported platform.
func OfficialArchive(goos, goarch string) (ArchiveLock, error) {
	lock, ok := officialArchives[goos+"/"+goarch]
	if !ok {
		return ArchiveLock{}, fmt.Errorf("official frp %s archive is not pinned for %s/%s", EngineVersionTag, goos, goarch)
	}
	return lock, nil
}

// SupplyChainAudit intentionally contains hashes and public release metadata only.
type SupplyChainAudit struct {
	EngineVersion string            `json:"engine_version"`
	SourceCommit  string            `json:"source_commit"`
	GOOS          string            `json:"goos"`
	GOARCH        string            `json:"goarch"`
	ArchiveName   string            `json:"archive_name"`
	ArchiveSize   int64             `json:"archive_size"`
	ArchiveSHA256 string            `json:"archive_sha256"`
	SourceURL     string            `json:"source_url"`
	BinarySHA256  map[string]string `json:"binary_sha256"`
	VerifiedAt    time.Time         `json:"verified_at"`
}

// ArchiveVerification is evidence produced before any archive member is extracted.
type ArchiveVerification struct {
	Lock       ArchiveLock
	Size       int64
	SHA256     string
	VerifiedAt time.Time
}

// BinaryManagerConfig controls installation into a private directory.
type BinaryManagerConfig struct {
	InstallDir    string
	GOOS          string
	GOARCH        string
	VerifyTimeout time.Duration
	Now           func() time.Time
}

// BinaryManager verifies archives and executes only the staged official binaries.
type BinaryManager struct {
	config BinaryManagerConfig
	lock   ArchiveLock
}

func NewBinaryManager(config BinaryManagerConfig) (*BinaryManager, error) {
	if err := validateAbsolutePath(config.InstallDir, "binary install directory"); err != nil {
		return nil, err
	}
	if config.GOOS == "" {
		config.GOOS = runtime.GOOS
	}
	if config.GOARCH == "" {
		config.GOARCH = runtime.GOARCH
	}
	if config.GOOS != runtime.GOOS || config.GOARCH != runtime.GOARCH {
		return nil, fmt.Errorf("cannot execute official frp binaries for non-host platform %s/%s", config.GOOS, config.GOARCH)
	}
	if config.VerifyTimeout == 0 {
		config.VerifyTimeout = 5 * time.Second
	}
	if config.VerifyTimeout < 0 {
		return nil, fmt.Errorf("binary verify timeout must be positive")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	lock, err := OfficialArchive(config.GOOS, config.GOARCH)
	if err != nil {
		return nil, err
	}
	return &BinaryManager{config: config, lock: lock}, nil
}

// VerifyArchive hashes the complete file before extraction and rejects truncation or mutation.
func (m *BinaryManager) VerifyArchive(archivePath string) (ArchiveVerification, error) {
	file, err := os.Open(archivePath)
	if err != nil {
		return ArchiveVerification{}, fmt.Errorf("open official frp archive: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return ArchiveVerification{}, err
	}
	if !info.Mode().IsRegular() {
		return ArchiveVerification{}, fmt.Errorf("official frp archive is not a regular file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return ArchiveVerification{}, fmt.Errorf("hash official frp archive: %w", err)
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(m.lock.SHA256)) != 1 {
		return ArchiveVerification{}, fmt.Errorf("official frp archive SHA256 mismatch: got %s, expected %s", actual, m.lock.SHA256)
	}
	return ArchiveVerification{Lock: m.lock, Size: info.Size(), SHA256: actual, VerifiedAt: m.config.Now().UTC()}, nil
}

// Installation identifies the verified executable paths and secret-free audit.
type Installation struct {
	FRPC  string           `json:"frpc"`
	FRPS  string           `json:"frps"`
	Audit SupplyChainAudit `json:"audit"`
}

// InstallArchive securely extracts only frpc and frps, verifies both with
// --version, stages them privately, and atomically swaps the installation.
func (m *BinaryManager) InstallArchive(ctx context.Context, archivePath string) (Installation, error) {
	verification, err := m.VerifyArchive(archivePath)
	if err != nil {
		return Installation{}, err
	}
	if err := os.MkdirAll(m.config.InstallDir, 0700); err != nil {
		return Installation{}, err
	}
	if err := os.Chmod(m.config.InstallDir, 0700); err != nil {
		return Installation{}, err
	}
	staging, err := os.MkdirTemp(m.config.InstallDir, ".frp-staging-")
	if err != nil {
		return Installation{}, err
	}
	defer os.RemoveAll(staging)
	if err := os.Chmod(staging, 0700); err != nil {
		return Installation{}, err
	}
	if err := m.extractBinaries(archivePath, staging); err != nil {
		return Installation{}, err
	}
	audit := SupplyChainAudit{
		EngineVersion: EngineVersion,
		SourceCommit:  OfficialSourceCommit,
		GOOS:          m.lock.GOOS,
		GOARCH:        m.lock.GOARCH,
		ArchiveName:   m.lock.ArchiveName,
		ArchiveSize:   verification.Size,
		ArchiveSHA256: verification.SHA256,
		SourceURL:     m.lock.SourceURL,
		BinarySHA256:  make(map[string]string, 2),
		VerifiedAt:    verification.VerifiedAt,
	}
	for _, name := range []string{"frpc", "frps"} {
		binaryPath := filepath.Join(staging, name)
		metadata, err := VerifyBinary(ctx, binaryPath, m.config.VerifyTimeout)
		if err != nil {
			return Installation{}, fmt.Errorf("verify staged official %s: %w", name, err)
		}
		audit.BinarySHA256[name] = metadata.SHA256
	}
	auditJSON, err := json.MarshalIndent(audit, "", "  ")
	if err != nil {
		return Installation{}, err
	}
	auditJSON = append(auditJSON, '\n')
	if err := writeFileAtomic(filepath.Join(staging, "install-audit.json"), auditJSON, 0600); err != nil {
		return Installation{}, err
	}
	target := m.InstallationDir()
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return Installation{}, fmt.Errorf("prepare binary version directory: %w", err)
	}
	backup := target + ".previous"
	if err := os.RemoveAll(backup); err != nil {
		return Installation{}, fmt.Errorf("prepare binary backup: %w", err)
	}
	hadTarget := false
	if _, err := os.Lstat(target); err == nil {
		hadTarget = true
		if err := os.Rename(target, backup); err != nil {
			return Installation{}, fmt.Errorf("back up previous binaries: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return Installation{}, err
	}
	if err := os.Rename(staging, target); err != nil {
		if hadTarget {
			_ = os.Rename(backup, target)
		}
		return Installation{}, fmt.Errorf("activate verified binaries: %w", err)
	}
	if err := os.RemoveAll(backup); err != nil {
		return Installation{}, fmt.Errorf("remove previous binary backup: %w", err)
	}
	return Installation{FRPC: filepath.Join(target, "frpc"), FRPS: filepath.Join(target, "frps"), Audit: audit}, nil
}

func (m *BinaryManager) InstallationDir() string {
	return filepath.Join(m.config.InstallDir, EngineVersionTag, m.lock.GOOS+"_"+m.lock.GOARCH)
}

func (m *BinaryManager) extractBinaries(archivePath, destination string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open official frp gzip stream: %w", err)
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	expectedRoot := strings.TrimSuffix(m.lock.ArchiveName, ".tar.gz")
	found := map[string]bool{}
	members := 0
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read official frp archive: %w", err)
		}
		members++
		if members > maxArchiveMembers {
			return fmt.Errorf("official frp archive contains too many members")
		}
		clean, err := safeArchiveMember(header.Name)
		if err != nil {
			return err
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("official frp archive contains unsupported non-regular member %q", clean)
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		parts := strings.Split(clean, "/")
		if len(parts) != 2 || parts[0] != expectedRoot || (parts[1] != "frpc" && parts[1] != "frps") {
			continue
		}
		name := parts[1]
		if found[name] {
			return fmt.Errorf("official frp archive contains duplicate %s", name)
		}
		if header.Size <= 0 || header.Size > maxOfficialBinarySize {
			return fmt.Errorf("official frp archive member %s has an invalid size", name)
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxOfficialBinarySize+1))
		if err != nil {
			return err
		}
		if int64(len(data)) != header.Size || len(data) > maxOfficialBinarySize {
			return fmt.Errorf("official frp archive member %s is truncated or oversized", name)
		}
		if err := writeFileAtomic(filepath.Join(destination, name), data, 0700); err != nil {
			return err
		}
		found[name] = true
	}
	if !found["frpc"] || !found["frps"] {
		return fmt.Errorf("official frp archive does not contain both frpc and frps")
	}
	return nil
}

func safeArchiveMember(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, "\\") || path.IsAbs(name) {
		return "", fmt.Errorf("unsafe path in official frp archive")
	}
	raw := strings.TrimSuffix(name, "/")
	raw = strings.TrimPrefix(raw, "./")
	clean := path.Clean(raw)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || clean != raw {
		return "", fmt.Errorf("unsafe or non-canonical path %q in official frp archive", name)
	}
	return clean, nil
}

// BinaryMetadata is safe to retain in an installation audit.
type BinaryMetadata struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// VerifyBinary executes only --version with a hard timeout and records the file hash.
func VerifyBinary(ctx context.Context, binaryPath string, timeout time.Duration) (BinaryMetadata, error) {
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	if err := validateAbsolutePath(binaryPath, "frp binary path"); err != nil {
		return BinaryMetadata{}, err
	}
	base := filepath.Base(binaryPath)
	if base != "frpc" && base != "frps" {
		return BinaryMetadata{}, fmt.Errorf("unexpected frp executable name %q", base)
	}
	info, err := os.Lstat(binaryPath)
	if err != nil {
		return BinaryMetadata{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&0100 == 0 || info.Mode()&os.ModeSymlink != 0 {
		return BinaryMetadata{}, fmt.Errorf("frp executable must be a non-symlink regular executable")
	}
	file, err := os.Open(binaryPath)
	if err != nil {
		return BinaryMetadata{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	file.Close()
	if err != nil {
		return BinaryMetadata{}, err
	}
	verifyCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command := exec.CommandContext(verifyCtx, binaryPath, "--version")
	output, err := command.CombinedOutput()
	if verifyCtx.Err() != nil {
		return BinaryMetadata{}, fmt.Errorf("frp --version timed out: %w", verifyCtx.Err())
	}
	if err != nil {
		return BinaryMetadata{}, fmt.Errorf("frp --version failed: %w: %s", err, strings.TrimSpace(string(output)))
	}
	version := strings.TrimSpace(string(output))
	if version != EngineVersion || strings.Contains(version, "\n") {
		return BinaryMetadata{}, fmt.Errorf("frp version mismatch: got %q, expected %q", version, EngineVersion)
	}
	return BinaryMetadata{Version: version, SHA256: hex.EncodeToString(hash.Sum(nil)), Size: size}, nil
}
