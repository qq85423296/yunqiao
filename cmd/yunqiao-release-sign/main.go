// Command yunqiao-release-sign signs a reviewed six-package release manifest.
// It never generates a key and never reads a key from a release repository.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"yunqiao/internal/autoupdate"
)

const (
	defaultValidity = 30 * 24 * time.Hour
	maxKeyFileBytes = 16 << 10
)

type options struct {
	version      string
	releaseSeq   string
	commit       string
	dist         string
	keyFile      string
	publishedAt  string
	expiresAt    string
	rollbackSafe bool
}

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now); err != nil {
		fmt.Fprintf(os.Stderr, "yunqiao-release-sign: %v\n", err)
		os.Exit(1)
	}
}

func run(arguments []string, stdout io.Writer, now func() time.Time) error {
	var options options
	flags := flag.NewFlagSet("yunqiao-release-sign", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(&options.version, "version", "", "stable release tag in strict vX.Y.Z form")
	flags.StringVar(&options.releaseSeq, "release-seq", "", "monotonic release sequence in 1..MaxInt64")
	flags.StringVar(&options.commit, "commit", "", "40- or 64-character lowercase commit identifier")
	flags.StringVar(&options.dist, "dist", "dist", "directory containing exactly six packages and SHA256SUMS")
	flags.StringVar(&options.keyFile, "key-file", "", "explicit non-symlink mode-0600 PKCS8 PEM Ed25519 private key")
	flags.StringVar(&options.publishedAt, "published-at", "", "RFC3339 publication time (default: current UTC time)")
	flags.StringVar(&options.expiresAt, "expires-at", "", "RFC3339 expiry (default: published-at plus 30 days)")
	// This is a release maintainer's explicit data-compatibility assertion. The
	// signing tool cannot prove rollback safety from an unchanged schema string.
	flags.BoolVar(&options.rollbackSafe, "rollback-safe", false, "maintainer attests that automatic rollback is data-compatible")
	if err := flags.Parse(arguments); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if stdout == nil || now == nil {
		return fmt.Errorf("stdout and clock are required")
	}

	verificationTime := now().UTC()
	publishedAt, err := optionalTime(options.publishedAt, verificationTime)
	if err != nil {
		return fmt.Errorf("invalid published-at: %w", err)
	}
	expiresAt, err := optionalTime(options.expiresAt, publishedAt.Add(defaultValidity))
	if err != nil {
		return fmt.Errorf("invalid expires-at: %w", err)
	}
	sequence, err := parseReleaseSequence(options.releaseSeq)
	if err != nil {
		return err
	}

	privateKey, keyMaterial, err := readPrivateKey(options.keyFile)
	if err != nil {
		return err
	}
	defer clear(privateKey)
	defer clear(keyMaterial)
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("Ed25519 public key derivation failed")
	}

	assets, err := inspectReleaseDirectory(options.dist, options.version, options.rollbackSafe)
	if err != nil {
		return err
	}
	manifest := autoupdate.Manifest{
		Schema:      1,
		App:         "yunqiao",
		Version:     options.version,
		ReleaseSeq:  sequence,
		Channel:     "stable",
		PublishedAt: publishedAt,
		ExpiresAt:   expiresAt,
		Commit:      options.commit,
		Assets:      assets,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return fmt.Errorf("encode release manifest: %w", err)
	}
	signature := ed25519.Sign(privateKey, raw)
	if _, err := autoupdate.VerifyManifest(raw, signature, publicKey, verificationTime); err != nil {
		return fmt.Errorf("self-verify signed release: %w", err)
	}

	manifestPath := filepath.Join(options.dist, "update-manifest.json")
	signaturePath := filepath.Join(options.dist, "update-manifest.sig")
	if err := writeSignaturePair(manifestPath, raw, signaturePath, signature); err != nil {
		return err
	}
	fingerprint := sha256.Sum256(publicKey)
	fmt.Fprintf(stdout, "signed_version=%s\nrollback_safe=%t\n", options.version, options.rollbackSafe)
	fmt.Fprintf(stdout, "public_key_base64=%s\n", base64.RawStdEncoding.EncodeToString(publicKey))
	fmt.Fprintf(stdout, "public_key_sha256=%s\n", hex.EncodeToString(fingerprint[:]))
	fmt.Fprintf(stdout, "manifest=%s\nsignature=%s\n", manifestPath, signaturePath)
	return nil
}

func optionalTime(value string, fallback time.Time) (time.Time, error) {
	if value == "" {
		return fallback.UTC().Truncate(time.Second), nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC().Truncate(time.Second), nil
}

func parseReleaseSequence(value string) (uint64, error) {
	if value == "" {
		return 0, fmt.Errorf("release-seq is required")
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, fmt.Errorf("release-seq must contain decimal digits only")
		}
	}
	sequence, err := strconv.ParseUint(value, 10, 64)
	if err != nil || sequence == 0 || sequence > math.MaxInt64 {
		return 0, fmt.Errorf("release-seq must be in 1..%d", uint64(math.MaxInt64))
	}
	return sequence, nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, []byte, error) {
	if path == "" {
		return nil, nil, fmt.Errorf("key-file is required")
	}
	initial, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("inspect private key file: %w", err)
	}
	if !initial.Mode().IsRegular() || initial.Mode()&os.ModeSymlink != 0 || initial.Mode().Perm() != 0o600 {
		return nil, nil, fmt.Errorf("private key must be a regular non-symlink file with mode 0600")
	}
	if initial.Size() < 1 || initial.Size() > maxKeyFileBytes {
		return nil, nil, fmt.Errorf("private key file size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("open private key file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm() != 0o600 || !os.SameFile(initial, opened) {
		return nil, nil, fmt.Errorf("private key file identity or permissions changed")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read private key file: %w", err)
	}
	if len(encoded) == 0 || len(encoded) > maxKeyFileBytes {
		clear(encoded)
		return nil, nil, fmt.Errorf("private key file size is invalid")
	}
	block, remainder := pem.Decode(encoded)
	clear(encoded)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(remainder)) != 0 {
		if block != nil {
			clear(block.Bytes)
		}
		return nil, nil, fmt.Errorf("private key must contain exactly one PKCS8 PEM PRIVATE KEY block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		clear(block.Bytes)
		return nil, nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize {
		clear(block.Bytes)
		return nil, nil, fmt.Errorf("PKCS8 key is not Ed25519")
	}
	// Return the DER buffer as explicitly clearable key material. x509 creates a
	// separate Ed25519 private-key slice, which the caller also clears.
	return privateKey, block.Bytes, nil
}

func writeSignaturePair(manifestPath string, manifest []byte, signaturePath string, signature []byte) error {
	if err := writeExclusive(manifestPath, manifest); err != nil {
		return fmt.Errorf("write manifest without overwrite: %w", err)
	}
	if err := writeExclusive(signaturePath, signature); err != nil {
		cleanupErr := os.Remove(manifestPath)
		if cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("write signature without overwrite: %w", err), fmt.Errorf("remove new partial manifest: %w", cleanupErr))
		}
		return fmt.Errorf("write signature without overwrite: %w", err)
	}
	return nil
}

func writeExclusive(path string, contents []byte) (returnErr error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		_ = file.Close()
		_ = os.Remove(path)
	}()
	if _, err := file.Write(contents); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}
