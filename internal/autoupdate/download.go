package autoupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
)

type downloadLocalError struct {
	err error
}

func (e *downloadLocalError) Error() string { return e.err.Error() }
func (e *downloadLocalError) Unwrap() error { return e.err }

type downloadFileWriter struct {
	file *os.File
}

func (w *downloadFileWriter) Write(data []byte) (int, error) {
	written, err := w.file.Write(data)
	if err != nil {
		return written, &downloadLocalError{err: err}
	}
	return written, nil
}

// Download writes a candidate to a new file only after enforcing its exact
// signed size and SHA256. Remote failures can advance through Mirrors, which
// Discover populates only with sources having the identical manifest digest.
func (c *Client) Download(ctx context.Context, candidate Candidate, destination string) error {
	if _, err := parseVersion(candidate.Manifest.Version); err != nil {
		return fmt.Errorf("candidate version: %w", err)
	}
	if err := validateAsset(candidate.Asset); err != nil {
		return fmt.Errorf("candidate asset: %w", err)
	}
	if _, err := os.Lstat(destination); err == nil {
		return &downloadLocalError{err: &os.PathError{Op: "open", Path: destination, Err: os.ErrExist}}
	} else if !errors.Is(err, os.ErrNotExist) {
		return &downloadLocalError{err: fmt.Errorf("inspect download destination: %w", err)}
	}

	attempts := make([]Source, 0, 1+len(candidate.Mirrors))
	attempts = append(attempts, candidate.Source)
	attempts = append(attempts, candidate.Mirrors...)
	seen := make(map[Source]struct{}, len(attempts))
	httpClient := c.updateHTTPClient()
	failures := make([]error, 0, len(attempts))
	for _, source := range attempts {
		if _, duplicate := seen[source]; duplicate {
			continue
		}
		seen[source] = struct{}{}
		err := c.downloadFromSource(ctx, httpClient, source, candidate, destination)
		if err == nil {
			return nil
		}
		var localError *downloadLocalError
		if errors.As(err, &localError) {
			return err
		}
		failures = append(failures, fmt.Errorf("source %q: %w", source.Name, err))
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(failures...)
}

func (c *Client) downloadFromSource(ctx context.Context, client *http.Client, source Source, candidate Candidate, destination string) (returnErr error) {
	downloadURL, err := fixedReleaseURL(source.DownloadBaseURL, candidate.Manifest.Version, candidate.Asset.Name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/octet-stream")
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download HTTP status %s", response.Status)
	}
	if response.ContentLength > candidate.Asset.Size {
		return fmt.Errorf("download declares %d bytes, expected exactly %d", response.ContentLength, candidate.Asset.Size)
	}

	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return &downloadLocalError{err: fmt.Errorf("create download destination: %w", err)}
	}
	closed := false
	complete := false
	defer func() {
		if !closed {
			if err := file.Close(); err != nil {
				returnErr = errors.Join(returnErr, &downloadLocalError{err: fmt.Errorf("close partial download: %w", err)})
			}
		}
		if !complete {
			if err := os.Remove(destination); err != nil && !errors.Is(err, os.ErrNotExist) {
				returnErr = errors.Join(returnErr, &downloadLocalError{err: fmt.Errorf("remove partial download: %w", err)})
			}
		}
	}()

	hash := sha256.New()
	writer := io.MultiWriter(&downloadFileWriter{file: file}, hash)
	written, copyErr := io.Copy(writer, io.LimitReader(response.Body, candidate.Asset.Size+1))
	if copyErr != nil {
		return fmt.Errorf("download package: %w", copyErr)
	}
	if written != candidate.Asset.Size {
		return fmt.Errorf("download size %d does not match signed size %d", written, candidate.Asset.Size)
	}
	actualDigest := hex.EncodeToString(hash.Sum(nil))
	if actualDigest != candidate.Asset.SHA256 {
		return fmt.Errorf("download SHA256 mismatch: got %s, expected %s", actualDigest, candidate.Asset.SHA256)
	}
	if err := file.Close(); err != nil {
		closed = true
		return &downloadLocalError{err: fmt.Errorf("close downloaded package: %w", err)}
	}
	closed = true
	complete = true
	return nil
}
