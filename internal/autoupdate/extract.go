package autoupdate

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ExtractPackage extracts a Linux tar.gz into a newly created directory. The
// unique packageRoot is stripped, so outputs are destination/bin and
// destination/yunqiao-version. It never moves an installation or unpacks FPK.
func ExtractPackage(archivePath, destination, packageRoot string) (returnErr error) {
	spec, ok := specForPackageRoot(packageRoot)
	if !ok {
		return fmt.Errorf("package root %q is not one of the four supported Linux package roots", packageRoot)
	}
	if err := os.Mkdir(destination, 0o700); err != nil {
		return fmt.Errorf("create new extraction destination: %w", err)
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		if err := os.RemoveAll(destination); err != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("clean failed extraction: %w", err))
		}
	}()

	archive, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer archive.Close()
	compressed, err := gzip.NewReader(archive)
	if err != nil {
		return fmt.Errorf("open gzip package: %w", err)
	}
	defer compressed.Close()
	bundle := tar.NewReader(compressed)

	seen := make(map[string]struct{})
	required := map[string]bool{
		packageRoot + "/bin/yunqiao-" + spec.role: false,
		packageRoot + "/bin/" + spec.engine:       false,
		packageRoot + "/yunqiao-version":          false,
	}
	var totalSize int64
	entries := 0
	for {
		header, err := bundle.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar package: %w", err)
		}
		entries++
		if entries > maxArchiveEntries {
			return fmt.Errorf("archive entries exceed %d", maxArchiveEntries)
		}
		name, err := safeArchiveName(header, packageRoot)
		if err != nil {
			return err
		}
		if _, duplicate := seen[name]; duplicate {
			return fmt.Errorf("duplicate archive member path %q", name)
		}
		seen[name] = struct{}{}
		if header.Size < 0 || header.Size > maxAssetBytes {
			return fmt.Errorf("member %q size %d exceeds the per-file limit", name, header.Size)
		}
		if header.Size > maxArchiveBytes-totalSize {
			return fmt.Errorf("archive total uncompressed size exceeds %d bytes", maxArchiveBytes)
		}
		totalSize += header.Size

		if header.Typeflag != tar.TypeDir && header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			return fmt.Errorf("member %q has forbidden link, device, or special type %d", name, header.Typeflag)
		}
		if header.Typeflag == tar.TypeDir {
			if header.Size != 0 {
				return fmt.Errorf("directory %q has nonzero size", name)
			}
		} else if name == packageRoot {
			return fmt.Errorf("package root must be a directory")
		}
		if err := rejectCrossRoleBinary(name, packageRoot, spec); err != nil {
			return err
		}

		target, err := extractionTarget(destination, packageRoot, name)
		if err != nil {
			return err
		}
		if header.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
			if err := os.Chmod(target, 0o700); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		output, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(output, bundle, header.Size)
		closeErr := output.Close()
		if copyErr != nil {
			return fmt.Errorf("extract member %q: %w", name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close member %q: %w", name, closeErr)
		}
		if written != header.Size {
			return fmt.Errorf("member %q extracted size mismatch", name)
		}
		mode := os.FileMode(0o600)
		if header.Mode&0o111 != 0 {
			mode = 0o500 // Temporary owner-only form; finalized as 0555 below.
		}
		if err := os.Chmod(target, mode); err != nil {
			return err
		}
		if _, needed := required[name]; needed {
			if name != packageRoot+"/yunqiao-version" && header.Mode&0o111 == 0 {
				return fmt.Errorf("required executable %q has no executable mode bit", name)
			}
			required[name] = true
		}
	}
	for name, present := range required {
		if !present {
			return fmt.Errorf("required package member %q is missing", name)
		}
	}
	if err := validateExtractedVersion(filepath.Join(destination, "yunqiao-version")); err != nil {
		return err
	}
	if err := finalizeExtractionModes(destination); err != nil {
		return err
	}
	complete = true
	return nil
}

func safeArchiveName(header *tar.Header, packageRoot string) (string, error) {
	raw := header.Name
	if raw == "" || strings.ContainsRune(raw, '\x00') || strings.Contains(raw, `\`) || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("unsafe archive member name %q", raw)
	}
	name := raw
	if header.Typeflag == tar.TypeDir {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || path.IsAbs(name) || path.Clean(name) != name {
		return "", fmt.Errorf("non-canonical or traversing archive member name %q", raw)
	}
	parts := strings.Split(name, "/")
	if parts[0] != packageRoot {
		return "", fmt.Errorf("member %q escapes unique package root %q", raw, packageRoot)
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("unsafe path component in %q", raw)
		}
		switch part {
		case "data", ".updater", "updates":
			return "", fmt.Errorf("member %q targets reserved updater or application state", raw)
		case "update-manifest.json", "update-manifest.sig":
			return "", fmt.Errorf("member %q attempts signed metadata injection", raw)
		}
	}
	return name, nil
}

func rejectCrossRoleBinary(name, packageRoot string, spec assetSpec) error {
	prefix := packageRoot + "/bin/"
	if !strings.HasPrefix(name, prefix) || strings.Contains(strings.TrimPrefix(name, prefix), "/") {
		return nil
	}
	base := strings.TrimPrefix(name, prefix)
	switch base {
	case "yunqiao-manager", "yunqiao-connector", "frps", "frpc":
		if base != "yunqiao-"+spec.role && base != spec.engine {
			return fmt.Errorf("member %q belongs to another role or engine", name)
		}
	}
	return nil
}

func extractionTarget(destination, packageRoot, name string) (string, error) {
	stripped := strings.TrimPrefix(name, packageRoot)
	stripped = strings.TrimPrefix(stripped, "/")
	target := filepath.Join(destination, filepath.FromSlash(stripped))
	relative, err := filepath.Rel(destination, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return "", fmt.Errorf("member %q escapes extraction destination", name)
	}
	return target, nil
}

func finalizeExtractionModes(destination string) error {
	return filepath.Walk(destination, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		switch {
		case info.IsDir():
			return os.Chmod(path, 0o555)
		case info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0:
			return os.Chmod(path, 0o555)
		case info.Mode().IsRegular():
			return os.Chmod(path, 0o444)
		default:
			return fmt.Errorf("unexpected special extraction output %q", path)
		}
	})
}

func validateExtractedVersion(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, maxManifestBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if len(contents) > maxManifestBytes {
		return fmt.Errorf("yunqiao-version is too large")
	}
	version := strings.TrimSuffix(string(contents), "\n")
	if _, err := parseVersion(version); err != nil {
		return fmt.Errorf("invalid yunqiao-version: %w", err)
	}
	return nil
}
