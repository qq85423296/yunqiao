package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"yunqiao/internal/autoupdate"
	"yunqiao/internal/buildinfo"
)

const (
	maxChecksumBytes         = 16 << 10
	maxPackageMemberBytes    = int64(512 << 20)
	maxPackageUncompressed   = int64(1 << 30)
	maxPackageEntries        = 10000
	maxCapturedPackageMember = int64(128 << 20)
)

type releasePackageSpec struct {
	name        string
	role        string
	goos        string
	arch        string
	packageRoot string
	engine      string
}

var releasePackageSpecs = []releasePackageSpec{
	{name: "yunqiao-manager-linux-amd64.tar.gz", role: "manager", goos: "linux", arch: "amd64", packageRoot: "yunqiao-manager-linux-amd64", engine: "frps"},
	{name: "yunqiao-manager-linux-arm64.tar.gz", role: "manager", goos: "linux", arch: "arm64", packageRoot: "yunqiao-manager-linux-arm64", engine: "frps"},
	{name: "yunqiao-connector-linux-amd64.tar.gz", role: "connector", goos: "linux", arch: "amd64", packageRoot: "yunqiao-connector-linux-amd64", engine: "frpc"},
	{name: "yunqiao-connector-linux-arm64.tar.gz", role: "connector", goos: "linux", arch: "arm64", packageRoot: "yunqiao-connector-linux-arm64", engine: "frpc"},
	{name: "yunqiao-connector-fnos-amd64.fpk", role: "connector", goos: "fnos", arch: "amd64", engine: "frpc"},
	{name: "yunqiao-connector-fnos-arm64.fpk", role: "connector", goos: "fnos", arch: "arm64", engine: "frpc"},
}

type packageEntry struct {
	header tar.Header
	data   []byte
}

func inspectReleaseDirectory(directory, version string, rollbackSafe bool) ([]autoupdate.Asset, error) {
	checksums, err := readReleaseChecksums(filepath.Join(directory, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	assets := make([]autoupdate.Asset, 0, len(releasePackageSpecs))
	for _, spec := range releasePackageSpecs {
		packagePath := filepath.Join(directory, spec.name)
		info, err := os.Lstat(packagePath)
		if err != nil {
			return nil, fmt.Errorf("required release asset %s: %w", spec.name, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 {
			return nil, fmt.Errorf("release asset %s must be a nonempty regular non-symlink file", spec.name)
		}
		digest, err := hashRegularFile(packagePath, info.Size())
		if err != nil {
			return nil, fmt.Errorf("hash release asset %s: %w", spec.name, err)
		}
		if checksums[spec.name] != digest {
			return nil, fmt.Errorf("SHA256SUMS mismatch for %s", spec.name)
		}
		if err := inspectReleasePackage(packagePath, spec, version); err != nil {
			return nil, fmt.Errorf("invalid release asset %s: %w", spec.name, err)
		}
		dataSchema := buildinfo.Current(spec.role).DataSchema
		if dataSchema == "" {
			return nil, fmt.Errorf("missing data schema for role %s", spec.role)
		}
		assets = append(assets, autoupdate.Asset{
			Name: spec.name, Role: spec.role, OS: spec.goos, Arch: spec.arch,
			SHA256: digest, Size: info.Size(), DataSchema: dataSchema,
			RollbackSafe: rollbackSafe,
		})
	}
	return assets, nil
}

func readReleaseChecksums(path string) (map[string]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("SHA256SUMS is required: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maxChecksumBytes {
		return nil, fmt.Errorf("SHA256SUMS must be a bounded regular non-symlink file")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(contents) == 0 || contents[len(contents)-1] != '\n' || strings.Contains(string(contents), "\r") {
		return nil, fmt.Errorf("SHA256SUMS must use newline-terminated LF rows")
	}
	rows := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
	if len(rows) != len(releasePackageSpecs) {
		return nil, fmt.Errorf("SHA256SUMS must list exactly six packages, got %d", len(rows))
	}
	expected := make(map[string]struct{}, len(releasePackageSpecs))
	for _, spec := range releasePackageSpecs {
		expected[spec.name] = struct{}{}
	}
	checksums := make(map[string]string, len(rows))
	for _, row := range rows {
		digest, name, ok := strings.Cut(row, "  ")
		if !ok || !validLowerHex(digest, 64) || name == "" || strings.Contains(name, "  ") {
			return nil, fmt.Errorf("invalid SHA256SUMS row")
		}
		if _, ok := expected[name]; !ok {
			return nil, fmt.Errorf("SHA256SUMS contains a non-package or unknown asset %q", name)
		}
		if _, duplicate := checksums[name]; duplicate {
			return nil, fmt.Errorf("SHA256SUMS contains duplicate asset %q", name)
		}
		checksums[name] = digest
	}
	if len(checksums) != len(expected) {
		return nil, fmt.Errorf("SHA256SUMS does not contain every release package")
	}
	return checksums, nil
}

func validLowerHex(value string, length int) bool {
	if len(value) != length {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

func hashRegularFile(path string, expectedSize int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	var digest hash.Hash = sha256.New()
	written, err := io.Copy(digest, file)
	if err != nil {
		return "", err
	}
	if written != expectedSize {
		return "", fmt.Errorf("file size changed while hashing")
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func inspectReleasePackage(packagePath string, spec releasePackageSpec, version string) error {
	file, err := os.Open(packagePath)
	if err != nil {
		return err
	}
	compressed, err := gzip.NewReader(file)
	if err != nil {
		file.Close()
		return fmt.Errorf("open gzip: %w", err)
	}
	entries, readErr := readPackageTar(compressed, func(name string) bool {
		return name == "manifest" || name == "app.tgz" || name == spec.packageRoot+"/yunqiao-version" || name == "yunqiao-version"
	})
	closeErr := compressed.Close()
	fileErr := file.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	if fileErr != nil {
		return fileErr
	}
	if spec.goos == "linux" {
		return inspectLinuxEntries(entries, spec, version)
	}
	return inspectFnosEntries(entries, spec, version)
}

func inspectLinuxEntries(entries map[string]packageEntry, spec releasePackageSpec, version string) error {
	root, ok := entries[spec.packageRoot]
	if !ok || root.header.Typeflag != tar.TypeDir {
		return fmt.Errorf("unique package root directory %q is missing", spec.packageRoot)
	}
	for name := range entries {
		if name != spec.packageRoot && !strings.HasPrefix(name, spec.packageRoot+"/") {
			return fmt.Errorf("member %q escapes the unique package root", name)
		}
		if err := rejectCrossRole(name, spec); err != nil {
			return err
		}
	}
	if err := requireVersion(entries[spec.packageRoot+"/yunqiao-version"], version); err != nil {
		return err
	}
	for _, binary := range []string{"bin/yunqiao-" + spec.role, "bin/" + spec.engine, "bin/yunqiao-supervisor"} {
		if err := requireELF(entries, spec.packageRoot+"/"+binary, spec.arch); err != nil {
			return err
		}
	}
	unit, ok := entries[spec.packageRoot+"/systemd/yunqiao-"+spec.role+"-autoupdate.service"]
	if !ok || unit.header.Typeflag != tar.TypeReg && unit.header.Typeflag != tar.TypeRegA || unit.header.Size < 1 {
		return fmt.Errorf("required autoupdate systemd unit is missing or empty")
	}
	return nil
}

func inspectFnosEntries(entries map[string]packageEntry, spec releasePackageSpec, version string) error {
	manifest, ok := entries["manifest"]
	if !ok {
		return fmt.Errorf("outer manifest is missing")
	}
	fields, err := parseKeyValueManifest(manifest.data)
	if err != nil {
		return err
	}
	if fields["appname"] != "yunqiao-connector" || fields["version"] != strings.TrimPrefix(version, "v") {
		return fmt.Errorf("outer appname/version does not match connector release %s", version)
	}
	expectedPlatform := "x86"
	if spec.arch == "arm64" {
		expectedPlatform = "arm"
	}
	if fields["platform"] != expectedPlatform {
		return fmt.Errorf("outer platform does not match %s", spec.arch)
	}
	for name := range entries {
		if strings.HasPrefix(name, "bin/") || name == "update-manifest.json" || name == "update-manifest.sig" {
			return fmt.Errorf("unexpected outer application or signed metadata member %q", name)
		}
	}
	app, ok := entries["app.tgz"]
	if !ok {
		return fmt.Errorf("app.tgz is missing")
	}
	compressed, err := gzip.NewReader(bytes.NewReader(app.data))
	if err != nil {
		return fmt.Errorf("open app.tgz: %w", err)
	}
	inner, err := readPackageTar(compressed, func(name string) bool { return name == "yunqiao-version" })
	closeErr := compressed.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := requireVersion(inner["yunqiao-version"], version); err != nil {
		return fmt.Errorf("inner version: %w", err)
	}
	for name := range inner {
		if name == "bin/yunqiao-supervisor" {
			return fmt.Errorf("fnOS package must not contain the Linux update supervisor")
		}
		if err := rejectCrossRole(name, spec); err != nil {
			return err
		}
	}
	for _, binary := range []string{"bin/yunqiao-connector", "bin/frpc"} {
		if err := requireELF(inner, binary, spec.arch); err != nil {
			return fmt.Errorf("app.tgz: %w", err)
		}
	}
	return nil
}

func readPackageTar(reader io.Reader, capture func(string) bool) (map[string]packageEntry, error) {
	bundle := tar.NewReader(reader)
	entries := make(map[string]packageEntry)
	var total int64
	for count := 0; ; count++ {
		header, err := bundle.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if count >= maxPackageEntries {
			return nil, fmt.Errorf("too many tar entries")
		}
		name, err := safePackageName(header)
		if err != nil {
			return nil, err
		}
		if _, duplicate := entries[name]; duplicate {
			return nil, fmt.Errorf("duplicate tar member %q", name)
		}
		if header.Size < 0 || header.Size > maxPackageMemberBytes || header.Size > maxPackageUncompressed-total {
			return nil, fmt.Errorf("tar member or archive size exceeds limits")
		}
		total += header.Size
		entry := packageEntry{header: *header}
		if header.Typeflag == tar.TypeReg || header.Typeflag == tar.TypeRegA {
			if capture(name) {
				if header.Size > maxCapturedPackageMember {
					return nil, fmt.Errorf("captured tar member %q is too large", name)
				}
				entry.data, err = io.ReadAll(bundle)
			} else {
				entry.data, err = io.ReadAll(io.LimitReader(bundle, 20))
				if err == nil {
					_, err = io.Copy(io.Discard, bundle)
				}
			}
			if err != nil {
				return nil, fmt.Errorf("read tar member %q: %w", name, err)
			}
			if int64(len(entry.data)) < header.Size && capture(name) {
				return nil, fmt.Errorf("truncated tar member %q", name)
			}
		} else if header.Typeflag == tar.TypeDir {
			if header.Size != 0 {
				return nil, fmt.Errorf("directory %q has nonzero size", name)
			}
		} else {
			return nil, fmt.Errorf("tar member %q has forbidden special type", name)
		}
		entries[name] = entry
	}
	return entries, nil
}

func safePackageName(header *tar.Header) (string, error) {
	raw := header.Name
	name := raw
	if header.Typeflag == tar.TypeDir {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || strings.ContainsRune(name, '\x00') || strings.Contains(name, `\`) || path.IsAbs(name) || path.Clean(name) != name {
		return "", fmt.Errorf("unsafe tar member name %q", raw)
	}
	for _, component := range strings.Split(name, "/") {
		switch component {
		case "", ".", "..":
			return "", fmt.Errorf("unsafe tar path %q", raw)
		case "data", ".updater", "updates", "update-manifest.json", "update-manifest.sig":
			return "", fmt.Errorf("tar member %q targets reserved update or application state", raw)
		}
	}
	return name, nil
}

func rejectCrossRole(name string, spec releasePackageSpec) error {
	prefix := spec.packageRoot + "/bin/"
	if spec.packageRoot == "" {
		prefix = "bin/"
	}
	if !strings.HasPrefix(name, prefix) {
		return nil
	}
	base := strings.TrimPrefix(name, prefix)
	switch base {
	case "yunqiao-manager", "yunqiao-connector", "frps", "frpc":
		if base != "yunqiao-"+spec.role && base != spec.engine {
			return fmt.Errorf("member %q belongs to another role", name)
		}
	}
	return nil
}

func requireVersion(entry packageEntry, version string) error {
	if entry.header.Typeflag != tar.TypeReg && entry.header.Typeflag != tar.TypeRegA {
		return fmt.Errorf("yunqiao-version is missing or not a regular file")
	}
	if string(entry.data) != version+"\n" {
		return fmt.Errorf("package version %q does not match release %q", strings.TrimSpace(string(entry.data)), version)
	}
	return nil
}

func requireELF(entries map[string]packageEntry, name, arch string) error {
	entry, ok := entries[name]
	if !ok || entry.header.Typeflag != tar.TypeReg && entry.header.Typeflag != tar.TypeRegA {
		return fmt.Errorf("required binary %q is missing", name)
	}
	if entry.header.Mode&0o111 == 0 {
		return fmt.Errorf("required binary %q is not executable", name)
	}
	data := entry.data
	if len(data) < 20 || string(data[:4]) != "\x7fELF" || data[4] != 2 || data[5] != 1 {
		return fmt.Errorf("binary %q is not little-endian ELF64", name)
	}
	machine := uint16(data[18]) | uint16(data[19])<<8
	expected := uint16(62)
	if arch == "arm64" {
		expected = 183
	}
	if machine != expected {
		return fmt.Errorf("binary %q ELF machine %d does not match %s", name, machine, arch)
	}
	return nil
}

func parseKeyValueManifest(contents []byte) (map[string]string, error) {
	result := make(map[string]string)
	for _, raw := range strings.Split(string(contents), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("invalid outer manifest row")
		}
		key = strings.TrimSpace(key)
		if _, duplicate := result[key]; duplicate {
			return nil, fmt.Errorf("duplicate outer manifest key %q", key)
		}
		result[key] = strings.TrimSpace(value)
	}
	return result, nil
}
