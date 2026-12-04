package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/autoupdate"
)

var signerTestNow = time.Date(2026, 12, 4, 4, 0, 0, 0, time.UTC)

type fixtureEntry struct {
	data     []byte
	mode     int64
	typeflag byte
}

type fixtureOptions struct {
	version        string
	outerVersion   string
	omitSupervisor bool
	omitUnit       bool
	elfArch        string
	injectMetadata bool
}

func TestSignsAndSelfVerifiesAllSixPackages(t *testing.T) {
	dist := makeFixtureRelease(t, "v1.2.3")
	privateKey, publicKey := writeFixtureKey(t, dist, 0o600)
	var stdout bytes.Buffer
	err := run(fixtureArguments(dist, privateKey, true), &stdout, func() time.Time { return signerTestNow })
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dist, "update-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := os.ReadFile(filepath.Join(dist, "update-manifest.sig"))
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != ed25519.SignatureSize {
		t.Fatalf("signature length = %d", len(signature))
	}
	manifest, err := autoupdate.VerifyManifest(raw, signature, publicKey, signerTestNow)
	if err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
	if manifest.Version != "v1.2.3" || manifest.ReleaseSeq != 7 || manifest.Channel != "stable" || len(manifest.Assets) != 6 {
		t.Fatalf("unexpected signed manifest: %+v", manifest)
	}
	for _, asset := range manifest.Assets {
		contents, err := os.ReadFile(filepath.Join(dist, asset.Name))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(contents)
		if asset.Size != int64(len(contents)) || asset.SHA256 != hex.EncodeToString(digest[:]) || !asset.RollbackSafe {
			t.Fatalf("asset metadata mismatch: %+v", asset)
		}
		switch asset.Role {
		case "manager":
			if asset.DataSchema != "manager-m1-http-tcp-private-ledger-6" {
				t.Fatalf("manager schema = %q", asset.DataSchema)
			}
		case "connector":
			if asset.DataSchema != "connector-local-state-syncmodel-1-credential-1" {
				t.Fatalf("connector schema = %q", asset.DataSchema)
			}
		}
	}
	output := stdout.String()
	if strings.Contains(output, "PRIVATE KEY") || !strings.Contains(output, "public_key_base64="+base64.RawStdEncoding.EncodeToString(publicKey)) {
		t.Fatalf("unsafe or incomplete public output: %q", output)
	}
	checksumBytes, err := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(checksumBytes), "update-manifest") || len(strings.Split(strings.TrimSpace(string(checksumBytes)), "\n")) != 6 {
		t.Fatalf("SHA256SUMS changed or contains metadata: %q", checksumBytes)
	}
	for _, name := range []string{"update-manifest.json", "update-manifest.sig"} {
		info, err := os.Stat(filepath.Join(dist, name))
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %v, %v", name, info.Mode().Perm(), err)
		}
	}
}

func TestDefaultValidityIsThirtyDays(t *testing.T) {
	dist := makeFixtureRelease(t, "v1.2.3")
	keyFile, publicKey := writeFixtureKey(t, dist, 0o600)
	arguments := fixtureArguments(dist, keyFile, true)
	arguments = arguments[:len(arguments)-4] // Use defaults for published-at/expires-at.
	if err := run(arguments, &bytes.Buffer{}, func() time.Time { return signerTestNow }); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dist, "update-manifest.json"))
	signature, _ := os.ReadFile(filepath.Join(dist, "update-manifest.sig"))
	manifest, err := autoupdate.VerifyManifest(raw, signature, publicKey, signerTestNow)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.PublishedAt.Equal(signerTestNow) || manifest.ExpiresAt.Sub(manifest.PublishedAt) != 30*24*time.Hour {
		t.Fatalf("unexpected default validity: %s to %s", manifest.PublishedAt, manifest.ExpiresAt)
	}
}

func TestRollbackSafeDefaultsFalseAndIsOnlyMaintainerAssertion(t *testing.T) {
	dist := makeFixtureRelease(t, "v1.2.3")
	keyFile, publicKey := writeFixtureKey(t, dist, 0o600)
	arguments := fixtureArguments(dist, keyFile, false)
	var stdout bytes.Buffer
	if err := run(arguments, &stdout, func() time.Time { return signerTestNow }); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dist, "update-manifest.json"))
	signature, _ := os.ReadFile(filepath.Join(dist, "update-manifest.sig"))
	manifest, err := autoupdate.VerifyManifest(raw, signature, publicKey, signerTestNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, asset := range manifest.Assets {
		if asset.RollbackSafe {
			t.Fatalf("rollback_safe defaulted true for %s", asset.Name)
		}
	}
	if !strings.Contains(stdout.String(), "rollback_safe=false") {
		t.Fatalf("missing explicit false evidence: %q", stdout.String())
	}
}

func TestRefusesToOverwriteEitherSignatureAsset(t *testing.T) {
	for _, existing := range []string{"update-manifest.json", "update-manifest.sig"} {
		t.Run(existing, func(t *testing.T) {
			dist := makeFixtureRelease(t, "v1.2.3")
			keyFile, _ := writeFixtureKey(t, dist, 0o600)
			existingPath := filepath.Join(dist, existing)
			if err := os.WriteFile(existingPath, []byte("keep-existing"), 0o644); err != nil {
				t.Fatal(err)
			}
			var stdout bytes.Buffer
			if err := run(fixtureArguments(dist, keyFile, true), &stdout, func() time.Time { return signerTestNow }); err == nil {
				t.Fatal("overwrote an existing signature asset")
			}
			contents, err := os.ReadFile(existingPath)
			if err != nil || string(contents) != "keep-existing" {
				t.Fatalf("existing output changed: %q, %v", contents, err)
			}
			other := "update-manifest.json"
			if existing == other {
				other = "update-manifest.sig"
			}
			if _, err := os.Lstat(filepath.Join(dist, other)); !os.IsNotExist(err) {
				t.Fatalf("partial other output remains: %v", err)
			}
		})
	}
}

func TestPrivateKeyMustBeSecurePKCS8Ed25519(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*testing.T, string) string
	}{
		{name: "group readable", prepare: func(t *testing.T, dist string) string {
			path, _ := writeFixtureKey(t, dist, 0o644)
			return path
		}},
		{name: "symlink", prepare: func(t *testing.T, dist string) string {
			path, _ := writeFixtureKey(t, dist, 0o600)
			link := filepath.Join(dist, "key-link.pem")
			if err := os.Symlink(path, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{name: "not PEM", prepare: func(t *testing.T, dist string) string {
			path := filepath.Join(dist, "bad-key.pem")
			if err := os.WriteFile(path, []byte("not-a-key"), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		{name: "wrong algorithm", prepare: func(t *testing.T, dist string) string {
			key, err := rsa.GenerateKey(rand.Reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dist, "rsa-key.pem")
			if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dist := makeFixtureRelease(t, "v1.2.3")
			keyFile := test.prepare(t, dist)
			if err := run(fixtureArguments(dist, keyFile, true), &bytes.Buffer{}, func() time.Time { return signerTestNow }); err == nil {
				t.Fatal("accepted unsafe or invalid private key")
			}
			if _, err := os.Stat(filepath.Join(dist, "update-manifest.json")); !os.IsNotExist(err) {
				t.Fatalf("manifest written after key failure: %v", err)
			}
		})
	}
}

func TestPackagePreflightRejectsWrongVersionRoleArchitectureAndMetadata(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		options fixtureOptions
	}{
		{name: "missing Linux supervisor", target: "yunqiao-manager-linux-amd64.tar.gz", options: fixtureOptions{omitSupervisor: true}},
		{name: "missing autoupdate unit", target: "yunqiao-connector-linux-amd64.tar.gz", options: fixtureOptions{omitUnit: true}},
		{name: "wrong Linux inner version", target: "yunqiao-connector-linux-arm64.tar.gz", options: fixtureOptions{version: "v9.9.9"}},
		{name: "wrong FPK outer version", target: "yunqiao-connector-fnos-amd64.fpk", options: fixtureOptions{outerVersion: "9.9.9"}},
		{name: "wrong FPK inner version", target: "yunqiao-connector-fnos-arm64.fpk", options: fixtureOptions{version: "v9.9.9"}},
		{name: "wrong ELF architecture", target: "yunqiao-manager-linux-arm64.tar.gz", options: fixtureOptions{elfArch: "amd64"}},
		{name: "signed metadata injection", target: "yunqiao-connector-linux-amd64.tar.gz", options: fixtureOptions{injectMetadata: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dist := makeFixtureRelease(t, "v1.2.3")
			spec := fixtureSpec(t, test.target)
			writeFixturePackage(t, dist, spec, test.options)
			writeFixtureChecksums(t, dist)
			keyFile, _ := writeFixtureKey(t, dist, 0o600)
			if err := run(fixtureArguments(dist, keyFile, true), &bytes.Buffer{}, func() time.Time { return signerTestNow }); err == nil {
				t.Fatal("accepted invalid release package")
			}
		})
	}
}

func TestChecksumManifestMustContainExactlyTheSixActualPackages(t *testing.T) {
	t.Run("digest mismatch", func(t *testing.T) {
		dist := makeFixtureRelease(t, "v1.2.3")
		file, err := os.OpenFile(filepath.Join(dist, releasePackageSpecs[0].name), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.Write([]byte("tamper"))
		_ = file.Close()
		keyFile, _ := writeFixtureKey(t, dist, 0o600)
		if err := run(fixtureArguments(dist, keyFile, true), &bytes.Buffer{}, func() time.Time { return signerTestNow }); err == nil || !strings.Contains(err.Error(), "SHA256SUMS") {
			t.Fatalf("unexpected checksum error: %v", err)
		}
	})
	t.Run("metadata in checksums", func(t *testing.T) {
		dist := makeFixtureRelease(t, "v1.2.3")
		file, err := os.OpenFile(filepath.Join(dist, "SHA256SUMS"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = file.WriteString(strings.Repeat("a", 64) + "  update-manifest.json\n")
		_ = file.Close()
		keyFile, _ := writeFixtureKey(t, dist, 0o600)
		if err := run(fixtureArguments(dist, keyFile, true), &bytes.Buffer{}, func() time.Time { return signerTestNow }); err == nil {
			t.Fatal("accepted a seventh metadata checksum")
		}
	})
}

func TestReleaseArgumentsFailClosed(t *testing.T) {
	dist := makeFixtureRelease(t, "v1.2.3")
	keyFile, _ := writeFixtureKey(t, dist, 0o600)
	cases := []struct {
		name   string
		mutate func([]string) []string
	}{
		{name: "noncanonical version", mutate: func(args []string) []string { args[1] = "v01.2.3"; return args }},
		{name: "zero release sequence", mutate: func(args []string) []string { args[3] = "0"; return args }},
		{name: "uppercase commit", mutate: func(args []string) []string { args[5] = strings.Repeat("A", 40); return args }},
		{name: "overlong validity", mutate: func(args []string) []string {
			args[len(args)-1] = signerTestNow.Add(91 * 24 * time.Hour).Format(time.RFC3339)
			return args
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			arguments := test.mutate(fixtureArguments(dist, keyFile, true))
			if err := run(arguments, &bytes.Buffer{}, func() time.Time { return signerTestNow }); err == nil {
				t.Fatal("accepted invalid signed release arguments")
			}
			_ = os.Remove(filepath.Join(dist, "update-manifest.json"))
			_ = os.Remove(filepath.Join(dist, "update-manifest.sig"))
		})
	}
}

func fixtureArguments(dist, keyFile string, rollbackSafe bool) []string {
	return []string{
		"-version", "v1.2.3",
		"-release-seq", "7",
		"-commit", strings.Repeat("a", 40),
		"-dist", dist,
		"-key-file", keyFile,
		"-rollback-safe=" + strconv.FormatBool(rollbackSafe),
		"-published-at", signerTestNow.Add(-time.Hour).Format(time.RFC3339),
		"-expires-at", signerTestNow.Add(24 * time.Hour).Format(time.RFC3339),
	}
}

func writeFixtureKey(t *testing.T, directory string, mode os.FileMode) (string, ed25519.PublicKey) {
	t.Helper()
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "test-only-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), mode); err != nil {
		t.Fatal(err)
	}
	if mode != 0o600 {
		// WriteFile does not change the mode of an existing file; fixtures are new,
		// but chmod makes the intended unsafe-negative case explicit.
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return path, privateKey.Public().(ed25519.PublicKey)
}

func makeFixtureRelease(t *testing.T, version string) string {
	t.Helper()
	dist := t.TempDir()
	for _, spec := range releasePackageSpecs {
		writeFixturePackage(t, dist, spec, fixtureOptions{version: version})
	}
	writeFixtureChecksums(t, dist)
	return dist
}

func writeFixturePackage(t *testing.T, dist string, spec releasePackageSpec, options fixtureOptions) {
	t.Helper()
	if options.version == "" {
		options.version = "v1.2.3"
	}
	if options.outerVersion == "" {
		options.outerVersion = strings.TrimPrefix(options.version, "v")
	}
	if options.elfArch == "" {
		options.elfArch = spec.arch
	}
	var entries map[string]fixtureEntry
	if spec.goos == "linux" {
		root := spec.packageRoot
		entries = map[string]fixtureEntry{
			root:                               {mode: 0o755, typeflag: tar.TypeDir},
			root + "/bin":                      {mode: 0o755, typeflag: tar.TypeDir},
			root + "/bin/yunqiao-" + spec.role: {data: fixtureELF(options.elfArch), mode: 0o755, typeflag: tar.TypeReg},
			root + "/bin/" + spec.engine:       {data: fixtureELF(options.elfArch), mode: 0o755, typeflag: tar.TypeReg},
			root + "/yunqiao-version":          {data: []byte(options.version + "\n"), mode: 0o644, typeflag: tar.TypeReg},
		}
		if !options.omitSupervisor {
			entries[root+"/bin/yunqiao-supervisor"] = fixtureEntry{data: fixtureELF(options.elfArch), mode: 0o755, typeflag: tar.TypeReg}
		}
		if !options.omitUnit {
			entries[root+"/systemd"] = fixtureEntry{mode: 0o755, typeflag: tar.TypeDir}
			entries[root+"/systemd/yunqiao-"+spec.role+"-autoupdate.service"] = fixtureEntry{data: []byte("[Service]\n"), mode: 0o644, typeflag: tar.TypeReg}
		}
		if options.injectMetadata {
			entries[root+"/update-manifest.json"] = fixtureEntry{data: []byte("{}"), mode: 0o644, typeflag: tar.TypeReg}
		}
	} else {
		inner := map[string]fixtureEntry{
			"bin":                   {mode: 0o755, typeflag: tar.TypeDir},
			"bin/yunqiao-connector": {data: fixtureELF(options.elfArch), mode: 0o755, typeflag: tar.TypeReg},
			"bin/frpc":              {data: fixtureELF(options.elfArch), mode: 0o755, typeflag: tar.TypeReg},
			"yunqiao-version":       {data: []byte(options.version + "\n"), mode: 0o644, typeflag: tar.TypeReg},
		}
		if options.injectMetadata {
			inner["update-manifest.sig"] = fixtureEntry{data: make([]byte, 64), mode: 0o644, typeflag: tar.TypeReg}
		}
		platform := "x86"
		if spec.arch == "arm64" {
			platform = "arm"
		}
		manifest := "appname = yunqiao-connector\nversion = " + options.outerVersion + "\nplatform = " + platform + "\n"
		entries = map[string]fixtureEntry{
			"manifest": {data: []byte(manifest), mode: 0o644, typeflag: tar.TypeReg},
			"app.tgz":  {data: fixtureTar(t, inner), mode: 0o644, typeflag: tar.TypeReg},
		}
	}
	path := filepath.Join(dist, spec.name)
	if err := os.WriteFile(path, fixtureTar(t, entries), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureTar(t *testing.T, entries map[string]fixtureEntry) []byte {
	t.Helper()
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	bundle := tar.NewWriter(compressed)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry := entries[name]
		header := &tar.Header{Name: name, Mode: entry.mode, Size: int64(len(entry.data)), Typeflag: entry.typeflag}
		if entry.typeflag == tar.TypeDir {
			header.Size = 0
		}
		if err := bundle.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if entry.typeflag != tar.TypeDir {
			if _, err := bundle.Write(entry.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := bundle.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func fixtureELF(arch string) []byte {
	contents := make([]byte, 64)
	copy(contents, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	machine := byte(62)
	if arch == "arm64" {
		contents[18] = 183
		contents[19] = 0
	} else {
		contents[18] = machine
	}
	return contents
}

func writeFixtureChecksums(t *testing.T, dist string) {
	t.Helper()
	var output strings.Builder
	for _, spec := range releasePackageSpecs {
		contents, err := os.ReadFile(filepath.Join(dist, spec.name))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(contents)
		fmt.Fprintf(&output, "%s  %s\n", hex.EncodeToString(digest[:]), spec.name)
	}
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(output.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureSpec(t *testing.T, name string) releasePackageSpec {
	t.Helper()
	for _, spec := range releasePackageSpecs {
		if spec.name == name {
			return spec
		}
	}
	t.Fatalf("unknown fixture package %q", name)
	return releasePackageSpec{}
}

func TestFixtureManifestIsRawJSONNotWrapped(t *testing.T) {
	dist := makeFixtureRelease(t, "v1.2.3")
	keyFile, _ := writeFixtureKey(t, dist, 0o600)
	if err := run(fixtureArguments(dist, keyFile, true), &bytes.Buffer{}, func() time.Time { return signerTestNow }); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dist, "update-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest autoupdate.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("signature")) || bytes.Contains(raw, []byte("public_key")) {
		t.Fatalf("manifest unexpectedly embeds trust or signature material: %s", raw)
	}
}
