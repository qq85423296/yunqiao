package autoupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type extractTestEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     []byte
	linkname string
	size     int64
}

func extractTestValidEntries(root, role string) []extractTestEntry {
	engine := "frpc"
	if role == "manager" {
		engine = "frps"
	}
	return []extractTestEntry{
		{name: root + "/", typeflag: tar.TypeDir, mode: 0o755},
		{name: root + "/bin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: root + "/bin/yunqiao-" + role, typeflag: tar.TypeReg, mode: 0o755, body: []byte("role binary")},
		{name: root + "/bin/" + engine, typeflag: tar.TypeReg, mode: 0o755, body: []byte("engine binary")},
		{name: root + "/yunqiao-version", typeflag: tar.TypeReg, mode: 0o644, body: []byte("v1.2.4\n")},
		{name: root + "/README.md", typeflag: tar.TypeReg, mode: 0o644, body: []byte("package")},
	}
}

func extractTestArchive(t *testing.T, entries []extractTestEntry) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "package.tar.gz")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	bundle := tar.NewWriter(compressed)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		size := entry.size
		if size == 0 && typeflag == tar.TypeReg {
			size = int64(len(entry.body))
		}
		header := &tar.Header{
			Name: entry.name, Typeflag: typeflag, Mode: entry.mode, Size: size,
			Linkname: entry.linkname, Uid: 12345, Gid: 54321, Uname: "untrusted", Gname: "untrusted",
		}
		if err := bundle.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if len(entry.body) != 0 {
			if _, err := bundle.Write(entry.body); err != nil {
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
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractRejectsTraversalLinksDevicesAndDuplicatePaths(t *testing.T) {
	root := "yunqiao-manager-linux-amd64"
	cases := []struct {
		name  string
		entry extractTestEntry
	}{
		{name: "absolute", entry: extractTestEntry{name: "/absolute", body: []byte("bad")}},
		{name: "parent traversal", entry: extractTestEntry{name: root + "/../../outside", body: []byte("bad")}},
		{name: "backslash", entry: extractTestEntry{name: root + `\..\outside`, body: []byte("bad")}},
		{name: "dot alias", entry: extractTestEntry{name: "./" + root + "/README.md", body: []byte("bad")}},
		{name: "second root", entry: extractTestEntry{name: "yunqiao-connector-linux-amd64/yunqiao-version", body: []byte("v1.2.4\n")}},
		{name: "data state", entry: extractTestEntry{name: root + "/data/state", body: []byte("bad")}},
		{name: "updater state", entry: extractTestEntry{name: root + "/.updater/state", body: []byte("bad")}},
		{name: "updates state", entry: extractTestEntry{name: root + "/updates/state", body: []byte("bad")}},
		{name: "manifest metadata injection", entry: extractTestEntry{name: root + "/update-manifest.json", body: []byte("{}")}},
		{name: "signature metadata injection", entry: extractTestEntry{name: root + "/bin/update-manifest.sig", body: make([]byte, 64)}},
		{name: "symlink", entry: extractTestEntry{name: root + "/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}},
		{name: "hardlink", entry: extractTestEntry{name: root + "/hardlink", typeflag: tar.TypeLink, linkname: root + "/README.md"}},
		{name: "device", entry: extractTestEntry{name: root + "/device", typeflag: tar.TypeBlock}},
		{name: "fifo", entry: extractTestEntry{name: root + "/fifo", typeflag: tar.TypeFifo}},
		{name: "duplicate member", entry: extractTestEntry{name: root + "/README.md", body: []byte("duplicate")}},
		{name: "duplicate normalized path", entry: extractTestEntry{name: root + "//README.md", body: []byte("duplicate")}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			entries := append(extractTestValidEntries(root, "manager"), test.entry)
			archive := extractTestArchive(t, entries)
			destination := filepath.Join(t.TempDir(), "new-output")
			if err := ExtractPackage(archive, destination, root); err == nil {
				t.Fatal("accepted malicious archive")
			}
			if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed extraction destination remains: %v", err)
			}
		})
	}
}

func TestExtractRejectsMissingWrongRoleAndInvalidVersion(t *testing.T) {
	root := "yunqiao-manager-linux-amd64"
	cases := []struct {
		name    string
		entries []extractTestEntry
		root    string
	}{
		{name: "fnOS is recognition only", root: "yunqiao-connector-fnos-amd64", entries: extractTestValidEntries("yunqiao-connector-fnos-amd64", "connector")},
		{name: "missing role binary", root: root, entries: append(extractTestValidEntries(root, "manager")[:2], extractTestValidEntries(root, "manager")[3:]...)},
		{name: "wrong role package", root: root, entries: extractTestValidEntries(root, "connector")},
		{name: "non executable role", root: root, entries: func() []extractTestEntry {
			entries := extractTestValidEntries(root, "manager")
			entries[2].mode = 0o644
			return entries
		}()},
		{name: "non executable engine", root: root, entries: func() []extractTestEntry {
			entries := extractTestValidEntries(root, "manager")
			entries[3].mode = 0o644
			return entries
		}()},
		{name: "invalid version", root: root, entries: func() []extractTestEntry {
			entries := extractTestValidEntries(root, "manager")
			entries[4].body = []byte("1.2.4\n")
			return entries
		}()},
		{name: "extra version lines", root: root, entries: func() []extractTestEntry {
			entries := extractTestValidEntries(root, "manager")
			entries[4].body = []byte("v1.2.4\nv9.9.9\n")
			return entries
		}()},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			archive := extractTestArchive(t, test.entries)
			if err := ExtractPackage(archive, filepath.Join(t.TempDir(), "out"), test.root); err == nil {
				t.Fatal("accepted package with invalid role, mode, or version")
			}
		})
	}
}

func TestExtractRejectsExistingDestination(t *testing.T) {
	root := "yunqiao-manager-linux-amd64"
	archive := extractTestArchive(t, extractTestValidEntries(root, "manager"))
	destination := t.TempDir()
	if err := ExtractPackage(archive, destination, root); err == nil {
		t.Fatal("accepted an existing destination instead of a new empty directory")
	}
}

func TestExtractRejectsSingleEntryOver512MiB(t *testing.T) {
	root := "yunqiao-manager-linux-amd64"
	path := filepath.Join(t.TempDir(), "oversize.tar.gz")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzip.NewWriter(file)
	bundle := tar.NewWriter(compressed)
	if err := bundle.WriteHeader(&tar.Header{Name: root + "/huge", Typeflag: tar.TypeReg, Mode: 0o600, Size: maxAssetBytes + 1}); err != nil {
		t.Fatal(err)
	}
	// The extractor must reject the declared size before trying to read a body.
	_ = bundle.Close()
	_ = compressed.Close()
	_ = file.Close()
	if err := ExtractPackage(path, filepath.Join(t.TempDir(), "out"), root); err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("got %v, want declared-size rejection", err)
	}
}

func TestExtractRejectsMoreThanTenThousandEntries(t *testing.T) {
	root := "yunqiao-manager-linux-amd64"
	entries := extractTestValidEntries(root, "manager")
	additional := maxArchiveEntries - len(entries) + 1
	for i := 0; i < additional; i++ {
		entries = append(entries, extractTestEntry{name: fmt.Sprintf("%s/file-%05d", root, i), mode: 0o600})
	}
	archive := extractTestArchive(t, entries)
	if err := ExtractPackage(archive, filepath.Join(t.TempDir(), "out"), root); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("got %v, want entry-count rejection", err)
	}
}

func TestExtractValidPackageUsesConservativeModes(t *testing.T) {
	root := "yunqiao-connector-linux-arm64"
	entries := extractTestValidEntries(root, "connector")
	entries[2].mode = 0o4777 // setuid and world-writable input bits must not survive.
	archive := extractTestArchive(t, entries)
	destination := filepath.Join(t.TempDir(), "out")
	if err := ExtractPackage(archive, destination, root); err != nil {
		t.Fatalf("ExtractPackage: %v", err)
	}
	t.Cleanup(func() {
		_ = filepath.Walk(destination, func(path string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				return os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	for _, relative := range []string{"bin/yunqiao-connector", "bin/frpc"} {
		info, err := os.Stat(filepath.Join(destination, relative))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o555 || info.Mode()&os.ModeSetuid != 0 {
			t.Fatalf("unsafe executable mode for %s: %v", relative, info.Mode())
		}
	}
	for _, relative := range []string{".", "bin"} {
		info, err := os.Stat(filepath.Join(destination, relative))
		if err != nil || info.Mode().Perm() != 0o555 {
			t.Fatalf("directory %s mode = %v, %v; want 0555", relative, info.Mode(), err)
		}
	}
	readme, err := os.Stat(filepath.Join(destination, "README.md"))
	if err != nil || readme.Mode().Perm() != 0o444 {
		t.Fatalf("non-executable mode = %v, %v; want 0444", readme.Mode(), err)
	}
	version, err := os.ReadFile(filepath.Join(destination, "yunqiao-version"))
	if err != nil || !bytes.Equal(version, []byte("v1.2.4\n")) {
		t.Fatalf("version = %q, %v", version, err)
	}
	if _, err := os.Lstat(filepath.Join(destination, root)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("package root was not stripped: %v", err)
	}
}
