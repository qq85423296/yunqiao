package privateaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func newTestVault(t *testing.T) (*Vault, string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("manager vault intentionally rejects Windows without verified ACL support")
	}
	dir := filepath.Join(t.TempDir(), "credentials")
	v, err := NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := v.Close(); err != nil {
			t.Error(err)
		}
	})
	return v, dir
}

func TestVaultGenerateResolveAndPrivatePersistence(t *testing.T) {
	v, dir := newTestVault(t)
	ref, err := v.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ref, "vault:") || len(ref) != 70 {
		t.Fatal("expected opaque vault reference")
	}
	secret, err := v.Resolve(ref)
	if err != nil || len(secret) != 32 {
		t.Fatalf("resolve length=%d error=%v", len(secret), err)
	}
	first := append([]byte(nil), secret...)
	clear(secret)
	again, err := v.Resolve(ref)
	if err != nil || !bytes.Equal(again, first) {
		t.Fatal("resolve must return independent owned bytes")
	}
	second, err := v.Generate()
	if err != nil || ref == second {
		t.Fatal("references must be random and independent")
	}
	other, err := v.Resolve(second)
	if err != nil || bytes.Equal(other, first) {
		t.Fatal("secrets must be independent")
	}
	for path, want := range map[string]os.FileMode{dir: 0700, filepath.Join(dir, strings.TrimPrefix(ref, "vault:")): 0600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Fatalf("private mode mismatch: %v", err)
		}
	}
	encoded, err := json.Marshal(v)
	if err != nil || string(encoded) != "{}" {
		t.Fatal("vault must not serialize secret state")
	}
	for _, text := range []string{fmt.Sprint(v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), string(encoded), ref} {
		if strings.Contains(text, string(first)) {
			t.Fatal("secret leaked through representation")
		}
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	persisted, err := reopened.Resolve(ref)
	if err != nil || !bytes.Equal(persisted, first) {
		t.Fatal("credential must survive reopen")
	}
}

func TestVaultInvalidReferencesAndIdempotentDelete(t *testing.T) {
	v, dir := newTestVault(t)
	ref, err := v.Generate()
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"", "../secret", "/tmp/secret", "vault:../secret", ref + "/../secret", strings.ToUpper(ref), "vault:" + strings.Repeat("g", 64), "vault:" + strings.Repeat("a", 63), ref + "\x00", "vault:" + dir} {
		if _, err := v.Resolve(invalid); !errors.Is(err, ErrInvalidVaultRef) {
			t.Fatalf("invalid reference accepted: %v", err)
		}
		if err := v.Delete(invalid); !errors.Is(err, ErrInvalidVaultRef) {
			t.Fatalf("invalid delete accepted: %v", err)
		}
	}
	if _, err := v.Resolve(ref); err != nil {
		t.Fatal("invalid deletes affected real credential")
	}
	if err := v.Delete(ref); err != nil {
		t.Fatal(err)
	}
	if err := v.Delete(ref); err != nil {
		t.Fatal("delete must be idempotent")
	}
	if _, err := v.Resolve(ref); !errors.Is(err, ErrVaultNotFound) {
		t.Fatalf("missing credential: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("delete must leave no credential or temporary file")
	}
}

func TestVaultRejectsUnsafeRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	parent := t.TempDir()
	unsafe := filepath.Join(parent, "wide")
	if err := os.Mkdir(unsafe, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafe, 0755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "file")
	if err := os.WriteFile(file, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(unsafe, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", ".", unsafe, file, link, filepath.Join(link, "nested"), parent + "/../escape"} {
		if v, err := NewVault(path); err == nil {
			v.Close()
			t.Fatal("unsafe root accepted")
		}
	}
}

func TestVaultRejectsUnsafeCredentialFiles(t *testing.T) {
	v, dir := newTestVault(t)
	ref, err := v.Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, strings.TrimPrefix(ref, "vault:"))
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve(ref); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("wide credential: %v", err)
	}
	if err := v.Delete(ref); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("wide delete: %v", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("short credential"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve(ref); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("truncated credential: %v", err)
	}
}

func TestVaultRejectsSymlinksWithoutReadingOrDeletingTarget(t *testing.T) {
	v, dir := newTestVault(t)
	outside := filepath.Join(t.TempDir(), "outside")
	content := bytes.Repeat([]byte("x"), 32)
	if err := os.WriteFile(outside, content, 0600); err != nil {
		t.Fatal(err)
	}
	ref := "vault:" + strings.Repeat("a", 64)
	path := filepath.Join(dir, strings.TrimPrefix(ref, "vault:"))
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Resolve(ref); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("symlink read: %v", err)
	}
	if err := v.Delete(ref); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("symlink delete: %v", err)
	}
	actual, err := os.ReadFile(outside)
	if err != nil || !bytes.Equal(actual, content) {
		t.Fatal("outside target modified")
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("symlink must not be deleted")
	}
}

func TestVaultRejectsChangedRootAndLeavesNoPartialWrite(t *testing.T) {
	v, dir := newTestVault(t)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Generate(); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("changed root permissions: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed generation left files")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// Both absolute paths are fixed children of this test's private temporary directory.
	moved := dir + "-moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Generate(); !errors.Is(err, ErrVaultUnsafe) {
		t.Fatalf("replaced root accepted: %v", err)
	}
}

func TestVaultAtomicPublishNeverOverwritesAndCleansTemporaryFile(t *testing.T) {
	v, dir := newTestVault(t)
	ref, err := v.Generate()
	if err != nil {
		t.Fatal(err)
	}
	original, err := v.Resolve(ref)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(ref, "vault:")
	if err := v.publish(name, bytes.Repeat([]byte("z"), 32)); err == nil {
		t.Fatal("publication overwrote existing credential")
	}
	actual, err := v.Resolve(ref)
	if err != nil || !bytes.Equal(actual, original) {
		t.Fatal("failed publication modified credential")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal("failed publication left temporary file")
	}
}

func TestVaultConcurrentGenerateResolveDeleteAndClose(t *testing.T) {
	v, _ := newTestVault(t)
	var wg sync.WaitGroup
	refs := make(chan string, 24)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ref, err := v.Generate()
			if err != nil {
				t.Error(err)
				return
			}
			refs <- ref
			if secret, err := v.Resolve(ref); err != nil || len(secret) != 32 {
				t.Errorf("concurrent resolve: %v", err)
			}
			if err := v.Delete(ref); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(refs)
	seen := map[string]bool{}
	for ref := range refs {
		if seen[ref] {
			t.Error("duplicate random reference")
		}
		seen[ref] = true
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := v.Close(); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if _, err := v.Generate(); !errors.Is(err, ErrVaultClosed) {
		t.Fatalf("generate after close: %v", err)
	}
	if _, err := v.Resolve("vault:" + strings.Repeat("a", 64)); !errors.Is(err, ErrVaultClosed) {
		t.Fatalf("resolve after close: %v", err)
	}
	if err := v.Delete("vault:" + strings.Repeat("a", 64)); !errors.Is(err, ErrVaultClosed) {
		t.Fatalf("delete after close: %v", err)
	}
}

func TestVaultMultipleHandlesPublishOnlyCompletePrivateCredentials(t *testing.T) {
	first, dir := newTestVault(t)
	second, err := NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Error(err)
				return
			}
			for _, entry := range entries {
				name := entry.Name()
				info, err := os.Lstat(filepath.Join(dir, name))
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					t.Error(err)
					return
				}
				// Fresh files may inherit owner execute before handle chmod, but must
				// never expose group/other access, including during the temporary write.
				if info.Mode().Perm()&0077 != 0 {
					t.Error("temporary credential exposed permissions")
					return
				}
				if vaultHexName(name) && !privateVaultCredential(info) {
					t.Error("published credential incomplete or not 0600")
					return
				}
			}
		}
	}()
	var generators sync.WaitGroup
	for _, v := range []*Vault{first, second} {
		generators.Add(1)
		go func(v *Vault) {
			defer generators.Done()
			for i := 0; i < 12; i++ {
				ref, err := v.Generate()
				if err != nil {
					t.Error(err)
					return
				}
				if value, err := first.Resolve(ref); err != nil || len(value) != 32 {
					t.Errorf("cross-handle resolve: %v", err)
					return
				}
			}
		}(v)
	}
	generators.Wait()
	close(done)
	wg.Wait()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 24 {
		t.Fatal("expected only complete credentials without temporary leftovers")
	}
}

func TestVaultCloseRacesSafelyWithOperations(t *testing.T) {
	v, _ := newTestVault(t)
	ref, err := v.Generate()
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := v.Generate(); err != nil && !errors.Is(err, ErrVaultClosed) {
				t.Error(err)
			}
			if secret, err := v.Resolve(ref); err != nil && !errors.Is(err, ErrVaultClosed) {
				t.Error(err)
			} else {
				clear(secret)
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if err := v.Close(); err != nil {
			t.Error(err)
		}
	}()
	close(start)
	wg.Wait()
}

func TestVaultErrorsNeverIncludeCallerInput(t *testing.T) {
	v, _ := newTestVault(t)
	sensitive := "caller-controlled-private-value"
	if _, err := v.Resolve(sensitive); err == nil || strings.Contains(err.Error(), sensitive) {
		t.Fatal("resolve error leaked caller input")
	}
	if err := v.Delete(sensitive); err == nil || strings.Contains(err.Error(), sensitive) {
		t.Fatal("delete error leaked caller input")
	}
	if _, err := NewVault(sensitive); err == nil || strings.Contains(err.Error(), sensitive) {
		t.Fatal("constructor error leaked caller input")
	}
}

func TestVaultWindowsFailsClosed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific runtime gate")
	}
	if v, err := NewVault(filepath.Join(t.TempDir(), "credentials")); err == nil {
		v.Close()
		t.Fatal("Windows ACLs are not implemented or accepted")
	}
}
