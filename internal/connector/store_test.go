package connector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"yunqiao/internal/protocol"
)

func validCredentials() Credentials {
	return Credentials{
		DeviceID:     "dev_test",
		ControlToken: strings.Repeat("a", 64),
		DataToken:    strings.Repeat("b", 64),
		RelayInstance: protocol.RelayInstance{
			RelayInstanceID: "relay_test",
			BindPort:        37100,
			VhostHTTPPort:   37200,
			RemotePortRange: protocol.PortRange{Start: 37300, End: 37309},
			DesiredState:    "desired_active",
			EngineState:     "not_started",
		},
		DesiredRevision:  1,
		ObservedRevision: 0,
		ManagerURL:       "http://127.0.0.1:37000",
	}
}

func TestStoreAtomicSaveLoadAndPermissions(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "private")
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	credentials := validCredentials()
	if err := store.SaveCredentials(credentials); err != nil {
		t.Fatalf("SaveCredentials() error = %v", err)
	}
	assertMode := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("Stat(%s) error = %v", path, err)
		}
		if info.Mode().Perm() != want {
			t.Fatalf("mode for %s = %04o, want %04o", path, info.Mode().Perm(), want)
		}
	}
	assertMode(dataDir, 0700)
	assertMode(filepath.Join(dataDir, credentialsFilename), 0600)
	loaded, err := store.LoadCredentials()
	if err != nil {
		t.Fatalf("LoadCredentials() error = %v", err)
	}
	if !reflect.DeepEqual(loaded, credentials) {
		t.Fatal("loaded credentials differ from saved credentials")
	}

	credentials.ObservedRevision = 1
	if err := store.SaveCredentials(credentials); err != nil {
		t.Fatalf("second SaveCredentials() error = %v", err)
	}
	loaded, err = store.LoadCredentials()
	if err != nil || loaded.ObservedRevision != 1 {
		t.Fatalf("atomic replacement was not loaded: revision=%d error=%v", loaded.ObservedRevision, err)
	}
	temporaryFiles, err := filepath.Glob(filepath.Join(dataDir, "*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(temporaryFiles) != 0 {
		t.Fatalf("temporary files remained after rename: %v", temporaryFiles)
	}
}

func TestStoreAcceptsHTTPManagerCredentials(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	credentials := validCredentials()
	credentials.ManagerURL = "http://192.168.1.2:37000"
	if err := store.SaveCredentials(credentials); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ManagerURL != credentials.ManagerURL {
		t.Fatal("HTTP manager credentials were not persisted")
	}
}

func TestLoadCredentialsRejectsCorruptionAndMissingFields(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	credentialPath := filepath.Join(store.dir, credentialsFilename)
	if err := os.WriteFile(credentialPath, []byte("{not-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadCredentials(); err == nil {
		t.Fatal("LoadCredentials() accepted malformed JSON")
	}
	if err := store.SaveCredentials(Credentials{}); err == nil {
		t.Fatal("SaveCredentials() accepted empty credentials")
	}

	tests := []struct {
		name   string
		mutate func(*Credentials)
	}{
		{name: "device ID", mutate: func(c *Credentials) { c.DeviceID = "" }},
		{name: "control token", mutate: func(c *Credentials) { c.ControlToken = "" }},
		{name: "data token", mutate: func(c *Credentials) { c.DataToken = "" }},
		{name: "identical tokens", mutate: func(c *Credentials) { c.DataToken = c.ControlToken }},
		{name: "relay ID", mutate: func(c *Credentials) { c.RelayInstance.RelayInstanceID = "" }},
		{name: "bind port", mutate: func(c *Credentials) { c.RelayInstance.BindPort = 0 }},
		{name: "vhost port", mutate: func(c *Credentials) { c.RelayInstance.VhostHTTPPort = 0 }},
		{name: "remote range", mutate: func(c *Credentials) { c.RelayInstance.RemotePortRange.Start = 0 }},
		{name: "desired revision", mutate: func(c *Credentials) { c.DesiredRevision = 0 }},
		{name: "manager URL", mutate: func(c *Credentials) { c.ManagerURL = "" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			credentials := validCredentials()
			test.mutate(&credentials)
			encoded, err := json.Marshal(credentials)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(credentialPath, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := store.LoadCredentials(); err == nil {
				t.Fatalf("LoadCredentials() accepted missing/invalid %s", test.name)
			}
		})
	}
}

func TestPairingAttemptIsGeneratedSecurelyAndReused(t *testing.T) {
	dataDir := t.TempDir()
	store, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.PrepareAttempt("")
	if err != nil {
		t.Fatalf("PrepareAttempt() error = %v", err)
	}
	if len(first) != 64 {
		t.Fatalf("generated attempt length = %d, want 64", len(first))
	}
	info, err := os.Stat(filepath.Join(dataDir, attemptFilename))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("attempt file mode = %04o, want 0600", info.Mode().Perm())
	}
	restartedStore, err := NewStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := restartedStore.PrepareAttempt("")
	if err != nil || second != first {
		t.Fatalf("attempt was not reused after restart: first=%q second=%q error=%v", first, second, err)
	}
	explicit := "attempt-explicit"
	third, err := restartedStore.PrepareAttempt(explicit)
	if err != nil || third != explicit {
		t.Fatalf("explicit attempt was not saved: %q, %v", third, err)
	}
	loaded, err := restartedStore.LoadAttempt()
	if err != nil || loaded != explicit {
		t.Fatalf("LoadAttempt() = %q, %v", loaded, err)
	}
	if _, err := restartedStore.PrepareAttempt("short"); err == nil {
		t.Fatal("PrepareAttempt() accepted a short attempt ID")
	}
}
