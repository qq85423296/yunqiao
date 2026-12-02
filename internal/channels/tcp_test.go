package channels

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

func testTCPRelay() protocol.RelayInstance {
	return protocol.RelayInstance{
		RelayInstanceID: "relay-one", BindPort: 37100, VhostHTTPPort: 37200,
		RemotePortRange: protocol.PortRange{Start: 37300, End: 37302},
	}
}

func testTCPChannel(id string) Channel {
	return Channel{
		ChannelID: id, DeviceID: "dev-one", Name: "SSH " + id,
		Type: "tcp", LocalIP: "::1", LocalPort: 22, Enabled: true,
		TemplateID: "ssh", AppID: "app_" + id, Note: "原生 SSH 客户端",
	}
}

func TestTCPChannelAutoLeaseAndLifecycle(t *testing.T) {
	store, _ := newTestStore(t)
	created, err := store.Apply(Command{Action: MutationCreate, Channel: testTCPChannel("ch-one"), Relay: testTCPRelay(), OperationID: "op-create"})
	if err != nil {
		t.Fatal(err)
	}
	channel := created.Channels[0]
	if channel.RemotePort == nil || *channel.RemotePort != 37300 || channel.CustomDomain != "" || channel.Note == "" {
		t.Fatalf("unexpected TCP channel: %+v", channel)
	}
	leases, err := store.ListPortLeases("relay-one")
	if err != nil || len(leases) != 1 || leases[0].State != LeaseReserved {
		t.Fatalf("unexpected leases: %+v, %v", leases, err)
	}

	channel.LocalPort = 2222
	updated, err := store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: testTCPRelay(), OperationID: "op-update-target"})
	if err != nil || *updated.Channels[0].RemotePort != 37300 {
		t.Fatalf("target update changed port: %+v, %v", updated, err)
	}

	newPort := 37302
	channel = updated.Channels[0]
	channel.RemotePort = &newPort
	updated, err = store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: testTCPRelay(), OperationID: "op-update-port"})
	if err != nil {
		t.Fatal(err)
	}
	leases, _ = store.ListPortLeases("relay-one")
	if len(leases) != 2 || leases[0].State != LeaseReleasing || leases[1].State != LeaseReserved {
		t.Fatalf("old and new ports were not safely retained: %+v", leases)
	}

	disabled, err := store.Apply(Command{Action: MutationDisable, Channel: Channel{ChannelID: "ch-one"}, OperationID: "op-disable"})
	if err != nil || disabled.Channels[0].Enabled {
		t.Fatalf("disable failed: %+v, %v", disabled, err)
	}
	leases, _ = store.ListPortLeases("relay-one")
	if leases[1].State != LeaseReleasing {
		t.Fatalf("disabled lease was not marked releasing: %+v", leases)
	}
	enabled, err := store.Apply(Command{Action: MutationEnable, Channel: Channel{ChannelID: "ch-one"}, Relay: testTCPRelay(), OperationID: "op-enable"})
	if err != nil || !enabled.Channels[0].Enabled || *enabled.Channels[0].RemotePort != 37302 {
		t.Fatalf("enable failed: %+v, %v", enabled, err)
	}
	deleted, err := store.Apply(Command{Action: MutationDelete, Channel: Channel{ChannelID: "ch-one"}, OperationID: "op-delete"})
	if err != nil || len(deleted.Channels) != 0 {
		t.Fatalf("delete failed: %+v, %v", deleted, err)
	}
	if err := store.ReleasePortLease("relay-one", 37302); err != nil {
		t.Fatalf("releasing lease should be releasable after listener evidence: %v", err)
	}
	if err := store.ReleasePortLease("relay-one", 37302); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second release error = %v", err)
	}
}

func TestTCPPortValidationAndPoolExhaustion(t *testing.T) {
	store, _ := newTestStore(t)
	channel := testTCPChannel("ch-outside")
	outside := 37400
	channel.RemotePort = &outside
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay()}); !errors.Is(err, ErrPortOutOfRange) {
		t.Fatalf("out-of-range port error = %v", err)
	}
	for index, id := range []string{"one", "two", "three"} {
		channel := testTCPChannel(id)
		port := 37300 + index
		channel.RemotePort = &port
		if _, err := store.Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: testTCPChannel("four"), Relay: testTCPRelay()}); !errors.Is(err, ErrPortPoolExhausted) {
		t.Fatalf("pool exhaustion error = %v", err)
	}
	channel = testTCPChannel("bad-name")
	channel.Name = ""
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay()}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty name error = %v", err)
	}
	channel = testTCPChannel("bad-type")
	channel.Type = "sctp"
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay()}); !errors.Is(err, ErrUnsupportedChannelType) {
		t.Fatalf("unknown protocol error = %v", err)
	}
}

func TestConcurrentTCPPortConflict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "concurrent.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	stores := []*Store{first, second}
	start := make(chan struct{})
	var successes atomic.Int32
	errorsCh := make(chan error, 2)
	var wg sync.WaitGroup
	for index := range stores {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			channel := testTCPChannel(fmt.Sprintf("ch-%d", index))
			port := 37301
			channel.RemotePort = &port
			_, err := stores[index].Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay(), OperationID: fmt.Sprintf("op-%d", index)})
			if err == nil {
				successes.Add(1)
			}
			errorsCh <- err
		}(index)
	}
	close(start)
	wg.Wait()
	close(errorsCh)
	if successes.Load() != 1 {
		t.Fatalf("successful conflicting creates = %d", successes.Load())
	}
	for err := range errorsCh {
		if err != nil && !errors.Is(err, ErrPortConflict) {
			t.Fatalf("unexpected concurrency error: %v", err)
		}
	}
}

func TestTCPMutationAndConfigPublishAreAtomic(t *testing.T) {
	store, _ := newTestStore(t)
	publisher := func(change Change) (syncmodel.ConfigEnvelope, error) {
		return testEnvelope("dev-one", change.Revision, change.Channels), nil
	}
	created, err := store.Apply(Command{Action: MutationCreate, Channel: testTCPChannel("ch-one"), Relay: testTCPRelay()}, publisher)
	if err != nil {
		t.Fatal(err)
	}
	if created.Envelope == nil || created.Envelope.Revision != 1 {
		t.Fatalf("published envelope missing from change: %+v", created)
	}
	if _, err := store.Latest("dev-one"); err != nil {
		t.Fatalf("published config missing: %v", err)
	}
	channel := created.Channels[0]
	channel.LocalPort = 2222
	channel.RemotePort = intPointerForChannels(37301)
	_, err = store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: testTCPRelay()}, func(Change) (syncmodel.ConfigEnvelope, error) {
		return syncmodel.ConfigEnvelope{}, errors.New("injected render failure")
	})
	if err == nil {
		t.Fatal("injected publish failure was accepted")
	}
	stored, _ := store.List("dev-one")
	if stored[0].LocalPort != 22 || *stored[0].RemotePort != 37300 {
		t.Fatalf("failed update partially committed: %+v", stored[0])
	}
	leases, _ := store.ListPortLeases("relay-one")
	if len(leases) != 1 || leases[0].Port != 37300 {
		t.Fatalf("failed update leaked a port: %+v", leases)
	}
	latest, _ := store.Latest("dev-one")
	if latest.Revision != 1 {
		t.Fatalf("failed update published revision %d", latest.Revision)
	}
}

func TestTCPOperationIdempotencyAndSecretSeparation(t *testing.T) {
	store, _ := newTestStore(t)
	expected := uint64(0)
	command := Command{Action: MutationCreate, Channel: testTCPChannel("ch-one"), Relay: testTCPRelay(), OperationID: "op-idempotent", ExpectedRevision: &expected}
	publisher := func(change Change) (syncmodel.ConfigEnvelope, error) {
		return testEnvelope("dev-one", change.Revision, change.Channels), nil
	}
	first, err := store.Apply(command, publisher)
	if err != nil {
		t.Fatal(err)
	}
	replayCommand := command
	replayCommand.Relay.DesiredState = "active"
	replayCommand.Relay.EngineState = "running"
	second, err := store.Apply(replayCommand, func(Change) (syncmodel.ConfigEnvelope, error) {
		return syncmodel.ConfigEnvelope{}, errors.New("publisher must not run on replay")
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Revision != first.Revision || *second.Channels[0].RemotePort != *first.Channels[0].RemotePort {
		t.Fatalf("idempotent replay changed result: %+v", second)
	}
	latest, _ := store.Latest("dev-one")
	if latest.Revision != 1 {
		t.Fatalf("replay published another revision: %d", latest.Revision)
	}
	changed := command
	changed.Channel.LocalPort = 2222
	if _, err := store.Apply(changed); !errors.Is(err, ErrOperationConflict) {
		t.Fatalf("same operation with different payload error = %v", err)
	}
	var result []byte
	if err := store.db.QueryRow("SELECT change_json FROM channel_operations WHERE operation_id = 'op-idempotent'").Scan(&result); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(result), strings.Repeat("d", 64)) || strings.Contains(string(result), "frpc_admin_password") {
		t.Fatalf("operation result persisted configuration secrets: %s", result)
	}
}

func TestLegacyHTTPChannelMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE channels (
		channel_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type = 'http'), local_ip TEXT NOT NULL,
		local_port INTEGER NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
		custom_domain TEXT NOT NULL, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
		created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	)`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO channels VALUES ('ch-old','dev-old','旧 HTTP','http','127.0.0.1',8080,'old.example.test',1,1,1)`)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	items, err := store.List("dev-old")
	if err != nil || len(items) != 1 || items[0].CustomDomain != "old.example.test" || !items[0].Enabled {
		t.Fatalf("legacy channel was not preserved: %+v, %v", items, err)
	}
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: testTCPChannel("ch-new"), Relay: testTCPRelay()}); err != nil {
		t.Fatalf("migrated schema rejected TCP: %v", err)
	}
}

func TestTCPLeaseFencingAndReleaseProtection(t *testing.T) {
	store, _ := newTestStore(t)
	created, err := store.Apply(Command{Action: MutationCreate, Channel: testTCPChannel("ch-one"), Relay: testTCPRelay(), OperationID: "op-create"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetPortLeaseState("relay-one", 37300, LeaseActive, "op-create"); err != nil {
		t.Fatal(err)
	}
	if err := store.ReleasePortLease("relay-one", 37300); !errors.Is(err, ErrPortLeaseState) {
		t.Fatalf("active current port release error = %v", err)
	}
	if _, err := store.Apply(Command{Action: MutationDisable, Channel: Channel{ChannelID: "ch-one"}, OperationID: "op-disable"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPortLeaseState("relay-one", 37300, LeaseActive, "op-create"); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("late active report error = %v", err)
	}
	if err := store.SetPortLeaseState("relay-one", 37300, LeaseActive, "op-disable"); !errors.Is(err, ErrPortLeaseState) {
		t.Fatalf("current releasing report error = %v", err)
	}
	if err := store.ReleasePortLease("relay-one", 37300); err != nil {
		t.Fatalf("disabled old listener lease should be releasable: %v", err)
	}

	channel := created.Channels[0]
	channel.Enabled = true
	channel.RemotePort = intPointerForChannels(37301)
	if _, err := store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: testTCPRelay(), OperationID: "op-reallocate"}); err == nil {
		// The channel is disabled, so a separate enabled fixture covers old-port release.
		t.Fatal("update unexpectedly changed lifecycle")
	}
	second := testTCPChannel("ch-two")
	second.RemotePort = intPointerForChannels(37301)
	created, err = store.Apply(Command{Action: MutationCreate, Channel: second, Relay: testTCPRelay(), OperationID: "op-two"})
	if err != nil {
		t.Fatal(err)
	}
	channel = Channel{}
	for _, item := range created.Channels {
		if item.ChannelID == "ch-two" {
			channel = item
		}
	}
	if channel.ChannelID == "" {
		t.Fatal("second TCP channel missing from create result")
	}
	channel.RemotePort = intPointerForChannels(37302)
	if _, err := store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: testTCPRelay(), OperationID: "op-two-new"}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetPortLeaseState("relay-one", 37301, LeaseActive, "op-two"); !errors.Is(err, ErrRevisionConflict) {
		t.Fatalf("late report after reallocation error = %v", err)
	}
	if err := store.ReleasePortLease("relay-one", 37301); err != nil {
		t.Fatalf("old non-current port should be releasable: %v", err)
	}
	otherRelay := testTCPRelay()
	otherRelay.RelayInstanceID = "relay-other"
	channel.RemotePort = intPointerForChannels(37300)
	if _, err := store.Apply(Command{Action: MutationUpdate, Channel: channel, Relay: otherRelay, OperationID: "op-cross-relay"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-relay update error = %v", err)
	}
}

func TestConcurrentLegacyMigrationAndRepeatedOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-concurrent.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`
		CREATE TABLE channels (
			channel_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type = 'http'), local_ip TEXT NOT NULL,
			local_port INTEGER NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
			custom_domain TEXT NOT NULL, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
			created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
		);
		CREATE UNIQUE INDEX channels_enabled_custom_domain ON channels(custom_domain) WHERE enabled = 1;
		CREATE INDEX channels_device_order ON channels(device_id, created_at, channel_id);
		INSERT INTO channels VALUES ('ch-old','dev-old','旧 HTTP','http','127.0.0.1',8080,'old.example.test',1,1,1);
		CREATE TABLE config_revisions (
			device_id TEXT NOT NULL, revision INTEGER NOT NULL CHECK (revision > 0),
			envelope_json BLOB NOT NULL, config_hash TEXT NOT NULL, rollback_of INTEGER,
			created_at INTEGER NOT NULL, PRIMARY KEY (device_id, revision)
		);
	`)
	if err != nil {
		t.Fatal(err)
	}
	legacyChannel := Channel{ChannelID: "ch-old", DeviceID: "dev-old", Name: "旧 HTTP", Type: "http", LocalIP: "127.0.0.1", LocalPort: 8080, CustomDomain: "old.example.test", Enabled: true}
	envelope := testEnvelope("dev-old", 1, []Channel{legacyChannel})
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO config_revisions VALUES ('dev-old',1,?,?,NULL,1)`, encoded, envelope.ConfigHash); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			store, err := Open(path)
			if err == nil {
				var items []Channel
				items, err = store.List("dev-old")
				if err == nil && (len(items) != 1 || items[0].CustomDomain != "old.example.test") {
					err = errors.New("legacy channel changed during concurrent migration")
				}
				if closeErr := store.Close(); err == nil {
					err = closeErr
				}
			}
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		store, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		latest, err := store.Latest("dev-old")
		if err != nil || latest.ConfigHash != envelope.ConfigHash {
			t.Fatalf("historical envelope was not preserved: %+v, %v", latest, err)
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func intPointerForChannels(value int) *int { return &value }
