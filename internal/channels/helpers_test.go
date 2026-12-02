package channels

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

var testNow = time.Date(2026, 11, 25, 8, 0, 0, 0, time.UTC)

func newTestStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "channels.db"))
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	store.now = func() time.Time { return now }
	t.Cleanup(func() { _ = store.Close() })
	return store, &now
}

func testChannel(id, deviceID, domain string) Channel {
	return Channel{
		ChannelID: id, DeviceID: deviceID, Name: "photos-" + id,
		Type: "http", LocalIP: "127.0.0.1", LocalPort: 37080,
		CustomDomain: domain, Enabled: true,
	}
}

func testEnvelope(deviceID string, revision uint64, channels []Channel) syncmodel.ConfigEnvelope {
	tunnels := make([]syncmodel.Tunnel, 0, len(channels))
	for _, channel := range channels {
		tunnels = append(tunnels, syncmodel.Tunnel{
			ChannelID: channel.ChannelID, Name: channel.Name, Type: channel.Type,
			LocalIP: channel.LocalIP, LocalPort: channel.LocalPort,
			CustomDomain: channel.CustomDomain, RemotePort: channel.RemotePort, Enabled: channel.Enabled,
		})
	}
	envelope := syncmodel.ConfigEnvelope{
		SchemaVersion: syncmodel.SchemaVersion, DeviceID: deviceID, Revision: revision,
		MinAgentVersion: syncmodel.MinAgentVersion,
		CreatedAt:       testNow.Add(time.Duration(revision) * time.Second),
		ServerAddr:      "127.0.0.1", BindPort: 37100, VhostHTTPPort: 37200,
		Tunnels: tunnels,
		DataPlane: syncmodel.DataPlane{
			RelayInstanceID: "relay-" + deviceID, CredentialEpoch: 1,
			Token: strings.Repeat("d", 64),
		},
		FrpcTOML: "serverAddr = \"127.0.0.1\"\n",
	}
	hash, err := envelope.Hash()
	if err != nil {
		panic(err)
	}
	envelope.ConfigHash = hash
	return envelope
}

func mustPublish(t *testing.T, store *Store, change Change, deviceID string) syncmodel.ConfigEnvelope {
	t.Helper()
	envelope := testEnvelope(deviceID, change.Revision, change.Channels)
	if err := store.Publish(envelope); err != nil {
		t.Fatalf("publish revision %d: %v", change.Revision, err)
	}
	return envelope
}

func testTask(id string, now time.Time) DiagnosticTask {
	return DiagnosticTask{
		DiagnosticTask: syncmodel.DiagnosticTask{
			TaskID: id, Type: "channel_path", DeviceID: "dev-one", ChannelID: "ch-one",
			Attempt: 1, LeaseExpiresAt: now.Add(time.Minute), TimeoutSeconds: 120,
			CreatedAt: now,
		},
		Status: TaskQueued,
	}
}
