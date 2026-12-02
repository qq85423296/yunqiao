package channels

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func TestAppProjectionLaunchKindsAndJSONContract(t *testing.T) {
	store, _ := newTestStore(t)
	relay := testTCPRelay()
	relay.RemotePortRange.End = 37310
	tests := []struct {
		channel    Channel
		launchKind string
	}{
		{channel: testChannel("ch-http", "dev-one", "http.example.test"), launchKind: "browser"},
		{channel: testTCPChannel("ch-tcp"), launchKind: "endpoint"},
		{channel: testTCPChannel("ch-ssh"), launchKind: "command"},
		{channel: testTCPChannel("ch-rdp"), launchKind: "file"},
	}
	tests[1].channel.TemplateID = ""
	tests[1].channel.AppID = ""
	tests[1].channel.Note = "password=do-not-copy token=do-not-copy"
	tests[2].channel.UsernameHint = "root"
	tests[3].channel.TemplateID = "rdp"
	tests[3].channel.TemplateVersion = "1"
	tests[3].channel.UsernameHint = `example\alice`
	tests[3].channel.DisplayMode = "windowed"
	tests[3].channel.AppID = "app_existing_rdp"

	for _, test := range tests {
		if _, err := store.Apply(Command{Action: MutationCreate, Channel: test.channel, Relay: relay}); err != nil {
			t.Fatalf("create %s: %v", test.channel.ChannelID, err)
		}
	}

	apps, err := store.ListApps()
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != len(tests) {
		t.Fatalf("apps = %d, want %d", len(apps), len(tests))
	}
	byChannel := make(map[string]AppRecord, len(apps))
	for _, app := range apps {
		byChannel[app.ChannelID] = app
		if app.ID == "" || app.DeviceID != "dev-one" || app.Name == "" || app.ConfigJSON == "" ||
			app.CreatedAt.IsZero() || !app.CreatedAt.Equal(app.UpdatedAt) || app.Favorite || app.SortOrder != 0 {
			t.Fatalf("unexpected app projection: %+v", app)
		}
		channels, err := store.List("dev-one")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, channel := range channels {
			if channel.ChannelID == app.ChannelID {
				found = true
				if channel.AppID != app.ID {
					t.Fatalf("channel app ID = %q, app ID = %q", channel.AppID, app.ID)
				}
			}
		}
		if !found {
			t.Fatalf("app %q has no channel", app.ID)
		}
		if strings.Contains(app.ConfigJSON, "do-not-copy") || strings.Contains(strings.ToLower(app.ConfigJSON), "password") || strings.Contains(strings.ToLower(app.ConfigJSON), "token") {
			t.Fatalf("app config contains secret-like data: %s", app.ConfigJSON)
		}
	}
	for _, test := range tests {
		app := byChannel[test.channel.ChannelID]
		if app.LaunchKind != test.launchKind {
			t.Errorf("%s launch kind = %q, want %q", test.channel.ChannelID, app.LaunchKind, test.launchKind)
		}
	}
	if got := byChannel["ch-rdp"].ID; got != "app_existing_rdp" {
		t.Fatalf("assigned RDP app ID = %q", got)
	}
	if got := byChannel["ch-ssh"].ConfigJSON; got != `{"username_hint":"root"}` {
		t.Fatalf("SSH config = %s", got)
	}
	if got := byChannel["ch-rdp"].ConfigJSON; got != `{"username_hint":"example\\alice","display_mode":"windowed"}` {
		t.Fatalf("RDP config = %s", got)
	}

	encoded, err := json.Marshal(byChannel["ch-http"])
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"id", "device_id", "channel_id", "name", "template_id", "template_version",
		"launch_kind", "config_json", "sort_order", "favorite", "created_at", "updated_at",
	} {
		if _, exists := fields[name]; !exists {
			t.Errorf("JSON field %q missing from %s", name, encoded)
		}
	}
	if len(fields) != 12 {
		t.Fatalf("JSON fields = %d, want 12: %s", len(fields), encoded)
	}
	if AppIDForChannel("ch-http") != byChannel["ch-http"].ID || AppIDForChannel("ch-http") != AppIDForChannel("ch-http") {
		t.Fatal("generated app ID is not stable")
	}
}

func TestAppUpdatePreservesIdentityAndPreferences(t *testing.T) {
	store, now := newTestStore(t)
	channel := testTCPChannel("ch-rdp")
	channel.TemplateID = "rdp"
	channel.TemplateVersion = "1"
	channel.AppID = "app_rdp_stable"
	channel.DisplayMode = "windowed"
	created, err := store.Apply(Command{Action: MutationCreate, Channel: channel, Relay: testTCPRelay()})
	if err != nil {
		t.Fatal(err)
	}
	app, err := store.GetApp("app_rdp_stable")
	if err != nil {
		t.Fatal(err)
	}
	favorite, order := true, int64(25)
	if _, err := store.SetAppPreference(app.ID, &favorite, &order); err != nil {
		t.Fatal(err)
	}

	*now = now.Add(time.Second)
	updatedChannel := created.Channels[0]
	updatedChannel.Name = "Windows 设计工作站"
	updatedChannel.AppID = "app_must_not_replace_rdp"
	updatedChannel.DisplayMode = "fullscreen"
	if _, err := store.Apply(Command{Action: MutationUpdate, Channel: updatedChannel, Relay: testTCPRelay()}); err != nil {
		t.Fatal(err)
	}
	updated, err := store.GetApp(app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != updatedChannel.Name || updated.LaunchKind != "file" || !updated.Favorite || updated.SortOrder != 25 ||
		!updated.CreatedAt.Equal(app.CreatedAt) || !updated.UpdatedAt.After(app.UpdatedAt) {
		t.Fatalf("updated app = %+v", updated)
	}
	if updated.ConfigJSON != `{"display_mode":"fullscreen"}` {
		t.Fatalf("updated RDP config = %s", updated.ConfigJSON)
	}
	channels, _ := store.List("dev-one")
	if len(channels) != 1 || channels[0].AppID != app.ID {
		t.Fatalf("RDP identity was not preserved: %+v", channels)
	}
}

func TestAppPreferencesValidationPersistenceAndNotFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preferences.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	store.now = func() time.Time { return now }
	if _, err := store.Create(testChannel("ch-one", "dev-one", "one.example.test")); err != nil {
		t.Fatal(err)
	}
	apps, err := store.ListApps()
	if err != nil || len(apps) != 1 {
		t.Fatalf("apps = %+v, %v", apps, err)
	}
	id := apps[0].ID
	if _, err := store.GetApp("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing app error = %v", err)
	}
	if _, err := store.SetAppPreference("missing", nil, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing preference error = %v", err)
	}
	for _, invalid := range []int64{-1000001, 1000001} {
		if _, err := store.SetAppPreference(id, nil, &invalid); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("sort order %d error = %v", invalid, err)
		}
	}
	if _, err := store.db.Exec(`INSERT INTO app_preferences (app_id, subject_id, favorite, sort_order, updated_at) VALUES (?, 'member', 1, 999, 1)`, id); err != nil {
		t.Fatal(err)
	}
	adminDefault, err := store.GetApp(id)
	if err != nil || adminDefault.Favorite || adminDefault.SortOrder != 0 {
		t.Fatalf("another subject leaked into admin preference: %+v, %v", adminDefault, err)
	}

	favorite := true
	minimum := int64(-1000000)
	now = now.Add(time.Second)
	updated, err := store.SetAppPreference(id, &favorite, &minimum)
	if err != nil {
		t.Fatal(err)
	}
	if !updated.Favorite || updated.SortOrder != minimum {
		t.Fatalf("preference update = %+v", updated)
	}
	var subjectID string
	var storedFavorite int
	if err := store.db.QueryRow(`SELECT subject_id, favorite FROM app_preferences WHERE app_id = ?`, id).Scan(&subjectID, &storedFavorite); err != nil {
		t.Fatal(err)
	}
	if subjectID != "admin" || storedFavorite != 1 {
		t.Fatalf("stored preference subject = %q favorite = %d", subjectID, storedFavorite)
	}

	maximum := int64(1000000)
	now = now.Add(time.Second)
	updated, err = store.SetAppPreference(id, nil, &maximum)
	if err != nil || !updated.Favorite || updated.SortOrder != maximum {
		t.Fatalf("partial preference update = %+v, %v", updated, err)
	}
	unchanged, err := store.SetAppPreference(id, nil, nil)
	if err != nil || !reflect.DeepEqual(unchanged, updated) {
		t.Fatalf("empty preference update changed app: %+v, want %+v (%v)", unchanged, updated, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	persisted, err := reopened.GetApp(id)
	if err != nil || !persisted.Favorite || persisted.SortOrder != maximum {
		t.Fatalf("persisted preference = %+v, %v", persisted, err)
	}
	var preferenceCount int
	if err := reopened.db.QueryRow(`SELECT COUNT(*) FROM app_preferences WHERE app_id = ? AND subject_id = 'admin'`, id).Scan(&preferenceCount); err != nil {
		t.Fatal(err)
	}
	if preferenceCount != 1 {
		t.Fatalf("admin preference rows = %d, want 1", preferenceCount)
	}
}

func TestLegacyHTTPAppsMigrationIsIdempotentFor100Channels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-100.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE channels (
		channel_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type = 'http'), local_ip TEXT NOT NULL,
		local_port INTEGER NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
		custom_domain TEXT NOT NULL, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
		created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 100; index++ {
		if _, err := db.Exec(`INSERT INTO channels VALUES (?, 'dev-old', ?, 'http', '127.0.0.1', 8080, ?, 1, ?, ?)`,
			fmt.Sprintf("ch-old-%03d", index), fmt.Sprintf("旧 HTTP %03d", index), fmt.Sprintf("old-%03d.example.test", index), index+1, index+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	originalIDs := make(map[string]string, 100)
	originalTimes := make(map[string][2]time.Time, 100)
	for opening := 0; opening < 2; opening++ {
		store, err := Open(path)
		if err != nil {
			t.Fatalf("open %d: %v", opening+1, err)
		}
		apps, err := store.ListApps()
		if err != nil {
			store.Close()
			t.Fatal(err)
		}
		if len(apps) != 100 {
			store.Close()
			t.Fatalf("open %d apps = %d, want 100", opening+1, len(apps))
		}
		var appRows, channelRows, preferenceRows int
		if err := store.db.QueryRow(`SELECT (SELECT COUNT(*) FROM apps), (SELECT COUNT(*) FROM channels), (SELECT COUNT(*) FROM app_preferences)`).Scan(&appRows, &channelRows, &preferenceRows); err != nil {
			store.Close()
			t.Fatal(err)
		}
		if appRows != 100 || channelRows != 100 || preferenceRows != 0 {
			store.Close()
			t.Fatalf("open %d rows: apps=%d channels=%d preferences=%d", opening+1, appRows, channelRows, preferenceRows)
		}
		for _, app := range apps {
			if app.LaunchKind != "browser" || app.ID != AppIDForChannel(app.ChannelID) {
				store.Close()
				t.Fatalf("bad migrated app: %+v", app)
			}
			if opening == 0 {
				originalIDs[app.ChannelID] = app.ID
				originalTimes[app.ChannelID] = [2]time.Time{app.CreatedAt, app.UpdatedAt}
			} else if originalIDs[app.ChannelID] != app.ID || originalTimes[app.ChannelID] != [2]time.Time{app.CreatedAt, app.UpdatedAt} {
				store.Close()
				t.Fatalf("migration replay changed %s: %+v", app.ChannelID, app)
			}
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestIntermediateMigrationPreservesExistingAppID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intermediate-rdp.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE channels (
		channel_id TEXT PRIMARY KEY, device_id TEXT NOT NULL, name TEXT NOT NULL,
		type TEXT NOT NULL CHECK (type IN ('http', 'tcp')), local_ip TEXT NOT NULL,
		local_port INTEGER NOT NULL CHECK (local_port BETWEEN 1 AND 65535),
		custom_domain TEXT NOT NULL DEFAULT '', remote_port INTEGER,
		template_id TEXT NOT NULL DEFAULT '', template_version TEXT NOT NULL DEFAULT '',
		username_hint TEXT NOT NULL DEFAULT '', display_mode TEXT NOT NULL DEFAULT '',
		app_id TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
		created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
	);
	INSERT INTO channels VALUES (
		'ch-rdp-old', 'dev-old', '旧 RDP', 'tcp', '127.0.0.1', 3389, '', 37300,
		'rdp', '1', 'alice', 'windowed', 'app_preassigned_rdp', 1, 10, 20
	);`)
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
	app, err := store.GetApp("app_preassigned_rdp")
	if err != nil {
		t.Fatal(err)
	}
	if app.ChannelID != "ch-rdp-old" || app.LaunchKind != "file" || app.TemplateID != "rdp" || app.TemplateVersion != "1" {
		t.Fatalf("migrated RDP app = %+v", app)
	}
	channels, err := store.List("dev-old")
	if err != nil || len(channels) != 1 || channels[0].AppID != app.ID || channels[0].UsernameHint != "alice" {
		t.Fatalf("intermediate channel data was not preserved: %+v, %v", channels, err)
	}
}

func TestApplyAndAppChangesShareTransaction(t *testing.T) {
	store, _ := newTestStore(t)
	channel := testChannel("ch-one", "dev-one", "one.example.test")
	injected := errors.New("injected app transaction failure")
	if _, err := store.Apply(Command{Action: MutationCreate, Channel: channel}, func(Change) (syncmodel.ConfigEnvelope, error) {
		return syncmodel.ConfigEnvelope{}, injected
	}); !errors.Is(err, injected) {
		t.Fatalf("create failure = %v", err)
	}
	assertAppRowCounts(t, store, 0, 0)

	created, err := store.Create(channel)
	if err != nil {
		t.Fatal(err)
	}
	appID := created.Channels[0].AppID
	favorite := true
	if _, err := store.SetAppPreference(appID, &favorite, nil); err != nil {
		t.Fatal(err)
	}
	updatedChannel := created.Channels[0]
	updatedChannel.Name = "must roll back"
	if _, err := store.Apply(Command{Action: MutationUpdate, Channel: updatedChannel}, func(Change) (syncmodel.ConfigEnvelope, error) {
		return syncmodel.ConfigEnvelope{}, injected
	}); !errors.Is(err, injected) {
		t.Fatalf("update failure = %v", err)
	}
	unchanged, err := store.GetApp(appID)
	if err != nil || unchanged.Name != channel.Name || !unchanged.Favorite {
		t.Fatalf("failed update partially changed app: %+v, %v", unchanged, err)
	}
	stored, err := store.List("dev-one")
	if err != nil || len(stored) != 1 || stored[0].Name != channel.Name {
		t.Fatalf("failed update partially changed channel: %+v, %v", stored, err)
	}
	assertAppRowCounts(t, store, 1, 1)

	if _, err := store.Apply(Command{Action: MutationDelete, Channel: Channel{ChannelID: channel.ChannelID}}, func(Change) (syncmodel.ConfigEnvelope, error) {
		return syncmodel.ConfigEnvelope{}, injected
	}); !errors.Is(err, injected) {
		t.Fatalf("delete failure = %v", err)
	}
	if _, err := store.GetApp(appID); err != nil {
		t.Fatalf("failed delete removed app: %v", err)
	}
	assertAppRowCounts(t, store, 1, 1)

	if _, err := store.Delete(channel.ChannelID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetApp(appID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted app error = %v", err)
	}
	assertAppRowCounts(t, store, 0, 0)
}

func assertAppRowCounts(t *testing.T, store *Store, apps, preferences int) {
	t.Helper()
	var actualApps, actualPreferences int
	if err := store.db.QueryRow(`SELECT (SELECT COUNT(*) FROM apps), (SELECT COUNT(*) FROM app_preferences)`).Scan(&actualApps, &actualPreferences); err != nil {
		t.Fatal(err)
	}
	if actualApps != apps || actualPreferences != preferences {
		t.Fatalf("app rows = %d/%d, want %d/%d", actualApps, actualPreferences, apps, preferences)
	}
}
