package channels

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestChannelValidationAndEnabledDomainConflict(t *testing.T) {
	store, _ := newTestStore(t)
	first := testChannel("ch-one", "dev-one", "Photos.Example.TEST.")
	first.Type = "HTTP"
	change, err := store.Create(first)
	if err != nil {
		t.Fatal(err)
	}
	if change.Revision != 1 || len(change.Channels) != 1 {
		t.Fatalf("unexpected create change: %+v", change)
	}
	if got := change.Channels[0].CustomDomain; got != "photos.example.test" {
		t.Fatalf("normalized domain = %q", got)
	}
	if _, err := store.Projection("dev-one"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("channel CRUD fabricated a projection: %v", err)
	}

	duplicateID := testChannel("ch-one", "dev-one", "other.example.test")
	if _, err := store.Create(duplicateID); !errors.Is(err, ErrChannelExists) {
		t.Fatalf("duplicate channel ID error = %v", err)
	}

	conflict := testChannel("ch-two", "dev-one", "PHOTOS.EXAMPLE.TEST")
	if _, err := store.Create(conflict); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("enabled domain conflict error = %v", err)
	}
	conflict.Enabled = false
	if _, err := store.Create(conflict); err != nil {
		t.Fatalf("disabled duplicate domain must be allowed: %v", err)
	}
	if _, err := store.Enable("ch-two"); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("enable domain conflict error = %v", err)
	}
	stored, err := store.List("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 || stored[1].Enabled {
		t.Fatalf("failed enable changed channels: %+v", stored)
	}

	crossDevice := testChannel("ch-three", "dev-two", "photos.example.test")
	if _, err := store.Create(crossDevice); !errors.Is(err, ErrDomainConflict) {
		t.Fatalf("cross-device enabled domain conflict error = %v", err)
	}

	invalid := testChannel("bad", "dev-one", "valid.example.test")
	invalid.Type = "tcp"
	if _, err := store.Create(invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("TCP validation error = %v", err)
	}
	invalid = testChannel("bad", "dev-one", "valid.example.test")
	invalid.LocalIP = "not-an-ip"
	if _, err := store.Create(invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IP validation error = %v", err)
	}
	invalid = testChannel("bad", "dev-one", "valid.example.test")
	invalid.LocalPort = 65536
	if _, err := store.Create(invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("port validation error = %v", err)
	}
	invalid = testChannel("bad", "dev-one", "bad_domain.example")
	if _, err := store.Create(invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("domain validation error = %v", err)
	}
}

func TestChannelAcceptsIPAndExplicitPublicPort(t *testing.T) {
	store, _ := newTestStore(t)
	channel := testChannel("ch-ip-port", "dev-one", "203.0.113.10:37001")
	change, err := store.Create(channel)
	if err != nil {
		t.Fatal(err)
	}
	if got := change.Channels[0].CustomDomain; got != "203.0.113.10:37001" {
		t.Fatalf("public entry = %q", got)
	}
}

func TestChannelAllowsSameHostOnDifferentPublicPorts(t *testing.T) {
	store, _ := newTestStore(t)
	first := testChannel("ch-ip-one", "dev-one", "203.0.113.10:37001")
	second := testChannel("ch-ip-two", "dev-one", "203.0.113.10:37002")
	if _, err := store.Create(first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(second); err != nil {
		t.Fatalf("same host on another public port was rejected: %v", err)
	}
}

func TestChannelAcceptsChineseName(t *testing.T) {
	store, _ := newTestStore(t)
	channel := testChannel("ch-chinese", "dev-one", "photos.example.test")
	channel.Name = "飞牛相册与备份中心"
	change, err := store.Create(channel)
	if err != nil {
		t.Fatal(err)
	}
	if got := change.Channels[0].Name; got != "飞牛相册与备份中心" {
		t.Fatalf("Chinese channel name was not preserved: %q", got)
	}
}

func TestChannelLifecycleReturnsPublishableRevision(t *testing.T) {
	store, now := newTestStore(t)
	created, err := store.Create(testChannel("ch-one", "dev-one", "one.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	mustPublish(t, store, created, "dev-one")
	createdAt := created.Channels[0].CreatedAt

	updated := created.Channels[0]
	updated.LocalPort = 37081
	*now = now.Add(time.Second)
	update, err := store.Update(updated)
	if err != nil {
		t.Fatal(err)
	}
	if update.Revision != 2 || update.Channels[0].LocalPort != 37081 ||
		!update.Channels[0].CreatedAt.Equal(createdAt) || !update.Channels[0].UpdatedAt.After(createdAt) {
		t.Fatalf("unexpected update: %+v", update)
	}
	mustPublish(t, store, update, "dev-one")

	disabled, err := store.Disable("ch-one")
	if err != nil {
		t.Fatal(err)
	}
	if disabled.Revision != 3 || disabled.Channels[0].Enabled {
		t.Fatalf("unexpected disable: %+v", disabled)
	}
	mustPublish(t, store, disabled, "dev-one")

	enabled, err := store.Enable("ch-one")
	if err != nil {
		t.Fatal(err)
	}
	if enabled.Revision != 4 || !enabled.Channels[0].Enabled {
		t.Fatalf("unexpected enable: %+v", enabled)
	}
	mustPublish(t, store, enabled, "dev-one")

	deleted, err := store.Delete("ch-one")
	if err != nil {
		t.Fatal(err)
	}
	if deleted.Revision != 5 || len(deleted.Channels) != 0 {
		t.Fatalf("unexpected delete: %+v", deleted)
	}
	mustPublish(t, store, deleted, "dev-one")
	latest, err := store.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if latest.Revision != 5 || len(latest.Tunnels) != 0 {
		t.Fatalf("latest after delete = %+v", latest)
	}
	if _, err := store.Delete("ch-one"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete error = %v", err)
	}
}

func TestListFiltersByDevice(t *testing.T) {
	store, _ := newTestStore(t)
	if _, err := store.Create(testChannel("ch-one", "dev-one", "one.example.test")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(testChannel("ch-two", "dev-two", "two.example.test")); err != nil {
		t.Fatal(err)
	}
	all, err := store.List("")
	if err != nil {
		t.Fatal(err)
	}
	one, err := store.List("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || len(one) != 1 || one[0].DeviceID != "dev-one" {
		t.Fatalf("unexpected lists: all=%+v one=%+v", all, one)
	}
}

func TestRestartRestoresChannelsRevisionsProjectionAndTasks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := testNow
	store.now = func() time.Time { return now }
	change, err := store.Create(testChannel("ch-one", "dev-one", "one.example.test"))
	if err != nil {
		t.Fatal(err)
	}
	published := mustPublish(t, store, change, "dev-one")
	second := testChannel("ch-two", "dev-one", "two.example.test")
	second.Enabled = false
	if _, err := store.Create(second); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordReport(testReport("boot-a", 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateTask(testTask("diag-one", now)); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.now = func() time.Time { return now }
	channels, err := reopened.List("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(channels) != 2 {
		t.Fatalf("restored channels = %+v", channels)
	}
	latest, err := reopened.Latest("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(latest, published) {
		t.Fatalf("restored envelope differs:\n got %+v\nwant %+v", latest, published)
	}
	projection, err := reopened.Projection("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if projection.AgentBootID != "boot-a" || projection.ReportSeq != 1 || projection.ObservedRevision != 1 {
		t.Fatalf("restored projection = %+v", projection)
	}
	pending, err := reopened.ListPending("dev-one")
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].TaskID != "diag-one" || pending[0].Status != TaskQueued {
		t.Fatalf("restored pending tasks = %+v", pending)
	}
	next, err := reopened.Update(channels[0])
	if err != nil {
		t.Fatal(err)
	}
	if next.Revision != 2 {
		t.Fatalf("next revision after restart = %d, want 2", next.Revision)
	}
	mustPublish(t, reopened, next, "dev-one")
}
