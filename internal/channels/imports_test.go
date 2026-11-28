package channels

import (
	"path/filepath"
	"testing"
)

func TestImportDraftIdempotencyAndReviewGate(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "imports.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	draft := ImportDraft{ImportID: "import_one", DeviceID: "dev_one", Channels: []Channel{{ChannelID: "ch_one", Name: "相册", Type: "http", LocalIP: "127.0.0.1", LocalPort: 2283, CustomDomain: "photos.test"}}}
	created, err := store.CreateImport(draft)
	if err != nil {
		t.Fatal(err)
	}
	if created.Status != "draft" || created.Channels[0].Enabled {
		t.Fatalf("unexpected draft %+v", created)
	}
	if _, err := store.CreateImport(draft); err != nil {
		t.Fatal(err)
	}
	draft.UnknownFields = []string{"proxy:plugin"}
	if _, err := store.CreateImport(draft); err != ErrImportConflict {
		t.Fatalf("expected conflict, got %v", err)
	}
	unknown := ImportDraft{ImportID: "import_unknown", DeviceID: "dev_one", UnknownFields: []string{"proxy:plugin"}}
	if _, err := store.CreateImport(unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkImportPublished("dev_one", "import_unknown"); err != ErrImportReviewRequired {
		t.Fatalf("expected review gate, got %v", err)
	}
}

func TestImportPublishAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "imports.db")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	draft := ImportDraft{ImportID: "import_ok", DeviceID: "dev_one", Channels: []Channel{{ChannelID: "ch_one", Name: "相册", Type: "http", LocalIP: "127.0.0.1", LocalPort: 2283, CustomDomain: "photos.test"}}}
	if _, err := store.CreateImport(draft); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkImportPublished("dev_one", "import_ok"); err != nil {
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
	published, err := reopened.GetImport("dev_one", "import_ok")
	if err != nil {
		t.Fatal(err)
	}
	if published.Status != "published" {
		t.Fatalf("unexpected status %s", published.Status)
	}
}
