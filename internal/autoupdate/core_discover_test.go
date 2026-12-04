package autoupdate

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestCoreDiscoverReturnsSameAndOlderVersionsForHighWaterChecks(t *testing.T) {
	for _, version := range []string{"v1.2.3", "v1.2.2"} {
		t.Run(version, func(t *testing.T) {
			raw, sig := coreTestSignedManifest(t, coreTestManifest(version))
			routes := make(map[string]coreTestResponse)
			source := DefaultSources()[0]
			coreTestRoutes(source, version, raw, sig, routes)
			client := coreTestClient(&coreTestTransport{t: t, routes: routes})
			client.Sources = []Source{source}

			candidate, err := client.Discover(context.Background(), "manager", "linux", "amd64")
			if err != nil {
				t.Fatalf("Discover filtered a signed same/older release: %v", err)
			}
			if candidate.Manifest.Version != version || !bytes.Equal(candidate.RawManifest, raw) || !bytes.Equal(candidate.Signature, sig) {
				t.Fatalf("Discover lost signed release evidence: %+v", candidate)
			}
			if _, err := client.Check(context.Background(), "v1.2.3", "manager", "linux", "amd64"); !errors.Is(err, ErrNoUpdate) {
				t.Fatalf("Check should apply semver gate after Discover: %v", err)
			}
		})
	}
}
