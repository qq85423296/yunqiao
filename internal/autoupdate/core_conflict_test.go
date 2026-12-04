package autoupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestCoreCheckDetectsCrossSourceReleaseConflict(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Manifest)
	}{
		{name: "same sequence different tag", mutate: func(m *Manifest) { m.Version = "v1.2.5" }},
		{name: "same tag different sequence", mutate: func(m *Manifest) { m.ReleaseSeq = 101 }},
		{name: "same sequence and tag different signed bytes", mutate: func(m *Manifest) { m.Commit = strings.Repeat("c", 40) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			primary := coreTestManifest("v1.2.4")
			secondary := coreTestManifest("v1.2.4")
			test.mutate(&secondary)
			primaryRaw, primarySig := coreTestSignedManifest(t, primary)
			secondaryRaw, secondarySig := coreTestSignedManifest(t, secondary)
			routes := make(map[string]coreTestResponse)
			sources := DefaultSources()
			coreTestRoutes(sources[0], primary.Version, primaryRaw, primarySig, routes)
			coreTestRoutes(sources[1], secondary.Version, secondaryRaw, secondarySig, routes)
			transport := &coreTestTransport{t: t, routes: routes}

			_, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
			if !errors.Is(err, ErrReleaseConflict) {
				t.Fatalf("got %v, want ErrReleaseConflict", err)
			}
		})
	}
}

func TestCoreCheckReadsAllSourcesAndSelectsHighestReleaseSequence(t *testing.T) {
	primary := coreTestManifest("v1.2.4")
	secondary := coreTestManifest("v1.2.5")
	secondary.ReleaseSeq = 101
	primaryRaw, primarySig := coreTestSignedManifest(t, primary)
	secondaryRaw, secondarySig := coreTestSignedManifest(t, secondary)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], primary.Version, primaryRaw, primarySig, routes)
	coreTestRoutes(sources[1], secondary.Version, secondaryRaw, secondarySig, routes)
	transport := &coreTestTransport{t: t, routes: routes}

	candidate, err := coreTestClient(transport).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if candidate.Manifest.ReleaseSeq != 101 || candidate.Manifest.Version != "v1.2.5" || candidate.Source.Name != "github" {
		t.Fatalf("did not select highest release sequence: %+v", candidate)
	}
	if len(candidate.Mirrors) != 0 {
		t.Fatalf("different-digest Gitee release must not become a mirror: %+v", candidate.Mirrors)
	}
	if len(transport.requests) != 6 {
		t.Fatalf("Check returned before reading every source: %v", transport.requests)
	}
	digest := sha256.Sum256(secondaryRaw)
	if candidate.ManifestSHA256 != hex.EncodeToString(digest[:]) || !bytes.Equal(candidate.RawManifest, secondaryRaw) {
		t.Fatal("candidate digest does not cover the exact signed raw JSON")
	}
}

func TestCoreCheckIdenticalRawManifestKeepsSourcePriority(t *testing.T) {
	raw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], "v1.2.4", raw, sig, routes)
	coreTestRoutes(sources[1], "v1.2.4", raw, sig, routes)

	candidate, err := coreTestClient(&coreTestTransport{t: t, routes: routes}).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if candidate.Source.Name != "gitee" {
		t.Fatalf("identical manifests should retain Gitee priority: %+v", candidate.Source)
	}
	if len(candidate.Mirrors) != 1 || candidate.Mirrors[0].Name != "github" {
		t.Fatalf("identical signed GitHub manifest should be the sole mirror: %+v", candidate.Mirrors)
	}
}

func TestCoreCheckHighestSequenceCannotDowngrade(t *testing.T) {
	lowerSequence := coreTestManifest("v1.2.4")
	higherSequence := coreTestManifest("v1.2.2")
	higherSequence.ReleaseSeq = 101
	lowerRaw, lowerSig := coreTestSignedManifest(t, lowerSequence)
	higherRaw, higherSig := coreTestSignedManifest(t, higherSequence)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], lowerSequence.Version, lowerRaw, lowerSig, routes)
	coreTestRoutes(sources[1], higherSequence.Version, higherRaw, higherSig, routes)

	_, err := coreTestClient(&coreTestTransport{t: t, routes: routes}).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("got %v, want downgrade prevention via ErrNoUpdate", err)
	}
}

func TestCoreCheckHighestSequenceCannotFallbackToAnotherPlatform(t *testing.T) {
	lowerSequence := coreTestManifest("v1.2.4")
	higherSequence := coreTestManifest("v1.2.5")
	higherSequence.ReleaseSeq = 101
	higherSequence.Assets = []Asset{higherSequence.Assets[5]} // fnOS connector only.
	lowerRaw, lowerSig := coreTestSignedManifest(t, lowerSequence)
	higherRaw, higherSig := coreTestSignedManifest(t, higherSequence)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], lowerSequence.Version, lowerRaw, lowerSig, routes)
	coreTestRoutes(sources[1], higherSequence.Version, higherRaw, higherSig, routes)

	_, err := coreTestClient(&coreTestTransport{t: t, routes: routes}).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err == nil || errors.Is(err, ErrNoUpdate) {
		t.Fatalf("got %v, want selected highest-sequence platform error", err)
	}
}

func TestCoreCheckAllowsSingleReachableSource(t *testing.T) {
	raw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	routes[sources[0].LatestURL] = coreTestResponse{status: 502}
	coreTestRoutes(sources[1], "v1.2.4", raw, sig, routes)

	candidate, err := coreTestClient(&coreTestTransport{t: t, routes: routes}).Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil || candidate.Source.Name != "github" {
		t.Fatalf("single reachable source failed: candidate %+v, err %v", candidate, err)
	}
}

func TestCoreCheckParsesRollbackUnsafeWithoutInstalling(t *testing.T) {
	manifest := coreTestManifest("v1.2.4")
	manifest.Assets[0].RollbackSafe = false
	raw, sig := coreTestSignedManifest(t, manifest)
	routes := make(map[string]coreTestResponse)
	sources := DefaultSources()
	coreTestRoutes(sources[0], "v1.2.4", raw, sig, routes)
	client := coreTestClient(&coreTestTransport{t: t, routes: routes})
	client.Sources = sources[:1]

	candidate, err := client.Check(context.Background(), "v1.2.3", "manager", "linux", "amd64")
	if err != nil {
		t.Fatalf("rollback_safe=false must remain parseable: %v", err)
	}
	if candidate.Asset.RollbackSafe {
		t.Fatal("rollback_safe value changed during Check")
	}
}
