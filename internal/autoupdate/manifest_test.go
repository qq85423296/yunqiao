package autoupdate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestManifestRejectsTamperedAndEncodedSignatures(t *testing.T) {
	raw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	tampered := bytes.Clone(sig)
	tampered[len(tampered)-1] ^= 1
	if _, err := VerifyManifest(raw, tampered, coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
		t.Fatal("accepted a tampered detached signature")
	}
	encoded := []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")
	if _, err := VerifyManifest(raw, encoded, coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
		t.Fatal("accepted textual/base64 instead of binary64 signature")
	}
}

func TestManifestStrictJSONRejectsDuplicateUnknownAliasNullAndTrailing(t *testing.T) {
	base, _ := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	assetNull := bytes.Replace(base, []byte(`"assets":[`), []byte(`"assets":[null,`), 1)
	cases := map[string][]byte{
		"duplicate top-level key":  bytes.Replace(base, []byte(`"schema":1`), []byte(`"schema":1,"schema":1`), 1),
		"unknown key":              bytes.Replace(base, []byte(`"schema":1`), []byte(`"schema":1,"unexpected":true`), 1),
		"case alias":               bytes.Replace(base, []byte(`"schema":1`), []byte(`"Schema":1`), 1),
		"null field":               bytes.Replace(base, []byte(`"channel":"stable"`), []byte(`"channel":null`), 1),
		"null asset":               assetNull,
		"trailing JSON":            append(bytes.Clone(base), []byte(` {}`)...),
		"missing field":            bytes.Replace(base, []byte(`"app":"yunqiao",`), nil, 1),
		"missing release sequence": bytes.Replace(base, []byte(`"release_seq":100,`), nil, 1),
		"missing rollback safety":  bytes.Replace(base, []byte(`,"rollback_safe":true}`), []byte(`}`), 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			sig := coreTestSignedRaw(t, raw)
			if _, err := VerifyManifest(raw, sig, coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
				t.Fatalf("accepted invalid strict JSON: %s", raw)
			}
		})
	}

	var duplicateAsset map[string]any
	if err := json.Unmarshal(base, &duplicateAsset); err != nil {
		t.Fatal(err)
	}
	assets := duplicateAsset["assets"].([]any)
	asset := assets[0].(map[string]any)
	encoded, _ := json.Marshal(asset)
	duplicated := bytes.Replace(encoded, []byte(`"name":`), []byte(`"role":"manager","name":`), 1)
	assets[0] = json.RawMessage(duplicated)
	raw, err := json.Marshal(duplicateAsset)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyManifest(raw, coreTestSignedRaw(t, raw), coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
		t.Fatal("accepted duplicate asset key")
	}
}

func TestManifestRejectsExpiryAndNotYetPublished(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{name: "expired", mutate: func(m *Manifest) { m.ExpiresAt = coreTestNow }},
		{name: "published too far ahead", mutate: func(m *Manifest) { m.PublishedAt = coreTestNow.Add(5*time.Minute + time.Nanosecond) }},
		{name: "lifetime over ninety days", mutate: func(m *Manifest) {
			m.PublishedAt = coreTestNow.Add(-time.Hour)
			m.ExpiresAt = m.PublishedAt.Add(90*24*time.Hour + time.Nanosecond)
		}},
		{name: "expiry before publication", mutate: func(m *Manifest) {
			m.PublishedAt = coreTestNow.Add(4 * time.Minute)
			m.ExpiresAt = coreTestNow.Add(time.Minute)
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := coreTestManifest("v1.2.4")
			test.mutate(&manifest)
			raw, sig := coreTestSignedManifest(t, manifest)
			if _, err := VerifyManifest(raw, sig, coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
				t.Fatal("accepted invalid manifest timing")
			}
		})
	}
}

func TestManifestRejectsInvalidIdentityAndAssets(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{name: "schema", mutate: func(m *Manifest) { m.Schema = 2 }},
		{name: "app", mutate: func(m *Manifest) { m.App = "other" }},
		{name: "channel", mutate: func(m *Manifest) { m.Channel = "beta" }},
		{name: "version prefix", mutate: func(m *Manifest) { m.Version = "1.2.4" }},
		{name: "version metadata", mutate: func(m *Manifest) { m.Version = "v1.2.4+build" }},
		{name: "zero release sequence", mutate: func(m *Manifest) { m.ReleaseSeq = 0 }},
		{name: "release sequence above signed range", mutate: func(m *Manifest) { m.ReleaseSeq = uint64(1) << 63 }},
		{name: "uppercase commit", mutate: func(m *Manifest) { m.Commit = strings.Repeat("B", 40) }},
		{name: "short commit", mutate: func(m *Manifest) { m.Commit = strings.Repeat("b", 39) }},
		{name: "unknown asset", mutate: func(m *Manifest) { m.Assets[0].Name = "other.tar.gz" }},
		{name: "wrong role", mutate: func(m *Manifest) { m.Assets[0].Role = "connector" }},
		{name: "wrong OS", mutate: func(m *Manifest) { m.Assets[0].OS = "fnos" }},
		{name: "wrong architecture", mutate: func(m *Manifest) { m.Assets[0].Arch = "arm64" }},
		{name: "uppercase hash", mutate: func(m *Manifest) { m.Assets[0].SHA256 = strings.Repeat("A", 64) }},
		{name: "short hash", mutate: func(m *Manifest) { m.Assets[0].SHA256 = strings.Repeat("a", 63) }},
		{name: "zero size", mutate: func(m *Manifest) { m.Assets[0].Size = 0 }},
		{name: "oversize asset", mutate: func(m *Manifest) { m.Assets[0].Size = maxAssetBytes + 1 }},
		{name: "empty data schema", mutate: func(m *Manifest) { m.Assets[0].DataSchema = "" }},
		{name: "long data schema", mutate: func(m *Manifest) { m.Assets[0].DataSchema = strings.Repeat("a", 129) }},
		{name: "control data schema", mutate: func(m *Manifest) { m.Assets[0].DataSchema = "schema\n1" }},
		{name: "non-ASCII data schema", mutate: func(m *Manifest) { m.Assets[0].DataSchema = "模式-v1" }},
		{name: "path data schema", mutate: func(m *Manifest) { m.Assets[0].DataSchema = "../schema" }},
		{name: "duplicate name and platform", mutate: func(m *Manifest) { m.Assets[1] = m.Assets[0] }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			manifest := coreTestManifest("v1.2.4")
			test.mutate(&manifest)
			raw, sig := coreTestSignedManifest(t, manifest)
			if _, err := VerifyManifest(raw, sig, coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
				t.Fatal("accepted invalid signed manifest")
			}
		})
	}
}

func TestManifestRejectsOversizeAndInvalidPublicKey(t *testing.T) {
	raw := bytes.Repeat([]byte{' '}, maxManifestBytes+1)
	if _, err := VerifyManifest(raw, make([]byte, ed25519.SignatureSize), coreTestKey.Public().(ed25519.PublicKey), coreTestNow); err == nil {
		t.Fatal("accepted oversized manifest")
	}
	validRaw, sig := coreTestSignedManifest(t, coreTestManifest("v1.2.4"))
	if _, err := VerifyManifest(validRaw, sig, ed25519.PublicKey([]byte("short")), coreTestNow); err == nil {
		t.Fatal("accepted malformed public key")
	}
}

func TestManifestAcceptsAllSixAndSelectsExactPlatform(t *testing.T) {
	manifest := coreTestManifest("v1.2.4")
	raw, sig := coreTestSignedManifest(t, manifest)
	verified, err := VerifyManifest(raw, sig, coreTestKey.Public().(ed25519.PublicKey), coreTestNow)
	if err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
	for _, original := range manifest.Assets {
		selected, err := verified.Select(original.Role, original.OS, original.Arch)
		if err != nil || selected != original {
			t.Fatalf("Select(%s/%s/%s) = %+v, %v", original.Role, original.OS, original.Arch, selected, err)
		}
	}
	verified.Assets = verified.Assets[:1]
	if _, err := verified.Select("manager", "linux", "arm64"); err == nil {
		t.Fatal("selected an unavailable architecture")
	}
	if _, err := verified.Select("manager", "fnos", "amd64"); err == nil {
		t.Fatal("selected a manager FPK that is not in the whitelist")
	}
}
