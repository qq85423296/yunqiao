package autoupdate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

const maxReleaseSeq uint64 = 1<<63 - 1

// Manifest is the complete signed release manifest. Every field is required in
// the wire representation, including rollback_safe and data_schema on assets.
type Manifest struct {
	Schema      int       `json:"schema"`
	App         string    `json:"app"`
	Version     string    `json:"version"`
	ReleaseSeq  uint64    `json:"release_seq"`
	Channel     string    `json:"channel"`
	PublishedAt time.Time `json:"published_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Commit      string    `json:"commit"`
	Assets      []Asset   `json:"assets"`
}

// Asset identifies one immutable release artifact. RollbackSafe is deliberately
// parsed even when false; the supervisor, not this core package, enforces the
// automatic-install gate.
type Asset struct {
	Name         string `json:"name"`
	Role         string `json:"role"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	DataSchema   string `json:"data_schema"`
	RollbackSafe bool   `json:"rollback_safe"`
}

type assetSpec struct {
	name        string
	role        string
	goos        string
	arch        string
	packageRoot string
	engine      string
}

var assetSpecs = []assetSpec{
	{name: "yunqiao-manager-linux-amd64.tar.gz", role: "manager", goos: "linux", arch: "amd64", packageRoot: "yunqiao-manager-linux-amd64", engine: "frps"},
	{name: "yunqiao-manager-linux-arm64.tar.gz", role: "manager", goos: "linux", arch: "arm64", packageRoot: "yunqiao-manager-linux-arm64", engine: "frps"},
	{name: "yunqiao-connector-linux-amd64.tar.gz", role: "connector", goos: "linux", arch: "amd64", packageRoot: "yunqiao-connector-linux-amd64", engine: "frpc"},
	{name: "yunqiao-connector-linux-arm64.tar.gz", role: "connector", goos: "linux", arch: "arm64", packageRoot: "yunqiao-connector-linux-arm64", engine: "frpc"},
	{name: "yunqiao-connector-fnos-amd64.fpk", role: "connector", goos: "fnos", arch: "amd64"},
	{name: "yunqiao-connector-fnos-arm64.fpk", role: "connector", goos: "fnos", arch: "arm64"},
}

// VerifyManifest verifies a binary64 detached Ed25519 signature over the exact
// raw JSON bytes, then strictly validates its schema and release policy.
func VerifyManifest(raw, sig []byte, key ed25519.PublicKey, now time.Time) (Manifest, error) {
	var manifest Manifest
	if len(raw) == 0 || len(raw) > maxManifestBytes {
		return manifest, fmt.Errorf("manifest size %d exceeds the %d byte limit", len(raw), maxManifestBytes)
	}
	if len(key) != ed25519.PublicKeySize {
		return manifest, fmt.Errorf("invalid Ed25519 public key length %d", len(key))
	}
	if len(sig) != ed25519.SignatureSize {
		return manifest, fmt.Errorf("invalid detached signature length %d: want binary64", len(sig))
	}
	if !ed25519.Verify(key, raw, sig) {
		return manifest, fmt.Errorf("manifest signature verification failed")
	}
	if err := validateManifestJSON(raw); err != nil {
		return Manifest{}, fmt.Errorf("strict manifest JSON: %w", err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return Manifest{}, fmt.Errorf("decode signed manifest: %w", err)
	}
	if err := validateManifest(manifest, now); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

// Select returns only an exact whitelisted role/OS/architecture match. FPK
// assets can be identified here, but ExtractPackage intentionally rejects them.
func (m Manifest) Select(role, goos, arch string) (Asset, error) {
	spec, ok := specForPlatform(role, goos, arch)
	if !ok {
		return Asset{}, fmt.Errorf("unsupported update platform %s/%s/%s", role, goos, arch)
	}
	for _, asset := range m.Assets {
		if asset.Role != role || asset.OS != goos || asset.Arch != arch {
			continue
		}
		if err := validateAsset(asset); err != nil {
			return Asset{}, fmt.Errorf("invalid selected asset: %w", err)
		}
		if asset.Name != spec.name {
			return Asset{}, fmt.Errorf("asset %q does not match requested platform", asset.Name)
		}
		return asset, nil
	}
	return Asset{}, fmt.Errorf("release %s has no asset for %s/%s/%s", m.Version, role, goos, arch)
}

func specForPlatform(role, goos, arch string) (assetSpec, bool) {
	for _, spec := range assetSpecs {
		if spec.role == role && spec.goos == goos && spec.arch == arch {
			return spec, true
		}
	}
	return assetSpec{}, false
}

func specForPackageRoot(root string) (assetSpec, bool) {
	for _, spec := range assetSpecs {
		if spec.packageRoot != "" && spec.packageRoot == root {
			return spec, true
		}
	}
	return assetSpec{}, false
}

func validateManifest(manifest Manifest, now time.Time) error {
	if manifest.Schema != 1 {
		return fmt.Errorf("unsupported manifest schema %d", manifest.Schema)
	}
	if manifest.App != "yunqiao" {
		return fmt.Errorf("unexpected manifest app %q", manifest.App)
	}
	if _, err := parseVersion(manifest.Version); err != nil {
		return err
	}
	if manifest.ReleaseSeq == 0 || manifest.ReleaseSeq > maxReleaseSeq {
		return fmt.Errorf("release_seq %d is outside 1..%d", manifest.ReleaseSeq, maxReleaseSeq)
	}
	if manifest.Channel != "stable" {
		return fmt.Errorf("unexpected manifest channel %q", manifest.Channel)
	}
	if !lowerHexLength(manifest.Commit, 40, 64) {
		return fmt.Errorf("commit must contain exactly 40 or 64 lowercase hexadecimal characters")
	}
	if manifest.PublishedAt.After(now.Add(5 * time.Minute)) {
		return fmt.Errorf("manifest published_at is more than five minutes in the future")
	}
	if !manifest.ExpiresAt.After(now) {
		return fmt.Errorf("manifest has expired")
	}
	if !manifest.ExpiresAt.After(manifest.PublishedAt) {
		return fmt.Errorf("manifest expiry must be after publication")
	}
	if manifest.ExpiresAt.Sub(manifest.PublishedAt) > 90*24*time.Hour {
		return fmt.Errorf("manifest validity exceeds 90 days")
	}

	names := make(map[string]struct{}, len(manifest.Assets))
	platforms := make(map[string]struct{}, len(manifest.Assets))
	for i, asset := range manifest.Assets {
		if err := validateAsset(asset); err != nil {
			return fmt.Errorf("asset %d: %w", i, err)
		}
		if _, exists := names[asset.Name]; exists {
			return fmt.Errorf("duplicate asset name %q", asset.Name)
		}
		names[asset.Name] = struct{}{}
		platform := asset.Role + "\x00" + asset.OS + "\x00" + asset.Arch
		if _, exists := platforms[platform]; exists {
			return fmt.Errorf("duplicate asset platform %s/%s/%s", asset.Role, asset.OS, asset.Arch)
		}
		platforms[platform] = struct{}{}
	}
	return nil
}

func validateAsset(asset Asset) error {
	spec, ok := specForPlatform(asset.Role, asset.OS, asset.Arch)
	if !ok || spec.name != asset.Name {
		return fmt.Errorf("asset name/role/OS/architecture is not in the six-release whitelist")
	}
	if !lowerHexLength(asset.SHA256, 64) {
		return fmt.Errorf("asset %q SHA256 must be 64 lowercase hexadecimal characters", asset.Name)
	}
	if asset.Size < 1 || asset.Size > maxAssetBytes {
		return fmt.Errorf("asset %q size %d is outside 1..%d", asset.Name, asset.Size, maxAssetBytes)
	}
	if !safeDataSchema(asset.DataSchema) {
		return fmt.Errorf("asset %q data_schema must be a nonempty safe ASCII identifier of at most 128 bytes", asset.Name)
	}
	return nil
}

func safeDataSchema(schema string) bool {
	if len(schema) == 0 || len(schema) > 128 || !asciiAlphaNumeric(schema[0]) {
		return false
	}
	for i := 1; i < len(schema); i++ {
		char := schema[i]
		if !asciiAlphaNumeric(char) && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

func asciiAlphaNumeric(char byte) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}

func lowerHexLength(value string, lengths ...int) bool {
	validLength := false
	for _, length := range lengths {
		if len(value) == length {
			validLength = true
			break
		}
	}
	if !validLength {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' && (value[i] < 'a' || value[i] > 'f') {
			return false
		}
	}
	return true
}

func validateManifestJSON(raw []byte) error {
	manifestFields := []string{"schema", "app", "version", "release_seq", "channel", "published_at", "expires_at", "commit", "assets"}
	assetFields := []string{"name", "role", "os", "arch", "sha256", "size", "data_schema", "rollback_safe"}
	return validateStrictObject(raw, manifestFields, func(field string, value json.RawMessage) error {
		if field != "assets" {
			return nil
		}
		return validateStrictArray(value, func(item json.RawMessage) error {
			return validateStrictObject(item, assetFields, nil)
		})
	})
}

func validateStrictObject(raw []byte, fields []string, nested func(string, json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return fmt.Errorf("expected an object")
	}
	allowed := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		allowed[field] = struct{}{}
	}
	seen := make(map[string]struct{}, len(fields))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		field, ok := token.(string)
		if !ok {
			return fmt.Errorf("object key is not a string")
		}
		if _, ok := allowed[field]; !ok {
			return fmt.Errorf("unknown or case-aliased key %q", field)
		}
		if _, duplicate := seen[field]; duplicate {
			return fmt.Errorf("duplicate key %q", field)
		}
		seen[field] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return err
		}
		if isNullJSON(value) {
			return fmt.Errorf("key %q must not be null", field)
		}
		if nested != nil {
			if err := nested(field, value); err != nil {
				return fmt.Errorf("key %q: %w", field, err)
			}
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') {
		return fmt.Errorf("unterminated object")
	}
	if err := requireJSONEOF(decoder); err != nil {
		return err
	}
	for _, field := range fields {
		if _, ok := seen[field]; !ok {
			return fmt.Errorf("required key %q is missing", field)
		}
	}
	return nil
}

func validateStrictArray(raw []byte, nested func(json.RawMessage) error) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('[') {
		return fmt.Errorf("expected an array")
	}
	for decoder.More() {
		var item json.RawMessage
		if err := decoder.Decode(&item); err != nil {
			return err
		}
		if isNullJSON(item) {
			return fmt.Errorf("array items must not be null")
		}
		if nested != nil {
			if err := nested(item); err != nil {
				return err
			}
		}
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim(']') {
		return fmt.Errorf("unterminated array")
	}
	return requireJSONEOF(decoder)
}

func isNullJSON(raw []byte) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func requireJSONEOF(decoder *json.Decoder) error {
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return fmt.Errorf("trailing invalid JSON: %w", err)
	}
	return nil
}
