package syncmodel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

var privateWireBindingKeys = []string{
	"owner_id", "service_id", "service_revision", "instance_id",
	"instance_generation", "instance_revocation_epoch", "grant_id",
	"device_id", "client_id", "visitor_device_id", "grant_epoch",
	"target_ip", "target_port",
}

func privateWireValidBinding() PrivateBinding {
	return PrivateBinding{
		OwnerID: "owner-alpha", ServiceID: "service-alpha", ServiceRevision: 3,
		InstanceID: "instance-alpha", InstanceGeneration: 7, InstanceRevocationEpoch: 8,
		GrantID: "grant-alpha", DeviceID: "provider-device", ClientID: "logical-visitor",
		VisitorDeviceID: "visitor-device", GrantEpoch: 11,
		TargetIP: "192.0.2.10", TargetPort: 37000,
	}
}

func privateWireValidLease() PrivateLease {
	return PrivateLease{
		SchemaVersion: PrivateSchemaVersion, LeaseID: "lease-alpha", Role: PrivateRoleProvider,
		AgentBootID: "boot-alpha", Binding: privateWireValidBinding(),
		LeaseTTLMillis: 30000, GrantRemainingMillis: 45000,
	}
}

func privateWireValidRevocation() PrivateRevocation {
	return PrivateRevocation{
		SchemaVersion: PrivateSchemaVersion, RevocationID: "revocation-alpha",
		LeaseID: "lease-alpha", Role: PrivateRoleVisitor, AgentBootID: "boot-alpha",
		Binding: privateWireValidBinding(),
	}
}

func privateWireValidACK() PrivateExecutionACK {
	return PrivateExecutionACK{
		SchemaVersion: PrivateSchemaVersion, RevocationID: "revocation-alpha",
		LeaseID: "lease-alpha", Role: PrivateRoleProvider, AgentBootID: "boot-alpha",
		Binding:    privateWireValidBinding(),
		ObservedAt: time.Date(2026, time.December, 4, 1, 2, 3, 456789000, time.UTC),
		HadGate:    true,
	}
}

type privateWireDecoder struct {
	name     string
	value    func() any
	keys     []string
	sentinel error
	decode   func([]byte) (any, error)
}

func privateWireDecoders() []privateWireDecoder {
	return []privateWireDecoder{
		{
			name: "lease", value: func() any { return privateWireValidLease() },
			keys:     []string{"schema_version", "lease_id", "role", "agent_boot_id", "binding", "lease_ttl_millis", "grant_remaining_millis"},
			sentinel: ErrPrivateLease,
			decode:   func(data []byte) (any, error) { return DecodePrivateLease(data) },
		},
		{
			name: "revocation", value: func() any { return privateWireValidRevocation() },
			keys:     []string{"schema_version", "revocation_id", "lease_id", "role", "agent_boot_id", "binding"},
			sentinel: ErrPrivateRevocation,
			decode:   func(data []byte) (any, error) { return DecodePrivateRevocation(data) },
		},
		{
			name: "ack", value: func() any { return privateWireValidACK() },
			keys:     []string{"schema_version", "revocation_id", "lease_id", "role", "agent_boot_id", "binding", "observed_at", "had_gate"},
			sentinel: ErrPrivateExecutionACK,
			decode:   func(data []byte) (any, error) { return DecodePrivateExecutionACK(data) },
		},
	}
}

func privateWireJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func privateWireObject(t *testing.T, data []byte) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func privateWireSetTopField(t *testing.T, data []byte, key string, value json.RawMessage) []byte {
	t.Helper()
	object := privateWireObject(t, data)
	object[key] = value
	return privateWireJSON(t, object)
}

func privateWireSetBindingField(t *testing.T, data []byte, key string, value json.RawMessage) []byte {
	t.Helper()
	object := privateWireObject(t, data)
	binding := privateWireObject(t, object["binding"])
	binding[key] = value
	object["binding"] = privateWireJSON(t, binding)
	return privateWireJSON(t, object)
}

func privateWireWithoutTopField(t *testing.T, data []byte, key string) []byte {
	t.Helper()
	object := privateWireObject(t, data)
	delete(object, key)
	return privateWireJSON(t, object)
}

func privateWireWithoutBindingField(t *testing.T, data []byte, key string) []byte {
	t.Helper()
	object := privateWireObject(t, data)
	binding := privateWireObject(t, object["binding"])
	delete(binding, key)
	object["binding"] = privateWireJSON(t, binding)
	return privateWireJSON(t, object)
}

func privateWireRequireError(t *testing.T, decoder privateWireDecoder, data []byte) {
	t.Helper()
	_, err := decoder.decode(data)
	if err != decoder.sentinel {
		t.Fatalf("error = %v, want fixed sentinel %v", err, decoder.sentinel)
	}
}

func TestPrivateWireRoundTripAndNoSecretFields(t *testing.T) {
	for _, decoder := range privateWireDecoders() {
		t.Run(decoder.name, func(t *testing.T) {
			value := decoder.value()
			data := privateWireJSON(t, value)
			if bytes.Contains(data, []byte(`"redacted"`)) || bytes.Contains(data, []byte(`[private`)) {
				t.Fatalf("wire JSON was redacted instead of serializable: %s", data)
			}
			for _, necessary := range []string{`"owner_id":"owner-alpha"`, `"device_id":"provider-device"`, `"visitor_device_id":"visitor-device"`, `"target_ip":"192.0.2.10"`} {
				if !bytes.Contains(data, []byte(necessary)) {
					t.Errorf("wire JSON lacks necessary binding field %s", necessary)
				}
			}
			for _, forbidden := range []string{"secret", "token", "password", "credential", "run_id", "issued_at", "expires_at", "wall_expiry", "pending"} {
				if bytes.Contains(bytes.ToLower(data), []byte(forbidden)) {
					t.Errorf("wire contains forbidden secret/runtime field %q", forbidden)
				}
			}
			object := privateWireObject(t, data)
			if len(object) != len(decoder.keys) {
				t.Fatalf("top-level key count = %d, want %d", len(object), len(decoder.keys))
			}
			for _, key := range decoder.keys {
				if _, ok := object[key]; !ok {
					t.Errorf("missing top-level key %q", key)
				}
			}
			binding := privateWireObject(t, object["binding"])
			if len(binding) != len(privateWireBindingKeys) {
				t.Fatalf("binding key count = %d, want %d", len(binding), len(privateWireBindingKeys))
			}
			for _, key := range privateWireBindingKeys {
				if _, ok := binding[key]; !ok {
					t.Errorf("missing binding key %q", key)
				}
			}
			decoded, err := decoder.decode(data)
			if err != nil {
				t.Fatalf("standard json.Marshal output did not decode: %v", err)
			}
			if decoder.name == "ack" {
				wantACK := value.(PrivateExecutionACK)
				gotACK := decoded.(PrivateExecutionACK)
				if !wantACK.ObservedAt.Equal(gotACK.ObservedAt) {
					t.Fatalf("ACK roundtrip changed the observed instant: %v != %v", gotACK.ObservedAt, wantACK.ObservedAt)
				}
				wantACK.ObservedAt = time.Time{}
				gotACK.ObservedAt = time.Time{}
				value, decoded = wantACK, gotACK
			}
			if !reflect.DeepEqual(decoded, value) {
				t.Fatalf("roundtrip mismatch outside time instant:\n got: %#v\nwant: %#v", decoded, value)
			}
		})
	}
}

func TestPrivateWireBindingDigestIsDomainSeparatedAndFieldSensitive(t *testing.T) {
	binding := privateWireValidBinding()
	digest, err := binding.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		t.Fatalf("digest is not lowercase 64 hex: %q", digest)
	}
	if _, err := hex.DecodeString(digest); err != nil {
		t.Fatalf("digest is not hex: %v", err)
	}
	again, err := binding.Digest()
	if err != nil || again != digest {
		t.Fatalf("digest is not deterministic: %q, %q, %v", digest, again, err)
	}
	canonical := `{"domain":"yunqiao.private-binding","version":1,"owner_id":"owner-alpha","service_id":"service-alpha","service_revision":3,"instance_id":"instance-alpha","instance_generation":7,"instance_revocation_epoch":8,"grant_id":"grant-alpha","device_id":"provider-device","client_id":"logical-visitor","visitor_device_id":"visitor-device","grant_epoch":11,"target_ip":"192.0.2.10","target_port":37000}`
	want := sha256.Sum256([]byte(canonical))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want domain-separated ordered encoding %x", digest, want)
	}

	mutations := []struct {
		name   string
		mutate func(*PrivateBinding)
	}{
		{"owner_id", func(b *PrivateBinding) { b.OwnerID = "owner-beta" }},
		{"service_id", func(b *PrivateBinding) { b.ServiceID = "service-beta" }},
		{"service_revision", func(b *PrivateBinding) { b.ServiceRevision++ }},
		{"instance_id", func(b *PrivateBinding) { b.InstanceID = "instance-beta" }},
		{"instance_generation", func(b *PrivateBinding) { b.InstanceGeneration++ }},
		{"instance_revocation_epoch", func(b *PrivateBinding) { b.InstanceRevocationEpoch++ }},
		{"grant_id", func(b *PrivateBinding) { b.GrantID = "grant-beta" }},
		{"device_id", func(b *PrivateBinding) { b.DeviceID = "provider-other" }},
		{"client_id", func(b *PrivateBinding) { b.ClientID = "logical-other" }},
		{"visitor_device_id", func(b *PrivateBinding) { b.VisitorDeviceID = "visitor-other" }},
		{"grant_epoch", func(b *PrivateBinding) { b.GrantEpoch++ }},
		{"target_ip", func(b *PrivateBinding) { b.TargetIP = "192.0.2.11" }},
		{"target_port", func(b *PrivateBinding) { b.TargetPort++ }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			changed := privateWireValidBinding()
			mutation.mutate(&changed)
			if err := changed.Validate(); err != nil {
				t.Fatalf("valid mutation rejected: %v", err)
			}
			got, err := changed.Digest()
			if err != nil {
				t.Fatal(err)
			}
			if got == digest {
				t.Fatal("field mutation did not change digest")
			}
		})
	}

	left := privateWireValidBinding()
	left.OwnerID, left.ServiceID = "a", "bc"
	right := privateWireValidBinding()
	right.OwnerID, right.ServiceID = "ab", "c"
	leftDigest, leftErr := left.Digest()
	rightDigest, rightErr := right.Digest()
	if leftErr != nil || rightErr != nil || leftDigest == rightDigest {
		t.Fatalf("ambiguous field boundaries collided: %q/%v %q/%v", leftDigest, leftErr, rightDigest, rightErr)
	}
}

func TestPrivateWireBindingAcceptsCanonicalTargetsAndIndependentCounters(t *testing.T) {
	for _, target := range []string{"192.0.2.1", "127.0.0.1", "2001:db8::1", "::1", "fd00::1"} {
		t.Run(target, func(t *testing.T) {
			binding := privateWireValidBinding()
			binding.TargetIP = target
			binding.TargetPort = 65535
			binding.ServiceRevision = uint64(math.MaxInt64)
			binding.InstanceGeneration = uint64(math.MaxInt64)
			binding.InstanceRevocationEpoch = uint64(math.MaxInt64)
			binding.GrantEpoch = uint64(math.MaxInt64)
			if err := binding.Validate(); err != nil {
				t.Fatalf("valid canonical target/counters rejected: %v", err)
			}
		})
	}
	binding := privateWireValidBinding()
	if binding.ServiceRevision != 3 || binding.InstanceGeneration != 7 || binding.InstanceRevocationEpoch != 8 {
		t.Fatal("test fixture lost independent 3/7/8 counters")
	}
	if err := binding.Validate(); err != nil {
		t.Fatalf("independent counters 3/7/8 must be valid: %v", err)
	}
}

func TestPrivateWireBindingRejectsInvalidIDsCountersPortsAndIPs(t *testing.T) {
	idFields := []struct {
		name string
		set  func(*PrivateBinding, string)
	}{
		{"owner_id", func(b *PrivateBinding, value string) { b.OwnerID = value }},
		{"service_id", func(b *PrivateBinding, value string) { b.ServiceID = value }},
		{"instance_id", func(b *PrivateBinding, value string) { b.InstanceID = value }},
		{"grant_id", func(b *PrivateBinding, value string) { b.GrantID = value }},
		{"device_id", func(b *PrivateBinding, value string) { b.DeviceID = value }},
		{"client_id", func(b *PrivateBinding, value string) { b.ClientID = value }},
		{"visitor_device_id", func(b *PrivateBinding, value string) { b.VisitorDeviceID = value }},
	}
	for _, field := range idFields {
		for _, value := range []string{"", "contains space", "slash/value", "非ASCII", strings.Repeat("x", 65)} {
			t.Run(field.name+"/"+fmt.Sprintf("%q", value), func(t *testing.T) {
				binding := privateWireValidBinding()
				field.set(&binding, value)
				if err := binding.Validate(); err != ErrPrivateBinding {
					t.Fatalf("error = %v, want ErrPrivateBinding", err)
				}
			})
		}
	}

	counterFields := []struct {
		name string
		set  func(*PrivateBinding, uint64)
	}{
		{"service_revision", func(b *PrivateBinding, value uint64) { b.ServiceRevision = value }},
		{"instance_generation", func(b *PrivateBinding, value uint64) { b.InstanceGeneration = value }},
		{"instance_revocation_epoch", func(b *PrivateBinding, value uint64) { b.InstanceRevocationEpoch = value }},
		{"grant_epoch", func(b *PrivateBinding, value uint64) { b.GrantEpoch = value }},
	}
	for _, field := range counterFields {
		for _, value := range []uint64{0, uint64(math.MaxInt64) + 1, math.MaxUint64} {
			t.Run(field.name+"/"+fmt.Sprint(value), func(t *testing.T) {
				binding := privateWireValidBinding()
				field.set(&binding, value)
				if err := binding.Validate(); err != ErrPrivateBinding {
					t.Fatalf("error = %v, want ErrPrivateBinding", err)
				}
			})
		}
	}

	for _, port := range []int{-1, 0, 65536, math.MaxInt} {
		t.Run("port/"+fmt.Sprint(port), func(t *testing.T) {
			binding := privateWireValidBinding()
			binding.TargetPort = port
			if err := binding.Validate(); err != ErrPrivateBinding {
				t.Fatalf("error = %v, want ErrPrivateBinding", err)
			}
		})
	}
	for _, target := range []string{
		"", "localhost", "example.com", "0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255",
		"fe80::1", "169.254.1.1",
		"::ffff:192.0.2.1", "::ffff:c000:201", "fe80::1%eth0", "192.0.2.1%zone",
		"2001:0db8:0:0:0:0:0:1", "2001:DB8::1", "192.168.001.001", "127.1",
		" 127.0.0.1", "127.0.0.1/32",
	} {
		t.Run("ip/"+target, func(t *testing.T) {
			binding := privateWireValidBinding()
			binding.TargetIP = target
			if err := binding.Validate(); err != ErrPrivateBinding {
				t.Fatalf("error = %v, want ErrPrivateBinding", err)
			}
		})
	}
}

func TestPrivateWireLeaseValidationTTLAndRecipient(t *testing.T) {
	invalid := []struct {
		name   string
		mutate func(*PrivateLease)
	}{
		{"schema_zero", func(l *PrivateLease) { l.SchemaVersion = 0 }},
		{"schema_future", func(l *PrivateLease) { l.SchemaVersion = 2 }},
		{"lease_empty", func(l *PrivateLease) { l.LeaseID = "" }},
		{"lease_syntax", func(l *PrivateLease) { l.LeaseID = "bad lease" }},
		{"boot_empty", func(l *PrivateLease) { l.AgentBootID = "" }},
		{"boot_syntax", func(l *PrivateLease) { l.AgentBootID = "bad.boot" }},
		{"role_empty", func(l *PrivateLease) { l.Role = "" }},
		{"role_case", func(l *PrivateLease) { l.Role = "Provider" }},
		{"binding", func(l *PrivateLease) { l.Binding.GrantID = "" }},
		{"ttl_zero", func(l *PrivateLease) { l.LeaseTTLMillis = 0 }},
		{"ttl_negative", func(l *PrivateLease) { l.LeaseTTLMillis = -1 }},
		{"ttl_large", func(l *PrivateLease) { l.LeaseTTLMillis = 30001 }},
		{"ttl_overflow", func(l *PrivateLease) { l.LeaseTTLMillis = math.MaxInt64 }},
		{"grant_zero", func(l *PrivateLease) { l.GrantRemainingMillis = 0 }},
		{"grant_negative", func(l *PrivateLease) { l.GrantRemainingMillis = -1 }},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			lease := privateWireValidLease()
			test.mutate(&lease)
			if err := lease.Validate(); err != ErrPrivateLease {
				t.Fatalf("Validate error = %v, want ErrPrivateLease", err)
			}
			if ttl, err := lease.EffectiveTTL(); err != ErrPrivateLease || ttl != 0 {
				t.Fatalf("EffectiveTTL = %v, %v; want zero and sentinel", ttl, err)
			}
			if recipient, err := lease.RecipientDeviceID(); err != ErrPrivateLease || recipient != "" {
				t.Fatalf("RecipientDeviceID = %q, %v; want empty and sentinel", recipient, err)
			}
		})
	}

	for _, test := range []struct {
		name        string
		leaseMS     int64
		remainingMS int64
		want        time.Duration
	}{
		{"one_ms", 1, math.MaxInt64, time.Millisecond},
		{"thirty_seconds", 30000, math.MaxInt64, 30 * time.Second},
		{"grant_is_minimum", 10000, 5000, 5 * time.Second},
		{"one_ms_remaining", 30000, 1, time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			lease := privateWireValidLease()
			lease.LeaseTTLMillis = test.leaseMS
			lease.GrantRemainingMillis = test.remainingMS
			if err := lease.Validate(); err != nil {
				t.Fatalf("valid TTL rejected: %v", err)
			}
			ttl, err := lease.EffectiveTTL()
			if err != nil || ttl != test.want {
				t.Fatalf("EffectiveTTL = %v, %v; want %v", ttl, err, test.want)
			}
		})
	}

	provider := privateWireValidLease()
	providerRecipient, err := provider.RecipientDeviceID()
	if err != nil || providerRecipient != "provider-device" {
		t.Fatalf("provider recipient = %q, %v", providerRecipient, err)
	}
	visitor := privateWireValidLease()
	visitor.Role = "visitor"
	visitorRecipient, err := visitor.RecipientDeviceID()
	if err != nil || visitorRecipient != "visitor-device" {
		t.Fatalf("visitor recipient = %q, %v", visitorRecipient, err)
	}
	if providerRecipient == visitorRecipient || visitorRecipient == visitor.Binding.ClientID {
		t.Fatal("logical ClientID was confused with visitor device identity")
	}
}

func TestPrivateWireRevocationValidationAndEmptyLease(t *testing.T) {
	for _, role := range []string{"provider", "visitor"} {
		revocation := privateWireValidRevocation()
		revocation.Role = role
		revocation.LeaseID = ""
		if err := revocation.Validate(); err != nil {
			t.Fatalf("empty LeaseID must fence an unissued grant for role %q: %v", role, err)
		}
	}
	invalid := []struct {
		name   string
		mutate func(*PrivateRevocation)
	}{
		{"schema", func(r *PrivateRevocation) { r.SchemaVersion = 2 }},
		{"revocation_empty", func(r *PrivateRevocation) { r.RevocationID = "" }},
		{"revocation_syntax", func(r *PrivateRevocation) { r.RevocationID = "bad/revocation" }},
		{"lease_syntax", func(r *PrivateRevocation) { r.LeaseID = "bad lease" }},
		{"boot_empty", func(r *PrivateRevocation) { r.AgentBootID = "" }},
		{"role", func(r *PrivateRevocation) { r.Role = "Provider" }},
		{"binding", func(r *PrivateRevocation) { r.Binding.DeviceID = "" }},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			revocation := privateWireValidRevocation()
			test.mutate(&revocation)
			if err := revocation.Validate(); err != ErrPrivateRevocation {
				t.Fatalf("error = %v, want ErrPrivateRevocation", err)
			}
		})
	}
}

func TestPrivateWireExecutionACKValidationDoesNotInventTrust(t *testing.T) {
	invalid := []struct {
		name   string
		mutate func(*PrivateExecutionACK)
	}{
		{"schema", func(a *PrivateExecutionACK) { a.SchemaVersion = 0 }},
		{"revocation_empty", func(a *PrivateExecutionACK) { a.RevocationID = "" }},
		{"revocation_syntax", func(a *PrivateExecutionACK) { a.RevocationID = "bad revocation" }},
		{"lease_empty", func(a *PrivateExecutionACK) { a.LeaseID = "" }},
		{"lease_syntax", func(a *PrivateExecutionACK) { a.LeaseID = "bad/lease" }},
		{"boot_empty", func(a *PrivateExecutionACK) { a.AgentBootID = "" }},
		{"visitor", func(a *PrivateExecutionACK) { a.Role = "visitor" }},
		{"role_case", func(a *PrivateExecutionACK) { a.Role = "Provider" }},
		{"binding", func(a *PrivateExecutionACK) { a.Binding.ClientID = "" }},
		{"no_gate", func(a *PrivateExecutionACK) { a.HadGate = false }},
		{"zero_time", func(a *PrivateExecutionACK) { a.ObservedAt = time.Time{} }},
		{"not_rfc3339", func(a *PrivateExecutionACK) { a.ObservedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			ack := privateWireValidACK()
			test.mutate(&ack)
			if err := ack.Validate(); err != ErrPrivateExecutionACK {
				t.Fatalf("error = %v, want ErrPrivateExecutionACK", err)
			}
		})
	}
	for _, observed := range []time.Time{
		time.Unix(1, 0).UTC(),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		time.Date(2026, 12, 4, 9, 2, 3, 0, time.FixedZone("plus-eight", 8*60*60)),
	} {
		ack := privateWireValidACK()
		ack.ObservedAt = observed
		if err := ack.Validate(); err != nil {
			t.Fatalf("wire validation invented a current-time window for %v: %v", observed, err)
		}
	}
}

func TestPrivateWireExecutionACKRejectsInvalidRawRFC3339(t *testing.T) {
	decoder := privateWireDecoders()[2]
	base := privateWireJSON(t, privateWireValidACK())
	invalid := []string{
		"2026-12-04t01:02:03Z",
		"2026-12-04T01:02:03z",
		"2026-12-04 01:02:03Z",
		"2026-12-04T01:02:03",
		"2026-12-04T01:02:03+00:60",
		"2026-12-04T01:02:03-00:60",
		"2026-12-04T01:02:03+23:60",
		"2026-12-04T01:02:03+24:00",
		"2026-12-04T01:02:03-24:00",
		"2026-13-04T01:02:03Z",
		"2026-00-04T01:02:03Z",
		"2026-12-00T01:02:03Z",
		"2026-12-32T01:02:03Z",
		"2026-02-29T01:02:03Z",
		"2026-12-04T24:02:03Z",
		"2026-12-04T01:60:03Z",
		"2026-12-04T01:02:60Z",
		"2026-12-04T01:02:03.Z",
		"2026-12-04T01:02:03.+00:00",
		"2026-12-04T01:02:03,123Z",
		"2026-12-04T01:02:03.1.2Z",
		"2026-12-04T01:02:03.abcZ",
		"2026-12-04T01:02:03+0000",
		"2026-12-04T01:02:03+00",
		"2026-12-04T01:02:03+00:00:00",
		"2026-12-04T01:02:03Z ",
		"2026-12-04T01:02:03ZZ",
		"0001-01-01T00:00:00Z",
	}
	for _, timestamp := range invalid {
		t.Run("reject/"+timestamp, func(t *testing.T) {
			data := privateWireSetTopField(t, base, "observed_at", privateWireJSON(t, timestamp))
			privateWireRequireError(t, decoder, data)
		})
	}
	valid := []string{
		"2026-12-04T01:02:03Z",
		"2026-12-04T01:02:03.123456789Z",
		"2026-12-04T01:02:03+08:30",
		"2026-12-04T01:02:03-08:30",
		"2026-12-04T01:02:03+23:59",
		"2026-12-04T01:02:03-23:59",
		"2026-12-04T01:02:03-00:00",
		"2024-02-29T23:59:59.999999999Z",
	}
	for _, timestamp := range valid {
		t.Run("accept/"+timestamp, func(t *testing.T) {
			data := privateWireSetTopField(t, base, "observed_at", privateWireJSON(t, timestamp))
			decoded, err := DecodePrivateExecutionACK(data)
			if err != nil {
				t.Fatalf("valid raw RFC3339 rejected: %v", err)
			}
			want, err := time.Parse(time.RFC3339Nano, timestamp)
			if err != nil || !decoded.ObservedAt.Equal(want) {
				t.Fatalf("decoded instant = %v, want %v (parse error %v)", decoded.ObservedAt, want, err)
			}
		})
	}
}

func TestPrivateWireExecutionACKRoundTripPreservesInstant(t *testing.T) {
	for _, test := range []struct {
		name      string
		observed  time.Time
		monotonic bool
	}{
		{name: "non_UTC", observed: time.Date(2026, 12, 4, 9, 2, 3, 456789000, time.FixedZone("plus-eight", 8*60*60))},
		{name: "monotonic", observed: time.Now(), monotonic: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.monotonic && !strings.Contains(test.observed.String(), "m=") {
				t.Fatal("time.Now fixture unexpectedly lacks a monotonic reading")
			}
			original := privateWireValidACK()
			original.ObservedAt = test.observed
			decoded, err := DecodePrivateExecutionACK(privateWireJSON(t, original))
			if err != nil {
				t.Fatal(err)
			}
			if !original.ObservedAt.Equal(decoded.ObservedAt) {
				t.Fatalf("roundtrip instant = %v, want %v", decoded.ObservedAt, original.ObservedAt)
			}
			original.ObservedAt = time.Time{}
			decoded.ObservedAt = time.Time{}
			if !reflect.DeepEqual(decoded, original) {
				t.Fatalf("roundtrip changed non-time fields:\n got: %#v\nwant: %#v", decoded, original)
			}
		})
	}
}

func TestPrivateWireStrictDecodeRequiredKeysAndNull(t *testing.T) {
	for _, decoder := range privateWireDecoders() {
		t.Run(decoder.name, func(t *testing.T) {
			data := privateWireJSON(t, decoder.value())
			for _, key := range decoder.keys {
				t.Run("missing/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireWithoutTopField(t, data, key))
				})
				t.Run("null/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireSetTopField(t, data, key, json.RawMessage("null")))
				})
			}
			for _, key := range privateWireBindingKeys {
				t.Run("binding_missing/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireWithoutBindingField(t, data, key))
				})
				t.Run("binding_null/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireSetBindingField(t, data, key, json.RawMessage("null")))
				})
			}
		})
	}
}

func TestPrivateWireStrictDecodeShapeUnknownAliasDuplicateAndTrailing(t *testing.T) {
	for _, decoder := range privateWireDecoders() {
		t.Run(decoder.name, func(t *testing.T) {
			data := privateWireJSON(t, decoder.value())
			withSpace := append(append([]byte(" \n\t"), data...), []byte("\r\n ")...)
			if _, err := decoder.decode(withSpace); err != nil {
				t.Fatalf("surrounding JSON whitespace must be accepted: %v", err)
			}
			binding := privateWireObject(t, data)["binding"]
			duplicateTop := append([]byte(nil), data[:len(data)-1]...)
			duplicateTop = append(duplicateTop, []byte(`,"binding":`)...)
			duplicateTop = append(duplicateTop, binding...)
			duplicateTop = append(duplicateTop, '}')
			duplicateBinding := bytes.Replace(data, []byte(`"owner_id":"owner-alpha"`), []byte(`"owner_id":"owner-alpha","owner_id":"owner-beta"`), 1)
			aliasTop := privateWireWithoutTopField(t, data, "binding")
			aliasTop = privateWireSetTopField(t, aliasTop, "Binding", binding)
			aliasBinding := privateWireWithoutBindingField(t, data, "owner_id")
			aliasBinding = privateWireSetBindingField(t, aliasBinding, "Owner_ID", json.RawMessage(`"owner-alpha"`))
			cases := map[string][]byte{
				"empty":              nil,
				"null":               []byte("null"),
				"array":              []byte("[]"),
				"scalar":             []byte("1"),
				"unknown_top":        privateWireSetTopField(t, data, "unexpected", json.RawMessage("true")),
				"case_alias_top":     aliasTop,
				"duplicate_top":      duplicateTop,
				"binding_array":      privateWireSetTopField(t, data, "binding", json.RawMessage("[]")),
				"unknown_binding":    privateWireSetBindingField(t, data, "unexpected", json.RawMessage("true")),
				"case_alias_binding": aliasBinding,
				"duplicate_binding":  duplicateBinding,
				"trailing_object":    append(append([]byte(nil), data...), []byte("{}")...),
				"trailing_null":      append(append([]byte(nil), data...), []byte(" null")...),
			}
			for name, malformed := range cases {
				t.Run(name, func(t *testing.T) {
					privateWireRequireError(t, decoder, malformed)
				})
			}
		})
	}
}

func TestPrivateWireStrictDecodeExactFieldTypesAndIntegerSyntax(t *testing.T) {
	for _, decoder := range privateWireDecoders() {
		t.Run(decoder.name, func(t *testing.T) {
			data := privateWireJSON(t, decoder.value())
			for _, key := range decoder.keys {
				bad := json.RawMessage("1")
				switch key {
				case "schema_version", "lease_ttl_millis", "grant_remaining_millis":
					bad = json.RawMessage(`"1"`)
				case "binding":
					bad = json.RawMessage(`"binding"`)
				case "had_gate":
					bad = json.RawMessage(`"true"`)
				}
				t.Run("wrong_type/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireSetTopField(t, data, key, bad))
				})
			}
			for _, key := range privateWireBindingKeys {
				bad := json.RawMessage("1")
				switch key {
				case "service_revision", "instance_generation", "instance_revocation_epoch", "grant_epoch", "target_port":
					bad = json.RawMessage(`"1"`)
				}
				t.Run("binding_wrong_type/"+key, func(t *testing.T) {
					privateWireRequireError(t, decoder, privateWireSetBindingField(t, data, key, bad))
				})
			}
			topNumbers := []string{"schema_version"}
			if decoder.name == "lease" {
				topNumbers = append(topNumbers, "lease_ttl_millis", "grant_remaining_millis")
			}
			for _, key := range topNumbers {
				for _, number := range []string{"1.0", "1e0", "9223372036854775808", "18446744073709551616"} {
					t.Run("integer/"+key+"/"+number, func(t *testing.T) {
						privateWireRequireError(t, decoder, privateWireSetTopField(t, data, key, json.RawMessage(number)))
					})
				}
			}
			for _, key := range []string{"service_revision", "instance_generation", "instance_revocation_epoch", "grant_epoch", "target_port"} {
				for _, number := range []string{"1.0", "1e0", "9223372036854775808", "18446744073709551616"} {
					t.Run("binding_integer/"+key+"/"+number, func(t *testing.T) {
						privateWireRequireError(t, decoder, privateWireSetBindingField(t, data, key, json.RawMessage(number)))
					})
				}
			}
		})
	}
}

func TestPrivateWireStrictDecodeSizeLimit(t *testing.T) {
	for _, decoder := range privateWireDecoders() {
		t.Run(decoder.name, func(t *testing.T) {
			data := privateWireJSON(t, decoder.value())
			if len(data) >= 65536 {
				t.Fatal("fixture unexpectedly exceeds size limit")
			}
			exact := append([]byte(nil), data...)
			exact = append(exact, bytes.Repeat([]byte{' '}, 65536-len(exact))...)
			if _, err := decoder.decode(exact); err != nil {
				t.Fatalf("exact 64 KiB object with trailing whitespace rejected: %v", err)
			}
			tooLarge := append(append([]byte(nil), exact...), ' ')
			privateWireRequireError(t, decoder, tooLarge)
			privateWireRequireError(t, decoder, bytes.Repeat([]byte{' '}, 65537))
		})
	}
}

func TestPrivateWireRevocationAndACKLeaseIDDecodeDifference(t *testing.T) {
	revocation := privateWireValidRevocation()
	revocation.LeaseID = ""
	revocationData := privateWireJSON(t, revocation)
	decodedRevocation, err := DecodePrivateRevocation(revocationData)
	if err != nil || decodedRevocation.LeaseID != "" {
		t.Fatalf("explicit empty revocation lease_id must roundtrip: %#v, %v", decodedRevocation, err)
	}
	ack := privateWireValidACK()
	ack.LeaseID = ""
	privateWireRequireError(t, privateWireDecoders()[2], privateWireJSON(t, ack))

	for _, decoder := range privateWireDecoders()[1:] {
		data := privateWireJSON(t, decoder.value())
		privateWireRequireError(t, decoder, privateWireWithoutTopField(t, data, "lease_id"))
	}
}

func TestPrivateWireRedactionAndFixedErrors(t *testing.T) {
	values := []any{
		privateWireValidBinding(), privateWireValidLease(), privateWireValidRevocation(), privateWireValidACK(),
	}
	forbidden := []string{
		"owner-alpha", "service-alpha", "instance-alpha", "grant-alpha", "provider-device",
		"logical-visitor", "visitor-device", "192.0.2.10", "37000", "lease-alpha",
		"revocation-alpha", "boot-alpha", "2026-12-04",
	}
	for _, value := range values {
		for _, format := range []string{"%v", "%+v", "%s", "%#v"} {
			formatted := fmt.Sprintf(format, value)
			for _, sentinel := range forbidden {
				if strings.Contains(formatted, sentinel) {
					t.Errorf("%T formatted with %s disclosed %q: %s", value, format, sentinel, formatted)
				}
			}
		}
	}

	binding := privateWireValidBinding()
	binding.OwnerID = "private-sentinel-owner!"
	if err := binding.Validate(); err != ErrPrivateBinding || strings.Contains(err.Error(), "private-sentinel-owner") {
		t.Fatalf("binding error was not fixed/redacted: %v", err)
	}
	if _, err := binding.Digest(); err != ErrPrivateBinding || strings.Contains(err.Error(), "private-sentinel-owner") {
		t.Fatalf("digest error was not fixed/redacted: %v", err)
	}
	lease := privateWireValidLease()
	lease.LeaseID = "private-sentinel-lease!"
	if err := lease.Validate(); err != ErrPrivateLease || strings.Contains(err.Error(), "private-sentinel-lease") {
		t.Fatalf("lease error was not fixed/redacted: %v", err)
	}
	revocation := privateWireValidRevocation()
	revocation.RevocationID = "private-sentinel-revocation!"
	if err := revocation.Validate(); err != ErrPrivateRevocation || strings.Contains(err.Error(), "private-sentinel-revocation") {
		t.Fatalf("revocation error was not fixed/redacted: %v", err)
	}
	ack := privateWireValidACK()
	ack.AgentBootID = "private-sentinel-boot!"
	if err := ack.Validate(); err != ErrPrivateExecutionACK || strings.Contains(err.Error(), "private-sentinel-boot") {
		t.Fatalf("ACK error was not fixed/redacted: %v", err)
	}
	for _, decoder := range privateWireDecoders() {
		data := privateWireJSON(t, decoder.value())
		data = bytes.Replace(data, []byte("owner-alpha"), []byte("private-sentinel-wire!"), 1)
		_, err := decoder.decode(data)
		if err != decoder.sentinel || strings.Contains(err.Error(), "private-sentinel-wire") {
			t.Errorf("%s decode error was not fixed/redacted: %v", decoder.name, err)
		}
	}
}
