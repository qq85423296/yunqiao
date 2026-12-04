package syncmodel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"time"
)

const (
	// PrivateSchemaVersion is independent of the public configuration protocol.
	PrivateSchemaVersion = 1
	PrivateRoleProvider  = "provider"
	PrivateRoleVisitor   = "visitor"

	privateWireMaxBytes        = 64 * 1024
	privateLeaseMaxTTLMillis   = 30000
	privateBindingDigestDomain = "yunqiao.private-binding"
)

var (
	ErrPrivateBinding      = errors.New("invalid private binding")
	ErrPrivateLease        = errors.New("invalid private lease")
	ErrPrivateRevocation   = errors.New("invalid private revocation")
	ErrPrivateExecutionACK = errors.New("invalid private execution ack")
)

// PrivateBinding is the complete identity and target bound to a private grant.
// DeviceID is the provider/source device. ClientID is only the logical visitor
// identity; VisitorDeviceID is the visitor device and must never be inferred
// from ClientID. All counters are independent positive values.
//
// Its JSON form is wire data, not a log-safe DTO: it intentionally contains the
// identity and target needed for a real roundtrip, but no secret or credential.
type PrivateBinding struct {
	OwnerID                 string `json:"owner_id"`
	ServiceID               string `json:"service_id"`
	ServiceRevision         uint64 `json:"service_revision"`
	InstanceID              string `json:"instance_id"`
	InstanceGeneration      uint64 `json:"instance_generation"`
	InstanceRevocationEpoch uint64 `json:"instance_revocation_epoch"`
	GrantID                 string `json:"grant_id"`
	DeviceID                string `json:"device_id"`
	ClientID                string `json:"client_id"`
	VisitorDeviceID         string `json:"visitor_device_id"`
	GrantEpoch              uint64 `json:"grant_epoch"`
	TargetIP                string `json:"target_ip"`
	TargetPort              int    `json:"target_port"`
}

func (PrivateBinding) String() string     { return "[private binding]" }
func (b PrivateBinding) GoString() string { return b.String() }

// Validate checks only self-contained wire invariants. It deliberately does not
// compare independent counters or make a contextual authorization decision.
func (b PrivateBinding) Validate() error {
	if !privateWireID(b.OwnerID) || !privateWireID(b.ServiceID) ||
		!privateWireID(b.InstanceID) || !privateWireID(b.GrantID) ||
		!privateWireID(b.DeviceID) || !privateWireID(b.ClientID) ||
		!privateWireID(b.VisitorDeviceID) {
		return ErrPrivateBinding
	}
	if !privateWireCounter(b.ServiceRevision) ||
		!privateWireCounter(b.InstanceGeneration) ||
		!privateWireCounter(b.InstanceRevocationEpoch) ||
		!privateWireCounter(b.GrantEpoch) {
		return ErrPrivateBinding
	}
	if !privateWireTargetIP(b.TargetIP) || b.TargetPort < 1 || b.TargetPort > 65535 {
		return ErrPrivateBinding
	}
	return nil
}

// Digest hashes a domain-separated, versioned, fixed-order JSON encoding of
// every binding field. The result is exactly 64 lowercase hexadecimal digits.
func (b PrivateBinding) Digest() (string, error) {
	if err := b.Validate(); err != nil {
		return "", err
	}
	canonical := struct {
		Domain                  string `json:"domain"`
		Version                 int    `json:"version"`
		OwnerID                 string `json:"owner_id"`
		ServiceID               string `json:"service_id"`
		ServiceRevision         uint64 `json:"service_revision"`
		InstanceID              string `json:"instance_id"`
		InstanceGeneration      uint64 `json:"instance_generation"`
		InstanceRevocationEpoch uint64 `json:"instance_revocation_epoch"`
		GrantID                 string `json:"grant_id"`
		DeviceID                string `json:"device_id"`
		ClientID                string `json:"client_id"`
		VisitorDeviceID         string `json:"visitor_device_id"`
		GrantEpoch              uint64 `json:"grant_epoch"`
		TargetIP                string `json:"target_ip"`
		TargetPort              int    `json:"target_port"`
	}{
		Domain: privateBindingDigestDomain, Version: PrivateSchemaVersion,
		OwnerID: b.OwnerID, ServiceID: b.ServiceID, ServiceRevision: b.ServiceRevision,
		InstanceID: b.InstanceID, InstanceGeneration: b.InstanceGeneration,
		InstanceRevocationEpoch: b.InstanceRevocationEpoch, GrantID: b.GrantID,
		DeviceID: b.DeviceID, ClientID: b.ClientID, VisitorDeviceID: b.VisitorDeviceID,
		GrantEpoch: b.GrantEpoch, TargetIP: b.TargetIP, TargetPort: b.TargetPort,
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return "", ErrPrivateBinding
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

// PrivateLease is private wire data, not proof of execution or a restorable
// runtime authority. It intentionally has no wall expiry, IssuedAt, RunID,
// secret, credential reference, or duplicate recipient field.
type PrivateLease struct {
	SchemaVersion        int            `json:"schema_version"`
	LeaseID              string         `json:"lease_id"`
	Role                 string         `json:"role"`
	AgentBootID          string         `json:"agent_boot_id"`
	Binding              PrivateBinding `json:"binding"`
	LeaseTTLMillis       int64          `json:"lease_ttl_millis"`
	GrantRemainingMillis int64          `json:"grant_remaining_millis"`
}

func (PrivateLease) String() string     { return "[private lease]" }
func (l PrivateLease) GoString() string { return l.String() }

func (l PrivateLease) Validate() error {
	if l.SchemaVersion != PrivateSchemaVersion || !privateWireID(l.LeaseID) ||
		!privateWireID(l.AgentBootID) || !privateWireRole(l.Role) {
		return ErrPrivateLease
	}
	if err := l.Binding.Validate(); err != nil {
		return ErrPrivateLease
	}
	if l.LeaseTTLMillis < 1 || l.LeaseTTLMillis > privateLeaseMaxTTLMillis ||
		l.GrantRemainingMillis < 1 {
		return ErrPrivateLease
	}
	return nil
}

// EffectiveTTL takes the integer-millisecond minimum before converting to a
// duration. In particular, GrantRemainingMillis may be MaxInt64 without
// overflowing the conversion; the validated result is at most 30 seconds.
func (l PrivateLease) EffectiveTTL() (time.Duration, error) {
	if err := l.Validate(); err != nil {
		return 0, err
	}
	milliseconds := l.LeaseTTLMillis
	if l.GrantRemainingMillis < milliseconds {
		milliseconds = l.GrantRemainingMillis
	}
	return time.Duration(milliseconds) * time.Millisecond, nil
}

// RecipientDeviceID derives the recipient instead of trusting a duplicate wire
// field: provider leases target DeviceID; visitor leases target VisitorDeviceID.
func (l PrivateLease) RecipientDeviceID() (string, error) {
	if err := l.Validate(); err != nil {
		return "", err
	}
	if l.Role == PrivateRoleProvider {
		return l.Binding.DeviceID, nil
	}
	return l.Binding.VisitorDeviceID, nil
}

// PrivateRevocation fences a grant even before a lease was issued, so LeaseID
// may be explicitly empty. Contextual monotonic counter comparison is not a
// wire-validation responsibility.
type PrivateRevocation struct {
	SchemaVersion int            `json:"schema_version"`
	RevocationID  string         `json:"revocation_id"`
	LeaseID       string         `json:"lease_id"`
	Role          string         `json:"role"`
	AgentBootID   string         `json:"agent_boot_id"`
	Binding       PrivateBinding `json:"binding"`
}

func (PrivateRevocation) String() string     { return "[private revocation]" }
func (r PrivateRevocation) GoString() string { return r.String() }

func (r PrivateRevocation) Validate() error {
	if r.SchemaVersion != PrivateSchemaVersion || !privateWireID(r.RevocationID) ||
		!privateWireID(r.AgentBootID) || !privateWireRole(r.Role) {
		return ErrPrivateRevocation
	}
	if r.LeaseID != "" && !privateWireID(r.LeaseID) {
		return ErrPrivateRevocation
	}
	if err := r.Binding.Validate(); err != nil {
		return ErrPrivateRevocation
	}
	return nil
}

// PrivateExecutionACK is an owned-source observation shape only. Successful
// wire validation is not proof that an execution ACK is trusted and must not
// clear pending state. Authenticated device/boot/full-binding/revocation/lease
// and time-window checks belong to the future manager integration.
type PrivateExecutionACK struct {
	SchemaVersion int            `json:"schema_version"`
	RevocationID  string         `json:"revocation_id"`
	LeaseID       string         `json:"lease_id"`
	Role          string         `json:"role"`
	AgentBootID   string         `json:"agent_boot_id"`
	Binding       PrivateBinding `json:"binding"`
	ObservedAt    time.Time      `json:"observed_at"`
	HadGate       bool           `json:"had_gate"`
}

func (PrivateExecutionACK) String() string     { return "[private execution ack]" }
func (a PrivateExecutionACK) GoString() string { return a.String() }

func (a PrivateExecutionACK) Validate() error {
	if a.SchemaVersion != PrivateSchemaVersion || !privateWireID(a.RevocationID) ||
		!privateWireID(a.LeaseID) || !privateWireID(a.AgentBootID) ||
		a.Role != PrivateRoleProvider || !a.HadGate || a.ObservedAt.IsZero() {
		return ErrPrivateExecutionACK
	}
	if _, err := a.ObservedAt.MarshalJSON(); err != nil {
		return ErrPrivateExecutionACK
	}
	if err := a.Binding.Validate(); err != nil {
		return ErrPrivateExecutionACK
	}
	return nil
}

var (
	privateBindingWireKeys = []string{
		"owner_id", "service_id", "service_revision", "instance_id",
		"instance_generation", "instance_revocation_epoch", "grant_id",
		"device_id", "client_id", "visitor_device_id", "grant_epoch",
		"target_ip", "target_port",
	}
	privateLeaseWireKeys = []string{
		"schema_version", "lease_id", "role", "agent_boot_id", "binding",
		"lease_ttl_millis", "grant_remaining_millis",
	}
	privateRevocationWireKeys = []string{
		"schema_version", "revocation_id", "lease_id", "role", "agent_boot_id", "binding",
	}
	privateExecutionACKWireKeys = []string{
		"schema_version", "revocation_id", "lease_id", "role", "agent_boot_id",
		"binding", "observed_at", "had_gate",
	}
)

// DecodePrivateLease accepts at most 64 KiB containing exactly one strict JSON
// object, then applies all self-contained lease and binding validation.
func DecodePrivateLease(data []byte) (PrivateLease, error) {
	var lease PrivateLease
	if _, ok := scanPrivateWireMessage(data, privateLeaseWireKeys); !ok {
		return PrivateLease{}, ErrPrivateLease
	}
	if err := json.Unmarshal(data, &lease); err != nil {
		return PrivateLease{}, ErrPrivateLease
	}
	if err := lease.Validate(); err != nil {
		return PrivateLease{}, ErrPrivateLease
	}
	return lease, nil
}

// DecodePrivateRevocation retains an explicitly empty lease_id while requiring
// that key and rejecting every unknown, duplicate, null, or wrongly typed key.
func DecodePrivateRevocation(data []byte) (PrivateRevocation, error) {
	var revocation PrivateRevocation
	if _, ok := scanPrivateWireMessage(data, privateRevocationWireKeys); !ok {
		return PrivateRevocation{}, ErrPrivateRevocation
	}
	if err := json.Unmarshal(data, &revocation); err != nil {
		return PrivateRevocation{}, ErrPrivateRevocation
	}
	if err := revocation.Validate(); err != nil {
		return PrivateRevocation{}, ErrPrivateRevocation
	}
	return revocation, nil
}

// DecodePrivateExecutionACK validates representation and local invariants only;
// it does not authenticate the source or establish that the observation is new.
func DecodePrivateExecutionACK(data []byte) (PrivateExecutionACK, error) {
	var ack PrivateExecutionACK
	fields, ok := scanPrivateWireMessage(data, privateExecutionACKWireKeys)
	if !ok {
		return PrivateExecutionACK{}, ErrPrivateExecutionACK
	}
	var rawObservedAt string
	if err := json.Unmarshal(fields["observed_at"], &rawObservedAt); err != nil ||
		!privateWireStrictRFC3339(rawObservedAt) {
		return PrivateExecutionACK{}, ErrPrivateExecutionACK
	}
	if err := json.Unmarshal(data, &ack); err != nil {
		return PrivateExecutionACK{}, ErrPrivateExecutionACK
	}
	if err := ack.Validate(); err != nil {
		return PrivateExecutionACK{}, ErrPrivateExecutionACK
	}
	return ack, nil
}

// scanPrivateWireMessage scans the top object and nested binding as raw fields.
// That scan supplies the exact-key, duplicate-key, and null checks that
// encoding/json's normal struct decoding does not provide. The raw top-level
// fields remain available for lexical checks before ordinary unmarshalling.
func scanPrivateWireMessage(data []byte, topKeys []string) (map[string]json.RawMessage, bool) {
	if len(data) > privateWireMaxBytes {
		return nil, false
	}
	top, ok := scanPrivateWireObject(data, topKeys)
	if !ok {
		return nil, false
	}
	if _, ok := scanPrivateWireObject(top["binding"], privateBindingWireKeys); !ok {
		return nil, false
	}
	return top, true
}

func scanPrivateWireObject(data []byte, keys []string) (map[string]json.RawMessage, bool) {
	required := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		required[key] = struct{}{}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]json.RawMessage, len(keys))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		key, ok := token.(string)
		if !ok {
			return nil, false
		}
		if _, allowed := required[key]; !allowed {
			return nil, false
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, false
		}
		fields[key] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || len(fields) != len(required) {
		return nil, false
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return fields, true
}

// privateWireStrictRFC3339 checks the raw timestamp before time.Parse can
// normalize an invalid zone minute or accept a comma as the fractional separator.
// Calendar and clock ranges are finally checked by time.Parse itself.
func privateWireStrictRFC3339(value string) bool {
	if len(value) < len("0000-00-00T00:00:00Z") ||
		value[4] != '-' || value[7] != '-' || value[10] != 'T' ||
		value[13] != ':' || value[16] != ':' {
		return false
	}
	for _, index := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if !privateWireDigit(value[index]) {
			return false
		}
	}
	position := 19
	if value[position] == '.' {
		position++
		fractionStart := position
		for position < len(value) && privateWireDigit(value[position]) {
			position++
		}
		if position == fractionStart {
			return false
		}
	}
	if position >= len(value) {
		return false
	}
	switch value[position] {
	case 'Z':
		if position+1 != len(value) {
			return false
		}
	case '+', '-':
		if len(value)-position != 6 || value[position+3] != ':' ||
			!privateWireDigit(value[position+1]) || !privateWireDigit(value[position+2]) ||
			!privateWireDigit(value[position+4]) || !privateWireDigit(value[position+5]) {
			return false
		}
		zoneHour := int(value[position+1]-'0')*10 + int(value[position+2]-'0')
		zoneMinute := int(value[position+4]-'0')*10 + int(value[position+5]-'0')
		if zoneHour > 23 || zoneMinute > 59 {
			return false
		}
	default:
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

func privateWireDigit(value byte) bool {
	return value >= '0' && value <= '9'
}

func privateWireID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if !(character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '-' || character == '_') {
			return false
		}
	}
	return true
}

func privateWireCounter(value uint64) bool {
	return value > 0 && value <= uint64(math.MaxInt64)
}

func privateWireRole(role string) bool {
	return role == PrivateRoleProvider || role == PrivateRoleVisitor
}

func privateWireTargetIP(value string) bool {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" || address.Is4In6() || address.String() != value {
		return false
	}
	if address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	return address.IsGlobalUnicast() || address.IsLoopback()
}
