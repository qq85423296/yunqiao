package privateaccess

import (
	"context"
	"errors"
	"time"
)

// ErrAuthorizationUnavailable is the only error exposed by a durable
// authorization load. Callers cannot distinguish missing, revoked, expired, or
// damaged state, and no database, filesystem, reference, or secret detail is
// wrapped into it.
var ErrAuthorizationUnavailable = errors.New("private authorization snapshot unavailable")

// AuthorizationSnapshot is one complete durable read, not an allow decision or
// an executable runtime permit. It contains no RunID, lease/deadline restoration,
// connected state, listener state, or runtime recovery capability. A fresh
// adapter ensures non-empty, associated OwnerID and ServiceID values. A future
// RuntimePermit must compare the complete snapshot with trusted startup and
// issuance records, including OwnerID, ServiceID, InstanceID, and the independent
// counters, and the loader must be called again for every operation.
type AuthorizationSnapshot struct {
	Policy                  Policy
	PluginCredential        PrivateSecret
	Binding                 Binding
	InstanceGeneration      uint64
	InstanceRevocationEpoch uint64
	OwnerID                 string
	ServiceID               string
}

// AuthorizationLoaderFunc loads a new durable snapshot for one operation. A
// successful snapshot alone never authorizes execution or restores runtime state.
type AuthorizationLoaderFunc func(ctx context.Context, instanceID, grantID string, now time.Time) (AuthorizationSnapshot, error)

// String and GoString deliberately discard every field, including non-secret
// identity and target material, so formatting cannot become a disclosure path.
func (AuthorizationSnapshot) String() string {
	return "[private authorization snapshot; secrets omitted]"
}
func (s AuthorizationSnapshot) GoString() string { return s.String() }

// MarshalJSON is a fixed redacted DTO rather than a serialization of credentials,
// references, targets, ownership, or runtime-associated identity.
func (AuthorizationSnapshot) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}
