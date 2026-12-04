package manager

import (
	"context"
	"net"
	"net/netip"
	"time"

	"yunqiao/internal/privateaccess"
	"yunqiao/internal/syncmodel"
)

// privateLeaseAuthorization combines the unchanged legacy snapshot with the
// complete private wire binding read in the same durable transaction. It is not
// a signed lease, an execution permit, or a production transport connection.
type privateLeaseAuthorization struct {
	Snapshot privateaccess.AuthorizationSnapshot
	Binding  syncmodel.PrivateBinding
}

// String and GoString discard identity, target, references, and secret values.
func (privateLeaseAuthorization) String() string {
	return "[private lease authorization; secrets omitted]"
}
func (a privateLeaseAuthorization) GoString() string { return a.String() }

// MarshalJSON is intentionally a redacted DTO, not private wire serialization.
// Use the explicitly validated Binding when a future wire layer needs its DTO.
func (privateLeaseAuthorization) MarshalJSON() ([]byte, error) {
	return []byte(`{"redacted":true}`), nil
}

// leaseAuthorizationLoader loads the complete 13-field binding and all five
// secret roles through the same read transaction as authorizationLoader. No
// ledger getter or permit/runtime lock is called after obtaining a snapshot.
func (p *privateStore) leaseAuthorizationLoader(optional ...privateAuthorizationResolver) func(context.Context, string, string, time.Time) (privateLeaseAuthorization, error) {
	failure := func(context.Context, string, string, time.Time) (privateLeaseAuthorization, error) {
		return privateLeaseAuthorization{}, privateaccess.ErrAuthorizationUnavailable
	}
	resolve, ok := p.authorizationSecretResolver(optional)
	if !ok {
		return failure
	}
	return func(ctx context.Context, instanceID, grantID string, now time.Time) (privateLeaseAuthorization, error) {
		snapshot, state, err := p.loadCommittedAuthorization(ctx, instanceID, grantID, now, resolve)
		if err != nil {
			return privateLeaseAuthorization{}, privateaccess.ErrAuthorizationUnavailable
		}
		binding, err := strictPrivateLeaseBinding(state)
		if err != nil {
			return privateLeaseAuthorization{}, privateaccess.ErrAuthorizationUnavailable
		}
		return privateLeaseAuthorization{Snapshot: snapshot, Binding: binding}, nil
	}
}

// strictPrivateLeaseBinding applies the T4A wire contract to the original
// persisted target. In particular, netip.Addr.String is never used to silently
// turn an IPv4-mapped IPv6 input into a different accepted address.
func strictPrivateLeaseBinding(state authorizationDurableState) (syncmodel.PrivateBinding, error) {
	failure := func() (syncmodel.PrivateBinding, error) {
		return syncmodel.PrivateBinding{}, privateaccess.ErrAuthorizationUnavailable
	}
	host, _, err := net.SplitHostPort(state.target)
	if err != nil {
		return failure()
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Zone() != "" || address.Is4In6() || address.String() != host {
		return failure()
	}
	binding := syncmodel.PrivateBinding{
		OwnerID:                 state.ownerID,
		ServiceID:               state.serviceID,
		ServiceRevision:         state.serviceRevision,
		InstanceID:              state.policy.InstanceID,
		InstanceGeneration:      state.generation,
		InstanceRevocationEpoch: state.revocationEpoch,
		GrantID:                 state.policy.GrantID,
		DeviceID:                state.policy.DeviceID,
		ClientID:                state.policy.ClientID,
		VisitorDeviceID:         state.visitorDeviceID,
		GrantEpoch:              state.policy.Epoch,
		TargetIP:                address.String(),
		TargetPort:              state.binding.TargetPort,
	}
	if err := binding.Validate(); err != nil {
		return failure()
	}
	return binding, nil
}
