package manager

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"yunqiao/internal/privateaccess"
)

const privateAuthorizationSecretRoles = 5

type privateAuthorizationResolver func(ref string) ([]byte, error)

// authorizationLoader constructs a fresh-per-operation durable loader. The
// optional resolver is a private test seam; every invariant is checked by this
// package after resolution, so a stub cannot bypass length or distinctness
// checks. With no argument the only resolver is the store's pure-file Vault.
func (p *privateStore) authorizationLoader(optional ...privateAuthorizationResolver) privateaccess.AuthorizationLoaderFunc {
	failure := func(context.Context, string, string, time.Time) (privateaccess.AuthorizationSnapshot, error) {
		return privateaccess.AuthorizationSnapshot{}, privateaccess.ErrAuthorizationUnavailable
	}
	resolve, ok := p.authorizationSecretResolver(optional)
	if !ok {
		return failure
	}
	return func(ctx context.Context, instanceID, grantID string, now time.Time) (privateaccess.AuthorizationSnapshot, error) {
		snapshot, _, err := p.loadCommittedAuthorization(ctx, instanceID, grantID, now, resolve)
		if err != nil {
			return privateaccess.AuthorizationSnapshot{}, privateaccess.ErrAuthorizationUnavailable
		}
		return snapshot, nil
	}
}

// authorizationSecretResolver applies the same optional-seam rules to both the
// legacy snapshot loader and the complete private lease binding loader.
func (p *privateStore) authorizationSecretResolver(optional []privateAuthorizationResolver) (privateAuthorizationResolver, bool) {
	if len(optional) > 1 || p == nil || p.db == nil || len(optional) == 1 && optional[0] == nil {
		return nil, false
	}
	if len(optional) == 1 {
		return optional[0], true
	}
	if p.vault == nil {
		return nil, false
	}
	return p.vault.Resolve, true
}

// loadCommittedAuthorization reads every durable field and resolves all five
// secrets in one read transaction. Neither the legacy loader nor the private
// lease loader performs a post-snapshot getter. Printable secret values are
// allocated only after COMMIT succeeds.
func (p *privateStore) loadCommittedAuthorization(ctx context.Context, instanceID, grantID string, now time.Time, resolve privateAuthorizationResolver) (privateaccess.AuthorizationSnapshot, authorizationDurableState, error) {
	failure := func() (privateaccess.AuthorizationSnapshot, authorizationDurableState, error) {
		return privateaccess.AuthorizationSnapshot{}, authorizationDurableState{}, privateaccess.ErrAuthorizationUnavailable
	}
	if ctx == nil || now.IsZero() || !validAuthorizationID(instanceID) || !validAuthorizationID(grantID) {
		return failure()
	}
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return failure()
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	state, err := readAuthorizationDurableState(ctx, tx, instanceID, grantID, now)
	if err != nil {
		return failure()
	}
	var values [privateAuthorizationSecretRoles][]byte
	defer func() {
		for _, value := range values {
			clear(value)
		}
	}()
	// Resolve while the same read transaction remains open. No ledger lock or
	// multi-query ledger getter is involved, and the default resolver performs
	// only Vault file operations.
	for i, ref := range state.refs {
		values[i], err = resolve(ref)
		if err != nil {
			return failure()
		}
	}
	if !validAuthorizationSecretSet(state.refs, values) {
		return failure()
	}
	if err := tx.Commit(); err != nil {
		return failure()
	}
	committed = true

	// Do not allocate printable secret values until COMMIT succeeds. The raw
	// resolved buffers are cleared on every return path above and below.
	policy := state.policy
	policy.ProviderCredential = privateaccess.PrivateSecret{Ref: state.refs[2], Value: hex.EncodeToString(values[2])}
	policy.VisitorCredential = privateaccess.PrivateSecret{Ref: state.refs[3], Value: hex.EncodeToString(values[3])}
	policy.GrantSecret = privateaccess.PrivateSecret{Ref: state.refs[4], Value: hex.EncodeToString(values[4])}
	return privateaccess.AuthorizationSnapshot{
		Policy:                  policy,
		PluginCredential:        privateaccess.PrivateSecret{Ref: state.refs[1], Value: hex.EncodeToString(values[1])},
		Binding:                 state.binding,
		InstanceGeneration:      state.generation,
		InstanceRevocationEpoch: state.revocationEpoch,
		OwnerID:                 state.ownerID,
		ServiceID:               state.serviceID,
	}, state, nil
}

type authorizationInteger struct {
	value int64
	kind  string
}

func (v authorizationInteger) counter() bool {
	return v.kind == "integer" && v.value > 0 && v.value < math.MaxInt64
}
func (v authorizationInteger) zero() bool { return v.kind == "integer" && v.value == 0 }
func (v authorizationInteger) one() bool  { return v.kind == "integer" && v.value == 1 }

type authorizationGrantRow struct {
	id, serviceID, clientID                      string
	secretRef, providerRef, visitorRef           string
	expiresAt, epoch, revision, revoked, pending authorizationInteger
	revokedAt                                    authorizationInteger
}

type authorizationServiceRow struct {
	id, deviceID, name, target string
	revision, revoked          authorizationInteger
}

type authorizationEndpointRow struct {
	role, deviceID, clientID, ownerID string
	preview, experimental             authorizationInteger
	revoked, revision                 authorizationInteger
}

type authorizationInstanceRow struct {
	id, deviceID, purpose       string
	admissionRef, pluginRef     string
	bindPort                    authorizationInteger
	generation, revocationEpoch authorizationInteger
	revoked, revokedAt          authorizationInteger
}

type authorizationDurableState struct {
	policy          privateaccess.Policy
	binding         privateaccess.Binding
	generation      uint64
	revocationEpoch uint64
	ownerID         string
	serviceID       string
	serviceRevision uint64
	visitorDeviceID string
	// target retains the persisted host:port spelling. The legacy snapshot uses
	// authorizationTarget's normalized IP; strict private wire validation must
	// still be able to reject mapped or noncanonical input without Unmap.
	target string
	refs   [privateAuthorizationSecretRoles]string
}

func readAuthorizationDurableState(ctx context.Context, tx *sql.Tx, instanceID, grantID string, now time.Time) (authorizationDurableState, error) {
	var state authorizationDurableState
	invalid := func() (authorizationDurableState, error) {
		return authorizationDurableState{}, privateaccess.ErrAuthorizationUnavailable
	}
	var version authorizationInteger
	if err := queryAuthorizationOne(ctx, tx, `SELECT version,typeof(version) FROM private_ledger_schema LIMIT 2`, nil, &version.value, &version.kind); err != nil || version.kind != "integer" || version.value != 6 {
		return invalid()
	}

	var grant authorizationGrantRow
	if err := queryAuthorizationOne(ctx, tx, `SELECT id,service_id,client_id,secret_ref,provider_credential_ref,visitor_credential_ref,
		expires_at,typeof(expires_at),epoch,typeof(epoch),revision,typeof(revision),revoked,typeof(revoked),
		enforcement_pending,typeof(enforcement_pending),revoked_at,typeof(revoked_at)
		FROM access_grants WHERE id=? LIMIT 2`, []any{grantID},
		&grant.id, &grant.serviceID, &grant.clientID, &grant.secretRef, &grant.providerRef, &grant.visitorRef,
		&grant.expiresAt.value, &grant.expiresAt.kind, &grant.epoch.value, &grant.epoch.kind,
		&grant.revision.value, &grant.revision.kind, &grant.revoked.value, &grant.revoked.kind,
		&grant.pending.value, &grant.pending.kind, &grant.revokedAt.value, &grant.revokedAt.kind); err != nil {
		return invalid()
	}
	expiresAt := time.Unix(0, grant.expiresAt.value).UTC()
	if grant.id != grantID || !validAuthorizationID(grant.serviceID) || !validAuthorizationID(grant.clientID) ||
		grant.expiresAt.kind != "integer" || !now.Before(expiresAt) ||
		!grant.epoch.counter() || !grant.revision.counter() || !grant.revoked.zero() || !grant.pending.zero() || !grant.revokedAt.zero() {
		return invalid()
	}

	var service authorizationServiceRow
	if err := queryAuthorizationOne(ctx, tx, `SELECT id,device_id,name,target,revision,typeof(revision),revoked,typeof(revoked)
		FROM private_services WHERE id=? LIMIT 2`, []any{grant.serviceID},
		&service.id, &service.deviceID, &service.name, &service.target, &service.revision.value, &service.revision.kind,
		&service.revoked.value, &service.revoked.kind); err != nil {
		return invalid()
	}
	if service.id != grant.serviceID || !validAuthorizationID(service.deviceID) || !service.revision.counter() || !service.revoked.zero() {
		return invalid()
	}

	provider, err := readAuthorizationEndpoint(ctx, tx, privateaccess.EndpointProvider, service.deviceID)
	if err != nil {
		return invalid()
	}
	visitor, err := readAuthorizationEndpoint(ctx, tx, privateaccess.EndpointVisitor, grant.clientID)
	if err != nil {
		return invalid()
	}
	if provider.deviceID != service.deviceID || provider.clientID != "" || visitor.clientID != grant.clientID ||
		!validAuthorizationID(visitor.deviceID) || strings.TrimSpace(provider.ownerID) == "" || provider.ownerID != visitor.ownerID {
		return invalid()
	}

	var instance authorizationInstanceRow
	if err := queryAuthorizationOne(ctx, tx, `SELECT instance_id,device_id,purpose,admission_credential_ref,plugin_credential_ref,
		bind_port,typeof(bind_port),generation,typeof(generation),revocation_epoch,typeof(revocation_epoch),
		revoked,typeof(revoked),revoked_at,typeof(revoked_at)
		FROM private_relay_instances WHERE instance_id=? LIMIT 2`, []any{instanceID},
		&instance.id, &instance.deviceID, &instance.purpose, &instance.admissionRef, &instance.pluginRef,
		&instance.bindPort.value, &instance.bindPort.kind, &instance.generation.value, &instance.generation.kind,
		&instance.revocationEpoch.value, &instance.revocationEpoch.kind, &instance.revoked.value, &instance.revoked.kind,
		&instance.revokedAt.value, &instance.revokedAt.kind); err != nil {
		return invalid()
	}
	if instance.id != instanceID || instance.deviceID != service.deviceID || instance.purpose != privateaccess.PrivatePurpose ||
		instance.bindPort.kind != "integer" || instance.bindPort.value < 1 || instance.bindPort.value > 65535 ||
		!instance.generation.counter() || !instance.revocationEpoch.counter() || !instance.revoked.zero() || !instance.revokedAt.zero() {
		return invalid()
	}
	for _, deviceID := range []string{provider.deviceID, visitor.deviceID} {
		var tombstones int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id=?`, deviceID).Scan(&tombstones); err != nil || tombstones != 0 {
			return invalid()
		}
	}

	targetIP, targetPort, ok := authorizationTarget(service.target)
	if !ok {
		return invalid()
	}
	state = authorizationDurableState{
		policy: privateaccess.Policy{
			Purpose: privateaccess.PrivatePurpose, InstanceID: instanceID, DeviceID: service.deviceID,
			ClientID: grant.clientID, GrantID: grantID, Epoch: uint64(grant.epoch.value),
			ExpiresAt: expiresAt, Revoked: false,
		},
		binding: privateaccess.Binding{
			GrantID: grantID, ClientID: grant.clientID, DeviceID: service.deviceID,
			Epoch: uint64(grant.epoch.value), TargetIP: targetIP, TargetPort: targetPort,
		},
		generation:      uint64(instance.generation.value),
		revocationEpoch: uint64(instance.revocationEpoch.value),
		ownerID:         provider.ownerID,
		serviceID:       service.id,
		serviceRevision: uint64(service.revision.value),
		visitorDeviceID: visitor.deviceID,
		target:          service.target,
		refs: [privateAuthorizationSecretRoles]string{
			instance.admissionRef, instance.pluginRef, grant.providerRef, grant.visitorRef, grant.secretRef,
		},
	}
	return state, nil
}

func readAuthorizationEndpoint(ctx context.Context, tx *sql.Tx, role, id string) (authorizationEndpointRow, error) {
	var endpoint authorizationEndpointRow
	key := "device_id"
	if role == privateaccess.EndpointVisitor {
		key = "client_id"
	}
	err := queryAuthorizationOne(ctx, tx, `SELECT role,device_id,client_id,owner_id,
		private_preview,typeof(private_preview),experimental,typeof(experimental),revoked,typeof(revoked),revision,typeof(revision)
		FROM private_experimental_endpoints WHERE role=? AND `+key+`=? LIMIT 2`, []any{role, id},
		&endpoint.role, &endpoint.deviceID, &endpoint.clientID, &endpoint.ownerID,
		&endpoint.preview.value, &endpoint.preview.kind, &endpoint.experimental.value, &endpoint.experimental.kind,
		&endpoint.revoked.value, &endpoint.revoked.kind, &endpoint.revision.value, &endpoint.revision.kind)
	if err != nil || endpoint.role != role || !endpoint.preview.one() || !endpoint.experimental.one() || !endpoint.revoked.zero() || !endpoint.revision.counter() {
		return authorizationEndpointRow{}, privateaccess.ErrAuthorizationUnavailable
	}
	return endpoint, nil
}

// queryAuthorizationOne deliberately does not use QueryRow: exactly one row is
// required even if a damaged database has lost its primary/unique constraints.
func queryAuthorizationOne(ctx context.Context, tx *sql.Tx, query string, args []any, dest ...any) (returnErr error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := rows.Close(); returnErr == nil && closeErr != nil {
			returnErr = closeErr
		}
	}()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := rows.Scan(dest...); err != nil {
		return err
	}
	if rows.Next() {
		return privateaccess.ErrAuthorizationUnavailable
	}
	return rows.Err()
}

func validAuthorizationID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// authorizationTarget applies the same numeric-address restrictions as Gate,
// while parsing the service's persisted host:port representation.
func authorizationTarget(target string) (string, int, bool) {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || !(ip.IsGlobalUnicast() || ip.IsLoopback()) {
		return "", 0, false
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return ip.String(), port, true
}

// validAuthorizationSecretSet compares the original decoded 32-byte values,
// never their hexadecimal spelling. Thus lowercase/uppercase aliases of the same
// secret cannot satisfy the pairwise-distinct requirement.
func validAuthorizationSecretSet(refs [privateAuthorizationSecretRoles]string, values [privateAuthorizationSecretRoles][]byte) bool {
	for i := range refs {
		if refs[i] == "" || len(values[i]) != 32 {
			return false
		}
		for j := 0; j < i; j++ {
			if refs[i] == refs[j] || subtle.ConstantTimeCompare(values[i], values[j]) == 1 {
				return false
			}
		}
	}
	return true
}
