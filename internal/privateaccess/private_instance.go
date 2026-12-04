package privateaccess

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// PrivateRelayInstance is a durable allocation record only. Creating one never
// starts a process, probes a port, or changes the public relay allocation.
type PrivateRelayInstance struct {
	InstanceID             string
	DeviceID               string
	Purpose                string
	AdmissionCredentialRef string
	PluginCredentialRef    string `json:"-"`
	BindPort               int
	Generation             int64
	RevocationEpoch        int64
	Revoked                bool
	RevokedAt              time.Time
}

func validPrivateCredentialRef(ref string) bool {
	return strings.HasPrefix(ref, "vault:") && len(ref) > len("vault:")
}

// credentialReferencesInUse must run inside a BEGIN IMMEDIATE transaction. The
// same opaque vault object can never cross grant roles, grants, or instances.
func credentialReferencesInUse(ctx context.Context, conn *sql.Conn, refs [3]string) (bool, error) {
	var used bool
	err := conn.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM access_grants WHERE secret_ref IN (?,?,?) OR provider_credential_ref IN (?,?,?) OR visitor_credential_ref IN (?,?,?))
		OR EXISTS(SELECT 1 FROM private_relay_instances WHERE admission_credential_ref IN (?,?,?) OR plugin_credential_ref IN (?,?,?))`,
		refs[0], refs[1], refs[2], refs[0], refs[1], refs[2], refs[0], refs[1], refs[2], refs[0], refs[1], refs[2], refs[0], refs[1], refs[2]).Scan(&used)
	return used, err
}

// CreatePrivateRelayInstance requires an explicitly allocated port and a
// currently registered, owner-matching provider. Generation and epoch are
// server-initialized and cannot be supplied or reset by the caller.
func (s *Ledger) CreatePrivateRelayInstance(owner string, v PrivateRelayInstance) error {
	if strings.TrimSpace(owner) == "" || strings.TrimSpace(v.InstanceID) == "" || strings.TrimSpace(v.DeviceID) == "" || !validPrivateCredentialRef(v.AdmissionCredentialRef) || !validPrivateCredentialRef(v.PluginCredentialRef) || v.AdmissionCredentialRef == v.PluginCredentialRef || v.BindPort < 1 || v.BindPort > 65535 || (v.Purpose != "" && v.Purpose != PrivatePurpose) || v.Generation != 0 || v.RevocationEpoch != 0 || v.Revoked || !v.RevokedAt.IsZero() {
		return ErrLedgerInvalid
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	var providers int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints e WHERE e.role='provider' AND e.device_id=? AND e.owner_id=? AND e.revoked=0 AND e.private_preview=1 AND e.experimental=1 AND NOT EXISTS(SELECT 1 FROM private_ledger_device_tombstones t WHERE t.device_id=e.device_id)`, v.DeviceID, owner).Scan(&providers); err != nil {
		return err
	}
	if providers != 1 {
		return ErrLedgerConflict
	}
	refs := [3]string{v.AdmissionCredentialRef, v.PluginCredentialRef, v.PluginCredentialRef}
	used, err := credentialReferencesInUse(ctx, conn, refs)
	if err != nil {
		return err
	}
	if used {
		return ErrLedgerConflict
	}
	var duplicates int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_relay_instances WHERE instance_id=? OR device_id=? OR bind_port=?`, v.InstanceID, v.DeviceID, v.BindPort).Scan(&duplicates); err != nil {
		return err
	}
	if duplicates != 0 {
		return ErrLedgerConflict
	}
	if _, err = conn.ExecContext(ctx, `INSERT INTO private_relay_instances(instance_id,device_id,purpose,admission_credential_ref,plugin_credential_ref,bind_port,generation,revocation_epoch,revoked,revoked_at) VALUES(?,?,'private-access',?,?,?,1,1,0,0)`, v.InstanceID, v.DeviceID, v.AdmissionCredentialRef, v.PluginCredentialRef, v.BindPort); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	committed = true
	return nil
}

func scanPrivateRelayInstance(row interface{ Scan(...any) error }) (PrivateRelayInstance, error) {
	var v PrivateRelayInstance
	var revokedAt int64
	var bindType, generationType, epochType string
	err := row.Scan(&v.InstanceID, &v.DeviceID, &v.Purpose, &v.AdmissionCredentialRef, &v.PluginCredentialRef, &v.BindPort, &v.Generation, &v.RevocationEpoch, &v.Revoked, &revokedAt, &bindType, &generationType, &epochType)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrLedgerNotFound
	}
	if err != nil {
		return v, err
	}
	v.RevokedAt = time.Unix(0, revokedAt).UTC()
	if revokedAt == 0 {
		v.RevokedAt = time.Time{}
	}
	pluginValid := validPrivateCredentialRef(v.PluginCredentialRef)
	if v.Purpose != PrivatePurpose || !validPrivateCredentialRef(v.AdmissionCredentialRef) || (v.PluginCredentialRef != "" && !pluginValid) || (!v.Revoked && !pluginValid) || (pluginValid && v.AdmissionCredentialRef == v.PluginCredentialRef) || bindType != "integer" || generationType != "integer" || epochType != "integer" || v.BindPort < 1 || v.BindPort > 65535 || v.Generation < 1 || v.RevocationEpoch < 1 || revokedAt < 0 {
		return PrivateRelayInstance{}, ErrLedgerConflict
	}
	return v, nil
}

// PrivateRelayInstanceByDevice returns active and fenced records for internal
// reconciliation. Any endpoint/tombstone disagreement is a conflict, not an
// invitation to start or revive the instance.
func (s *Ledger) PrivateRelayInstanceByDevice(deviceID string) (PrivateRelayInstance, error) {
	if strings.TrimSpace(deviceID) == "" {
		return PrivateRelayInstance{}, ErrLedgerInvalid
	}
	v, err := scanPrivateRelayInstance(s.db.QueryRow(`SELECT instance_id,device_id,purpose,admission_credential_ref,plugin_credential_ref,bind_port,generation,revocation_epoch,revoked,revoked_at,typeof(bind_port),typeof(generation),typeof(revocation_epoch) FROM private_relay_instances WHERE device_id=?`, deviceID))
	if err != nil {
		return PrivateRelayInstance{}, err
	}
	var endpointRevoked, tombstoned bool
	if err := s.db.QueryRow(`SELECT revoked FROM private_experimental_endpoints WHERE role='provider' AND device_id=?`, deviceID).Scan(&endpointRevoked); errors.Is(err, sql.ErrNoRows) {
		return PrivateRelayInstance{}, ErrLedgerConflict
	} else if err != nil {
		return PrivateRelayInstance{}, err
	}
	if err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM private_ledger_device_tombstones WHERE device_id=?)`, deviceID).Scan(&tombstoned); err != nil {
		return PrivateRelayInstance{}, err
	}
	if endpointRevoked != v.Revoked || tombstoned != v.Revoked {
		return PrivateRelayInstance{}, ErrLedgerConflict
	}
	return v, nil
}

// fencePrivateRelayInstances is called in the caller's device-revocation
// transaction. Exhausted or non-integer counters refuse the whole transaction;
// SQLite must never silently promote a fence counter to REAL.
func fencePrivateRelayInstances(ctx context.Context, exec ledgerExecutor, deviceID string, now time.Time) error {
	result, err := exec.ExecContext(ctx, `UPDATE private_relay_instances SET revoked=1,generation=generation+1,revocation_epoch=revocation_epoch+1,revoked_at=? WHERE device_id=? AND revoked=0 AND typeof(generation)='integer' AND generation>=1 AND generation<9223372036854775807 AND typeof(revocation_epoch)='integer' AND revocation_epoch>=1 AND revocation_epoch<9223372036854775807`, now.UTC().UnixNano(), deviceID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n > 1 {
		return ErrLedgerConflict
	}
	if n == 0 {
		var active int
		if err := exec.QueryRowContext(ctx, `SELECT count(*) FROM private_relay_instances WHERE device_id=? AND revoked=0`, deviceID).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			return ErrLedgerConflict
		}
	}
	return nil
}
