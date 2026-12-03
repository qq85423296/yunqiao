package privateaccess

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	LedgerEvidenceACK          = "ack"
	LedgerEvidenceLeaseExpired = "lease_expired"
)

type LedgerRevocationEvidence struct {
	GrantID, DeviceID string
	Epoch             int64
	Kind              string
	ObservedAt        time.Time
}
type ledgerLease struct {
	device   string
	epoch    int64
	deadline time.Time
}

// RecordLease records a lease actually issued by the authenticated caller. It must
// be called before delivery; callers must not deliver if this method fails.
// The monotonic deadline is intentionally not reconstructed after restart.
func (s *Ledger) RecordLease(grantID, deviceID string, epoch int64, duration time.Duration) (time.Time, error) {
	if grantID == "" || deviceID == "" || epoch < 1 || duration <= 0 || duration > 30*time.Second {
		return time.Time{}, ErrLedgerInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	grantDeadline, ok := s.deadlines[grantID]
	if !ok || !now.Before(grantDeadline) {
		return time.Time{}, ErrLedgerConflict
	}
	deadline := now.Add(duration)
	if grantDeadline.Before(deadline) {
		deadline = grantDeadline
	}
	recordedDeadline := deadline
	if previous, ok := s.leases[grantID]; ok && previous.epoch == epoch && previous.deadline.After(recordedDeadline) {
		recordedDeadline = previous.deadline
	}
	res, err := s.db.Exec(`INSERT INTO private_ledger_leases(grant_id,device_id,epoch,deadline) SELECT g.id,p.device_id,g.epoch,? FROM access_grants g JOIN private_services p ON p.id=g.service_id WHERE g.id=? AND p.device_id=? AND g.epoch=? AND g.revoked=0 AND p.revoked=0 AND g.expires_at>? AND length(g.secret_ref)>6 AND substr(g.secret_ref,1,6)='vault:' AND length(g.provider_credential_ref)>6 AND substr(g.provider_credential_ref,1,6)='vault:' AND length(g.visitor_credential_ref)>6 AND substr(g.visitor_credential_ref,1,6)='vault:' AND g.secret_ref<>g.provider_credential_ref AND g.secret_ref<>g.visitor_credential_ref AND g.provider_credential_ref<>g.visitor_credential_ref AND NOT EXISTS (SELECT 1 FROM private_ledger_device_tombstones WHERE device_id=p.device_id) AND NOT EXISTS (SELECT 1 FROM private_experimental_endpoints v LEFT JOIN private_ledger_device_tombstones t ON t.device_id=v.device_id WHERE v.role='visitor' AND v.client_id=g.client_id AND (v.revoked=1 OR t.device_id IS NOT NULL)) ON CONFLICT(grant_id) DO UPDATE SET device_id=excluded.device_id,epoch=excluded.epoch,deadline=CASE WHEN private_ledger_leases.epoch=excluded.epoch THEN max(private_ledger_leases.deadline,excluded.deadline) ELSE excluded.deadline END`, recordedDeadline.UnixNano(), grantID, deviceID, epoch, now.UnixNano())
	if err != nil {
		return time.Time{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return time.Time{}, err
	}
	if n != 1 {
		return time.Time{}, ErrLedgerConflict
	}
	s.leases[grantID] = ledgerLease{deviceID, epoch, recordedDeadline}
	return deadline, nil
}

// AcknowledgeEvidence must only be called after authenticating the device and
// verifying the ACK or the lease issuance; a matching database identity alone
// does not authenticate a network message.
func (s *Ledger) AcknowledgeEvidence(e LedgerRevocationEvidence) error {
	if e.GrantID == "" || e.DeviceID == "" || e.Epoch < 1 || e.ObservedAt.IsZero() || (e.Kind != LedgerEvidenceACK && e.Kind != LedgerEvidenceLeaseExpired) {
		return ErrLedgerInvalid
	}
	// A locally recorded issuance deadline does not bound when a remote source
	// received or applied a lease. Only a verified execution ACK can converge.
	if e.Kind == LedgerEvidenceLeaseExpired {
		return ErrLedgerConflict
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if e.ObservedAt.After(now) {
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
	done := false
	defer func() {
		if !done {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	var revokedAt int64
	err = conn.QueryRowContext(ctx, `SELECT g.revoked_at FROM access_grants g JOIN private_services p ON p.id=g.service_id WHERE g.id=? AND p.device_id=? AND g.epoch=? AND g.revoked=1 AND g.enforcement_pending=1`, e.GrantID, e.DeviceID, e.Epoch).Scan(&revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrLedgerConflict
	}
	if err != nil {
		return err
	}
	if e.ObservedAt.UnixNano() < revokedAt {
		return ErrLedgerConflict
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO private_ledger_evidence(grant_id,device_id,epoch,kind,observed_at,lease_deadline) VALUES(?,?,?,?,?,?)`, e.GrantID, e.DeviceID, e.Epoch, e.Kind, e.ObservedAt.UnixNano(), 0)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE access_grants SET enforcement_pending=0 WHERE id=? AND epoch=? AND revoked=1 AND enforcement_pending=1`, e.GrantID, e.Epoch)
	if err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	done = true
	return nil
}
