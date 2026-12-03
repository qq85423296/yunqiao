package privateaccess

import (
	"database/sql"
	"errors"
	"time"
)

type LedgerService struct {
	ID, DeviceID, Name, Target string
	Revision                   int64
	Revoked                    bool
}
type LedgerGrant struct {
	ID, ServiceID, ClientID, SecretRef string
	ProviderCredentialRef              string `json:",omitempty"`
	VisitorCredentialRef               string `json:",omitempty"`
	ExpiresAt                          time.Time
	Epoch, Revision                    int64
	Revoked, EnforcementPending        bool
}
type LedgerOperation struct{ Actor, Interface, Target, Key, OperationID string }

func (s *Ledger) CreateService(v LedgerService) error {
	_, err := s.mutateDirect(LedgerCommand{Kind: LedgerCreateService, Service: v})
	return err
}
func (s *Ledger) CreateGrant(v LedgerGrant) error {
	_, err := s.mutateDirect(LedgerCommand{Kind: LedgerCreateGrant, Grant: v})
	return err
}
func scanLedgerGrant(row interface{ Scan(...any) error }) (LedgerGrant, error) {
	var g LedgerGrant
	var expires int64
	err := row.Scan(&g.ID, &g.ServiceID, &g.ClientID, &g.SecretRef, &expires, &g.Epoch, &g.Revision, &g.Revoked, &g.EnforcementPending, &g.ProviderCredentialRef, &g.VisitorCredentialRef)
	if errors.Is(err, sql.ErrNoRows) {
		return g, ErrLedgerNotFound
	}
	g.ExpiresAt = time.Unix(0, expires).UTC()
	return g, err
}

const ledgerGrantColumns = `id,service_id,client_id,secret_ref,expires_at,epoch,revision,revoked,enforcement_pending,provider_credential_ref,visitor_credential_ref`

func (s *Ledger) Grant(id string) (LedgerGrant, error) {
	return scanLedgerGrant(s.db.QueryRow(`SELECT `+ledgerGrantColumns+` FROM access_grants WHERE id=?`, id))
}
func (s *Ledger) RevokeGrant(id string, revision int64) (LedgerGrant, error) {
	result, err := s.mutateDirect(LedgerCommand{Kind: LedgerRevokeGrant, ID: id, ExpectedRevision: revision})
	return result.Grant, err
}

func (s *Ledger) RenewGrant(id string, revision int64, expires time.Time) (LedgerGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	deadline, ok := s.deadlines[id]
	if !ok || !now.Before(deadline) {
		return LedgerGrant{}, ErrLedgerConflict
	}
	if !expires.After(now) {
		return LedgerGrant{}, ErrLedgerInvalid
	}
	tx, err := s.db.Begin()
	if err != nil {
		return LedgerGrant{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE access_grants SET expires_at=?,revision=revision+1,epoch=epoch+1 WHERE id=? AND revision=? AND revoked=0 AND expires_at>? AND provider_credential_ref<>'' AND visitor_credential_ref<>'' AND typeof(epoch)='integer' AND epoch>=1 AND epoch<9223372036854775807 AND typeof(revision)='integer' AND revision>=1 AND revision<9223372036854775807`, expires.UTC().UnixNano(), id, revision, now.UnixNano())
	if err != nil {
		return LedgerGrant{}, err
	}
	n, _ := res.RowsAffected()
	if n != 1 {
		return LedgerGrant{}, ErrLedgerConflict
	}
	g, err := scanLedgerGrant(tx.QueryRow(`SELECT `+ledgerGrantColumns+` FROM access_grants WHERE id=?`, id))
	if err != nil {
		return g, err
	}
	if err := tx.Commit(); err != nil {
		return LedgerGrant{}, err
	}
	s.deadlines[id] = now.Add(expires.Sub(now))
	return g, nil
}

// RevokeDevice persists a tombstone and atomically fences all existing grants.
func (s *Ledger) RevokeDevice(device string) error {
	_, err := s.mutateDirect(LedgerCommand{Kind: LedgerRevokeDevice, ID: device})
	return err
}
func (s *Ledger) RevokeService(id string, revision int64) error {
	_, err := s.mutateDirect(LedgerCommand{Kind: LedgerRevokeService, ID: id, ExpectedRevision: revision})
	return err
}
func (s *Ledger) ListGrants(after string, limit int) ([]LedgerGrant, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, ErrLedgerInvalid
	}
	rows, err := s.db.Query(`SELECT `+ledgerGrantColumns+` FROM access_grants WHERE id>? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LedgerGrant
	for rows.Next() {
		g, err := scanLedgerGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
