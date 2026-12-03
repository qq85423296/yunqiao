package privateaccess

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	LedgerCreateService = "create_service"
	LedgerCreateGrant   = "create_grant"
	LedgerRevokeGrant   = "revoke_grant"
	LedgerRevokeService = "revoke_service"
	LedgerRevokeDevice  = "revoke_device"
)

type LedgerCommand struct {
	Kind             string
	Service          LedgerService
	Grant            LedgerGrant
	ID               string
	ExpectedRevision int64
}
type LedgerResult struct {
	OperationID string
	Service     LedgerService
	Grant       LedgerGrant
}

// Apply atomically stores the original response and its mutation. Authorization and
// canonical actor/interface/target derivation belong to the authenticated caller.
func (s *Ledger) Apply(op LedgerOperation, cmd LedgerCommand) (LedgerResult, error) {
	var zero LedgerResult
	if op.Actor == "" || op.Interface == "" || op.Target == "" || op.Key == "" || op.OperationID == "" {
		return zero, ErrLedgerInvalid
	}
	payload, err := json.Marshal(cmd)
	if err != nil {
		return zero, err
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return zero, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	now := s.now()
	_, err = conn.ExecContext(ctx, `DELETE FROM private_ledger_operations WHERE actor=? AND interface=? AND target=? AND key=? AND created_at<=?`, op.Actor, op.Interface, op.Target, op.Key, now.UnixNano()-int64(24*time.Hour))
	if err != nil {
		return zero, err
	}
	var previous, raw string
	err = conn.QueryRowContext(ctx, `SELECT digest,result FROM private_ledger_operations WHERE actor=? AND interface=? AND target=? AND key=?`, op.Actor, op.Interface, op.Target, op.Key).Scan(&previous, &raw)
	if err == nil {
		if previous != digest || raw == "" {
			return zero, ErrLedgerConflict
		}
		if err = json.Unmarshal([]byte(raw), &zero); err != nil {
			return LedgerResult{}, err
		}
		return zero, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	result, err := s.mutateLedger(ctx, conn, cmd, now)
	if err != nil {
		return zero, err
	}
	result.OperationID = op.OperationID
	encoded, err := json.Marshal(result)
	if err != nil {
		return zero, err
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO private_ledger_operations(actor,interface,target,key,digest,operation_id,created_at,result) VALUES(?,?,?,?,?,?,?,?)`, op.Actor, op.Interface, op.Target, op.Key, digest, op.OperationID, now.UnixNano(), string(encoded))
	if err != nil {
		return zero, err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return zero, err
	}
	committed = true
	if cmd.Kind == LedgerCreateGrant {
		s.deadlines[cmd.Grant.ID] = now.Add(cmd.Grant.ExpiresAt.Sub(now))
	}
	return result, nil
}

func (s *Ledger) mutateLedger(ctx context.Context, conn *sql.Conn, cmd LedgerCommand, now time.Time) (LedgerResult, error) {
	var zero LedgerResult
	var result LedgerResult
	var err error
	var res sql.Result
	switch cmd.Kind {
	case LedgerCreateService:
		v := cmd.Service
		if v.ID == "" || v.DeviceID == "" || v.Name == "" || v.Target == "" {
			return zero, ErrLedgerInvalid
		}
		var tombstone int
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id=?`, v.DeviceID).Scan(&tombstone)
		if err != nil {
			return zero, err
		}
		if tombstone != 0 {
			return zero, ErrLedgerConflict
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO private_services(id,device_id,name,target,revision) VALUES(?,?,?,?,1)`, v.ID, v.DeviceID, v.Name, v.Target)
		v.Revision = 1
		v.Revoked = false
		result.Service = v
	case LedgerCreateGrant:
		v := cmd.Grant
		if v.ID == "" || v.ServiceID == "" || v.ClientID == "" || !strings.HasPrefix(v.SecretRef, "vault:") || len(v.SecretRef) <= 6 || !v.ExpiresAt.After(now) {
			return zero, ErrLedgerInvalid
		}
		res, err = conn.ExecContext(ctx, `INSERT INTO access_grants(id,service_id,client_id,secret_ref,expires_at,epoch,revision) SELECT ?,id,?,?,?,1,1 FROM private_services WHERE id=? AND revoked=0 AND NOT EXISTS (SELECT 1 FROM private_ledger_device_tombstones WHERE device_id=private_services.device_id)`, v.ID, v.ClientID, v.SecretRef, v.ExpiresAt.UTC().UnixNano(), v.ServiceID)
		if err == nil {
			n, e := res.RowsAffected()
			if e != nil {
				return zero, e
			}
			if n != 1 {
				return zero, ErrLedgerNotFound
			}
		}
		v.Revision = 1
		v.Epoch = 1
		v.Revoked = false
		v.EnforcementPending = false
		result.Grant = v
	case LedgerRevokeGrant:
		current, e := scanLedgerGrant(conn.QueryRowContext(ctx, `SELECT `+ledgerGrantColumns+` FROM access_grants WHERE id=?`, cmd.ID))
		if e != nil {
			if errors.Is(e, ErrLedgerNotFound) {
				return zero, ErrLedgerConflict
			}
			return zero, e
		}
		if current.Revision != cmd.ExpectedRevision {
			return zero, ErrLedgerConflict
		}
		if current.Revoked {
			result.Grant = current
			return result, nil
		}
		res, err = conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE id=? AND revision=? AND revoked=0`, now.UnixNano(), cmd.ID, cmd.ExpectedRevision)
		if err == nil {
			n, e := res.RowsAffected()
			if e != nil {
				return zero, e
			}
			if n != 1 {
				return zero, ErrLedgerConflict
			}
			result.Grant, err = scanLedgerGrant(conn.QueryRowContext(ctx, `SELECT `+ledgerGrantColumns+` FROM access_grants WHERE id=?`, cmd.ID))
		}
	case LedgerRevokeService:
		current, e := scanLedgerService(conn.QueryRowContext(ctx, `SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id=?`, cmd.ID))
		if e != nil {
			if errors.Is(e, ErrLedgerNotFound) {
				return zero, ErrLedgerConflict
			}
			return zero, e
		}
		if current.Revision != cmd.ExpectedRevision {
			return zero, ErrLedgerConflict
		}
		if current.Revoked {
			result.Service = current
			return result, nil
		}
		res, err = conn.ExecContext(ctx, `UPDATE private_services SET revoked=1,revision=revision+1 WHERE id=? AND revision=? AND revoked=0`, cmd.ID, cmd.ExpectedRevision)
		if err == nil {
			n, e := res.RowsAffected()
			if e != nil {
				return zero, e
			}
			if n != 1 {
				return zero, ErrLedgerConflict
			}
			_, err = conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE service_id=? AND revoked=0`, now.UnixNano(), cmd.ID)
			if err == nil {
				result.Service, err = scanLedgerService(conn.QueryRowContext(ctx, `SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id=?`, cmd.ID))
			}
		}
	case LedgerRevokeDevice:
		if cmd.ID == "" {
			return zero, ErrLedgerInvalid
		}
		_, err = conn.ExecContext(ctx, `INSERT OR IGNORE INTO private_ledger_device_tombstones(device_id,revoked_at) VALUES(?,?)`, cmd.ID, now.UnixNano())
		if err != nil {
			return zero, err
		}
		_, err = conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE revoked=0 AND service_id IN (SELECT id FROM private_services WHERE device_id=?)`, now.UnixNano(), cmd.ID)
		if err == nil {
			_, err = conn.ExecContext(ctx, `UPDATE private_services SET revoked=1,revision=revision+1 WHERE device_id=? AND revoked=0`, cmd.ID)
		}
	default:
		return zero, ErrLedgerInvalid
	}
	if err != nil {
		return zero, err
	}
	return result, nil
}

func (s *Ledger) mutateDirect(cmd LedgerCommand) (LedgerResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return LedgerResult{}, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return LedgerResult{}, err
	}
	done := false
	defer func() {
		if !done {
			_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		}
	}()
	now := s.now()
	result, err := s.mutateLedger(ctx, conn, cmd, now)
	if err != nil {
		return LedgerResult{}, err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return LedgerResult{}, err
	}
	done = true
	if cmd.Kind == LedgerCreateGrant {
		s.deadlines[cmd.Grant.ID] = now.Add(cmd.Grant.ExpiresAt.Sub(now))
	}
	return result, nil
}

func scanLedgerService(row interface{ Scan(...any) error }) (LedgerService, error) {
	var v LedgerService
	err := row.Scan(&v.ID, &v.DeviceID, &v.Name, &v.Target, &v.Revision, &v.Revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrLedgerNotFound
	}
	return v, err
}
func (s *Ledger) Service(id string) (LedgerService, error) {
	return scanLedgerService(s.db.QueryRow(`SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id=?`, id))
}
func (s *Ledger) ListServices(after string, limit int) ([]LedgerService, error) {
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, ErrLedgerInvalid
	}
	rows, err := s.db.Query(`SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id>? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LedgerService
	for rows.Next() {
		v, e := scanLedgerService(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
