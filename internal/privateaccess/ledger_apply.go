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
	// ExpectedServiceRevision is required for StrictApply grant creation.
	ExpectedServiceRevision int64 `json:",omitempty"`
}
type LedgerResult struct {
	OperationID string
	Service     LedgerService
	Grant       LedgerGrant
}

// LedgerStoredResponse is the exact sanitized HTTP snapshot committed with a
// mutation. Body is already a complete JSON response and is not rendered again
// during an idempotent replay.
type LedgerStoredResponse struct {
	Status int             `json:"status"`
	ETag   string          `json:"etag"`
	Body   json.RawMessage `json:"body"`
}

// Bytes, rather than an embedded RawMessage, are persisted so insignificant
// whitespace and the trailing newline in the original HTTP body survive replay.
type ledgerPersistedResponse struct {
	Status int    `json:"status"`
	ETag   string `json:"etag"`
	Body   []byte `json:"body"`
}

type ledgerStoredResult struct {
	LedgerResult
	Response *ledgerPersistedResponse `json:"response,omitempty"`
}

func (r *ledgerPersistedResponse) response() LedgerStoredResponse {
	return LedgerStoredResponse{Status: r.Status, ETag: r.ETag, Body: append(json.RawMessage(nil), r.Body...)}
}

// Apply is a low-level compatibility interface; it does not validate identities or
// experimental registration and must not be used directly by an API.
func (s *Ledger) Apply(op LedgerOperation, cmd LedgerCommand) (LedgerResult, error) {
	return s.apply(op, cmd, "", false)
}

// StrictApply checks registered endpoints inside the mutation transaction. The caller
// must authenticate and authorize the actor and owner before invoking it.
func (s *Ledger) StrictApply(owner string, op LedgerOperation, cmd LedgerCommand) (LedgerResult, error) {
	if strings.TrimSpace(owner) == "" {
		return LedgerResult{}, ErrLedgerInvalid
	}
	return s.apply(op, cmd, owner, true)
}

// StrictApplyWithResponse additionally persists the exact HTTP response in the
// same transaction as the business mutation and idempotency record. render runs
// only for a new mutation, after that mutation and before its operation record
// is inserted. A replay returns the stored snapshot without invoking render.
// A legacy operation without a response snapshot returns ErrLedgerConflict.
func (s *Ledger) StrictApplyWithResponse(owner string, op LedgerOperation, cmd LedgerCommand, render func(LedgerResult) (LedgerStoredResponse, error)) (LedgerResult, LedgerStoredResponse, error) {
	if strings.TrimSpace(owner) == "" || render == nil {
		return LedgerResult{}, LedgerStoredResponse{}, ErrLedgerInvalid
	}
	var response LedgerStoredResponse
	result, err := s.applyInternal(op, cmd, owner, true, render, &response)
	return result, response, err
}

func (s *Ledger) apply(op LedgerOperation, cmd LedgerCommand, owner string, strict bool) (LedgerResult, error) {
	return s.applyInternal(op, cmd, owner, strict, nil, nil)
}

func (s *Ledger) applyInternal(op LedgerOperation, cmd LedgerCommand, owner string, strict bool, render func(LedgerResult) (LedgerStoredResponse, error), responseOut *LedgerStoredResponse) (LedgerResult, error) {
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
	if strict {
		if err = validateStrictOwner(ctx, conn, owner, cmd); err != nil {
			return zero, err
		}
	}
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
		var stored ledgerStoredResult
		if err = json.Unmarshal([]byte(raw), &stored); err != nil {
			return LedgerResult{}, err
		}
		if render != nil {
			if stored.Response == nil || responseOut == nil {
				return zero, ErrLedgerConflict
			}
			*responseOut = stored.Response.response()
		}
		return stored.LedgerResult, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return zero, err
	}
	if strict {
		if err = validateStrict(ctx, conn, owner, cmd); err != nil {
			return zero, err
		}
	}
	result, err := s.mutateLedger(ctx, conn, cmd, now)
	if err != nil {
		return zero, err
	}
	result.OperationID = op.OperationID
	stored := ledgerStoredResult{LedgerResult: result}
	var rendered *LedgerStoredResponse
	if render != nil {
		response, renderErr := render(result)
		if renderErr != nil {
			return zero, renderErr
		}
		if response.Status < 100 || response.Status > 599 || !json.Valid(response.Body) {
			return zero, ErrLedgerInvalid
		}
		rendered = &response
		stored.Response = &ledgerPersistedResponse{Status: response.Status, ETag: response.ETag, Body: append([]byte(nil), response.Body...)}
	}
	encoded, err := json.Marshal(stored)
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
	if rendered != nil && responseOut != nil {
		responseOut.Status = rendered.Status
		responseOut.ETag = rendered.ETag
		responseOut.Body = append(json.RawMessage(nil), rendered.Body...)
	}
	if cmd.Kind == LedgerCreateGrant {
		s.deadlines[cmd.Grant.ID] = now.Add(cmd.Grant.ExpiresAt.Sub(now))
	}
	return result, nil
}

type ledgerExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// RevokeDeviceInTx applies the private-ledger portion of a device revocation in
// the caller's SQLite transaction. It neither begins nor commits that
// transaction. Callers must roll back their related public-device changes when
// this function returns an error, including when the schema is incomplete.
func RevokeDeviceInTx(ctx context.Context, tx *sql.Tx, deviceID string, now time.Time) error {
	if ctx == nil || tx == nil {
		return ErrLedgerInvalid
	}
	return revokeDeviceInTransaction(ctx, tx, deviceID, now)
}

func revokeDeviceInTransaction(ctx context.Context, exec ledgerExecutor, deviceID string, now time.Time) error {
	if strings.TrimSpace(deviceID) == "" || now.IsZero() {
		return ErrLedgerInvalid
	}
	// Fence both sides of every grant: services hosted by this provider and
	// grants held by visitors registered on this device. Before any private write,
	// validate every active counter that the statements below will increment.
	// SQLite would otherwise promote MaxInt64+1 to REAL and could commit it.
	const targetScope = `(service_id IN (SELECT id FROM private_services WHERE device_id=?) OR client_id IN (SELECT client_id FROM private_experimental_endpoints WHERE role='visitor' AND device_id=?))`
	checks := []struct {
		query string
		args  []any
	}{
		{`SELECT count(*) FROM access_grants WHERE revoked=0 AND ` + targetScope + ` AND (typeof(epoch)<>'integer' OR epoch<1 OR epoch>=9223372036854775807 OR typeof(revision)<>'integer' OR revision<1 OR revision>=9223372036854775807)`, []any{deviceID, deviceID}},
		{`SELECT count(*) FROM private_experimental_endpoints WHERE device_id=? AND revoked=0 AND (typeof(revision)<>'integer' OR revision<1 OR revision>=9223372036854775807)`, []any{deviceID}},
		{`SELECT count(*) FROM private_services WHERE device_id=? AND revoked=0 AND (typeof(revision)<>'integer' OR revision<1 OR revision>=9223372036854775807)`, []any{deviceID}},
		{`SELECT count(*) FROM private_relay_instances WHERE device_id=? AND revoked=0 AND (typeof(generation)<>'integer' OR generation<1 OR generation>=9223372036854775807 OR typeof(revocation_epoch)<>'integer' OR revocation_epoch<1 OR revocation_epoch>=9223372036854775807)`, []any{deviceID}},
	}
	for _, check := range checks {
		var invalid int
		if err := exec.QueryRowContext(ctx, check.query, check.args...).Scan(&invalid); err != nil {
			return err
		}
		if invalid != 0 {
			return ErrLedgerConflict
		}
	}
	if _, err := exec.ExecContext(ctx, `INSERT OR IGNORE INTO private_ledger_device_tombstones(device_id,revoked_at) VALUES(?,?)`, deviceID, now.UnixNano()); err != nil {
		return err
	}
	if _, err := exec.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE revoked=0 AND `+targetScope, now.UnixNano(), deviceID, deviceID); err != nil {
		return err
	}
	if err := fencePrivateRelayInstances(ctx, exec, deviceID, now); err != nil {
		return err
	}
	if _, err := exec.ExecContext(ctx, `UPDATE private_experimental_endpoints SET revoked=1,revision=revision+1 WHERE device_id=? AND revoked=0`, deviceID); err != nil {
		return err
	}
	if _, err := exec.ExecContext(ctx, `UPDATE private_services SET revoked=1,revision=revision+1 WHERE device_id=? AND revoked=0`, deviceID); err != nil {
		return err
	}
	return nil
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
		if v.ID == "" || v.ServiceID == "" || v.ClientID == "" || !validPrivateCredentialRef(v.SecretRef) || !validPrivateCredentialRef(v.ProviderCredentialRef) || !validPrivateCredentialRef(v.VisitorCredentialRef) || v.SecretRef == v.ProviderCredentialRef || v.SecretRef == v.VisitorCredentialRef || v.ProviderCredentialRef == v.VisitorCredentialRef || !v.ExpiresAt.After(now) {
			return zero, ErrLedgerInvalid
		}
		if cmd.ExpectedServiceRevision < 0 {
			return zero, ErrLedgerInvalid
		}
		used, e := credentialReferencesInUse(ctx, conn, [3]string{v.SecretRef, v.ProviderCredentialRef, v.VisitorCredentialRef})
		if e != nil {
			return zero, e
		}
		if used {
			return zero, ErrLedgerConflict
		}
		res, err = conn.ExecContext(ctx, `INSERT INTO access_grants(id,service_id,client_id,secret_ref,provider_credential_ref,visitor_credential_ref,expires_at,epoch,revision) SELECT ?,id,?,?,?,?,?,1,1 FROM private_services WHERE id=? AND revoked=0 AND (?=0 OR revision=?) AND NOT EXISTS (SELECT 1 FROM private_ledger_device_tombstones WHERE device_id=private_services.device_id) AND NOT EXISTS (SELECT 1 FROM private_experimental_endpoints e LEFT JOIN private_ledger_device_tombstones t ON t.device_id=e.device_id WHERE e.role='visitor' AND e.client_id=? AND (e.revoked=1 OR t.device_id IS NOT NULL))`, v.ID, v.ClientID, v.SecretRef, v.ProviderCredentialRef, v.VisitorCredentialRef, v.ExpiresAt.UTC().UnixNano(), v.ServiceID, cmd.ExpectedServiceRevision, cmd.ExpectedServiceRevision, v.ClientID)
		if err == nil {
			n, e := res.RowsAffected()
			if e != nil {
				return zero, e
			}
			if n != 1 {
				if cmd.ExpectedServiceRevision != 0 {
					return zero, ErrLedgerConflict
				}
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
		res, err = conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE id=? AND revision=? AND revoked=0 AND typeof(epoch)='integer' AND epoch>=1 AND epoch<9223372036854775807 AND typeof(revision)='integer' AND revision>=1 AND revision<9223372036854775807`, now.UnixNano(), cmd.ID, cmd.ExpectedRevision)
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
			_, err = conn.ExecContext(ctx, `UPDATE access_grants SET revoked=1,enforcement_pending=1,epoch=epoch+1,revision=revision+1,revoked_at=? WHERE service_id=? AND revoked=0 AND typeof(epoch)='integer' AND epoch>=1 AND epoch<9223372036854775807 AND typeof(revision)='integer' AND revision>=1 AND revision<9223372036854775807`, now.UnixNano(), cmd.ID)
			if err == nil {
				var remaining int
				err = conn.QueryRowContext(ctx, `SELECT count(*) FROM access_grants WHERE service_id=? AND revoked=0`, cmd.ID).Scan(&remaining)
				if err == nil && remaining != 0 {
					err = ErrLedgerConflict
				}
			}
			if err == nil {
				result.Service, err = scanLedgerService(conn.QueryRowContext(ctx, `SELECT id,device_id,name,target,revision,revoked FROM private_services WHERE id=?`, cmd.ID))
			}
		}
	case LedgerRevokeDevice:
		err = revokeDeviceInTransaction(ctx, conn, cmd.ID, now)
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
