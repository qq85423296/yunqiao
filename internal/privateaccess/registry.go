package privateaccess

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strconv"
	"strings"
)

const (
	EndpointProvider = "provider"
	EndpointVisitor  = "visitor"
)

type ExperimentalEndpoint struct {
	Role, DeviceID, ClientID, OwnerID     string
	PrivatePreview, Experimental, Revoked bool
	Revision                              int64
}

// RegisterExperimentalEndpoint records an already verified binding. Only a trusted
// manager that has authenticated the device, verified ownership and private_preview
// capability, and explicitly opted in to the experiment may call it. This method
// does not authenticate a device, authorize an actor, or store device secrets.
func (s *Ledger) RegisterExperimentalEndpoint(v ExperimentalEndpoint) error {
	if strings.TrimSpace(v.DeviceID) == "" || strings.TrimSpace(v.OwnerID) == "" || !v.PrivatePreview || !v.Experimental || v.Revoked || v.Revision != 0 || (v.Role == EndpointProvider && v.ClientID != "") || (v.Role == EndpointVisitor && strings.TrimSpace(v.ClientID) == "") || (v.Role != EndpointProvider && v.Role != EndpointVisitor) {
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
	var count int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_ledger_device_tombstones WHERE device_id=?`, v.DeviceID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrLedgerConflict
	}
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints WHERE device_id=? AND owner_id<>?`, v.DeviceID, v.OwnerID).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return ErrLedgerConflict
	}
	// Bindings, including revoked ones, cannot be changed or resurrected.
	if v.Role == EndpointProvider {
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints WHERE role='provider' AND device_id=?`, v.DeviceID).Scan(&count)
	} else {
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints WHERE role='visitor' AND client_id=?`, v.ClientID).Scan(&count)
	}
	if err != nil {
		return err
	}
	if count != 0 {
		return ErrLedgerConflict
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO private_experimental_endpoints(role,device_id,client_id,owner_id,private_preview,experimental) VALUES(?,?,?,?,1,1)`, v.Role, v.DeviceID, v.ClientID, v.OwnerID)
	if err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `COMMIT`); err != nil {
		return err
	}
	done = true
	return nil
}
func scanEndpoint(row interface{ Scan(...any) error }) (ExperimentalEndpoint, error) {
	var v ExperimentalEndpoint
	err := row.Scan(&v.Role, &v.DeviceID, &v.ClientID, &v.OwnerID, &v.PrivatePreview, &v.Experimental, &v.Revoked, &v.Revision)
	if errors.Is(err, sql.ErrNoRows) {
		return v, ErrLedgerNotFound
	}
	return v, err
}

// ExperimentalEndpointByID uses device ID for providers and client ID for visitors.
func (s *Ledger) ExperimentalEndpointByID(role, id string) (ExperimentalEndpoint, error) {
	if role != EndpointProvider && role != EndpointVisitor || id == "" {
		return ExperimentalEndpoint{}, ErrLedgerInvalid
	}
	return scanEndpoint(s.db.QueryRow(`SELECT role,device_id,client_id,owner_id,private_preview,experimental,revoked,revision FROM private_experimental_endpoints WHERE role=? AND ((role='provider' AND device_id=?) OR (role='visitor' AND client_id=?))`, role, id, id))
}

// ListExperimentalEndpoints returns registry records, including revoked entries.
func (s *Ledger) ListExperimentalEndpoints() ([]ExperimentalEndpoint, error) {
	rows, err := s.db.Query(`SELECT role,device_id,client_id,owner_id,private_preview,experimental,revoked,revision FROM private_experimental_endpoints ORDER BY role,device_id,client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExperimentalEndpoint
	for rows.Next() {
		v, e := scanEndpoint(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// RevokeExperimentalEndpoint revokes the device and all bindings and grants on it.
func (s *Ledger) RevokeExperimentalEndpoint(role, id string) error {
	v, err := s.ExperimentalEndpointByID(role, id)
	if err != nil {
		return err
	}
	return s.RevokeDevice(v.DeviceID)
}

// OwnerServices and OwnerGrants return only registered resources owned by owner.
// They are low-level ID-keyset queries, not the API's signed snapshot pagination.
func (s *Ledger) OwnerServices(owner, after string, limit int) ([]LedgerService, error) {
	if strings.TrimSpace(owner) == "" {
		return nil, ErrLedgerInvalid
	}
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, ErrLedgerInvalid
	}
	rows, err := s.db.Query(`SELECT s.id,s.device_id,s.name,s.target,s.revision,s.revoked FROM private_services s JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id WHERE p.owner_id=? AND s.id>? ORDER BY s.id LIMIT ?`, owner, after, limit)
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
func (s *Ledger) OwnerGrants(owner, after string, limit int) ([]LedgerGrant, error) {
	if strings.TrimSpace(owner) == "" {
		return nil, ErrLedgerInvalid
	}
	if limit == 0 {
		limit = 50
	}
	if limit < 1 || limit > 200 {
		return nil, ErrLedgerInvalid
	}
	rows, err := s.db.Query(`SELECT g.id,g.service_id,g.client_id,g.secret_ref,g.expires_at,g.epoch,g.revision,g.revoked,g.enforcement_pending,g.provider_credential_ref,g.visitor_credential_ref FROM access_grants g JOIN private_services s ON s.id=g.service_id JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id JOIN private_experimental_endpoints v ON v.role='visitor' AND v.client_id=g.client_id WHERE p.owner_id=? AND v.owner_id=p.owner_id AND g.id>? ORDER BY g.id LIMIT ?`, owner, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LedgerGrant
	for rows.Next() {
		v, e := scanLedgerGrant(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Ledger) OwnerService(owner, id string) (LedgerService, error) {
	if strings.TrimSpace(owner) == "" || id == "" {
		return LedgerService{}, ErrLedgerInvalid
	}
	return scanLedgerService(s.db.QueryRow(`SELECT s.id,s.device_id,s.name,s.target,s.revision,s.revoked FROM private_services s JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id WHERE p.owner_id=? AND s.id=?`, owner, id))
}
func (s *Ledger) OwnerGrant(owner, id string) (LedgerGrant, error) {
	if strings.TrimSpace(owner) == "" || id == "" {
		return LedgerGrant{}, ErrLedgerInvalid
	}
	return scanLedgerGrant(s.db.QueryRow(`SELECT g.id,g.service_id,g.client_id,g.secret_ref,g.expires_at,g.epoch,g.revision,g.revoked,g.enforcement_pending,g.provider_credential_ref,g.visitor_credential_ref FROM access_grants g JOIN private_services s ON s.id=g.service_id JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id JOIN private_experimental_endpoints v ON v.role='visitor' AND v.client_id=g.client_id WHERE p.owner_id=? AND v.owner_id=p.owner_id AND g.id=?`, owner, id))
}

// Check ownership before idempotency lookup, including for replay after revocation.
func validateStrictOwner(ctx context.Context, conn *sql.Conn, owner string, cmd LedgerCommand) error {
	var count int
	var err error
	switch cmd.Kind {
	case LedgerCreateService:
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints WHERE role='provider' AND device_id=? AND owner_id=?`, cmd.Service.DeviceID, owner).Scan(&count)
	case LedgerCreateGrant:
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_services s JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id JOIN private_experimental_endpoints v ON v.role='visitor' AND v.client_id=? WHERE s.id=? AND p.owner_id=? AND v.owner_id=p.owner_id`, cmd.Grant.ClientID, cmd.Grant.ServiceID, owner).Scan(&count)
	default:
		return validateStrict(ctx, conn, owner, cmd)
	}
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrLedgerConflict
	}
	return nil
}

func validateStrict(ctx context.Context, conn *sql.Conn, owner string, cmd LedgerCommand) error {
	var count int
	switch cmd.Kind {
	case LedgerCreateService:
		host, port, err := net.SplitHostPort(cmd.Service.Target)
		if err != nil || net.ParseIP(host) == nil {
			return ErrLedgerInvalid
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ErrLedgerInvalid
		}
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints e WHERE e.role='provider' AND e.device_id=? AND e.owner_id=? AND e.revoked=0 AND e.private_preview=1 AND e.experimental=1 AND NOT EXISTS (SELECT 1 FROM private_ledger_device_tombstones t WHERE t.device_id=e.device_id)`, cmd.Service.DeviceID, owner).Scan(&count)
		if err != nil {
			return err
		}
	case LedgerCreateGrant:
		if cmd.ExpectedServiceRevision <= 0 {
			return ErrLedgerInvalid
		}
		var target string
		err := conn.QueryRowContext(ctx, `SELECT target FROM private_services WHERE id=?`, cmd.Grant.ServiceID).Scan(&target)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLedgerConflict
		}
		if err != nil {
			return err
		}
		host, port, err := net.SplitHostPort(target)
		if err != nil || net.ParseIP(host) == nil {
			return ErrLedgerInvalid
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ErrLedgerInvalid
		}
		err = conn.QueryRowContext(ctx, `SELECT count(*) FROM private_services s JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id JOIN private_experimental_endpoints v ON v.role='visitor' AND v.client_id=? WHERE s.id=? AND s.revoked=0 AND p.owner_id=? AND v.owner_id=p.owner_id AND p.revoked=0 AND v.revoked=0 AND p.private_preview=1 AND v.private_preview=1 AND p.experimental=1 AND v.experimental=1 AND NOT EXISTS (SELECT 1 FROM private_ledger_device_tombstones t WHERE t.device_id IN (p.device_id,v.device_id))`, cmd.Grant.ClientID, cmd.Grant.ServiceID, owner).Scan(&count)
		if err != nil {
			return err
		}
	case LedgerRevokeService:
		err := conn.QueryRowContext(ctx, `SELECT count(*) FROM private_services s JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id WHERE s.id=? AND p.owner_id=?`, cmd.ID, owner).Scan(&count)
		if err != nil {
			return err
		}
	case LedgerRevokeGrant:
		err := conn.QueryRowContext(ctx, `SELECT count(*) FROM access_grants g JOIN private_services s ON s.id=g.service_id JOIN private_experimental_endpoints p ON p.role='provider' AND p.device_id=s.device_id JOIN private_experimental_endpoints v ON v.role='visitor' AND v.client_id=g.client_id WHERE g.id=? AND p.owner_id=? AND v.owner_id=p.owner_id`, cmd.ID, owner).Scan(&count)
		if err != nil {
			return err
		}
	case LedgerRevokeDevice:
		err := conn.QueryRowContext(ctx, `SELECT count(*) FROM private_experimental_endpoints WHERE device_id=? AND owner_id=? AND NOT EXISTS (SELECT 1 FROM private_experimental_endpoints x WHERE x.device_id=? AND x.owner_id<>?)`, cmd.ID, owner, cmd.ID, owner).Scan(&count)
		if err != nil {
			return err
		}
		if count > 0 {
			return nil
		}
	default:
		return ErrLedgerInvalid
	}
	if count != 1 {
		return ErrLedgerConflict
	}
	return nil
}
