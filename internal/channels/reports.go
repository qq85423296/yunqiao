package channels

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"yunqiao/internal/syncmodel"
)

// DeviceProjection is the latest accepted observation for the registered agent
// boot. It is never populated by channel CRUD or configuration publication.
type DeviceProjection struct {
	DeviceID         string    `json:"device_id"`
	AgentBootID      string    `json:"agent_boot_id"`
	ReportSeq        uint64    `json:"report_seq"`
	ObservedRevision uint64    `json:"observed_revision"`
	EffectiveHash    string    `json:"effective_hash"`
	ApplyState       string    `json:"apply_state"`
	LastError        string    `json:"last_error"`
	ReportedAt       time.Time `json:"reported_at"`
}

// RegisterBoot establishes the current long-poll session. A different boot
// starts with no observed state and report sequence zero; registering the same
// boot is idempotent. Until this method is called, reports from another boot
// are retained as history but cannot replace the current projection.
func (s *Store) RegisterBoot(deviceID, agentBootID string) error {
	deviceID = strings.TrimSpace(deviceID)
	agentBootID = strings.TrimSpace(agentBootID)
	if deviceID == "" || agentBootID == "" {
		return fmt.Errorf("%w: device and agent boot IDs are required", ErrInvalidInput)
	}
	return s.transaction(func(conn *sql.Conn) error {
		_, err := conn.ExecContext(context.Background(), `
			INSERT INTO device_projection (
				device_id, agent_boot_id, report_seq, observed_revision,
				effective_hash, apply_state, last_error, reported_at
			) VALUES (?, ?, 0, 0, '', '', '', 0)
			ON CONFLICT(device_id) DO UPDATE SET
				agent_boot_id = excluded.agent_boot_id,
				report_seq = 0,
				observed_revision = 0,
				effective_hash = '',
				apply_state = '',
				last_error = '',
				reported_at = 0
			WHERE device_projection.agent_boot_id <> excluded.agent_boot_id`,
			deviceID, agentBootID,
		)
		return err
	})
}

// RecordReport always appends the complete report to history. Only a report
// from the current boot with a strictly larger ReportSeq updates the projection.
func (s *Store) RecordReport(report syncmodel.ApplyReport) (acceptedProjection bool, err error) {
	report.DeviceID = strings.TrimSpace(report.DeviceID)
	report.AgentBootID = strings.TrimSpace(report.AgentBootID)
	if report.DeviceID == "" || report.AgentBootID == "" || report.ReportSeq == 0 {
		return false, fmt.Errorf("%w: device ID, agent boot ID and positive report sequence are required", ErrInvalidInput)
	}
	if report.ReportSeq > math.MaxInt64 || report.DesiredRevision > math.MaxInt64 || report.ObservedRevision > math.MaxInt64 {
		return false, fmt.Errorf("%w: report integer exceeds SQLite range", ErrInvalidInput)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return false, fmt.Errorf("encode apply report: %w", err)
	}
	err = s.transaction(func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(context.Background(), `
			INSERT INTO apply_reports (
				device_id, agent_boot_id, report_seq, attempt_id,
				desired_revision, observed_revision, report_json, received_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			report.DeviceID, report.AgentBootID, int64(report.ReportSeq),
			report.AttemptID, int64(report.DesiredRevision), int64(report.ObservedRevision),
			encoded, timeNanos(s.now().UTC()),
		); err != nil {
			return err
		}
		projection, err := getProjection(conn, report.DeviceID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		acceptedProjection = errors.Is(err, ErrNotFound) ||
			(projection.AgentBootID == report.AgentBootID && report.ReportSeq > projection.ReportSeq)
		if !acceptedProjection {
			return nil
		}
		_, err = conn.ExecContext(context.Background(), `
			INSERT INTO device_projection (
				device_id, agent_boot_id, report_seq, observed_revision,
				effective_hash, apply_state, last_error, reported_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id) DO UPDATE SET
				agent_boot_id = excluded.agent_boot_id,
				report_seq = excluded.report_seq,
				observed_revision = excluded.observed_revision,
				effective_hash = excluded.effective_hash,
				apply_state = excluded.apply_state,
				last_error = excluded.last_error,
				reported_at = excluded.reported_at`,
			report.DeviceID, report.AgentBootID, int64(report.ReportSeq),
			int64(report.ObservedRevision), report.EffectiveHash, report.ApplyState,
			report.LastError, timeNanos(report.ReportedAt),
		)
		return err
	})
	return acceptedProjection, err
}

// Projection returns the current accepted observation for a device.
func (s *Store) Projection(deviceID string) (DeviceProjection, error) {
	if strings.TrimSpace(deviceID) == "" {
		return DeviceProjection{}, fmt.Errorf("%w: device ID is required", ErrInvalidInput)
	}
	if s == nil || s.db == nil {
		return DeviceProjection{}, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return DeviceProjection{}, err
	}
	defer conn.Close()
	return getProjection(conn, deviceID)
}

// ListReports returns complete apply reports newest first. deviceID is
// required to avoid accidentally exposing another device's status. A
// non-positive limit returns all history.
func (s *Store) ListReports(deviceID string, limit int) ([]syncmodel.ApplyReport, error) {
	if strings.TrimSpace(deviceID) == "" {
		return nil, fmt.Errorf("%w: device ID is required", ErrInvalidInput)
	}
	if s == nil || s.db == nil {
		return nil, sql.ErrConnDone
	}
	query := "SELECT report_json FROM apply_reports WHERE device_id = ? ORDER BY id DESC"
	args := []interface{}{deviceID}
	if limit > 0 {
		query += " LIMIT ?"
		args = append(args, limit)
	}
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reports := make([]syncmodel.ApplyReport, 0)
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return nil, err
		}
		var report syncmodel.ApplyReport
		if err := json.Unmarshal(encoded, &report); err != nil {
			return nil, fmt.Errorf("decode stored apply report: %w", err)
		}
		reports = append(reports, report)
	}
	return reports, rows.Err()
}

func getProjection(conn *sql.Conn, deviceID string) (DeviceProjection, error) {
	var projection DeviceProjection
	var reportSeq, observedRevision, reportedAt int64
	err := conn.QueryRowContext(context.Background(), `
		SELECT device_id, agent_boot_id, report_seq, observed_revision,
		       effective_hash, apply_state, last_error, reported_at
		FROM device_projection WHERE device_id = ?`, deviceID).Scan(
		&projection.DeviceID, &projection.AgentBootID, &reportSeq,
		&observedRevision, &projection.EffectiveHash, &projection.ApplyState,
		&projection.LastError, &reportedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceProjection{}, ErrNotFound
	}
	if err != nil {
		return DeviceProjection{}, err
	}
	projection.ReportSeq = uint64(reportSeq)
	projection.ObservedRevision = uint64(observedRevision)
	projection.ReportedAt = fromNanos(reportedAt)
	return projection, nil
}
