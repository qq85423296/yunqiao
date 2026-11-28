package persist

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// RateError identifies the exceeded scope without exposing request secrets.
type RateError struct {
	Scope      string
	RetryAfter time.Duration
}

func (e *RateError) Error() string {
	return e.Scope + " exchange rate limit exceeded"
}

// CheckRate checks an enrollment lock, per-IP and global windows, then records
// one non-idempotent call. Legal idempotent retries are resolved before this.
func (s *Store) CheckRate(sourceIP, enrollmentID string, now time.Time, config RateConfig) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now = now.UTC()

	var lockedUntilNanos int64
	err = tx.QueryRow("SELECT locked_until FROM enrollments WHERE enrollment_id = ?",
		enrollmentID).Scan(&lockedUntilNanos)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		lockedUntil := fromNanos(lockedUntilNanos)
		if now.Before(lockedUntil) {
			return &RateError{Scope: "enrollment", RetryAfter: lockedUntil.Sub(now)}
		}
		if !lockedUntil.IsZero() {
			if _, err := tx.Exec(`
				UPDATE enrollments SET failed_attempts = 0, locked_until = 0
				WHERE enrollment_id = ?`, enrollmentID); err != nil {
				return err
			}
		}
	}

	window := config.IPWindow
	if config.GlobalWindow > window {
		window = config.GlobalWindow
	}
	if window > 0 {
		if _, err := tx.Exec("DELETE FROM rate_events WHERE occurred_at <= ?",
			now.Add(-window).UnixNano()); err != nil {
			return err
		}
	}
	if err := checkWindow(tx, "ip", sourceIP, now, config.IPLimit, config.IPWindow); err != nil {
		return err
	}
	if err := checkWindow(tx, "global", "", now, config.GlobalLimit, config.GlobalWindow); err != nil {
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO rate_events(source_ip, enrollment_id, occurred_at) VALUES (?, ?, ?)`,
		sourceIP, enrollmentID, now.UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}

func checkWindow(tx *sql.Tx, scope, sourceIP string, now time.Time, limit int, window time.Duration) error {
	if limit <= 0 || window <= 0 {
		return nil
	}
	cutoff := now.Add(-window).UnixNano()
	var count int
	var oldestNanos sql.NullInt64
	var row *sql.Row
	if scope == "ip" {
		row = tx.QueryRow(`
			SELECT COUNT(*), MIN(occurred_at) FROM rate_events
			WHERE source_ip = ? AND occurred_at > ?`, sourceIP, cutoff)
	} else {
		row = tx.QueryRow(`
			SELECT COUNT(*), MIN(occurred_at) FROM rate_events WHERE occurred_at > ?`, cutoff)
	}
	if err := row.Scan(&count, &oldestNanos); err != nil {
		return err
	}
	if count < limit {
		return nil
	}
	retryAfter := window
	if oldestNanos.Valid {
		retryAfter = time.Duration(oldestNanos.Int64-cutoff) * time.Nanosecond
		if retryAfter < 0 {
			retryAfter = 0
		}
	}
	return &RateError{Scope: scope, RetryAfter: retryAfter}
}

// RecordFailure increments consecutive enrollment failures and locks at the
// configured threshold. Unknown enrollments are audited but have no lock row.
func (s *Store) RecordFailure(enrollmentID string, now time.Time, config RateConfig, audit AuditEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var failures int
	err = tx.QueryRow("SELECT failed_attempts FROM enrollments WHERE enrollment_id = ?",
		enrollmentID).Scan(&failures)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		failures++
		var lockedUntil int64
		if config.EnrollmentFailureLimit > 0 && failures >= config.EnrollmentFailureLimit {
			lockedUntil = now.UTC().Add(config.EnrollmentLockout).UnixNano()
		}
		if _, err := tx.Exec(`
			UPDATE enrollments SET failed_attempts = ?, locked_until = ?
			WHERE enrollment_id = ?`, failures, lockedUntil, enrollmentID); err != nil {
			return err
		}
	}
	if err := appendAuditTx(tx, audit); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit exchange failure audit: %w", err)
	}
	return nil
}
