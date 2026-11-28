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
	"unicode"

	"yunqiao/internal/syncmodel"
)

const (
	TaskQueued    = "queued"
	TaskLeased    = "leased"
	TaskRunning   = "running"
	TaskSucceeded = "succeeded"
	TaskFailed    = "failed"
	TaskTimeout   = "timeout"
	TaskCancelled = "cancelled"

	CheckPass       = "pass"
	CheckFail       = "fail"
	CheckUnverified = "unverified"
	CheckNotRun     = "not_run"
	CheckStale      = "stale"
)

// DiagnosticTask adds durable lease state to the connector-facing model.
type DiagnosticTask struct {
	syncmodel.DiagnosticTask
	Status      string `json:"status"`
	AgentBootID string `json:"agent_boot_id,omitempty"`
}

// StoredDiagnosticResult is one idempotent task/observer/stage evidence row.
type StoredDiagnosticResult struct {
	TaskID     string          `json:"task_id"`
	ChannelID  string          `json:"channel_id"`
	Attempt    int             `json:"attempt"`
	Check      syncmodel.Check `json:"check"`
	Late       bool            `json:"late"`
	ReceivedAt time.Time       `json:"received_at"`
}

// StageSummary aggregates evidence without hiding its independent observers.
type StageSummary struct {
	Stage   int                      `json:"stage"`
	Status  string                   `json:"status"`
	Results []StoredDiagnosticResult `json:"results"`
}

// DiagnosticSummary always contains five stages. Missing stages 1-4 are
// not_run; missing or non-external stage 5 evidence is unverified.
type DiagnosticSummary struct {
	Task   DiagnosticTask `json:"task"`
	Status string         `json:"status"`
	Stages []StageSummary `json:"stages"`
}

// CreateTask creates a queued, recoverable task. Attempt defaults to one and
// CreatedAt defaults to the store clock; lease and timeout remain explicit.
func (s *Store) CreateTask(task DiagnosticTask) error {
	task.TaskID = strings.TrimSpace(task.TaskID)
	task.DeviceID = strings.TrimSpace(task.DeviceID)
	task.ChannelID = strings.TrimSpace(task.ChannelID)
	task.Type = strings.TrimSpace(task.Type)
	if task.Type == "" {
		task.Type = "channel_path"
	}
	if task.Attempt == 0 {
		task.Attempt = 1
	}
	if task.CreatedAt.IsZero() {
		task.CreatedAt = s.now().UTC()
	} else {
		task.CreatedAt = task.CreatedAt.UTC()
	}
	if task.Status == "" {
		task.Status = TaskQueued
	}
	if task.TaskID == "" || task.DeviceID == "" || task.ChannelID == "" ||
		task.Attempt < 1 || task.TimeoutSeconds < 1 || task.Status != TaskQueued {
		return fmt.Errorf("%w: invalid diagnostic task identity, attempt, timeout or initial status", ErrInvalidInput)
	}
	if task.LeaseExpiresAt.IsZero() || !task.LeaseExpiresAt.After(task.CreatedAt) {
		return fmt.Errorf("%w: diagnostic lease must be after creation", ErrInvalidInput)
	}
	if int64(task.TimeoutSeconds) > math.MaxInt64/int64(time.Second) ||
		timeNanos(task.CreatedAt) > math.MaxInt64-int64(task.TimeoutSeconds)*int64(time.Second) {
		return fmt.Errorf("%w: diagnostic timeout exceeds SQLite timestamp range", ErrInvalidInput)
	}
	task.LeaseExpiresAt = task.LeaseExpiresAt.UTC()
	now := s.now().UTC()
	return s.transaction(func(conn *sql.Conn) error {
		_, err := conn.ExecContext(context.Background(), `
			INSERT INTO diagnostic_tasks (
				task_id, type, device_id, channel_id, attempt, lease_expires_at,
				timeout_seconds, status, agent_boot_id, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?)`,
			task.TaskID, task.Type, task.DeviceID, task.ChannelID, task.Attempt,
			timeNanos(task.LeaseExpiresAt), task.TimeoutSeconds, task.Status,
			timeNanos(task.CreatedAt), timeNanos(now),
		)
		return err
	})
}

// ListPending returns work eligible for leasing by a device's long poll:
// queued tasks and leased/running tasks whose lease expired. Total-deadline
// expiration is persisted before the query. Current live leases are omitted.
func (s *Store) ListPending(deviceID string) ([]DiagnosticTask, error) {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		return nil, fmt.Errorf("%w: device ID is required", ErrInvalidInput)
	}
	tasks := make([]DiagnosticTask, 0)
	err := s.transaction(func(conn *sql.Conn) error {
		now := s.now().UTC()
		if _, err := expireTasks(conn, now); err != nil {
			return err
		}
		rows, err := conn.QueryContext(context.Background(), `
			SELECT `+taskColumns+` FROM diagnostic_tasks
			WHERE device_id = ? AND (
				status = 'queued' OR
				(status IN ('leased', 'running') AND lease_expires_at <= ?)
			) ORDER BY created_at, task_id`, deviceID, timeNanos(now))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			task, err := scanTask(rows)
			if err != nil {
				return err
			}
			tasks = append(tasks, task)
		}
		return rows.Err()
	})
	return tasks, err
}

// LeaseTask binds a task to agentBootID. The first lease retains the creation
// attempt; recovery after expiration increments it. A live lease is returned
// idempotently only to its owning boot.
func (s *Store) LeaseTask(taskID, agentBootID string, lease time.Duration) (DiagnosticTask, error) {
	taskID = strings.TrimSpace(taskID)
	agentBootID = strings.TrimSpace(agentBootID)
	if taskID == "" || agentBootID == "" || lease <= 0 {
		return DiagnosticTask{}, fmt.Errorf("%w: task, boot and positive lease are required", ErrInvalidInput)
	}
	var leased DiagnosticTask
	err := s.transaction(func(conn *sql.Conn) error {
		now := s.now().UTC()
		if _, err := expireTasks(conn, now); err != nil {
			return err
		}
		task, err := getTask(conn, taskID)
		if err != nil {
			return err
		}
		if terminalTask(task.Status) {
			leased = task
			return ErrTaskComplete
		}
		liveLease := task.Status != TaskQueued && now.Before(task.LeaseExpiresAt)
		if liveLease {
			if task.AgentBootID != agentBootID {
				return ErrTaskLeased
			}
			leased = task
			return nil
		}
		if task.Status != TaskQueued {
			task.Attempt++
		}
		expiresAt := now.Add(lease)
		if deadline := task.CreatedAt.Add(time.Duration(task.TimeoutSeconds) * time.Second); expiresAt.After(deadline) {
			expiresAt = deadline
		}
		task.AgentBootID = agentBootID
		task.LeaseExpiresAt = expiresAt
		task.Status = TaskLeased
		if _, err := conn.ExecContext(context.Background(), `
			UPDATE diagnostic_tasks SET attempt = ?, lease_expires_at = ?,
				status = ?, agent_boot_id = ?, updated_at = ? WHERE task_id = ?`,
			task.Attempt, timeNanos(task.LeaseExpiresAt), task.Status,
			task.AgentBootID, timeNanos(now), task.TaskID,
		); err != nil {
			return err
		}
		leased = task
		return nil
	})
	return leased, err
}

// ExpireTasks marks tasks whose total timeout elapsed. Lease expiration alone
// makes a task re-leaseable and makes subsequent evidence late.
func (s *Store) ExpireTasks() (int, error) {
	var expired int
	err := s.transaction(func(conn *sql.Conn) error {
		count, err := expireTasks(conn, s.now().UTC())
		expired = count
		return err
	})
	return expired, err
}

// CompleteTask records an explicit terminal orchestration decision. Late
// evidence remains available but never changes this status.
func (s *Store) CompleteTask(taskID string, status string) error {
	if status != TaskSucceeded && status != TaskFailed && status != TaskCancelled {
		return fmt.Errorf("%w: terminal status must be succeeded, failed or cancelled", ErrInvalidInput)
	}
	return s.transaction(func(conn *sql.Conn) error {
		if _, err := getTask(conn, taskID); err != nil {
			return err
		}
		_, err := conn.ExecContext(context.Background(), `
			UPDATE diagnostic_tasks SET status = ?, updated_at = ?
			WHERE task_id = ? AND status NOT IN ('succeeded', 'failed', 'timeout', 'cancelled')`,
			status, timeNanos(s.now().UTC()), taskID,
		)
		return err
	})
}

// RecordResult stores checks idempotently by task/observer/stage. The boolean
// reports whether at least one evidence row was inserted or replaced. Late
// evidence never replaces an on-time result or changes a task conclusion.
func (s *Store) RecordResult(result syncmodel.DiagnosticResult) (bool, error) {
	result.TaskID = strings.TrimSpace(result.TaskID)
	result.ChannelID = strings.TrimSpace(result.ChannelID)
	if result.TaskID == "" || result.ChannelID == "" || len(result.Checks) == 0 {
		return false, fmt.Errorf("%w: diagnostic task, channel and checks are required", ErrInvalidInput)
	}
	normalized := make([]syncmodel.Check, len(result.Checks))
	seen := make(map[string]struct{}, len(result.Checks))
	for index, check := range result.Checks {
		check.Observer = strings.TrimSpace(check.Observer)
		check.Source = strings.TrimSpace(check.Source)
		if err := validateCheck(check); err != nil {
			return false, err
		}
		key := fmt.Sprintf("%s\x00%d", check.Observer, check.Stage)
		if _, exists := seen[key]; exists {
			return false, fmt.Errorf("%w: duplicate observer/stage in one result", ErrInvalidInput)
		}
		seen[key] = struct{}{}
		normalized[index] = normalizeExternalCheck(check)
	}
	accepted := false
	err := s.transaction(func(conn *sql.Conn) error {
		task, err := getTask(conn, result.TaskID)
		if err != nil {
			return err
		}
		if task.ChannelID != result.ChannelID {
			return fmt.Errorf("%w: result channel does not match task", ErrInvalidInput)
		}
		now := s.now().UTC()
		late := result.Late || !now.Before(task.LeaseExpiresAt) || terminalTask(task.Status)
		for _, check := range normalized {
			encoded, err := json.Marshal(check)
			if err != nil {
				return err
			}
			write, err := conn.ExecContext(context.Background(), `
				INSERT INTO diagnostic_results (
					task_id, channel_id, attempt, observer, stage, source,
					observed_at, status, check_json, late, received_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(task_id, observer, stage) DO UPDATE SET
					channel_id = excluded.channel_id,
					attempt = excluded.attempt,
					source = excluded.source,
					observed_at = excluded.observed_at,
					status = excluded.status,
					check_json = excluded.check_json,
					late = excluded.late,
					received_at = excluded.received_at
				WHERE diagnostic_results.late = 1 AND excluded.late = 0`,
				task.TaskID, task.ChannelID, task.Attempt, check.Observer, check.Stage,
				check.Source, timeNanos(check.ObservedAt), check.Status, encoded,
				boolInt(late), timeNanos(now),
			)
			if err != nil {
				return err
			}
			affected, err := write.RowsAffected()
			if err != nil {
				return err
			}
			accepted = accepted || affected == 1
		}
		if accepted && !late {
			if _, err := conn.ExecContext(context.Background(), `
				UPDATE diagnostic_tasks SET status = 'running', updated_at = ?
				WHERE task_id = ? AND status IN ('queued', 'leased')`,
				timeNanos(now), task.TaskID,
			); err != nil {
				return err
			}
		}
		return nil
	})
	return accepted, err
}

// ListResults returns all retained task evidence ordered by stage and observer.
func (s *Store) ListResults(taskID string) ([]StoredDiagnosticResult, error) {
	if s == nil || s.db == nil {
		return nil, sql.ErrConnDone
	}
	conn, err := s.db.Conn(context.Background())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err := getTask(conn, taskID); err != nil {
		return nil, err
	}
	return listResults(conn, taskID)
}

// Summary returns source-preserving five-stage evidence and an aggregate state.
func (s *Store) Summary(taskID string) (DiagnosticSummary, error) {
	var summary DiagnosticSummary
	err := s.transaction(func(conn *sql.Conn) error {
		if _, err := expireTasks(conn, s.now().UTC()); err != nil {
			return err
		}
		task, err := getTask(conn, taskID)
		if err != nil {
			return err
		}
		results, err := listResults(conn, taskID)
		if err != nil {
			return err
		}
		summary.Task = task
		summary.Status = task.Status
		summary.Stages = make([]StageSummary, 5)
		for stage := 1; stage <= 5; stage++ {
			summary.Stages[stage-1] = StageSummary{
				Stage: stage, Status: CheckNotRun, Results: make([]StoredDiagnosticResult, 0),
			}
		}
		for _, result := range results {
			stage := result.Check.Stage
			summary.Stages[stage-1].Results = append(summary.Stages[stage-1].Results, result)
		}
		for index := range summary.Stages {
			stage := &summary.Stages[index]
			if stage.Stage == 5 {
				stage.Status = CheckUnverified
				external := make([]StoredDiagnosticResult, 0, len(stage.Results))
				for _, result := range stage.Results {
					if !result.Late && validExternalCheck(result.Check) {
						external = append(external, result)
					}
				}
				if len(external) > 0 {
					stage.Status = aggregateChecks(external)
				}
				continue
			}
			current := make([]StoredDiagnosticResult, 0, len(stage.Results))
			for _, result := range stage.Results {
				if !result.Late {
					current = append(current, result)
				}
			}
			if len(current) > 0 {
				stage.Status = aggregateChecks(current)
			} else if len(stage.Results) > 0 {
				stage.Status = CheckStale
			}
		}
		return nil
	})
	return summary, err
}

func validateCheck(check syncmodel.Check) error {
	if check.Stage < 1 || check.Stage > 5 || strings.TrimSpace(check.Observer) == "" ||
		strings.TrimSpace(check.Source) == "" || check.ObservedAt.IsZero() {
		return fmt.Errorf("%w: check stage, observer, source and observed time are required", ErrInvalidInput)
	}
	switch check.Status {
	case CheckPass, CheckFail, CheckUnverified, CheckNotRun, CheckStale:
		return nil
	default:
		return fmt.Errorf("%w: unsupported diagnostic status %q", ErrInvalidInput, check.Status)
	}
}

func validExternalCheck(check syncmodel.Check) bool {
	probeID := strings.TrimPrefix(check.Observer, "external:")
	return check.Stage == 5 && strings.HasPrefix(check.Observer, "external:") &&
		probeID != "" && strings.IndexFunc(probeID, unicode.IsSpace) < 0 &&
		(check.Source == "external_http" || check.Source == "external_tcp")
}

func normalizeExternalCheck(check syncmodel.Check) syncmodel.Check {
	if check.Stage != 5 || validExternalCheck(check) {
		return check
	}
	check.Status = CheckUnverified
	if check.ErrorCode == "" {
		check.ErrorCode = "external_probe_unavailable"
	}
	if check.NextAction == "" {
		check.NextAction = "run an independent external HTTP probe"
	}
	return check
}

func aggregateChecks(results []StoredDiagnosticResult) string {
	status := CheckPass
	for _, result := range results {
		switch result.Check.Status {
		case CheckFail:
			return CheckFail
		case CheckUnverified:
			status = CheckUnverified
		case CheckStale:
			if status != CheckUnverified {
				status = CheckStale
			}
		case CheckNotRun:
			if status == CheckPass {
				status = CheckNotRun
			}
		}
	}
	return status
}

func terminalTask(status string) bool {
	return status == TaskSucceeded || status == TaskFailed || status == TaskTimeout || status == TaskCancelled
}

func expireTasks(conn *sql.Conn, now time.Time) (int, error) {
	result, err := conn.ExecContext(context.Background(), `
		UPDATE diagnostic_tasks SET status = 'timeout', updated_at = ?
		WHERE status IN ('queued', 'leased', 'running')
		  AND created_at + timeout_seconds * 1000000000 <= ?`,
		timeNanos(now), timeNanos(now),
	)
	if err != nil {
		return 0, err
	}
	affected, err := result.RowsAffected()
	return int(affected), err
}

const taskColumns = `task_id, type, device_id, channel_id, attempt,
	lease_expires_at, timeout_seconds, status, agent_boot_id, created_at, updated_at`

func getTask(conn *sql.Conn, taskID string) (DiagnosticTask, error) {
	row := conn.QueryRowContext(context.Background(),
		"SELECT "+taskColumns+" FROM diagnostic_tasks WHERE task_id = ?", taskID)
	task, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return DiagnosticTask{}, ErrNotFound
	}
	return task, err
}

func scanTask(row scanner) (DiagnosticTask, error) {
	var task DiagnosticTask
	var leaseExpiresAt, createdAt, updatedAt int64
	err := row.Scan(&task.TaskID, &task.Type, &task.DeviceID, &task.ChannelID,
		&task.Attempt, &leaseExpiresAt, &task.TimeoutSeconds, &task.Status,
		&task.AgentBootID, &createdAt, &updatedAt)
	if err != nil {
		return DiagnosticTask{}, err
	}
	task.LeaseExpiresAt = fromNanos(leaseExpiresAt)
	task.CreatedAt = fromNanos(createdAt)
	return task, nil
}

func listResults(conn *sql.Conn, taskID string) ([]StoredDiagnosticResult, error) {
	rows, err := conn.QueryContext(context.Background(), `
		SELECT task_id, channel_id, attempt, check_json, late, received_at
		FROM diagnostic_results WHERE task_id = ? ORDER BY stage, observer, id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]StoredDiagnosticResult, 0)
	for rows.Next() {
		var result StoredDiagnosticResult
		var encoded []byte
		var late int
		var receivedAt int64
		if err := rows.Scan(&result.TaskID, &result.ChannelID, &result.Attempt,
			&encoded, &late, &receivedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(encoded, &result.Check); err != nil {
			return nil, fmt.Errorf("decode stored diagnostic result: %w", err)
		}
		result.Late = late != 0
		result.ReceivedAt = fromNanos(receivedAt)
		results = append(results, result)
	}
	return results, rows.Err()
}
