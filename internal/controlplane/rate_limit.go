package controlplane

import (
	"errors"
	"net/http"
	"time"

	"yunqiao/internal/persist"
)

const (
	defaultIPLimit                = 20
	defaultGlobalLimit            = 200
	defaultRateWindow             = 10 * time.Minute
	defaultEnrollmentFailureLimit = 5
)

// RateLimitConfig controls public exchange throttling. Zero values select the
// defaults. Disabled is intended only for isolated tests or trusted embedding.
type RateLimitConfig struct {
	IPLimit                int
	IPWindow               time.Duration
	GlobalLimit            int
	GlobalWindow           time.Duration
	EnrollmentFailureLimit int
	EnrollmentLockout      time.Duration
	Disabled               bool
}

// DefaultRateLimitConfig returns 20 requests per IP per ten minutes, 200
// globally per ten minutes, and a ten-minute lock after five consecutive
// enrollment failures.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		IPLimit:                defaultIPLimit,
		IPWindow:               defaultRateWindow,
		GlobalLimit:            defaultGlobalLimit,
		GlobalWindow:           defaultRateWindow,
		EnrollmentFailureLimit: defaultEnrollmentFailureLimit,
		EnrollmentLockout:      defaultRateWindow,
	}
}

func normalizeRateConfig(config RateLimitConfig) (RateLimitConfig, error) {
	defaults := DefaultRateLimitConfig()
	if config.IPLimit == 0 {
		config.IPLimit = defaults.IPLimit
	}
	if config.IPWindow == 0 {
		config.IPWindow = defaults.IPWindow
	}
	if config.GlobalLimit == 0 {
		config.GlobalLimit = defaults.GlobalLimit
	}
	if config.GlobalWindow == 0 {
		config.GlobalWindow = defaults.GlobalWindow
	}
	if config.EnrollmentFailureLimit == 0 {
		config.EnrollmentFailureLimit = defaults.EnrollmentFailureLimit
	}
	if config.EnrollmentLockout == 0 {
		config.EnrollmentLockout = defaults.EnrollmentLockout
	}
	if config.IPLimit < 0 || config.GlobalLimit < 0 || config.EnrollmentFailureLimit < 0 ||
		config.IPWindow < 0 || config.GlobalWindow < 0 || config.EnrollmentLockout < 0 {
		return RateLimitConfig{}, errors.New("rate limits and windows must be positive")
	}
	return config, nil
}

func (c RateLimitConfig) persistent() persist.RateConfig {
	return persist.RateConfig{
		IPLimit:                c.IPLimit,
		IPWindow:               c.IPWindow,
		GlobalLimit:            c.GlobalLimit,
		GlobalWindow:           c.GlobalWindow,
		EnrollmentFailureLimit: c.EnrollmentFailureLimit,
		EnrollmentLockout:      c.EnrollmentLockout,
	}
}

func rateAPIError(err error) *Error {
	var rateError *persist.RateError
	if !errors.As(err, &rateError) {
		return internalError()
	}
	switch rateError.Scope {
	case "enrollment":
		return &Error{Code: "enrollment_locked", Status: http.StatusTooManyRequests, Message: "enrollment is temporarily locked after repeated failures"}
	case "global":
		return &Error{Code: "global_rate_limited", Status: http.StatusTooManyRequests, Message: "global exchange rate limit exceeded"}
	default:
		return &Error{Code: "rate_limited", Status: http.StatusTooManyRequests, Message: "per-IP exchange rate limit exceeded"}
	}
}

func (s *Service) checkRateLocked(sourceIP, enrollmentID string, now time.Time) error {
	if s.rate.Disabled {
		return nil
	}
	if s.store != nil {
		return s.store.CheckRate(sourceIP, enrollmentID, now, s.rate.persistent())
	}
	if enrollment := s.enrollments[enrollmentID]; enrollment != nil {
		if now.Before(enrollment.lockedUntil) {
			return &persist.RateError{Scope: "enrollment", RetryAfter: enrollment.lockedUntil.Sub(now)}
		}
		if !enrollment.lockedUntil.IsZero() {
			enrollment.failedAttempts = 0
			enrollment.lockedUntil = time.Time{}
		}
	}
	s.ipEvents[sourceIP] = pruneEvents(s.ipEvents[sourceIP], now.Add(-s.rate.IPWindow))
	s.globalEvents = pruneEvents(s.globalEvents, now.Add(-s.rate.GlobalWindow))
	if len(s.ipEvents[sourceIP]) >= s.rate.IPLimit {
		oldest := s.ipEvents[sourceIP][0]
		return &persist.RateError{Scope: "ip", RetryAfter: oldest.Add(s.rate.IPWindow).Sub(now)}
	}
	if len(s.globalEvents) >= s.rate.GlobalLimit {
		oldest := s.globalEvents[0]
		return &persist.RateError{Scope: "global", RetryAfter: oldest.Add(s.rate.GlobalWindow).Sub(now)}
	}
	s.ipEvents[sourceIP] = append(s.ipEvents[sourceIP], now)
	s.globalEvents = append(s.globalEvents, now)
	return nil
}

func pruneEvents(events []time.Time, cutoff time.Time) []time.Time {
	first := 0
	for first < len(events) && !events[first].After(cutoff) {
		first++
	}
	if first == 0 {
		return events
	}
	copy(events, events[first:])
	return events[:len(events)-first]
}

func (s *Service) recordFailureLocked(request protocolExchangeIdentity, apiError *Error, now time.Time) error {
	if s.store != nil {
		if err := s.store.RecordFailure(request.enrollmentID, now, s.rate.persistent(), persist.AuditEntry{
			Action:     "enrollment_exchange",
			ObjectType: "enrollment",
			ObjectID:   request.enrollmentID,
			AttemptID:  request.attemptID,
			SourceIP:   request.sourceIP,
			Result:     auditResult(apiError),
			ErrorCode:  apiError.Code,
			CreatedAt:  now,
		}); err != nil {
			return err
		}
	}
	if enrollment := s.enrollments[request.enrollmentID]; enrollment != nil && !s.rate.Disabled {
		enrollment.failedAttempts++
		if enrollment.failedAttempts >= s.rate.EnrollmentFailureLimit {
			enrollment.lockedUntil = now.Add(s.rate.EnrollmentLockout)
		}
	}
	s.appendMemoryAudit(persist.AuditEntry{
		Action:     "enrollment_exchange",
		ObjectType: "enrollment",
		ObjectID:   request.enrollmentID,
		AttemptID:  request.attemptID,
		SourceIP:   request.sourceIP,
		Result:     auditResult(apiError),
		ErrorCode:  apiError.Code,
		CreatedAt:  now,
	})
	return nil
}

type protocolExchangeIdentity struct {
	enrollmentID string
	attemptID    string
	sourceIP     string
}

func auditResult(apiError *Error) string {
	if apiError != nil && apiError.Status == http.StatusTooManyRequests {
		return "rate_limited"
	}
	return "failure"
}
