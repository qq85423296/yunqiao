package controlplane

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"yunqiao/internal/persist"
	"yunqiao/internal/protocol"
)

const (
	// Enrollment secrets stay one-time, atomic-consumption, rate-limited and
	// lockout-protected; a 24h window only removes the copy-paste race for real
	// users instead of forcing a regeneration within ten minutes.
	defaultEnrollmentTTL = 24 * time.Hour
	maxEnrollmentIDRunes = 128
	maxDeviceNameRunes   = 128
	maxDeviceFieldRunes  = 64
)

// Error is a safe domain error suitable for a structured HTTP response.
type Error struct {
	Code    string
	Status  int
	Message string
}

func (e *Error) Error() string {
	return e.Message
}

// ServiceConfig configures durable or in-memory control-plane state. DBSecret
// is required with DBPath and encrypts raw frps data tokens at rest.
type ServiceConfig struct {
	PublicURL     string
	EnrollmentTTL time.Duration
	Allocator     AllocatorConfig
	Now           func() time.Time
	DBPath        string
	DBSecret      string
	RateLimit     RateLimitConfig
}

type enrollmentRecord struct {
	enrollmentID   string
	secretHash     [sha256.Size]byte
	expiresAt      time.Time
	consumed       bool
	consumedAt     time.Time
	failedAttempts int
	lockedUntil    time.Time
}

type attemptRecord struct {
	attemptID          string
	requestHash        [sha256.Size]byte
	secretHash         [sha256.Size]byte
	response           protocol.ExchangeResponse
	responseNonce      []byte
	responseCiphertext []byte
}

type deviceRecord struct {
	deviceID             string
	enrollmentID         string
	name                 string
	platform             string
	arch                 string
	createdAt            time.Time
	controlTokenHash     [sha256.Size]byte
	dataTokenHash        [sha256.Size]byte
	dataToken            string
	dataTokenNonce       []byte
	dataTokenCiphertext  []byte
	status               string
	startDisabled        bool
	revocationEpoch      uint64
	relay                protocol.RelayInstance
	allocationIndex      int
	desiredRevision      uint64
	observedRevision     uint64
	lastError            string
	localCleanup         string
	dataPlaneState       string
	controlRevoked       bool
	externalAccess       string
	agentVersion         string
	capabilities         []string
	serviceState         string
	networkPhase         string
	platformCapabilities []string
	revokedAt            time.Time
	lastManagementAt     time.Time
}

// Service owns enrollment, idempotency, device allocation, throttling and
// audit state. SQLite-backed services restore this state at construction.
type Service struct {
	mu           sync.Mutex
	publicURL    string
	ttl          time.Duration
	now          func() time.Time
	allocator    *Allocator
	enrollments  map[string]*enrollmentRecord
	attempts     map[string]attemptRecord
	devices      map[string]deviceRecord
	relayIDs     map[string]struct{}
	store        *persist.Store
	dataKey      [32]byte
	rate         RateLimitConfig
	ipEvents     map[string][]time.Time
	globalEvents []time.Time
	audit        []persist.AuditEntry
}

// AuditEntry is the public metadata-only audit representation.
type AuditEntry = persist.AuditEntry

// SetPublicURL updates the address placed in future enrollment materials.
func (s *Service) SetPublicURL(value string) error {
	publicURL, err := normalizePublicURL(value)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.publicURL = publicURL
	s.mu.Unlock()
	return nil
}

// NewService validates configuration without starting listeners or frp processes.
func NewService(config ServiceConfig) (*Service, error) {
	publicURL, err := normalizePublicURL(config.PublicURL)
	if err != nil {
		return nil, err
	}
	ttl := config.EnrollmentTTL
	if ttl == 0 {
		ttl = defaultEnrollmentTTL
	}
	if ttl < 0 {
		return nil, fmt.Errorf("enrollment TTL must be positive")
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	allocator, err := NewAllocator(config.Allocator)
	if err != nil {
		return nil, err
	}
	rate, err := normalizeRateConfig(config.RateLimit)
	if err != nil {
		return nil, err
	}
	if config.DBPath != "" && config.DBSecret == "" {
		return nil, fmt.Errorf("DBSecret is required when DBPath is configured")
	}
	service := &Service{
		publicURL:   publicURL,
		ttl:         ttl,
		now:         now,
		allocator:   allocator,
		enrollments: make(map[string]*enrollmentRecord),
		attempts:    make(map[string]attemptRecord),
		devices:     make(map[string]deviceRecord),
		relayIDs:    make(map[string]struct{}),
		rate:        rate,
		ipEvents:    make(map[string][]time.Time),
	}
	if config.DBPath != "" {
		service.dataKey = deriveDataKey(config.DBSecret)
		store, err := persist.Open(config.DBPath)
		if err != nil {
			return nil, err
		}
		service.store = store
		if err := service.restore(); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("restore control plane state: %w", err)
		}
	}
	return service, nil
}

func (s *Service) restore() error {
	enrollments, err := s.store.LoadEnrollments()
	if err != nil {
		return err
	}
	for _, stored := range enrollments {
		record := stored
		s.enrollments[record.EnrollmentID] = &enrollmentRecord{
			enrollmentID:   record.EnrollmentID,
			secretHash:     record.SecretHash,
			expiresAt:      record.ExpiresAt,
			consumed:       record.Consumed,
			consumedAt:     record.ConsumedAt,
			failedAttempts: record.FailedAttempts,
			lockedUntil:    record.LockedUntil,
		}
	}
	attempts, err := s.store.LoadAttempts()
	if err != nil {
		return err
	}
	for _, stored := range attempts {
		s.attempts[stored.AttemptID] = attemptRecord{
			attemptID:          stored.AttemptID,
			requestHash:        stored.RequestHash,
			secretHash:         stored.SecretHash,
			responseNonce:      stored.ResponseNonce,
			responseCiphertext: stored.ResponseCiphertext,
		}
	}
	devices, err := s.store.LoadDevices()
	if err != nil {
		return err
	}
	for _, stored := range devices {
		record := deviceFromPersist(stored)
		if len(stored.DataTokenCiphertext) > 0 {
			plaintext, err := decryptSecret(s.dataKey, stored.DataTokenNonce, stored.DataTokenCiphertext, []byte("device:"+stored.DeviceID))
			if err != nil {
				return fmt.Errorf("decrypt device data credential: %w", err)
			}
			record.dataToken = string(plaintext)
			clearBytes(plaintext)
			if !validToken(record.dataToken) {
				return errors.New("decrypted device data credential is invalid")
			}
		}
		s.devices[record.deviceID] = record
		s.relayIDs[record.relay.RelayInstanceID] = struct{}{}
	}
	next, err := s.store.AllocatorNext()
	if err != nil {
		return err
	}
	if next < 0 || next > s.allocator.config.MaxInstances {
		return errors.New("stored allocator cursor exceeds configured capacity")
	}
	s.allocator.next = next
	return nil
}

// Close releases durable resources. In-memory services have nothing to close.
func (s *Service) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return nil
	}
	return s.store.Close()
}

// CreateEnrollment generates a 256-bit secret and stores only its SHA-256 hash.
func (s *Service) CreateEnrollment() (protocol.Enrollment, error) {
	return s.CreateEnrollmentFrom("")
}

// CreateEnrollmentFrom also records the administrator source IP in the audit.
func (s *Service) CreateEnrollmentFrom(sourceIP string) (protocol.Enrollment, error) {
	enrollmentID, err := randomHex(16)
	if err != nil {
		return protocol.Enrollment{}, internalError()
	}
	secret, err := randomHex(32)
	if err != nil {
		return protocol.Enrollment{}, internalError()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if _, exists := s.enrollments["enr_"+enrollmentID]; !exists {
			break
		}
		enrollmentID, err = randomHex(16)
		if err != nil {
			return protocol.Enrollment{}, internalError()
		}
	}
	enrollmentID = "enr_" + enrollmentID
	now := s.now().UTC()
	expiresAt := now.Add(s.ttl)
	secretHash := sha256.Sum256([]byte(secret))
	if s.store != nil {
		if err := s.store.CreateEnrollment(persist.Enrollment{
			EnrollmentID: enrollmentID,
			SecretHash:   secretHash,
			ExpiresAt:    expiresAt,
		}); err != nil {
			return protocol.Enrollment{}, internalError()
		}
	}
	s.enrollments[enrollmentID] = &enrollmentRecord{
		enrollmentID: enrollmentID,
		secretHash:   secretHash,
		expiresAt:    expiresAt,
	}
	if err := s.appendAuditLocked(persist.AuditEntry{
		Action:     "enrollment_create",
		ObjectType: "enrollment",
		ObjectID:   enrollmentID,
		SourceIP:   sourceIP,
		Result:     "success",
		CreatedAt:  now,
	}); err != nil {
		return protocol.Enrollment{}, internalError()
	}
	return protocol.Enrollment{
		EnrollmentID: enrollmentID,
		Secret:       secret,
		ManagerURL:   s.publicURL,
		ExpiresAt:    expiresAt,
	}, nil
}

// Exchange atomically consumes an enrollment or returns its original attempt response.
func (s *Service) Exchange(request protocol.ExchangeRequest) (protocol.ExchangeResponse, error) {
	return s.ExchangeFrom(request, "")
}

// ExchangeFrom applies source-IP throttling. Legal idempotent retries are
// authenticated and decrypted before rate counters or enrollment locks apply.
func (s *Service) ExchangeFrom(request protocol.ExchangeRequest, sourceIP string) (protocol.ExchangeResponse, error) {
	identity := exchangeIdentity(request, sourceIP)
	if err := validateExchangeRequest(request); err != nil {
		return protocol.ExchangeResponse{}, s.rejectExchange(identity, err.(*Error))
	}
	requestHash := hashExchangeRequest(request)
	secretHash := sha256.Sum256([]byte(request.Secret))

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	if _, exists := s.attempts[request.AttemptID]; exists {
		response, replayErr := s.replayAttemptLocked(request, requestHash, secretHash)
		if replayErr == nil {
			if err := s.appendExchangeSuccessAudit(identity, response, now); err != nil {
				return protocol.ExchangeResponse{}, internalError()
			}
			return response, nil
		}
	}
	if err := s.checkRateLocked(sourceIP, request.EnrollmentID, now); err != nil {
		apiError := rateAPIError(err)
		if auditErr := s.appendExchangeFailureAudit(identity, apiError, now); auditErr != nil {
			return protocol.ExchangeResponse{}, internalError()
		}
		return protocol.ExchangeResponse{}, apiError
	}
	response, err := s.exchangeLocked(request, requestHash, secretHash, sourceIP, now)
	if err != nil {
		apiError := exchangeAPIError(err)
		if recordErr := s.recordExchangeFailure(identity, apiError, now); recordErr != nil {
			return protocol.ExchangeResponse{}, internalError()
		}
		return protocol.ExchangeResponse{}, apiError
	}
	return response, nil
}

// ExchangeWithSource is an explicit alias for callers that prefer a named
// source argument while Exchange remains backwards compatible.
func (s *Service) ExchangeWithSource(request protocol.ExchangeRequest, sourceIP string) (protocol.ExchangeResponse, error) {
	return s.ExchangeFrom(request, sourceIP)
}

func exchangeIdentity(request protocol.ExchangeRequest, sourceIP string) protocolExchangeIdentity {
	identity := protocolExchangeIdentity{sourceIP: sourceIP}
	if validText(request.EnrollmentID, 1, maxEnrollmentIDRunes, false) {
		identity.enrollmentID = request.EnrollmentID
	}
	if validText(request.AttemptID, 8, 128, false) {
		identity.attemptID = request.AttemptID
	}
	return identity
}

// rejectExchange applies IP/global throttling and audits malformed requests.
// Invalid enrollment/attempt identifiers are intentionally omitted from audit.
func (s *Service) rejectExchange(identity protocolExchangeIdentity, apiError *Error) *Error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	if err := s.checkRateLocked(identity.sourceIP, identity.enrollmentID, now); err != nil {
		apiError = rateAPIError(err)
		if auditErr := s.appendExchangeFailureAudit(identity, apiError, now); auditErr != nil {
			return internalError()
		}
		return apiError
	}
	if err := s.recordExchangeFailure(identity, apiError, now); err != nil {
		return internalError()
	}
	return apiError
}

func (s *Service) exchangeLocked(request protocol.ExchangeRequest, requestHash, secretHash [32]byte, sourceIP string, now time.Time) (protocol.ExchangeResponse, error) {
	if s.store != nil {
		var artifacts exchangeArtifacts
		err := s.store.CommitExchange(persist.ExchangeParams{
			EnrollmentID: request.EnrollmentID,
			AttemptID:    request.AttemptID,
			SecretHash:   secretHash,
			Now:          now,
			MaxInstances: s.allocator.config.MaxInstances,
			Build: func(index int) (persist.ExchangeWrite, error) {
				built, err := s.buildExchange(request, requestHash, secretHash, index, now)
				if err != nil {
					return persist.ExchangeWrite{}, err
				}
				artifacts = built
				return built.persistent(), nil
			},
			Audit: persist.AuditEntry{
				Action:    "enrollment_exchange",
				AttemptID: request.AttemptID,
				SourceIP:  sourceIP,
				CreatedAt: now,
			},
		})
		if errors.Is(err, persist.ErrAttemptExists) {
			if _, exists := s.attempts[request.AttemptID]; !exists {
				stored, loadErr := s.store.GetAttempt(request.AttemptID)
				if loadErr != nil {
					return protocol.ExchangeResponse{}, loadErr
				}
				s.attempts[request.AttemptID] = attemptRecord{
					attemptID:          stored.AttemptID,
					requestHash:        stored.RequestHash,
					secretHash:         stored.SecretHash,
					responseNonce:      stored.ResponseNonce,
					responseCiphertext: stored.ResponseCiphertext,
				}
			}
			return s.replayAttemptLocked(request, requestHash, secretHash)
		}
		if err != nil {
			return protocol.ExchangeResponse{}, err
		}
		s.commitMemoryExchange(request, artifacts)
		return artifacts.response, nil
	}

	if _, exists := s.attempts[request.AttemptID]; exists {
		return s.replayAttemptLocked(request, requestHash, secretHash)
	}
	enrollment := s.enrollments[request.EnrollmentID]
	if enrollment == nil {
		return protocol.ExchangeResponse{}, persist.ErrEnrollmentNotFound
	}
	if enrollment.consumed {
		return protocol.ExchangeResponse{}, persist.ErrEnrollmentUsed
	}
	if !now.Before(enrollment.expiresAt) {
		return protocol.ExchangeResponse{}, persist.ErrEnrollmentExpired
	}
	if subtle.ConstantTimeCompare(enrollment.secretHash[:], secretHash[:]) != 1 {
		return protocol.ExchangeResponse{}, persist.ErrInvalidSecret
	}
	artifacts, err := s.buildExchange(request, requestHash, secretHash, s.allocator.next, now)
	if err != nil {
		return protocol.ExchangeResponse{}, err
	}
	s.commitMemoryExchange(request, artifacts)
	if err := s.appendExchangeSuccessAudit(protocolExchangeIdentity{
		enrollmentID: request.EnrollmentID,
		attemptID:    request.AttemptID,
		sourceIP:     sourceIP,
	}, artifacts.response, now); err != nil {
		return protocol.ExchangeResponse{}, err
	}
	return artifacts.response, nil
}

type exchangeArtifacts struct {
	response protocol.ExchangeResponse
	attempt  attemptRecord
	device   deviceRecord
}

func (a exchangeArtifacts) persistent() persist.ExchangeWrite {
	return persist.ExchangeWrite{
		Attempt: persist.Attempt{
			AttemptID:          a.attempt.attemptID,
			EnrollmentID:       a.device.enrollmentID,
			DeviceID:           a.device.deviceID,
			RequestHash:        a.attempt.requestHash,
			SecretHash:         a.attempt.secretHash,
			ResponseNonce:      a.attempt.responseNonce,
			ResponseCiphertext: a.attempt.responseCiphertext,
			CreatedAt:          a.device.createdAt,
		},
		Device: a.device.persistent(),
	}
}

func (s *Service) buildExchange(request protocol.ExchangeRequest, requestHash, secretHash [32]byte, allocationIndex int, now time.Time) (exchangeArtifacts, error) {
	if allocationIndex < 0 || allocationIndex >= s.allocator.config.MaxInstances {
		return exchangeArtifacts{}, persist.ErrAllocatorExhausted
	}
	deviceID, err := s.uniqueID("dev_", 16, func(id string) bool {
		_, exists := s.devices[id]
		return exists
	})
	if err != nil {
		return exchangeArtifacts{}, err
	}
	relayID, err := s.uniqueID("relay_", 16, func(id string) bool {
		_, exists := s.relayIDs[id]
		return exists
	})
	if err != nil {
		return exchangeArtifacts{}, err
	}
	controlToken, err := randomHex(32)
	if err != nil {
		return exchangeArtifacts{}, err
	}
	dataToken, err := randomHex(32)
	if err != nil {
		return exchangeArtifacts{}, err
	}
	for dataToken == controlToken {
		dataToken, err = randomHex(32)
		if err != nil {
			return exchangeArtifacts{}, err
		}
	}
	allocation, err := s.allocator.allocationAt(allocationIndex)
	if err != nil {
		return exchangeArtifacts{}, err
	}
	response := protocol.ExchangeResponse{
		DeviceID:     deviceID,
		ControlToken: controlToken,
		DataToken:    dataToken,
		RelayInstance: protocol.RelayInstance{
			RelayInstanceID: relayID,
			BindPort:        allocation.BindPort,
			VhostHTTPPort:   allocation.VhostHTTPPort,
			RemotePortRange: protocol.PortRange{
				Start: allocation.RemotePortStart,
				End:   allocation.RemotePortEnd,
			},
			DesiredState: "desired_active",
			EngineState:  "not_started",
		},
		DesiredRevision:  1,
		ObservedRevision: 0,
		ManagerURL:       s.publicURL,
	}
	artifacts := exchangeArtifacts{
		response: response,
		attempt: attemptRecord{
			attemptID:   request.AttemptID,
			requestHash: requestHash,
			secretHash:  secretHash,
		},
		device: deviceRecord{
			deviceID:         deviceID,
			enrollmentID:     request.EnrollmentID,
			name:             request.Device.Name,
			platform:         request.Device.Platform,
			arch:             request.Device.Arch,
			createdAt:        now,
			controlTokenHash: sha256.Sum256([]byte(controlToken)),
			dataTokenHash:    sha256.Sum256([]byte(dataToken)),
			relay:            response.RelayInstance,
			allocationIndex:  allocationIndex,
			status:           "active",
			localCleanup:     "not_required",
			dataPlaneState:   "not_started",
			externalAccess:   "unverified",
			desiredRevision:  response.DesiredRevision,
			observedRevision: response.ObservedRevision,
		},
	}
	artifacts.attempt.response = response
	artifacts.device.dataToken = dataToken
	if s.store != nil {
		plaintext, err := json.Marshal(response)
		if err != nil {
			return exchangeArtifacts{}, err
		}
		key, err := deriveAttemptKey(request.Secret)
		if err != nil {
			clearBytes(plaintext)
			return exchangeArtifacts{}, err
		}
		artifacts.attempt.responseNonce, artifacts.attempt.responseCiphertext, err = encryptSecret(key, plaintext, []byte("attempt:"+request.AttemptID))
		clearBytes(plaintext)
		if err != nil {
			return exchangeArtifacts{}, err
		}
		artifacts.attempt.response = protocol.ExchangeResponse{}
		dataPlaintext := []byte(dataToken)
		artifacts.device.dataTokenNonce, artifacts.device.dataTokenCiphertext, err = encryptSecret(s.dataKey, dataPlaintext, []byte("device:"+deviceID))
		clearBytes(dataPlaintext)
		if err != nil {
			return exchangeArtifacts{}, err
		}
	}
	return artifacts, nil
}

func (s *Service) commitMemoryExchange(request protocol.ExchangeRequest, artifacts exchangeArtifacts) {
	s.devices[artifacts.device.deviceID] = artifacts.device
	s.relayIDs[artifacts.device.relay.RelayInstanceID] = struct{}{}
	enrollment := s.enrollments[request.EnrollmentID]
	enrollment.consumed = true
	enrollment.consumedAt = artifacts.device.createdAt
	enrollment.failedAttempts = 0
	enrollment.lockedUntil = time.Time{}
	s.attempts[request.AttemptID] = artifacts.attempt
	s.allocator.next = artifacts.device.allocationIndex + 1
}

func (s *Service) replayAttemptLocked(request protocol.ExchangeRequest, requestHash, secretHash [32]byte) (protocol.ExchangeResponse, *Error) {
	attempt := s.attempts[request.AttemptID]
	if subtle.ConstantTimeCompare(attempt.requestHash[:], requestHash[:]) != 1 {
		return protocol.ExchangeResponse{}, &Error{
			Code: "attempt_conflict", Status: http.StatusConflict,
			Message: "attempt ID was already used with a different request",
		}
	}
	if subtle.ConstantTimeCompare(attempt.secretHash[:], secretHash[:]) != 1 {
		return protocol.ExchangeResponse{}, invalidEnrollmentSecret()
	}
	if s.store == nil {
		return attempt.response, nil
	}
	key, err := deriveAttemptKey(request.Secret)
	if err != nil {
		return protocol.ExchangeResponse{}, invalidEnrollmentSecret()
	}
	plaintext, err := decryptSecret(key, attempt.responseNonce, attempt.responseCiphertext, []byte("attempt:"+request.AttemptID))
	if err != nil {
		return protocol.ExchangeResponse{}, invalidEnrollmentSecret()
	}
	defer clearBytes(plaintext)
	var response protocol.ExchangeResponse
	if err := json.Unmarshal(plaintext, &response); err != nil {
		return protocol.ExchangeResponse{}, invalidEnrollmentSecret()
	}
	return response, nil
}

func hashExchangeRequest(request protocol.ExchangeRequest) [32]byte {
	request.Secret = ""
	encoded, _ := json.Marshal(request)
	return sha256.Sum256(encoded)
}

func exchangeAPIError(err error) *Error {
	var apiError *Error
	if errors.As(err, &apiError) {
		return apiError
	}
	switch {
	case errors.Is(err, persist.ErrEnrollmentNotFound):
		return &Error{Code: "enrollment_not_found", Status: http.StatusNotFound, Message: "enrollment was not found"}
	case errors.Is(err, persist.ErrEnrollmentUsed):
		return &Error{Code: "enrollment_used", Status: http.StatusConflict, Message: "enrollment has already been used"}
	case errors.Is(err, persist.ErrEnrollmentExpired):
		return &Error{Code: "enrollment_expired", Status: http.StatusGone, Message: "enrollment has expired"}
	case errors.Is(err, persist.ErrInvalidSecret):
		return invalidEnrollmentSecret()
	case errors.Is(err, persist.ErrAllocatorExhausted):
		return &Error{Code: "allocator_exhausted", Status: http.StatusServiceUnavailable, Message: "relay instance capacity is exhausted"}
	case errors.Is(err, sql.ErrNoRows):
		return &Error{Code: "enrollment_not_found", Status: http.StatusNotFound, Message: "enrollment was not found"}
	default:
		return internalError()
	}
}

func invalidEnrollmentSecret() *Error {
	return &Error{Code: "invalid_enrollment_secret", Status: http.StatusForbidden, Message: "enrollment secret is invalid"}
}

func (s *Service) recordExchangeFailure(identity protocolExchangeIdentity, apiError *Error, now time.Time) error {
	if apiError.Code != "invalid_enrollment_secret" || s.rate.Disabled {
		return s.appendExchangeFailureAudit(identity, apiError, now)
	}
	return s.recordFailureLocked(identity, apiError, now)
}

func (s *Service) appendExchangeFailureAudit(identity protocolExchangeIdentity, apiError *Error, now time.Time) error {
	return s.appendAuditLocked(persist.AuditEntry{
		Action:     "enrollment_exchange",
		ObjectType: "enrollment",
		ObjectID:   identity.enrollmentID,
		AttemptID:  identity.attemptID,
		SourceIP:   identity.sourceIP,
		Result:     auditResult(apiError),
		ErrorCode:  apiError.Code,
		CreatedAt:  now,
	})
}

func (s *Service) appendExchangeSuccessAudit(identity protocolExchangeIdentity, response protocol.ExchangeResponse, now time.Time) error {
	return s.appendAuditLocked(persist.AuditEntry{
		Action:          "enrollment_exchange",
		ObjectType:      "device",
		ObjectID:        response.DeviceID,
		DeviceID:        response.DeviceID,
		RelayInstanceID: response.RelayInstance.RelayInstanceID,
		Revision:        response.DesiredRevision,
		AttemptID:       identity.attemptID,
		SourceIP:        identity.sourceIP,
		Result:          "success",
		CreatedAt:       now,
	})
}

func (s *Service) appendAuditLocked(entry persist.AuditEntry) error {
	if s.store != nil {
		return s.store.AppendAudit(entry)
	}
	entry.ID = int64(len(s.audit) + 1)
	s.audit = append(s.audit, entry)
	return nil
}

func (s *Service) appendMemoryAudit(entry persist.AuditEntry) {
	if s.store != nil {
		return
	}
	entry.ID = int64(len(s.audit) + 1)
	s.audit = append(s.audit, entry)
}

// Devices returns a credential-free snapshot sorted by creation time and ID.
func (s *Service) Devices() []protocol.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	devices := make([]protocol.Device, 0, len(s.devices))
	for _, record := range s.devices {
		devices = append(devices, publicDevice(record))
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].CreatedAt.Equal(devices[j].CreatedAt) {
			return devices[i].DeviceID < devices[j].DeviceID
		}
		return devices[i].CreatedAt.Before(devices[j].CreatedAt)
	})
	return devices
}

// DeviceCount returns the number of committed device identities, including tombstones.
func (s *Service) DeviceCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.devices)
}

// DataToken returns the raw frps token through a dedicated sensitive accessor.
// It is never included in Devices, API device views, audit entries or logs.
func (s *Service) DataToken(deviceID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record, exists := s.devices[deviceID]
	if !exists {
		return "", &Error{Code: "device_not_found", Status: http.StatusNotFound, Message: "device was not found"}
	}
	if record.controlRevoked || record.dataToken == "" {
		return "", &Error{Code: "device_revoked", Status: http.StatusGone, Message: "device credentials are revoked"}
	}
	return record.dataToken, nil
}

// AuditEntries returns newest audit events first. A non-positive limit means no limit.
func (s *Service) AuditEntries(limit int) ([]AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store != nil {
		return s.store.ListAudit(limit)
	}
	entries := make([]AuditEntry, 0, len(s.audit))
	for index := len(s.audit) - 1; index >= 0 && (limit <= 0 || len(entries) < limit); index-- {
		entries = append(entries, s.audit[index])
	}
	return entries, nil
}

// Audit is a convenience alias for AuditEntries.
func (s *Service) Audit(limit int) ([]AuditEntry, error) {
	return s.AuditEntries(limit)
}

func publicDevice(record deviceRecord) protocol.Device {
	managementState := "unknown"
	if !record.lastManagementAt.IsZero() {
		managementState = "offline"
		if time.Since(record.lastManagementAt) <= 90*time.Second {
			managementState = "online"
		}
	}
	return protocol.Device{
		DeviceID:             record.deviceID,
		Name:                 record.name,
		Platform:             record.platform,
		Arch:                 record.arch,
		CreatedAt:            record.createdAt,
		RelayInstance:        record.relay,
		Status:               record.status,
		StartDisabled:        record.startDisabled,
		RevocationEpoch:      record.revocationEpoch,
		DesiredRevision:      record.desiredRevision,
		ObservedRevision:     record.observedRevision,
		LastError:            record.lastError,
		LocalCleanup:         record.localCleanup,
		DataPlaneState:       record.dataPlaneState,
		ControlRevoked:       record.controlRevoked,
		ExternalAccess:       record.externalAccess,
		AgentVersion:         record.agentVersion,
		Capabilities:         append([]string(nil), record.capabilities...),
		ServiceState:         record.serviceState,
		NetworkPhase:         record.networkPhase,
		PlatformCapabilities: append([]string(nil), record.platformCapabilities...),
		ManagementState:      managementState,
		LastManagementAt:     record.lastManagementAt,
	}
}

func (d deviceRecord) persistent() persist.Device {
	return persist.Device{
		DeviceID:             d.deviceID,
		EnrollmentID:         d.enrollmentID,
		Name:                 d.name,
		Platform:             d.platform,
		Arch:                 d.arch,
		CreatedAt:            d.createdAt,
		ControlTokenHash:     d.controlTokenHash,
		DataTokenHash:        d.dataTokenHash,
		DataTokenNonce:       d.dataTokenNonce,
		DataTokenCiphertext:  d.dataTokenCiphertext,
		Status:               d.status,
		StartDisabled:        d.startDisabled,
		RevocationEpoch:      d.revocationEpoch,
		DesiredRevision:      d.desiredRevision,
		ObservedRevision:     d.observedRevision,
		LastError:            d.lastError,
		LocalCleanup:         d.localCleanup,
		DataPlaneState:       d.dataPlaneState,
		ControlRevoked:       d.controlRevoked,
		ExternalAccess:       d.externalAccess,
		AgentVersion:         d.agentVersion,
		Capabilities:         append([]string(nil), d.capabilities...),
		ServiceState:         d.serviceState,
		NetworkPhase:         d.networkPhase,
		PlatformCapabilities: append([]string(nil), d.platformCapabilities...),
		RevokedAt:            d.revokedAt,
		Relay: persist.RelayAllocation{
			RelayInstanceID: d.relay.RelayInstanceID,
			AllocationIndex: d.allocationIndex,
			BindPort:        d.relay.BindPort,
			VhostHTTPPort:   d.relay.VhostHTTPPort,
			RemotePortStart: d.relay.RemotePortRange.Start,
			RemotePortEnd:   d.relay.RemotePortRange.End,
			DesiredState:    d.relay.DesiredState,
			EngineState:     d.relay.EngineState,
		},
	}
}

func deviceFromPersist(stored persist.Device) deviceRecord {
	return deviceRecord{
		deviceID:            stored.DeviceID,
		enrollmentID:        stored.EnrollmentID,
		name:                stored.Name,
		platform:            stored.Platform,
		arch:                stored.Arch,
		createdAt:           stored.CreatedAt,
		controlTokenHash:    stored.ControlTokenHash,
		dataTokenHash:       stored.DataTokenHash,
		dataTokenNonce:      stored.DataTokenNonce,
		dataTokenCiphertext: stored.DataTokenCiphertext,
		status:              stored.Status,
		startDisabled:       stored.StartDisabled,
		revocationEpoch:     stored.RevocationEpoch,
		relay: protocol.RelayInstance{
			RelayInstanceID: stored.Relay.RelayInstanceID,
			BindPort:        stored.Relay.BindPort,
			VhostHTTPPort:   stored.Relay.VhostHTTPPort,
			RemotePortRange: protocol.PortRange{Start: stored.Relay.RemotePortStart, End: stored.Relay.RemotePortEnd},
			DesiredState:    stored.Relay.DesiredState,
			EngineState:     stored.Relay.EngineState,
		},
		allocationIndex:      stored.Relay.AllocationIndex,
		desiredRevision:      stored.DesiredRevision,
		observedRevision:     stored.ObservedRevision,
		lastError:            stored.LastError,
		localCleanup:         stored.LocalCleanup,
		dataPlaneState:       stored.DataPlaneState,
		controlRevoked:       stored.ControlRevoked,
		externalAccess:       stored.ExternalAccess,
		agentVersion:         stored.AgentVersion,
		capabilities:         append([]string(nil), stored.Capabilities...),
		serviceState:         stored.ServiceState,
		networkPhase:         stored.NetworkPhase,
		platformCapabilities: append([]string(nil), stored.PlatformCapabilities...),
		revokedAt:            stored.RevokedAt,
	}
}

func (s *Service) uniqueID(prefix string, size int, exists func(string) bool) (string, error) {
	for {
		value, err := randomHex(size)
		if err != nil {
			return "", err
		}
		id := prefix + value
		if !exists(id) {
			return id, nil
		}
	}
}

func randomHex(size int) (string, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func validToken(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validateExchangeRequest(request protocol.ExchangeRequest) error {
	if !validText(request.EnrollmentID, 1, maxEnrollmentIDRunes, false) {
		return &Error{Code: "invalid_request", Status: 400, Message: "enrollment_id is invalid"}
	}
	if !validToken(request.Secret) {
		return invalidEnrollmentSecret()
	}
	if !validText(request.AttemptID, 8, 128, false) {
		return &Error{Code: "invalid_attempt_id", Status: 400, Message: "attempt_id must contain 8 to 128 characters"}
	}
	if !validText(request.Device.Name, 1, maxDeviceNameRunes, true) ||
		!validText(request.Device.Platform, 1, maxDeviceFieldRunes, true) ||
		!validText(request.Device.Arch, 1, maxDeviceFieldRunes, true) {
		return &Error{Code: "invalid_device", Status: 400, Message: "device metadata is invalid"}
	}
	return nil
}

func validText(value string, minimum, maximum int, requireNonBlank bool) bool {
	if !utf8.ValidString(value) {
		return false
	}
	length := utf8.RuneCountInString(value)
	if length < minimum || length > maximum {
		return false
	}
	if requireNonBlank && strings.TrimSpace(value) == "" {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func normalizePublicURL(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("public URL must be an absolute http/https URL without credentials, query or fragment")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("public URL must use http or https")
	}
	return strings.TrimRight(value, "/"), nil
}

func internalError() *Error {
	return &Error{Code: "internal_error", Status: 500, Message: "internal control plane error"}
}
