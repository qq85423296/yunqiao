package manager

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"yunqiao/internal/privateaccess"
)

type privateTarget struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}
type privateInput struct {
	OperationID     string        `json:"operation_id"`
	Name            string        `json:"name,omitempty"`
	DeviceID        string        `json:"device_id,omitempty"`
	Target          privateTarget `json:"target,omitempty"`
	AccessMode      string        `json:"access_mode,omitempty"`
	Protocol        string        `json:"protocol,omitempty"`
	ServiceID       string        `json:"service_id,omitempty"`
	ServiceRevision int64         `json:"service_revision,omitempty"`
	ClientID        string        `json:"client_id,omitempty"`
	ExpiresAt       time.Time     `json:"expires_at,omitempty"`
}
type privateExecution struct {
	State           string `json:"state"`
	DesiredRevision int64  `json:"desired_revision"`
}
type privateServiceView struct {
	ID         string           `json:"id"`
	DeviceID   string           `json:"device_id"`
	Name       string           `json:"name"`
	Target     privateTarget    `json:"target"`
	Revision   int64            `json:"revision"`
	State      string           `json:"state"`
	AccessMode string           `json:"access_mode"`
	Protocol   string           `json:"protocol"`
	Execution  privateExecution `json:"execution"`
}
type privateGrantView struct {
	ID            string           `json:"id"`
	ServiceID     string           `json:"service_id"`
	ClientID      string           `json:"client_id"`
	CredentialRef string           `json:"credential_ref"`
	ExpiresAt     time.Time        `json:"expires_at"`
	Revision      int64            `json:"revision"`
	Epoch         int64            `json:"epoch"`
	State         string           `json:"state"`
	Execution     privateExecution `json:"execution"`
}

func servicePrivateView(v privateaccess.LedgerService) privateServiceView {
	host, port, _ := net.SplitHostPort(v.Target)
	n, _ := strconv.Atoi(port)
	state, execution := "draft", "idle"
	if v.Revoked {
		state, execution = "revoked", "enforcement_pending"
	}
	return privateServiceView{v.ID, v.DeviceID, v.Name, privateTarget{host, n}, v.Revision, state, "private_preview", "stcp", privateExecution{execution, v.Revision}}
}
func grantPrivateView(v privateaccess.LedgerGrant, now time.Time) privateGrantView {
	state, execution := "authorized", "waiting_provider"
	if !now.Before(v.ExpiresAt) {
		state, execution = "expired", "enforcement_pending"
	}
	if v.Revoked {
		state, execution = "revoked", "revoked"
		if v.EnforcementPending {
			execution = "enforcement_pending"
		}
	}
	return privateGrantView{ID: v.ID, ServiceID: v.ServiceID, ClientID: v.ClientID, CredentialRef: v.SecretRef, ExpiresAt: v.ExpiresAt, Revision: v.Revision, Epoch: v.Epoch, State: state, Execution: privateExecution{execution, v.Revision}}
}
func privateError(w http.ResponseWriter, status int, code string, revision int64) {
	detail := map[string]any{"code": code, "message": code}
	if revision > 0 {
		w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(revision, 10)))
		detail["current_revision"] = revision
		detail["current_etag"] = strconv.Quote(strconv.FormatInt(revision, 10))
	}
	writeManagerJSON(w, status, map[string]any{"error": detail, "request_id": privateDigest(time.Now().UnixNano())[:16]})
}
func decodePrivate(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, managerBodyLimit))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		privateError(w, 422, "invalid_input", 0)
		return false
	}
	if err := d.Decode(new(any)); err != io.EOF {
		privateError(w, 422, "invalid_input", 0)
		return false
	}
	return true
}

var privateOperationPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func privateOperation(w http.ResponseWriter, r *http.Request, id string) bool {
	if len(r.Header.Values("Idempotency-Key")) > 1 || !privateOperationPattern.MatchString(id) || (r.Header.Get("Idempotency-Key") != "" && r.Header.Get("Idempotency-Key") != id) {
		privateError(w, 422, "invalid_operation_id", 0)
		return false
	}
	return true
}
func (s *Service) privateDeviceEligible(id string) bool {
	d, ok := s.control.DeviceByID(id)
	if !ok || d.ControlRevoked || d.StartDisabled || d.Status == "revoked" {
		return false
	}
	for _, c := range d.Capabilities {
		if c == "private_preview" {
			return true
		}
	}
	return false
}
func (s *Service) handlePrivate(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	if s.private == nil || runtime.GOOS == "windows" {
		privateError(w, 503, "private_preview_unavailable", 0)
		return
	}
	if r.Method == http.MethodPatch {
		privateError(w, 501, "patch_not_implemented", 0)
		return
	}
	p := s.private
	p.mu.Lock()
	defer p.mu.Unlock()
	now := s.now()
	if r.URL.Path == "/api/v1/private-experimental-endpoints" {
		s.handlePrivateEndpoints(w, r)
		return
	}
	isGrant := strings.HasPrefix(r.URL.Path, "/api/v1/access-grants")
	base := "/api/v1/private-services"
	if isGrant {
		base = "/api/v1/access-grants"
	}
	id := strings.TrimPrefix(r.URL.Path, base)
	if id != "" {
		if !strings.HasPrefix(id, "/") || strings.Count(id, "/") != 1 || len(id) == 1 {
			privateError(w, 404, "not_found", 0)
			return
		}
		id = id[1:]
	}
	if r.Method == http.MethodGet && id != "" && len(r.URL.Query()) != 0 {
		privateError(w, 422, "invalid_query", 0)
		return
	}
	if r.Method == http.MethodGet && id == "" {
		// Snapshot pagination cannot be supplied by the ledger. Refuse truncation.
		if len(r.URL.Query()) != 0 {
			privateError(w, 501, "snapshot_pagination_not_implemented", 0)
			return
		}
		if isGrant {
			v, err := p.ledger.OwnerGrants(privateAdmin, "", 200)
			if err != nil {
				privateError(w, 500, "private_store_error", 0)
				return
			}
			if len(v) == 200 {
				privateError(w, 501, "snapshot_pagination_not_implemented", 0)
				return
			}
			out := make([]privateGrantView, 0, len(v))
			for _, x := range v {
				out = append(out, grantPrivateView(x, now))
			}
			writeManagerJSON(w, 200, map[string]any{"items": out, "next_cursor": nil})
		} else {
			v, err := p.ledger.OwnerServices(privateAdmin, "", 200)
			if err != nil {
				privateError(w, 500, "private_store_error", 0)
				return
			}
			if len(v) == 200 {
				privateError(w, 501, "snapshot_pagination_not_implemented", 0)
				return
			}
			out := make([]privateServiceView, 0, len(v))
			for _, x := range v {
				out = append(out, servicePrivateView(x))
			}
			writeManagerJSON(w, 200, map[string]any{"items": out, "next_cursor": nil})
		}
		return
	}
	var revision int64
	if id != "" {
		if isGrant {
			v, e := p.ledger.OwnerGrant(privateAdmin, id)
			if e != nil {
				privateError(w, 404, "not_found", 0)
				return
			}
			revision = v.Revision
			if r.Method == http.MethodGet {
				w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(revision, 10)))
				writeManagerJSON(w, 200, map[string]any{"grant": grantPrivateView(v, now)})
				return
			}
		} else {
			v, e := p.ledger.OwnerService(privateAdmin, id)
			if e != nil {
				privateError(w, 404, "not_found", 0)
				return
			}
			revision = v.Revision
			if r.Method == http.MethodGet {
				w.Header().Set("ETag", strconv.Quote(strconv.FormatInt(revision, 10)))
				writeManagerJSON(w, 200, map[string]any{"service": servicePrivateView(v)})
				return
			}
		}
	}
	if !(r.Method == http.MethodPost && id == "" || r.Method == http.MethodDelete && id != "") {
		privateError(w, 405, "method_not_allowed", 0)
		return
	}
	var input privateInput
	if r.Method == http.MethodPost {
		if len(r.URL.Query()) != 0 || r.Header.Get("If-Match") != "" {
			privateError(w, 422, "invalid_input", 0)
			return
		}
		if !decodePrivate(w, r, &input) {
			return
		}
	} else {
		if r.ContentLength != 0 || len(r.URL.Query()) != 1 || len(r.URL.Query()["operation_id"]) != 1 {
			privateError(w, 422, "invalid_query", 0)
			return
		}
		input.OperationID = r.URL.Query().Get("operation_id")
	}
	if !privateOperation(w, r, input.OperationID) {
		return
	}
	op := privateaccess.LedgerOperation{Actor: privateAdmin, Interface: r.Method + " " + base, Target: base, Key: input.OperationID, OperationID: input.OperationID}
	if id != "" {
		op.Interface = r.Method + " " + base + "/" + id
		op.Target = id
	}
	previous, replay, err := p.prior(op, now)
	if err != nil {
		privateError(w, 500, "private_store_error", 0)
		return
	}
	// Normalize schema defaults before hashing; preserve the supplied CAS for replay.
	if r.Method == http.MethodPost && !isGrant {
		if input.AccessMode == "" {
			input.AccessMode = "private_preview"
		}
		if input.Protocol == "" {
			input.Protocol = "stcp"
		}
		if ip := net.ParseIP(input.Target.IP); ip != nil {
			input.Target.IP = ip.String()
		}
	}
	if !input.ExpiresAt.IsZero() {
		input.ExpiresAt = input.ExpiresAt.UTC()
	}
	digest := privateDigest(struct {
		Input privateInput
		Match string
	}{input, r.Header.Get("If-Match")})
	cmd := privateaccess.LedgerCommand{ID: id}
	var generatedRefs []string
	if r.Method == http.MethodDelete {
		match := r.Header.Get("If-Match")
		n, e := strconv.ParseInt(strings.Trim(match, "\""), 10, 64)
		if len(r.Header.Values("If-Match")) != 1 || e != nil || n < 1 || match != strconv.Quote(strconv.FormatInt(n, 10)) {
			privateError(w, 422, "invalid_if_match", 0)
			return
		}
		cmd.ExpectedRevision = n
		// These non-operative command fields bind the full HTTP payload digest
		// into StrictApply's transactional idempotency digest without weakening CAS.
		cmd.Service.Name = digest
		cmd.Kind = privateaccess.LedgerRevokeService
		if isGrant {
			cmd.Kind = privateaccess.LedgerRevokeGrant
		}
	} else if isGrant {
		if input.ServiceID == "" || input.ClientID == "" || input.ServiceRevision < 1 || input.Name != "" || input.DeviceID != "" || input.Target != (privateTarget{}) || input.Protocol != "" || input.AccessMode != "" {
			privateError(w, 422, "invalid_input", 0)
			return
		}
		service, e := p.ledger.OwnerService(privateAdmin, input.ServiceID)
		if e != nil {
			privateError(w, 404, "not_found", 0)
			return
		}
		if !replay && service.Revision != input.ServiceRevision {
			privateError(w, 409, "service_revision_conflict", service.Revision)
			return
		}
		if !replay {
			visitor, e := p.ledger.ExperimentalEndpointByID(privateaccess.EndpointVisitor, input.ClientID)
			if e != nil || visitor.OwnerID != privateAdmin || !s.privateDeviceEligible(visitor.DeviceID) || !s.privateDeviceEligible(service.DeviceID) {
				privateError(w, 422, "endpoint_not_eligible", 0)
				return
			}
			if !input.ExpiresAt.After(now) {
				privateError(w, 422, "invalid_expiry", 0)
				return
			}
		}
		refs := []string{previous.Grant.SecretRef, previous.Grant.ProviderCredentialRef, previous.Grant.VisitorCredentialRef}
		if replay {
			if !validStoredGrantCredentialRefs(previous.Grant) {
				privateError(w, 500, "private_store_error", 0)
				return
			}
		} else {
			refs, err = p.generatePrivateCredentials(3)
			if err != nil {
				privateError(w, 503, "private_vault_unavailable", 0)
				return
			}
			generatedRefs = refs
		}
		cmd.Kind = privateaccess.LedgerCreateGrant
		cmd.ExpectedServiceRevision = input.ServiceRevision
		cmd.ID = digest
		cmd.Grant = privateaccess.LedgerGrant{ID: "pg_" + privateDigest(op)[:32], ServiceID: input.ServiceID, ClientID: input.ClientID, SecretRef: refs[0], ProviderCredentialRef: refs[1], VisitorCredentialRef: refs[2], ExpiresAt: input.ExpiresAt}
	} else {
		ip := net.ParseIP(input.Target.IP)
		if strings.TrimSpace(input.Name) == "" || len(input.Name) > 64 || ip == nil || ip.IsUnspecified() || ip.IsMulticast() || input.Target.Port < 1 || input.Target.Port > 65535 || input.ServiceID != "" || input.ServiceRevision != 0 || input.ClientID != "" || !input.ExpiresAt.IsZero() {
			privateError(w, 422, "invalid_input", 0)
			return
		}
		if (input.AccessMode != "" && input.AccessMode != "private_preview") || (input.Protocol != "" && input.Protocol != "stcp") {
			privateError(w, 422, "unsupported_channel_type", 0)
			return
		}
		if !replay && !s.privateDeviceEligible(input.DeviceID) {
			privateError(w, 422, "endpoint_not_eligible", 0)
			return
		}
		cmd.Kind = privateaccess.LedgerCreateService
		cmd.ID = digest
		cmd.Service = privateaccess.LedgerService{ID: "ps_" + privateDigest(op)[:32], DeviceID: input.DeviceID, Name: input.Name, Target: net.JoinHostPort(input.Target.IP, strconv.Itoa(input.Target.Port))}
	}
	result, response, err := p.applyPrivateCommand(op, cmd, now, generatedRefs, renderPrivateMutation(r.Method, isGrant, now))
	if err != nil {
		if errors.Is(err, privateaccess.ErrLedgerInvalid) {
			privateError(w, 422, "invalid_input", 0)
		} else if errors.Is(err, privateaccess.ErrLedgerNotFound) {
			privateError(w, 404, "not_found", 0)
		} else if errors.Is(err, privateaccess.ErrLedgerConflict) {
			_, operationExists, priorErr := p.prior(op, now)
			if priorErr != nil {
				privateError(w, 500, "private_store_error", 0)
				return
			}
			switch {
			case operationExists:
				privateError(w, 409, "operation_conflict", 0)
			case r.Method == http.MethodDelete:
				currentRevision := revision
				if isGrant {
					if current, e := p.ledger.OwnerGrant(privateAdmin, id); e == nil {
						currentRevision = current.Revision
					}
				} else if current, e := p.ledger.OwnerService(privateAdmin, id); e == nil {
					currentRevision = current.Revision
				}
				if currentRevision != cmd.ExpectedRevision {
					privateError(w, 412, "revision_conflict", currentRevision)
				} else {
					privateError(w, 409, "operation_conflict", 0)
				}
			case isGrant:
				if service, e := p.ledger.OwnerService(privateAdmin, input.ServiceID); e == nil && service.Revision != input.ServiceRevision {
					privateError(w, 409, "service_revision_conflict", service.Revision)
				} else {
					privateError(w, 409, "operation_conflict", 0)
				}
			default:
				privateError(w, 409, "operation_conflict", 0)
			}
		} else {
			// Once the 24-hour replay window expires, retrying a create can hit
			// its deterministic resource ID. That is an operation conflict, not a
			// second mutation or an unexplained storage failure.
			exists, lookupErr := p.hasOperation(op)
			if lookupErr == nil && exists {
				privateError(w, 409, "operation_conflict", 0)
			} else {
				privateError(w, 500, "private_store_error", 0)
			}
		}
		return
	}
	writePrivateMutation(w, r.Method, isGrant, result, response)
}

// applyPrivateCommand recovers all original random credential references when
// another manager finished the same operation after our first prior() lookup.
// The second StrictApply still validates the complete transactional digest:
// identical requests replay, while a changed payload remains a 409 conflict.
func (p *privateStore) applyPrivateCommand(op privateaccess.LedgerOperation, cmd privateaccess.LedgerCommand, now time.Time, generatedRefs []string, render func(privateaccess.LedgerResult) (privateaccess.LedgerStoredResponse, error)) (result privateaccess.LedgerResult, response privateaccess.LedgerStoredResponse, err error) {
	if len(generatedRefs) != 0 {
		defer func() {
			matches := len(generatedRefs) == 3 && result.Grant.SecretRef == generatedRefs[0] && result.Grant.ProviderCredentialRef == generatedRefs[1] && result.Grant.VisitorCredentialRef == generatedRefs[2]
			if err != nil || !matches {
				// Each reference is checked against every committed grant/instance
				// column immediately before deletion, including ambiguous COMMIT.
				if cleanupErr := p.discardSecretsIfOrphan(generatedRefs); cleanupErr != nil {
					err = errors.Join(err, cleanupErr)
				}
			}
		}()
	}
	result, response, err = p.ledger.StrictApplyWithResponse(privateAdmin, op, cmd, render)
	if err != nil {
		previous, found, priorErr := p.prior(op, now)
		if priorErr != nil {
			return result, response, priorErr
		}
		if found {
			if cmd.Kind == privateaccess.LedgerCreateGrant {
				if !validStoredGrantCredentialRefs(previous.Grant) {
					err = errors.New("stored private grant has invalid credential references")
					return result, response, err
				}
				cmd.Grant.SecretRef = previous.Grant.SecretRef
				cmd.Grant.ProviderCredentialRef = previous.Grant.ProviderCredentialRef
				cmd.Grant.VisitorCredentialRef = previous.Grant.VisitorCredentialRef
			}
			// This also resolves an ambiguous COMMIT: only an actually persisted
			// operation can make the transactional retry return its raw response.
			result, response, err = p.ledger.StrictApplyWithResponse(privateAdmin, op, cmd, render)
		}
	}
	return result, response, err
}

func renderPrivateMutation(method string, isGrant bool, now time.Time) func(privateaccess.LedgerResult) (privateaccess.LedgerStoredResponse, error) {
	return func(result privateaccess.LedgerResult) (privateaccess.LedgerStoredResponse, error) {
		status := http.StatusCreated
		if method == http.MethodDelete {
			status = http.StatusAccepted
		}
		var revision int64
		var view any
		if isGrant {
			revision = result.Grant.Revision
			view = map[string]any{"grant": grantPrivateView(result.Grant, now), "revision": revision, "operation_id": result.OperationID}
		} else {
			revision = result.Service.Revision
			view = map[string]any{"service": servicePrivateView(result.Service), "revision": revision, "operation_id": result.OperationID}
		}
		body, err := json.Marshal(view)
		if err != nil {
			return privateaccess.LedgerStoredResponse{}, err
		}
		body = append(body, '\n')
		return privateaccess.LedgerStoredResponse{Status: status, ETag: strconv.Quote(strconv.FormatInt(revision, 10)), Body: body}, nil
	}
}

func writePrivateMutation(w http.ResponseWriter, method string, isGrant bool, result privateaccess.LedgerResult, response privateaccess.LedgerStoredResponse) {
	revision := result.Service.Revision
	if isGrant {
		revision = result.Grant.Revision
	}
	etag := strconv.Quote(strconv.FormatInt(revision, 10))
	validStatus := method == http.MethodPost && response.Status == http.StatusCreated || method == http.MethodDelete && (response.Status == http.StatusAccepted || response.Status == http.StatusOK)
	if !validStatus || revision < 1 || response.ETag != etag || len(response.Body) == 0 || !json.Valid(response.Body) {
		privateError(w, 500, "private_store_error", 0)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("ETag", response.ETag)
	w.WriteHeader(response.Status)
	_, _ = w.Write(response.Body)
}

type privateEndpointView struct {
	Role     string `json:"role"`
	DeviceID string `json:"device_id"`
	ClientID string `json:"client_id,omitempty"`
	Revision int64  `json:"revision"`
	Revoked  bool   `json:"revoked"`
}

func (s *Service) handlePrivateEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		v, e := s.private.ledger.ListExperimentalEndpoints()
		if e != nil {
			privateError(w, 500, "private_store_error", 0)
			return
		}
		out := []privateEndpointView{}
		for _, x := range v {
			if x.OwnerID == privateAdmin {
				out = append(out, privateEndpointView{x.Role, x.DeviceID, x.ClientID, x.Revision, x.Revoked})
			}
		}
		writeManagerJSON(w, 200, map[string]any{"items": out})
		return
	}
	if r.Method != http.MethodPost {
		privateError(w, 405, "method_not_allowed", 0)
		return
	}
	var in struct {
		Role         string `json:"role"`
		DeviceID     string `json:"device_id"`
		ClientID     string `json:"client_id"`
		Experimental bool   `json:"experimental"`
	}
	if !decodePrivate(w, r, &in) {
		return
	}
	// The current control protocol has no independently authenticated visitor-client
	// identity. Bind its access client ID to its own paired device ID.
	if !in.Experimental || !s.privateDeviceEligible(in.DeviceID) || (in.Role == privateaccess.EndpointProvider && in.ClientID != "") || (in.Role == privateaccess.EndpointVisitor && in.ClientID != in.DeviceID) || (in.Role != privateaccess.EndpointProvider && in.Role != privateaccess.EndpointVisitor) {
		privateError(w, 422, "endpoint_not_eligible", 0)
		return
	}
	err := s.private.ledger.RegisterExperimentalEndpoint(privateaccess.ExperimentalEndpoint{Role: in.Role, DeviceID: in.DeviceID, ClientID: in.ClientID, OwnerID: privateAdmin, PrivatePreview: true, Experimental: true})
	if err != nil {
		privateError(w, 409, "endpoint_conflict", 0)
		return
	}
	writeManagerJSON(w, 201, privateEndpointView{in.Role, in.DeviceID, in.ClientID, 1, false})
}
