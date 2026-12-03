package manager

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"yunqiao/internal/apps"
	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/importer"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
	"yunqiao/internal/webui"
	managerweb "yunqiao/web/manager"
)

const managerBodyLimit = 1 << 20

// Handler exposes the manager API and its embedded UI on one origin.
func (s *Service) Handler(adminToken string) http.Handler {
	controlHandler := controlplane.NewHandler(s.control, adminToken)
	adminHash := sha256.Sum256([]byte(adminToken))
	ui := webui.Handler(managerweb.Files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			ui.ServeHTTP(w, r)
			return
		}
		setManagerSecurityHeaders(w)
		path := r.URL.Path
		switch {
		case path == "/api/auth/status":
			if !managerMethod(w, r, http.MethodGet) {
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"setup_required": s.passwordAuth.SetupRequired()})
		case path == "/api/auth/setup":
			if !managerMethod(w, r, http.MethodPost) {
				return
			}
			var input struct {
				Password  string `json:"password"`
				Confirm   string `json:"password_confirm"`
				PublicURL string `json:"public_url"`
			}
			if !decodeManagerJSON(w, r, &input) {
				return
			}
			if input.Password != input.Confirm {
				writeManagerJSON(w, http.StatusBadRequest, errorBody("password_mismatch", "passwords do not match"))
				return
			}
			publicURL, relayAddr, err := normalizePublicEndpoint(input.PublicURL)
			if err != nil {
				writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_public_url", err.Error()))
				return
			}
			if err := s.passwordAuth.Setup(input.Password, publicURL, relayAddr); err != nil {
				switch {
				case errors.Is(err, errSetupAlreadyComplete):
					writeManagerJSON(w, http.StatusConflict, errorBody("setup_complete", "administrator password is already configured"))
				default:
					writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_password", err.Error()))
				}
				return
			}
			s.configMu.Lock()
			s.config.PublicURL = publicURL
			s.config.RelayAddr = relayAddr
			endpointErr := s.control.SetPublicURL(publicURL)
			s.configMu.Unlock()
			if endpointErr != nil {
				writeManagerError(w, endpointErr)
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"token": adminToken, "token_type": "Bearer"})
		case path == "/api/auth/login":
			if !managerMethod(w, r, http.MethodPost) {
				return
			}
			var input struct {
				Password string `json:"password"`
			}
			if !decodeManagerJSON(w, r, &input) {
				return
			}
			if s.passwordAuth.SetupRequired() {
				writeManagerJSON(w, http.StatusConflict, errorBody("setup_required", "complete initial administrator setup first"))
				return
			}
			if !s.passwordAuth.Verify(input.Password) {
				writeManagerJSON(w, http.StatusUnauthorized, errorBody("unauthorized", "invalid administrator password"))
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"token": adminToken, "token_type": "Bearer"})
		case path == "/api/health":
			if !managerMethod(w, r, http.MethodGet) {
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{
				"status": "ok", "role": "manager", "frp_version": s.frpVersion,
				"frp_sha256": s.frpSHA256, "engine_state": s.supervisorStatusesSummary(),
				"reconcile_errors": s.ReconcileErrors(),
			})
		case path == "/api/v1/monitor":
			if !managerMethod(w, r, http.MethodGet) || !authorizeManagerAdmin(w, r, adminHash) {
				return
			}
			response, err := s.Monitor(r.Context())
			if err != nil {
				writeManagerError(w, err)
				return
			}
			writeManagerJSON(w, http.StatusOK, response)
		case path == "/api/v1/app-templates":
			if !managerMethod(w, r, http.MethodGet) || !authorizeManagerAdmin(w, r, adminHash) {
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"templates": apps.Templates()})
		case path == "/api/v1/private-services" || strings.HasPrefix(path, "/api/v1/private-services/") || path == "/api/v1/access-grants" || strings.HasPrefix(path, "/api/v1/access-grants/") || path == "/api/v1/private-experimental-endpoints":
			s.handlePrivate(w, r, adminHash)
		case path == "/api/v1/tunnels":
			s.handleTunnels(w, r, adminHash)
		case path == "/api/v1/apps":
			s.handleApps(w, r, adminHash)
		case strings.HasPrefix(path, "/api/v1/tunnels/"):
			s.handleTunnelAction(w, r, adminHash)
		case strings.HasPrefix(path, "/api/v1/apps/"):
			s.handleApps(w, r, adminHash)
		case path == "/api/v1/diagnostics":
			s.handleDiagnostics(w, r, adminHash)
		case path == "/api/v1/audit":
			if !managerMethod(w, r, http.MethodGet) || !authorizeManagerAdmin(w, r, adminHash) {
				return
			}
			entries, err := s.control.AuditEntries(100)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"audit": entries})
		case path == "/api/v1/backup":
			if r.Method != http.MethodPost {
				writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
				return
			}
			if !authorizeManagerAdmin(w, r, adminHash) {
				return
			}
			var input struct {
				Destination string `json:"destination"`
			}
			if !decodeManagerJSON(w, r, &input) {
				return
			}
			destination := input.Destination
			if destination == "" {
				destination = filepath.Join(s.config.WorkDir, "backups", "yunqiao-"+time.Now().UTC().Format("20060102-150405")+".db")
			}
			if !filepath.IsAbs(destination) {
				writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_destination", "backup destination must be absolute"))
				return
			}
			backupRoot := filepath.Join(s.config.WorkDir, "backups")
			destination = filepath.Clean(destination)
			if destination != backupRoot && !strings.HasPrefix(destination, backupRoot+string(filepath.Separator)) {
				writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_destination", "backup destination must be inside the manager backup directory"))
				return
			}
			hash, err := s.control.Backup(r.Context(), destination)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			writeManagerJSON(w, http.StatusCreated, map[string]string{"destination": destination, "sha256": hash})
		case strings.HasPrefix(path, "/api/v1/devices/"):
			s.handleDeviceRoute(w, r, adminHash)
		case path == "/api/v1/devices" || path == "/api/v1/enrollments" || path == "/api/v1/enrollments/exchange":
			controlHandler.ServeHTTP(w, r)
		default:
			controlHandler.ServeHTTP(w, r)
		}
	})
}

func (s *Service) validateDesiredVhost(deviceID string, desired []channels.Channel) error {
	device, exists := s.control.DeviceByID(deviceID)
	if !exists {
		return fmt.Errorf("%w: device was not found", channels.ErrNotFound)
	}
	adminPort := s.adminPorts(s.control.Devices())[deviceID]
	frpcAdminPort := adminPort - s.config.AdminPortStart + s.config.FrpcAdminPortStart
	if _, err := s.effectiveVhostHTTPPort(device, desired, adminPort, frpcAdminPort); err != nil {
		return fmt.Errorf("%w: %v", channels.ErrInvalidInput, err)
	}
	return nil
}

func (s *Service) handleTunnels(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := s.channels.List("")
		if err != nil {
			writeManagerError(w, err)
			return
		}
		page, nextCursor, err := paginateTunnels(items, r)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"tunnels": s.tunnelViews(page), "next_cursor": nextCursor})
	case http.MethodPost:
		var input tunnelWriteInput
		if !decodeManagerJSON(w, r, &input) {
			return
		}
		change, err := s.createTunnel(input, r)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		created, _ := channelFromChange(change, channelIDForOperation(change.OperationID))
		writeManagerJSON(w, http.StatusCreated, map[string]interface{}{
			"channel": created, "revision": change.Revision, "operation_id": change.OperationID,
			"observed_revision": 0, "external_access": "unverified",
		})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
	}
}

func (s *Service) handleTunnelAction(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/tunnels/"), "/"), "/")
	if len(parts) < 1 || len(parts) > 2 || parts[0] == "" {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "channel was not found"))
		return
	}
	channelID := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	var existing channels.Channel
	found := false
	for _, item := range s.mustChannels() {
		if item.ChannelID == channelID {
			existing = item
			found = true
			break
		}
	}
	if !found {
		// DELETE/enable/disable retries contain no mutable body and can be replayed
		// after the channel disappeared, without treating them as new operations.
		if (r.Method == http.MethodDelete && action == "") || (r.Method == http.MethodPost && (action == "enable" || action == "disable")) {
			operationID, err := tunnelOperationID(r, "")
			if err != nil {
				writeManagerError(w, err)
				return
			}
			expectedRevision, err := tunnelExpectedRevision(r, nil)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			mutation := channels.MutationDelete
			if action == "enable" {
				mutation = channels.MutationEnable
			} else if action == "disable" {
				mutation = channels.MutationDisable
			}
			change, err := s.applyChannelCommand(channels.Command{Action: mutation, Channel: channels.Channel{ChannelID: channelID}, OperationID: operationID, ExpectedRevision: expectedRevision})
			if err != nil {
				writeManagerError(w, err)
				return
			}
			writeManagerJSON(w, http.StatusOK, map[string]interface{}{"channels": change.Channels, "revision": change.Revision, "operation_id": change.OperationID})
			return
		}
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "channel was not found"))
		return
	}
	if r.Method == http.MethodGet && action == "" {
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"channel": s.tunnelViews([]channels.Channel{existing})[0]})
		return
	}
	if r.Method == http.MethodPost && action == "verify" {
		probe := s.verifyChannel(r.Context(), existing)
		writeManagerJSON(w, http.StatusOK, probe)
		return
	}

	command := channels.Command{Channel: channels.Channel{ChannelID: channelID}}
	operationBody := ""
	var expectedBody *uint64
	switch {
	case (r.Method == http.MethodPut || r.Method == http.MethodPatch) && action == "":
		command.Action = channels.MutationUpdate
		if r.Method == http.MethodPut {
			var input tunnelWriteInput
			if !decodeManagerJSON(w, r, &input) {
				return
			}
			input.Channel.ChannelID = existing.ChannelID
			input.Channel.DeviceID = existing.DeviceID
			input.Channel.Type = existing.Type
			input.Channel.Enabled = existing.Enabled
			input.Channel.CreatedAt = existing.CreatedAt
			if existing.Type == "tcp" && input.Channel.RemotePort == nil {
				input.Channel.RemotePort = existing.RemotePort
			}
			normalized, err := normalizeTemplateChannel(input.Channel, &existing)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			command.Channel = normalized
			operationBody = input.OperationID
			expectedBody = input.ExpectedRevision
		} else {
			var input tunnelPatchInput
			if !decodeManagerJSON(w, r, &input) {
				return
			}
			merged, err := mergeTunnelPatch(existing, input)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			merged, err = normalizeTemplateChannel(merged, &existing)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			command.Channel = merged
			operationBody = input.OperationID
			expectedBody = input.ExpectedRevision
		}
	case r.Method == http.MethodDelete && action == "":
		command.Action = channels.MutationDelete
	case r.Method == http.MethodPost && action == "enable":
		command.Action = channels.MutationEnable
	case r.Method == http.MethodPost && action == "disable":
		command.Action = channels.MutationDisable
	default:
		w.Header().Set("Allow", "GET, PUT, PATCH, DELETE, POST")
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "use GET, PUT, PATCH, DELETE, POST enable, disable or verify"))
		return
	}
	operationID, err := tunnelOperationID(r, operationBody)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	expectedRevision, err := tunnelExpectedRevision(r, expectedBody)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	command.OperationID = operationID
	command.ExpectedRevision = expectedRevision
	change, err := s.applyChannelCommand(command)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	if (r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete) && action == "" {
		s.clearExternalProbe(channelID)
	}
	if command.Action == channels.MutationDisable {
		s.clearExternalProbe(channelID)
	}
	response := map[string]interface{}{
		"channels": change.Channels, "revision": change.Revision, "operation_id": change.OperationID,
	}
	if channel, exists := channelFromChange(change, channelID); exists {
		response["channel"] = channel
	}
	writeManagerJSON(w, http.StatusOK, response)
}

func (s *Service) handleDeviceRoute(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	remainder := strings.TrimPrefix(r.URL.Path, "/api/v1/devices/")
	parts := strings.Split(remainder, "/")
	if len(parts) < 2 || len(parts) > 4 || parts[0] == "" {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "device endpoint was not found"))
		return
	}
	deviceID, action := parts[0], strings.Join(parts[1:], "/")
	switch {
	case action == "revoke":
		if r.Method != http.MethodPost {
			writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
			return
		}
		if !authorizeManagerAdmin(w, r, adminHash) {
			return
		}
		result, err := s.control.RevokeDeviceFrom(deviceID, managerSourceIP(r))
		if err != nil {
			writeManagerError(w, err)
			return
		}
		device, _ := s.control.DeviceByID(deviceID)
		if err := s.stopDevice(r.Context(), device); err != nil {
			writeManagerError(w, err)
			return
		}
		result.DataPlaneState = "disabled_by_relay"
		result.RelayInstance.EngineState = "stopped"
		result.RelayInstance.DesiredState = "desired_stopped"
		writeManagerJSON(w, http.StatusOK, result)
	case action == "delete":
		if r.Method != http.MethodDelete {
			writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
			return
		}
		if !authorizeManagerAdmin(w, r, adminHash) {
			return
		}
		if err := s.control.DeleteDevice(deviceID); err != nil {
			writeManagerError(w, err)
			return
		}
		s.RequestReconcile()
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"deleted": true})
	case action == "imports":
		s.handleImportCreate(w, r, deviceID, adminHash)
	case strings.HasPrefix(action, "imports/"):
		s.handleImportDetail(w, r, deviceID, strings.TrimPrefix(action, "imports/"), adminHash)
	case action == "sync/long-poll":
		s.handleLongPoll(w, r, deviceID)
	case action == "report":
		s.handleReport(w, r, deviceID)
	case action == "diagnostics/result":
		s.handleDiagnosticResult(w, r, deviceID)
	default:
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "device endpoint was not found"))
	}
}

func (s *Service) handleLongPoll(w http.ResponseWriter, r *http.Request, deviceID string) {
	if r.Method != http.MethodPost {
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		return
	}
	device, err := s.authenticateConnector(w, r, deviceID)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	var input struct {
		AgentVersion         string   `json:"agentVersion"`
		AgentBootID          string   `json:"agentBootID"`
		ObservedRevision     uint64   `json:"observedRevision"`
		EffectiveHash        string   `json:"effectiveHash"`
		MaxWaitSeconds       int      `json:"maxWaitSeconds"`
		Capabilities         []string `json:"capabilities"`
		ServiceState         string   `json:"service_state"`
		PlatformCapabilities []string `json:"platform_capabilities"`
		NetworkPhase         string   `json:"network_phase"`
	}
	if !decodeManagerJSON(w, r, &input) {
		return
	}
	if input.AgentBootID == "" {
		writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_boot", "agentBootID is required"))
		return
	}
	if err := s.channels.RegisterBoot(deviceID, input.AgentBootID); err != nil {
		writeManagerError(w, err)
		return
	}
	if err := s.control.RecordAgentMetadata(deviceID, input.AgentVersion, input.Capabilities, input.ServiceState, input.PlatformCapabilities, input.NetworkPhase); err != nil {
		writeManagerError(w, err)
		return
	}
	s.control.TouchDeviceManagement(deviceID)
	_ = device
	response, noChange, err := s.syncResponse(deviceID, input.AgentBootID, input.ObservedRevision, input.EffectiveHash)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	if noChange {
		wait := time.Duration(input.MaxWaitSeconds) * time.Second
		maxWait := time.Duration(s.config.LongPollMaxSeconds) * time.Second
		if wait <= 0 {
			wait = 30 * time.Second
		}
		if wait > maxWait {
			wait = maxWait
		}
		timer := time.NewTimer(wait)
		select {
		case <-s.syncSignal():
		case <-timer.C:
		case <-r.Context().Done():
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		response, noChange, err = s.syncResponse(deviceID, input.AgentBootID, input.ObservedRevision, input.EffectiveHash)
		if err != nil {
			writeManagerError(w, err)
			return
		}
	}
	if noChange {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeManagerJSON(w, http.StatusOK, response)
}

func (s *Service) syncResponse(deviceID, bootID string, observed uint64, effectiveHash string) (map[string]interface{}, bool, error) {
	envelope, err := s.BuildConfig(deviceID)
	if err != nil {
		return nil, false, err
	}
	pending, err := s.channels.ListPending(deviceID)
	if err != nil {
		return nil, false, err
	}
	tasks := make([]syncmodel.DiagnosticTask, 0, len(pending))
	for _, item := range pending {
		leased, err := s.channels.LeaseTask(item.TaskID, bootID, time.Minute)
		if err != nil && !errors.Is(err, channels.ErrTaskLeased) {
			return nil, false, err
		}
		if err == nil {
			tasks = append(tasks, leased.DiagnosticTask)
		}
	}
	unchanged := observed == envelope.Revision && effectiveHash == envelope.ConfigHash && len(tasks) == 0
	return map[string]interface{}{
		"schema_version": envelope.SchemaVersion, "device_id": envelope.DeviceID,
		"revision": envelope.Revision, "config_hash": envelope.ConfigHash,
		"min_agent_version": envelope.MinAgentVersion, "created_at": envelope.CreatedAt,
		"rollback_of": envelope.RollbackOf, "server_addr": envelope.ServerAddr,
		"bind_port": envelope.BindPort, "vhost_http_port": envelope.VhostHTTPPort,
		"tls_ca_file": envelope.TLSCAFile, "tls_server_name": envelope.TLSServerName,
		"tls_enabled": envelope.TLSEnabled, "tls_use_system_roots": envelope.TLSUseSystemRoots,
		"tls_ca_pem": envelope.TLSCAPEM, "frpc_admin_port": envelope.FrpcAdminPort,
		"frpc_admin_user": envelope.FrpcAdminUser, "frpc_admin_password": envelope.FrpcAdminPassword,
		"tunnels": envelope.Tunnels, "data_plane": envelope.DataPlane,
		"frpc_toml": envelope.FrpcTOML, "diagnostic_tasks": tasks,
	}, unchanged, nil
}

func (s *Service) handleReport(w http.ResponseWriter, r *http.Request, deviceID string) {
	if r.Method != http.MethodPost {
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		return
	}
	if _, err := s.authenticateConnector(w, r, deviceID); err != nil {
		writeManagerError(w, err)
		return
	}
	var report syncmodel.ApplyReport
	if !decodeManagerJSON(w, r, &report) {
		return
	}
	if report.DeviceID != deviceID {
		writeManagerJSON(w, http.StatusBadRequest, errorBody("device_mismatch", "report device does not match the authenticated device"))
		return
	}
	accepted, err := s.channels.RecordReport(report)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	if accepted {
		if err := s.control.RecordAgentMetadata(deviceID, report.AgentVersion, report.Capabilities, report.ServiceState, report.PlatformCapabilities, report.NetworkPhase); err != nil {
			writeManagerError(w, err)
			return
		}
		if err := s.control.RecordObservedState(deviceID, report.ObservedRevision, report.ApplyState, report.LastError); err != nil {
			writeManagerError(w, err)
			return
		}
		if report.ApplyState == "observed_healthy" {
			s.recordGoodRevision(deviceID, report.ObservedRevision)
		} else if good := s.goodRevision(deviceID); good > 0 && report.DesiredRevision > good {
			if _, err := s.channels.Rollback(deviceID, report.DesiredRevision, good); err == nil {
				latest, latestErr := s.channels.Latest(deviceID)
				if latestErr == nil {
					_ = s.control.SetDesiredRevision(deviceID, latest.Revision)
				}
				s.RequestReconcile()
			}
		}
	}
	s.control.TouchDeviceManagement(deviceID)
	writeManagerJSON(w, http.StatusOK, map[string]interface{}{"accepted_projection": accepted})
}

func (s *Service) handleDiagnosticResult(w http.ResponseWriter, r *http.Request, deviceID string) {
	if r.Method != http.MethodPost {
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		return
	}
	if _, err := s.authenticateConnector(w, r, deviceID); err != nil {
		writeManagerError(w, err)
		return
	}
	var result syncmodel.DiagnosticResult
	if !decodeManagerJSON(w, r, &result) {
		return
	}
	accepted, err := s.channels.RecordResult(result)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	writeManagerJSON(w, http.StatusOK, map[string]interface{}{"accepted": accepted})
}

func (s *Service) handleDiagnostics(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	switch r.Method {
	case http.MethodPost:
		var input struct {
			TunnelID  string `json:"tunnel_id"`
			ChannelID string `json:"channel_id"`
		}
		if !decodeManagerJSON(w, r, &input) {
			return
		}
		channelID := input.ChannelID
		if channelID == "" {
			channelID = input.TunnelID
		}
		var channel channels.Channel
		found := false
		for _, item := range s.mustChannels() {
			if item.ChannelID == channelID {
				channel = item
				found = true
			}
		}
		if !found {
			writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "channel was not found"))
			return
		}
		now := time.Now().UTC()
		task := channels.DiagnosticTask{DiagnosticTask: syncmodel.DiagnosticTask{
			TaskID: "diag_" + randomManagerID(12), Type: "channel_path", DeviceID: channel.DeviceID,
			ChannelID: channelID, Attempt: 1, LeaseExpiresAt: now.Add(time.Minute), TimeoutSeconds: 60, CreatedAt: now,
		}}
		if err := s.channels.CreateTask(task); err != nil {
			writeManagerError(w, err)
			return
		}
		s.notifySync()
		summary, err := s.diagnosticSummary(task.TaskID)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		writeManagerJSON(w, http.StatusCreated, summary)
	case http.MethodGet:
		taskID := r.URL.Query().Get("task_id")
		if taskID == "" {
			writeManagerJSON(w, http.StatusBadRequest, errorBody("task_required", "task_id is required"))
			return
		}
		summary, err := s.diagnosticSummary(taskID)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		writeManagerJSON(w, http.StatusOK, summary)
	default:
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
	}
}

func (s *Service) handleImportCreate(w http.ResponseWriter, r *http.Request, deviceID string, adminHash [32]byte) {
	if r.Method != http.MethodPost {
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		return
	}
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	if _, exists := s.control.DeviceByID(deviceID); !exists {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "device was not found"))
		return
	}
	var input struct {
		ImportID string `json:"import_id"`
		TOML     string `json:"toml"`
	}
	if !decodeManagerJSON(w, r, &input) {
		return
	}
	draft, err := importer.Parse(input.TOML)
	if err != nil {
		writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_import", err.Error()))
		return
	}
	draft.ImportID = input.ImportID
	if draft.ImportID == "" {
		draft.ImportID = "import_" + randomManagerID(12)
	}
	draft.DeviceID = deviceID
	created, err := s.channels.CreateImport(draft)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	writeManagerJSON(w, http.StatusCreated, created)
}

func (s *Service) handleImportDetail(w http.ResponseWriter, r *http.Request, deviceID, action string, adminHash [32]byte) {
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	parts := strings.Split(action, "/")
	if len(parts) == 1 && r.Method == http.MethodGet {
		draft, err := s.channels.GetImport(deviceID, parts[0])
		if err != nil {
			writeManagerError(w, err)
			return
		}
		writeManagerJSON(w, http.StatusOK, draft)
		return
	}
	if len(parts) == 2 && parts[1] == "publish" && r.Method == http.MethodPost {
		draft, err := s.channels.GetImport(deviceID, parts[0])
		if err != nil {
			writeManagerError(w, err)
			return
		}
		if len(draft.UnknownFields) > 0 || len(draft.Includes) > 0 || len(draft.Channels) != 1 {
			writeManagerJSON(w, http.StatusUnprocessableEntity, map[string]interface{}{
				"error": map[string]string{"code": "import_review_required", "message": "unknown fields/includes require review; exactly one HTTP channel is supported in M1"},
				"draft": draft,
			})
			return
		}
		channel := draft.Channels[0]
		channel.ChannelID = "ch_" + randomManagerID(12)
		channel.DeviceID = deviceID
		channel.Type = "http"
		channel.Enabled = false
		if _, err := s.channels.Create(channel); err != nil {
			writeManagerError(w, err)
			return
		}
		published, err := s.channels.MarkImportPublished(deviceID, parts[0])
		if err != nil {
			writeManagerError(w, err)
			return
		}
		envelope, err := s.BuildConfig(deviceID)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		s.RequestReconcile()
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"import": published, "channel": channel, "revision": envelope.Revision, "external_access": "unverified"})
		return
	}
	writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "use GET import or POST publish"))
}

func (s *Service) authenticateConnector(w http.ResponseWriter, r *http.Request, deviceID string) (protocol.Device, error) {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return protocol.Device{}, &controlplane.Error{Code: "device_unauthorized", Status: http.StatusUnauthorized, Message: "device bearer credential is required"}
	}
	return s.control.AuthenticateDevice(deviceID, parts[1])
}

func authorizeManagerAdmin(w http.ResponseWriter, r *http.Request, expected [32]byte) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
		presented := sha256.Sum256([]byte(parts[1]))
		if subtle.ConstantTimeCompare(expected[:], presented[:]) == 1 {
			return true
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeManagerJSON(w, http.StatusUnauthorized, errorBody("unauthorized", "administrator authorization is required"))
	return false
}

func decodeManagerJSON(w http.ResponseWriter, r *http.Request, destination interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, managerBodyLimit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_json", "request body must be one valid JSON object"))
		return false
	}
	var trailing interface{}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeManagerJSON(w, http.StatusBadRequest, errorBody("invalid_json", "request body must contain one JSON object only"))
		return false
	}
	return true
}

func writeManagerError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	code := "internal_error"
	message := "internal manager error"
	var apiError *controlplane.Error
	if errors.As(err, &apiError) {
		status, code, message = apiError.Status, apiError.Code, apiError.Message
	} else {
		switch {
		case errors.Is(err, channels.ErrNotFound):
			status, code, message = http.StatusNotFound, "not_found", "record was not found"
		case errors.Is(err, channels.ErrUnsupportedChannelType):
			status, code, message = http.StatusBadRequest, "unsupported_channel_type", err.Error()
		case errors.Is(err, channels.ErrPortOutOfRange):
			status, code, message = http.StatusBadRequest, "port_out_of_range", err.Error()
		case errors.Is(err, channels.ErrPortConflict):
			status, code, message = http.StatusConflict, "port_conflict", "remote port is already allocated"
		case errors.Is(err, channels.ErrPortPoolExhausted):
			status, code, message = http.StatusConflict, "port_pool_exhausted", "no remote port is available in this device pool"
		case errors.Is(err, channels.ErrPortRangeRequired):
			status, code, message = http.StatusBadRequest, "port_range_required", err.Error()
		case errors.Is(err, channels.ErrPortLeaseState):
			status, code, message = http.StatusConflict, "port_lease_state", err.Error()
		case errors.Is(err, channels.ErrOperationConflict):
			status, code, message = http.StatusConflict, "operation_conflict", "operation ID already exists with different content"
		case errors.Is(err, channels.ErrInvalidInput):
			status, code, message = http.StatusBadRequest, "invalid_input", err.Error()
		case errors.Is(err, channels.ErrDomainConflict):
			status, code, message = http.StatusConflict, "domain_conflict", "custom domain is already enabled"
		case errors.Is(err, channels.ErrRevisionConflict):
			status, code, message = http.StatusConflict, "revision_conflict", "configuration revision is not the next revision"
		case errors.Is(err, channels.ErrTaskLeased):
			status, code, message = http.StatusConflict, "task_leased", "diagnostic task is already leased"
		case errors.Is(err, channels.ErrTaskComplete):
			status, code, message = http.StatusConflict, "task_complete", "diagnostic task is complete"
		case errors.Is(err, channels.ErrImportConflict):
			status, code, message = http.StatusConflict, "import_conflict", "import ID already exists with different content"
		case errors.Is(err, channels.ErrImportReviewRequired):
			status, code, message = http.StatusUnprocessableEntity, "import_review_required", "import contains unsupported or unreviewed fields"
		}
	}
	writeManagerJSON(w, status, errorBody(code, message))
}

func errorBody(code, message string) protocol.ErrorBody {
	return protocol.ErrorBody{Error: protocol.APIError{Code: code, Message: message}}
}

func writeManagerJSON(w http.ResponseWriter, status int, value interface{}) {
	encoded, err := json.Marshal(value)
	if err != nil {
		encoded = []byte(`{"error":{"code":"internal_error","message":"internal manager error"}}`)
		status = 500
	}
	encoded = append(encoded, '\n')
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(encoded)
}

func setManagerSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
}

func managerMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
	return false
}

func managerSourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return ""
}

func randomManagerID(size int) string {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(value)
}

func (s *Service) mustChannels() []channels.Channel {
	items, err := s.channels.List("")
	if err != nil {
		return nil
	}
	return items
}

func (s *Service) supervisorStatusesSummary() string {
	statuses := s.supervisor.Statuses()
	for _, status := range statuses {
		if status.State == "running" {
			return "running"
		}
	}
	if len(statuses) == 0 {
		return "not_started"
	}
	return "degraded"
}

func (s *Service) recordGoodRevision(deviceID string, revision uint64) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	s.lastGood[deviceID] = revision
}

func (s *Service) goodRevision(deviceID string) uint64 {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	return s.lastGood[deviceID]
}

// HandleSync is retained as a compatibility alias for the connector long-poll route.
func (s *Service) HandleSync(w http.ResponseWriter, r *http.Request, deviceID string) {
	s.handleLongPoll(w, r, deviceID)
}
