package manager

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
)

type appView struct {
	channels.AppRecord
	Channel TunnelView `json:"channel"`
}

type appPatchInput struct {
	Name             *string `json:"name"`
	Favorite         *bool   `json:"favorite"`
	SortOrder        *int64  `json:"sort_order"`
	OperationID      string  `json:"operation_id"`
	ExpectedRevision *uint64 `json:"expected_revision"`
}

func (s *Service) handleApps(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if strings.HasPrefix(r.URL.Path, "/api/v1/apps/") && strings.HasSuffix(r.URL.Path, "/launch-file") {
		s.handleAppLaunchFile(w, r, adminHash)
		return
	}
	if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	if r.URL.Path == "/api/v1/apps" {
		switch r.Method {
		case http.MethodGet:
			s.listApps(w, r)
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
			channel, _ := channelFromChange(change, channelIDForOperation(change.OperationID))
			app, err := s.channels.GetApp(channel.AppID)
			if err != nil {
				writeManagerError(w, err)
				return
			}
			writeManagerJSON(w, http.StatusCreated, map[string]interface{}{
				"app": s.makeAppView(app), "channel": channel, "revision": change.Revision, "operation_id": change.OperationID,
			})
		default:
			w.Header().Set("Allow", "GET, POST")
			writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		}
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/apps/"), "/"), "/")
	if len(parts) < 1 || len(parts) > 2 || parts[0] == "" {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "application was not found"))
		return
	}
	app, err := s.channels.GetApp(parts[0])
	if err != nil {
		writeManagerError(w, err)
		return
	}
	channel, err := s.channelForApp(app)
	if err != nil {
		writeManagerError(w, err)
		return
	}
	if len(parts) == 2 && parts[1] == "launch" {
		if r.Method != http.MethodPost {
			writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
			return
		}
		s.launchApp(w, app, channel)
		return
	}
	if len(parts) != 1 {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "application endpoint was not found"))
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"app": s.makeAppView(app)})
	case http.MethodPatch:
		var input appPatchInput
		if !decodeManagerJSON(w, r, &input) {
			return
		}
		operationID, err := tunnelOperationID(r, input.OperationID)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		expectedRevision, err := tunnelExpectedRevision(r, input.ExpectedRevision)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		change := channels.Change{}
		if input.Name != nil {
			channel.Name = *input.Name
			change, err = s.applyChannelCommand(channels.Command{Action: channels.MutationUpdate, Channel: channel, OperationID: operationID, ExpectedRevision: expectedRevision})
			if err != nil {
				writeManagerError(w, err)
				return
			}
		}
		app, err = s.channels.SetAppPreference(app.ID, input.Favorite, input.SortOrder)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		view := s.makeAppView(app)
		if change.Revision == 0 {
			change.Revision = view.Channel.DesiredRevision
		}
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"app": view, "revision": change.Revision, "operation_id": operationID})
	case http.MethodDelete:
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
		change, err := s.applyChannelCommand(channels.Command{Action: channels.MutationDelete, Channel: channels.Channel{ChannelID: channel.ChannelID}, OperationID: operationID, ExpectedRevision: expectedRevision})
		if err != nil {
			writeManagerError(w, err)
			return
		}
		s.revokeLaunchGrants(app.ID)
		writeManagerJSON(w, http.StatusOK, map[string]interface{}{"deleted": true, "channel_id": channel.ChannelID, "revision": change.Revision, "operation_id": operationID})
	default:
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
	}
}

func (s *Service) listApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.channels.ListApps()
	if err != nil {
		writeManagerError(w, err)
		return
	}
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("query")))
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	favoriteFilter := strings.TrimSpace(r.URL.Query().Get("favorite"))
	filtered := make([]channels.AppRecord, 0, len(apps))
	for _, app := range apps {
		if deviceID != "" && app.DeviceID != deviceID {
			continue
		}
		if favoriteFilter == "true" && !app.Favorite || favoriteFilter == "false" && app.Favorite {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(app.Name+" "+app.TemplateID+" "+app.LaunchKind), query) {
			continue
		}
		filtered = append(filtered, app)
	}
	if r.URL.Query().Get("sort") == "recent" {
		sort.SliceStable(filtered, func(i, j int) bool { return filtered[i].CreatedAt.After(filtered[j].CreatedAt) })
	} else {
		sort.SliceStable(filtered, func(i, j int) bool {
			if filtered[i].Favorite != filtered[j].Favorite {
				return filtered[i].Favorite
			}
			if filtered[i].SortOrder != filtered[j].SortOrder {
				return filtered[i].SortOrder < filtered[j].SortOrder
			}
			if filtered[i].Name != filtered[j].Name {
				return filtered[i].Name < filtered[j].Name
			}
			return filtered[i].ID < filtered[j].ID
		})
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			writeManagerError(w, fmt.Errorf("%w: invalid app limit", channels.ErrInvalidInput))
			return
		}
		limit = parsed
	}
	start := 0
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		found := false
		for index, app := range filtered {
			if app.ID == cursor {
				start = index + 1
				found = true
				break
			}
		}
		if !found {
			writeManagerError(w, fmt.Errorf("%w: invalid app cursor", channels.ErrInvalidInput))
			return
		}
	}
	end := len(filtered)
	if start+limit < end {
		end = start + limit
	}
	next := ""
	if end < len(filtered) && end > start {
		next = filtered[end-1].ID
	}
	views := make([]appView, 0, end-start)
	for _, app := range filtered[start:end] {
		views = append(views, s.makeAppView(app))
	}
	writeManagerJSON(w, http.StatusOK, map[string]interface{}{"apps": views, "next_cursor": next, "total": len(filtered)})
}

func (s *Service) makeAppView(app channels.AppRecord) appView {
	view := appView{AppRecord: app}
	if channel, err := s.channelForApp(app); err == nil {
		view.Channel = s.tunnelViews([]channels.Channel{channel})[0]
	}
	return view
}

func (s *Service) channelForApp(app channels.AppRecord) (channels.Channel, error) {
	items, err := s.channels.List(app.DeviceID)
	if err != nil {
		return channels.Channel{}, err
	}
	for _, channel := range items {
		if channel.ChannelID == app.ChannelID {
			return channel, nil
		}
	}
	return channels.Channel{}, channels.ErrNotFound
}

func (s *Service) launchApp(w http.ResponseWriter, app channels.AppRecord, channel channels.Channel) {
	if !channel.Enabled {
		writeManagerError(w, &controlplane.Error{Status: http.StatusConflict, Code: "channel_disabled", Message: "通道已停用，请先启用"})
		return
	}
	view := s.tunnelViews([]channels.Channel{channel})[0]
	response := map[string]interface{}{
		"app_id": app.ID, "channel_id": channel.ChannelID, "kind": app.LaunchKind,
		"endpoint": view.PublicEndpoint, "state": view.State, "revision": view.DesiredRevision,
		"expires_at": s.now().UTC().Add(launchGrantTTL),
	}
	if view.ExternalVerified != nil {
		response["external_verified"] = *view.ExternalVerified
	}
	switch app.LaunchKind {
	case "browser":
		parsed, err := url.Parse(view.PublicEndpoint)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			writeManagerError(w, fmt.Errorf("%w: only HTTP/HTTPS browser launch is allowed", channels.ErrInvalidInput))
			return
		}
	case "command":
		response["command"] = view.LaunchCommand
	case "file":
		token, expires, err := s.issueLaunchGrant(app.ID)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		response["file_url"] = "/api/v1/apps/" + url.PathEscape(app.ID) + "/launch-file?format=rdp"
		response["launch_token"] = token
		response["expires_at"] = expires
	case "endpoint":
	default:
		writeManagerError(w, fmt.Errorf("%w: unsupported launch kind", channels.ErrInvalidInput))
		return
	}
	writeManagerJSON(w, http.StatusOK, response)
}
