package manager

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
)

// handleAppLaunchFile serves only a currently authorized RDP channel. Downloads
// are read-only and never contain target passwords or private keys.
func (s *Service) handleAppLaunchFile(w http.ResponseWriter, r *http.Request, adminHash [32]byte) {
	if launchToken := r.Header.Get("X-Yunqiao-Launch"); launchToken != "" {
		appID := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/apps/"), "/"), "/")[0]
		if !s.validLaunchGrant(appID, launchToken) {
			writeManagerJSON(w, http.StatusUnauthorized, errorBody("launch_grant_invalid", "下载票据已过期或与当前应用不匹配"))
			return
		}
	} else if !authorizeManagerAdmin(w, r, adminHash) {
		return
	}
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/apps/"), "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] != "launch-file" {
		writeManagerJSON(w, http.StatusNotFound, errorBody("not_found", "application launch endpoint was not found"))
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeManagerJSON(w, http.StatusMethodNotAllowed, errorBody("method_not_allowed", "method not allowed"))
		return
	}
	if r.URL.Query().Get("format") != "rdp" {
		writeManagerError(w, &controlplane.Error{Status: http.StatusBadRequest, Code: "unsupported_launch_format", Message: "仅支持 format=rdp"})
		return
	}
	items, err := s.channels.List("")
	if err != nil {
		writeManagerError(w, err)
		return
	}
	for _, channel := range items {
		if channel.AppID != parts[0] {
			continue
		}
		endpoint, err := s.publicTunnelAddress(channel)
		if err != nil {
			writeManagerError(w, err)
			return
		}
		content, err := rdpLaunchFile(channel, endpoint)
		if err != nil {
			writeManagerError(w, &controlplane.Error{Status: http.StatusConflict, Code: "launch_unavailable", Message: "当前应用不是可用的 RDP 通道"})
			return
		}
		filename := "yunqiao-" + strings.TrimPrefix(channel.ChannelID, "ch_") + ".rdp"
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/rdp")
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(content)
		return
	}
	writeManagerError(w, channels.ErrNotFound)
}
