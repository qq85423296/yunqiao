package manager

import (
	"fmt"
	"net/http"
	"strings"

	"yunqiao/internal/apps"
	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
)

func normalizeTemplateChannel(input channels.Channel, existing *channels.Channel) (channels.Channel, error) {
	if existing != nil && input.TemplateID != existing.TemplateID {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusConflict, Code: "template_immutable", Message: "通道模板不可更改，请新建通道"}
	}
	if input.TemplateID == "" {
		if input.TemplateVersion != "" || input.UsernameHint != "" || input.DisplayMode != "" {
			return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "template_required", Message: "模板元数据必须搭配 template_id"}
		}
		return input, nil
	}
	var currentVersion string
	defaultPort := 0
	switch input.TemplateID {
	case "ssh":
		currentVersion = apps.SSHVersion
		defaultPort = 22
	case "rdp":
		currentVersion = apps.RDPVersion
		defaultPort = 3389
	default:
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "unknown_template", Message: "不支持的应用模板"}
	}
	if input.TemplateVersion == "" && existing != nil {
		input.TemplateVersion = existing.TemplateVersion
	}
	if input.TemplateVersion == "" {
		input.TemplateVersion = currentVersion
	}
	if input.TemplateVersion != currentVersion {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "unknown_template_version", Message: "模板版本不受支持"}
	}
	if input.Type == "" {
		input.Type = "tcp"
	}
	if input.Type != "tcp" {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "template_protocol_mismatch", Message: "SSH/RDP 模板必须使用 TCP 通道"}
	}
	if input.LocalPort == 0 {
		input.LocalPort = defaultPort
	}
	switch input.TemplateID {
	case "ssh":
		if err := apps.ValidateSSHUsername(input.UsernameHint); err != nil {
			return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "invalid_username_hint", Message: "SSH 用户名仅支持 1–64 位字母、数字、点、下划线和连字符，且不能以点或连字符开头"}
		}
	case "rdp":
		if err := apps.ValidateRDPUsername(input.UsernameHint); err != nil {
			return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "invalid_username_hint", Message: "RDP 用户名不能包含控制字符、换行或首尾空白"}
		}
		if input.DisplayMode == "" {
			input.DisplayMode = "windowed"
		}
		if input.DisplayMode != "windowed" && input.DisplayMode != "fullscreen" {
			return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "invalid_display_mode", Message: "RDP 显示模式仅支持 windowed 或 fullscreen"}
		}
		input.AppID = "app_" + strings.TrimPrefix(input.ChannelID, "ch_")
	}
	return input, nil
}

func sshLaunchCommand(channel channels.Channel, publicEndpoint string) (string, error) {
	if channel.TemplateID != "ssh" || channel.TemplateVersion != apps.SSHVersion {
		return "", fmt.Errorf("channel has no supported SSH template")
	}
	return apps.SSHCommand(publicEndpoint, channel.UsernameHint)
}

func rdpLaunchFile(channel channels.Channel, publicEndpoint string) ([]byte, error) {
	if channel.TemplateID != "rdp" || channel.TemplateVersion != apps.RDPVersion || channel.AppID == "" {
		return nil, fmt.Errorf("channel has no supported RDP application")
	}
	return apps.RDPFile(publicEndpoint, channel.UsernameHint, channel.DisplayMode)
}
