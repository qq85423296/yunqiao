package manager

import (
	"fmt"
	"net/http"

	"yunqiao/internal/apps"
	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
)

func normalizeTemplateChannel(input channels.Channel, existing *channels.Channel) (channels.Channel, error) {
	if existing != nil && input.TemplateID != existing.TemplateID {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusConflict, Code: "template_immutable", Message: "通道模板不可更改，请新建通道"}
	}
	if input.TemplateID == "" {
		if input.TemplateVersion != "" || input.UsernameHint != "" {
			return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "template_required", Message: "模板版本或用户名提示必须搭配 template_id"}
		}
		return input, nil
	}
	if input.TemplateID != "ssh" {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "unknown_template", Message: "不支持的应用模板"}
	}
	if input.TemplateVersion == "" && existing != nil {
		input.TemplateVersion = existing.TemplateVersion
	}
	if input.TemplateVersion == "" {
		input.TemplateVersion = apps.SSHVersion
	}
	if input.TemplateVersion != apps.SSHVersion {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "unknown_template_version", Message: "SSH 模板版本不受支持"}
	}
	if input.Type == "" {
		input.Type = "tcp"
	}
	if input.Type != "tcp" {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "template_protocol_mismatch", Message: "SSH 模板必须使用 TCP 通道"}
	}
	if input.LocalPort == 0 {
		input.LocalPort = 22
	}
	if err := apps.ValidateSSHUsername(input.UsernameHint); err != nil {
		return channels.Channel{}, &controlplane.Error{Status: http.StatusBadRequest, Code: "invalid_username_hint", Message: "SSH 用户名仅支持 1–64 位字母、数字、点、下划线和连字符，且不能以点或连字符开头"}
	}
	return input, nil
}

func sshLaunchCommand(channel channels.Channel, publicEndpoint string) (string, error) {
	if channel.TemplateID != "ssh" || channel.TemplateVersion != apps.SSHVersion {
		return "", fmt.Errorf("channel has no supported SSH template")
	}
	return apps.SSHCommand(publicEndpoint, channel.UsernameHint)
}
