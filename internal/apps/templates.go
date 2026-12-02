// Package apps contains built-in, versioned application templates. It never
// stores target passwords, private keys or SSH host-key decisions.
package apps

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"yunqiao/internal/endpoint"
)

const SSHVersion = "1"

var (
	ErrUnknownTemplate = errors.New("unknown application template or version")
	ErrInvalidUsername = errors.New("invalid SSH username hint")
)

// Field describes one template form input without embedding executable content.
type Field struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
}

// Template is an immutable built-in template version.
type Template struct {
	ID          string  `json:"id"`
	Version     string  `json:"version"`
	Protocol    string  `json:"protocol"`
	DefaultPort int     `json:"default_port"`
	Fields      []Field `json:"fields"`
}

func Templates() []Template {
	return []Template{
		{
			ID: "ssh", Version: SSHVersion, Protocol: "tcp", DefaultPort: 22,
			Fields: []Field{
				{Name: "local_ip", Label: "SSH 主机内网 IP", Type: "ip", Required: true},
				{Name: "local_port", Label: "SSH 端口", Type: "port", Required: true, Default: "22"},
				{Name: "username_hint", Label: "用户名提示", Type: "username", Required: false, Description: "仅用于原生 ssh 命令，不保存密码或私钥"},
				{Name: "remote_port", Label: "公网 TCP 端口", Type: "port", Required: false, Description: "留空由设备端口池自动分配"},
			},
		},
		{
			ID: "rdp", Version: RDPVersion, Protocol: "tcp", DefaultPort: 3389,
			Fields: []Field{
				{Name: "local_ip", Label: "Windows 主机内网 IP", Type: "ip", Required: true},
				{Name: "local_port", Label: "RDP 端口", Type: "port", Required: true, Default: "3389"},
				{Name: "username_hint", Label: "域用户名或 UPN 提示", Type: "username", Required: false, Description: "仅写入 RDP 用户名提示，不保存密码"},
				{Name: "display_mode", Label: "显示模式", Type: "select", Required: true, Default: "windowed"},
				{Name: "remote_port", Label: "公网 TCP 端口", Type: "port", Required: false, Description: "留空由设备端口池自动分配"},
			},
		},
	}
}

func SSH(username string) (Template, error) {
	template := Templates()[0]
	if err := ValidateSSHUsername(username); err != nil {
		return Template{}, err
	}
	return template, nil
}

// ValidateSSHUsername deliberately accepts a narrow portable subset. Quotes,
// whitespace, substitutions, options and shell separators never reach a command.
func ValidateSSHUsername(username string) error {
	if username == "" {
		return nil
	}
	if len(username) > 64 {
		return ErrInvalidUsername
	}
	for index, character := range username {
		allowed := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '_' || character == '.' || character == '-'
		if !allowed || index == 0 && (character == '-' || character == '.') {
			return ErrInvalidUsername
		}
	}
	return nil
}

// SSHCommand builds a native OpenSSH instruction from a validated endpoint.
// The caller remains responsible for OpenSSH host-key verification and auth.
func SSHCommand(publicEndpoint, username string) (string, error) {
	if err := ValidateSSHUsername(username); err != nil {
		return "", err
	}
	host, port, err := parsePublicEndpoint(publicEndpoint)
	if err != nil {
		return "", err
	}
	target := host
	if username != "" {
		target = username + "@" + host
	}
	return "ssh -p " + strconv.Itoa(port) + " " + target, nil
}

func parsePublicEndpoint(publicEndpoint string) (string, int, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(publicEndpoint))
	if err != nil {
		return "", 0, fmt.Errorf("invalid public endpoint: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid public port")
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if net.ParseIP(host) == nil {
		parsed, err := endpoint.ParseCustomDomain(host)
		if err != nil || parsed.Host != strings.ToLower(host) {
			return "", 0, fmt.Errorf("invalid public host")
		}
	}
	return host, port, nil
}
