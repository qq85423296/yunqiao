// Package importer parses a bounded, explicitly reviewable subset of frpc TOML.
package importer

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"

	"yunqiao/internal/channels"
)

const MaxInputBytes = 1 << 20

// Parse converts only reviewable HTTP proxy fields. Global connection settings
// remain manager-owned. Unknown fields and includes never silently enter managed config.
func Parse(input string) (channels.ImportDraft, error) {
	if len(input) == 0 || len(input) > MaxInputBytes {
		return channels.ImportDraft{}, fmt.Errorf("import input is empty or exceeds 1 MiB")
	}
	draft := channels.ImportDraft{Status: "draft"}
	var current *channels.Channel
	section := ""
	for lineNumber, raw := range strings.Split(input, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lineNumber++
		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			section = strings.TrimSpace(line[2 : len(line)-2])
			if section == "proxies" {
				channel := channels.Channel{Type: "http", Enabled: false}
				current = &channel
				draft.Channels = append(draft.Channels, channel)
			} else {
				current = nil
				draft.UnknownFields = append(draft.UnknownFields, "section:"+section)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			draft.UnknownFields = append(draft.UnknownFields, fmt.Sprintf("line:%d", lineNumber))
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if isSecretKey(key) {
			draft.SecretFields = append(draft.SecretFields, key)
			continue
		}
		if key == "includes" || key == "include" {
			draft.Includes = append(draft.Includes, key)
			continue
		}
		if section == "" {
			if !knownGlobalKey(key) {
				draft.UnknownFields = append(draft.UnknownFields, "global:"+key)
			}
			continue
		}
		if section != "proxies" || current == nil {
			draft.UnknownFields = append(draft.UnknownFields, section+":"+key)
			continue
		}
		index := len(draft.Channels) - 1
		channel := &draft.Channels[index]
		switch key {
		case "name":
			channel.Name = unquote(value)
		case "type":
			channel.Type = unquote(value)
		case "localIP":
			channel.LocalIP = unquote(value)
		case "localPort":
			port, err := strconv.Atoi(unquote(value))
			if err != nil {
				return channels.ImportDraft{}, fmt.Errorf("invalid localPort at line %d", lineNumber)
			}
			channel.LocalPort = port
		case "customDomains":
			domains, err := parseStringList(value)
			if err != nil {
				return channels.ImportDraft{}, fmt.Errorf("invalid customDomains at line %d", lineNumber)
			}
			if len(domains) > 0 {
				channel.CustomDomain = domains[0]
			}
		default:
			draft.UnknownFields = append(draft.UnknownFields, "proxy:"+key)
		}
	}
	for _, channel := range draft.Channels {
		if channel.Type != "http" {
			draft.UnknownFields = append(draft.UnknownFields, "proxy:type:"+channel.Type)
		}
		if net.ParseIP(channel.LocalIP) == nil || channel.LocalPort < 1 || channel.LocalPort > 65535 {
			draft.UnknownFields = append(draft.UnknownFields, "proxy:local_target")
		}
		if channel.Name == "" || channel.CustomDomain == "" {
			draft.UnknownFields = append(draft.UnknownFields, "proxy:required_fields")
		}
	}
	return draft, nil
}

func knownGlobalKey(key string) bool {
	switch key {
	case "serverAddr", "serverPort", "user", "loginFailExit", "auth.method", "transport.protocol", "transport.tls.enable", "transport.tls.serverName", "transport.tls.trustedCaFile", "webServer.addr", "webServer.port", "webServer.user", "log.to", "log.level", "log.disablePrintColor", "webServer.pprofEnable":
		return true
	default:
		return false
	}
}

func isSecretKey(key string) bool {
	lower := strings.ToLower(key)
	for _, part := range []string{"token", "password", "secret", "privilege_key", "sk"} {
		if lower == part || strings.HasSuffix(lower, "."+part) || strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

func unquote(value string) string {
	if unquoted, err := strconv.Unquote(value); err == nil {
		return unquoted
	}
	return strings.Trim(value, `"'`)
}

func parseStringList(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "[") || !strings.HasSuffix(value, "]") {
		return nil, fmt.Errorf("expected a TOML string array")
	}
	value = strings.TrimSpace(value[1 : len(value)-1])
	if value == "" {
		return nil, nil
	}
	var result []string
	var current strings.Builder
	quoted := false
	escaped := false
	for _, r := range value {
		if escaped {
			current.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quoted {
			escaped = true
			continue
		}
		if r == '"' {
			quoted = !quoted
			continue
		}
		if r == ',' && !quoted {
			result = append(result, unquote(strings.TrimSpace(current.String())))
			current.Reset()
			continue
		}
		current.WriteRune(r)
	}
	if quoted || escaped {
		return nil, fmt.Errorf("unterminated string in array")
	}
	result = append(result, unquote(strings.TrimSpace(current.String())))
	for _, item := range result {
		if item == "" || strings.ContainsFunc(item, unicode.IsControl) {
			return nil, fmt.Errorf("invalid domain in array")
		}
	}
	return result, nil
}
