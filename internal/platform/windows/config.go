// Package platform provides the Windows connector service host and portable
// installation validation. No function performs installation during tests.
package platform

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	ServiceName    = "YunqiaoConnector"
	DisplayName    = "云桥连接端"
	DefaultDataDir = `C:\ProgramData\Yunqiao\Connector`
)

var ErrInvalidServiceConfig = errors.New("invalid Windows service configuration")

// ValidateServiceName accepts a stable SCM name, not a display label or command.
func ValidateServiceName(value string) error {
	if value == "" || len(value) > 80 || strings.TrimSpace(value) != value {
		return ErrInvalidServiceConfig
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '-' || character == '_' {
			continue
		}
		return ErrInvalidServiceConfig
	}
	return nil
}

// ValidateDataDir accepts an absolute local drive path, including Chinese and
// spaces. UNC, device and relative paths are deliberately outside this installer.
func ValidateDataDir(value string) error {
	if !utf8.ValidString(value) || len(value) <= 3 || strings.TrimSpace(value) != value {
		return ErrInvalidServiceConfig
	}
	if value[1] != ':' || value[2] != '\\' || !strings.Contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ", strings.ToUpper(value[:1])) {
		return ErrInvalidServiceConfig
	}
	if strings.HasPrefix(value, `\\`) || strings.ContainsAny(value, "\x00\r\n") {
		return ErrInvalidServiceConfig
	}
	if strings.Contains(value, `\..\`) || strings.HasSuffix(value, `\..`) || strings.Contains(value, `\.\`) {
		return fmt.Errorf("%w: non-canonical path", ErrInvalidServiceConfig)
	}
	return nil
}
