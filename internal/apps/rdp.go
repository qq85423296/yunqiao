package apps

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const RDPVersion = "1"

var (
	ErrInvalidRDPUsername = errors.New("invalid RDP username hint")
	ErrInvalidDisplayMode = errors.New("invalid RDP display mode")
)

// ValidateRDPUsername permits domain and UPN forms while preventing additional
// .rdp directives through control characters or leading/trailing whitespace.
func ValidateRDPUsername(username string) error {
	if username == "" {
		return nil
	}
	if !utf8.ValidString(username) || utf8.RuneCountInString(username) > 64 || strings.TrimSpace(username) != username {
		return ErrInvalidRDPUsername
	}
	for _, character := range username {
		if unicode.IsControl(character) {
			return ErrInvalidRDPUsername
		}
	}
	return nil
}

// RDPFile returns a UTF-16LE .rdp document with a BOM and a fixed property
// whitelist. Passwords, private keys and arbitrary client directives are excluded.
func RDPFile(publicEndpoint, username, displayMode string) ([]byte, error) {
	if _, _, err := parsePublicEndpoint(publicEndpoint); err != nil {
		return nil, err
	}
	if err := ValidateRDPUsername(username); err != nil {
		return nil, err
	}
	if displayMode == "" {
		displayMode = "windowed"
	}
	screenMode := "1"
	switch displayMode {
	case "windowed":
	case "fullscreen":
		screenMode = "2"
	default:
		return nil, ErrInvalidDisplayMode
	}
	lines := []string{
		"screen mode id:i:" + screenMode,
		"full address:s:" + publicEndpoint,
		"prompt for credentials:i:1",
	}
	if displayMode == "windowed" {
		lines = append(lines, "desktopwidth:i:1920", "desktopheight:i:1080")
	}
	if username != "" {
		lines = append(lines, "username:s:"+username)
	}
	text := strings.Join(lines, "\r\n") + "\r\n"
	var output bytes.Buffer
	output.Write([]byte{0xff, 0xfe})
	for _, encoded := range utf16.Encode([]rune(text)) {
		if err := binary.Write(&output, binary.LittleEndian, encoded); err != nil {
			return nil, fmt.Errorf("encode RDP file: %w", err)
		}
	}
	return output.Bytes(), nil
}
