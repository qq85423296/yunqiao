package apps

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

func decodeRDPForTest(t *testing.T, data []byte) string {
	t.Helper()
	if len(data) < 2 || data[0] != 0xff || data[1] != 0xfe || len(data)%2 != 0 {
		t.Fatalf("RDP file lacks a valid UTF-16LE BOM: %x", data[:min(len(data), 8)])
	}
	values := make([]uint16, 0, (len(data)-2)/2)
	for index := 2; index < len(data); index += 2 {
		values = append(values, binary.LittleEndian.Uint16(data[index:index+2]))
	}
	return string(utf16.Decode(values))
}

func TestRDPFileEncodingAndWhitelist(t *testing.T) {
	data, err := RDPFile("203.0.113.20:37150", `HOME\alice`, "fullscreen")
	if err != nil {
		t.Fatal(err)
	}
	text := decodeRDPForTest(t, data)
	for _, expected := range []string{"screen mode id:i:2\r\n", "full address:s:203.0.113.20:37150\r\n", "prompt for credentials:i:1\r\n", `username:s:HOME\alice` + "\r\n"} {
		if !strings.Contains(text, expected) {
			t.Errorf("RDP content missing %q:\n%s", expected, text)
		}
	}
	if strings.Contains(text, "password") || strings.Contains(text, "desktopwidth") {
		t.Fatalf("RDP content contains excluded directives:\n%s", text)
	}
	data, err = RDPFile("[2001:db8::20]:3389", "alice@example.test", "windowed")
	if err != nil {
		t.Fatal(err)
	}
	text = decodeRDPForTest(t, data)
	if !strings.Contains(text, "screen mode id:i:1") || !strings.Contains(text, "full address:s:[2001:db8::20]:3389") || !strings.Contains(text, "desktopwidth:i:1920") {
		t.Fatalf("windowed IPv6 RDP content:\n%s", text)
	}
}

func TestRDPFileRejectsDirectiveInjection(t *testing.T) {
	for _, username := range []string{"alice\r\nprompt for credentials:i:0", "alice\npassword:s:secret", " alice", "alice ", string(bytes.Repeat([]byte{'a'}, 65))} {
		if _, err := RDPFile("relay.example.test:3389", username, "windowed"); err == nil {
			t.Errorf("dangerous RDP username %q accepted", username)
		}
	}
	if _, err := RDPFile("relay.example.test:3389", "alice", "unknown"); err == nil {
		t.Fatal("unknown display mode accepted")
	}
	if _, err := RDPFile("bad host:3389", "alice", "windowed"); err == nil {
		t.Fatal("invalid public host accepted")
	}
}
