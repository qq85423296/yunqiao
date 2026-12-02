package apps

import (
	"errors"
	"strings"
	"testing"
)

func TestSSHTemplateAndCommand(t *testing.T) {
	templates := Templates()
	if len(templates) != 2 || templates[0].ID != "ssh" || templates[0].Version != "1" || templates[0].DefaultPort != 22 || templates[1].ID != "rdp" || templates[1].DefaultPort != 3389 {
		t.Fatalf("unexpected templates: %+v", templates)
	}
	for _, test := range []struct {
		endpoint string
		username string
		expected string
	}{
		{endpoint: "203.0.113.10:37150", username: "root", expected: "ssh -p 37150 root@203.0.113.10"},
		{endpoint: "[2001:db8::10]:65535", username: "nas-user_1", expected: "ssh -p 65535 nas-user_1@2001:db8::10"},
		{endpoint: "relay.example.test:1", username: "", expected: "ssh -p 1 relay.example.test"},
	} {
		actual, err := SSHCommand(test.endpoint, test.username)
		if err != nil || actual != test.expected {
			t.Errorf("SSHCommand(%q,%q)=%q,%v want %q", test.endpoint, test.username, actual, err, test.expected)
		}
	}
}

func TestSSHRejectsCommandInjectionAndInvalidEndpoints(t *testing.T) {
	for _, username := range []string{"root;id", "root$(id)", "root\nwhoami", "-oProxyCommand=id", "root user", "root@host", strings.Repeat("a", 65)} {
		if err := ValidateSSHUsername(username); !errors.Is(err, ErrInvalidUsername) {
			t.Errorf("dangerous username %q accepted: %v", username, err)
		}
		if _, err := SSHCommand("relay.example.test:37000", username); !errors.Is(err, ErrInvalidUsername) {
			t.Errorf("command accepted dangerous username %q", username)
		}
	}
	for _, endpoint := range []string{"", "relay.example.test", "relay.example.test:0", "relay.example.test:65536", "bad host:37000", "host;id:37000", "host:22:extra"} {
		if _, err := SSHCommand(endpoint, "root"); err == nil {
			t.Errorf("invalid endpoint %q accepted", endpoint)
		}
	}
}
