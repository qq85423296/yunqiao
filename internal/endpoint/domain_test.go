package endpoint

import "testing"

func TestParseCustomDomainHostAndOptionalPort(t *testing.T) {
	tests := []struct {
		input, canonical, host string
		port                   int
	}{
		{"Photos.Example.COM.", "photos.example.com", "photos.example.com", 0},
		{"203.0.113.10:37001", "203.0.113.10:37001", "203.0.113.10", 37001},
		{"203.0.113.10", "203.0.113.10", "203.0.113.10", 0},
		{"[::1]:37001", "[::1]:37001", "::1", 37001},
		{"::1", "[::1]", "::1", 0},
	}
	for _, test := range tests {
		got, err := ParseCustomDomain(test.input)
		if err != nil {
			t.Fatalf("%s: %v", test.input, err)
		}
		if got.Canonical != test.canonical || got.Host != test.host || got.Port != test.port {
			t.Fatalf("%s => %+v", test.input, got)
		}
	}
}

func TestParseCustomDomainRejectsInvalidEntries(t *testing.T) {
	for _, input := range []string{"http://app.test", "app.test/path", "app.test:0", "app.test:65536", "app.test:abc", "user@app.test", "::bad::"} {
		if _, err := ParseCustomDomain(input); err == nil {
			t.Fatalf("accepted invalid public entry %q", input)
		}
	}
}
