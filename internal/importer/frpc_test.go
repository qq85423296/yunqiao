package importer

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseReviewableHTTPProxy(t *testing.T) {
	input := `serverAddr = "relay.example"
serverPort = 7000
auth.token = "do-not-return-this-secret"

[[proxies]]
name = "photos"
type = "http"
localIP = "127.0.0.1"
localPort = 2283
customDomains = ["photos.example.test"]
`
	draft, err := Parse(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(draft.Channels) != 1 {
		t.Fatalf("unexpected channels %+v", draft.Channels)
	}
	channel := draft.Channels[0]
	if channel.Name != "photos" || channel.LocalPort != 2283 || channel.CustomDomain != "photos.example.test" || channel.Enabled {
		t.Fatalf("unexpected channel %+v", channel)
	}
	encoded, _ := json.Marshal(draft)
	if strings.Contains(string(encoded), "do-not-return-this-secret") {
		t.Fatal("secret leaked into import draft")
	}
	if len(draft.SecretFields) == 0 {
		t.Fatal("secret field name was not recorded")
	}
}

func TestUnknownFieldsAndIncludesAreReviewOnly(t *testing.T) {
	draft, err := Parse("includes = [\"other.toml\"]\n[[proxies]]\nname = \"x\"\ntype = \"http\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 8080\ncustomDomains = [\"x.test\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(draft.Includes) == 0 {
		t.Fatal("include was not marked")
	}
	if draft.Channels[0].Enabled {
		t.Fatal("imported channel must default to disabled")
	}
}

func TestUnknownProxyFieldIsNotSilentlyManaged(t *testing.T) {
	draft, err := Parse("[[proxies]]\nname = \"x\"\ntype = \"http\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 8080\ncustomDomains = [\"x.test\"]\nplugin.type = \"http_proxy\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(draft.UnknownFields) == 0 {
		t.Fatal("plugin field was not marked unknown")
	}
}
