package manager

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func TestAdditionalPublicListenerRoutesWithoutChangingRequestPayload(t *testing.T) {
	type observedRequest struct {
		host          string
		forwardedHost string
		origin        string
		contentType   string
		body          []byte
	}
	backend := make(chan observedRequest, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		backend <- observedRequest{host: r.Host, forwardedHost: r.Header.Get("X-Forwarded-Host"), origin: r.Header.Get("Origin"), contentType: r.Header.Get("Content-Type"), body: body}
		_, _ = io.WriteString(w, "second-backend")
	})}
	listener, err := net.Listen("tcp", "127.0.0.1:37980")
	if err != nil {
		t.Fatal(err)
	}
	port := 37980
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	publicPort := 37981
	tunnel := syncmodel.Tunnel{ChannelID: "ch_second", Name: "second", CustomDomain: "203.0.113.10:37002", Enabled: true}
	public, err := startPublicListener("dev_one", publicPort, port, tunnel)
	if err != nil {
		t.Fatal(err)
	}
	defer public.server.Close()
	if public.server.ReadTimeout != 0 || public.server.WriteTimeout != 0 {
		t.Fatalf("active request timeouts = %s/%s, expected no total deadline", public.server.ReadTimeout, public.server.WriteTimeout)
	}
	payload := bytes.Repeat([]byte{0, 1, 2, 3, 255}, 20608)
	payload = payload[:103036]
	request, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/session/uploadFileBinary?session=test", publicPort), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = tunnel.CustomDomain
	request.Header.Set("Origin", "http://"+tunnel.CustomDomain)
	request.Header.Set("Content-Type", "application/octet-stream")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "second-backend" {
		t.Fatalf("body = %q", body)
	}
	select {
	case observed := <-backend:
		if observed.host != "route-ch-second.yunqiao.local" {
			t.Fatalf("internal host = %q", observed.host)
		}
		if observed.forwardedHost != tunnel.CustomDomain || observed.origin != "http://"+tunnel.CustomDomain {
			t.Fatalf("public forwarding headers = %q / %q", observed.forwardedHost, observed.origin)
		}
		if observed.contentType != "application/octet-stream" || !bytes.Equal(observed.body, payload) {
			t.Fatalf("binary request changed: content-type=%q bytes=%d expected=%d", observed.contentType, len(observed.body), len(payload))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not receive request")
	}
}

func TestRoutingCustomDomainOnlyAliasesAdditionalPorts(t *testing.T) {
	first := syncmodel.Tunnel{ChannelID: "ch_first", CustomDomain: "203.0.113.10:37001"}
	second := syncmodel.Tunnel{ChannelID: "ch_second", CustomDomain: "203.0.113.10:37002"}
	if got := routingCustomDomain(first, 37001); got != "203.0.113.10" {
		t.Fatalf("primary route = %q", got)
	}
	if got := routingCustomDomain(second, 37001); got != "route-ch-second.yunqiao.local" {
		t.Fatalf("additional route = %q", got)
	}
	if _, err := strconv.Atoi("37002"); err != nil {
		t.Fatal(err)
	}
}
