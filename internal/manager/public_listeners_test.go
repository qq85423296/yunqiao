package manager

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"yunqiao/internal/syncmodel"
)

func TestAdditionalPublicListenerRoutesWithDistinctInternalHost(t *testing.T) {
	backend := make(chan string, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backend <- r.Host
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
	url := fmt.Sprintf("http://127.0.0.1:%d/", publicPort)
	response, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "second-backend" {
		t.Fatalf("body = %q", body)
	}
	select {
	case host := <-backend:
		if host != "route-ch-second.yunqiao.local" {
			t.Fatalf("internal host = %q", host)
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
