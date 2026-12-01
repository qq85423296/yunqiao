package frp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxAdminResponseBytes = 2 << 20

// AdminClient is deliberately narrow and cannot dial a non-loopback address.
type AdminClient struct {
	config  AdminConfig
	baseURL string
	client  *http.Client
}

func NewAdminClient(config AdminConfig) (*AdminClient, error) {
	if err := validateAdmin(config); err != nil {
		return nil, err
	}
	if config.Address == "" {
		config.Address = "127.0.0.1"
	}
	if config.Timeout == 0 {
		config.Timeout = 2 * time.Second
	}
	address := loopbackAddress(config)
	dialer := &net.Dialer{Timeout: config.Timeout, KeepAlive: 15 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, requested string) (net.Conn, error) {
			if requested != address {
				return nil, fmt.Errorf("Admin client attempted to escape its loopback destination")
			}
			host, _, err := net.SplitHostPort(requested)
			if err != nil || !isLoopbackHost(host) {
				return nil, fmt.Errorf("Admin client only dials loopback")
			}
			return dialer.DialContext(ctx, network, requested)
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ResponseHeaderTimeout: config.Timeout,
		IdleConnTimeout:       15 * time.Second,
		MaxConnsPerHost:       2,
	}
	return &AdminClient{
		config:  config,
		baseURL: "http://" + address,
		client: &http.Client{
			Transport: transport,
			Timeout:   config.Timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return fmt.Errorf("Admin redirects are not followed")
			},
		},
	}, nil
}

func (c *AdminClient) Config() AdminConfig {
	config := c.config
	config.Password = ""
	return config
}

// Version returns the version reported by the actual process.
func (c *AdminClient) Version(ctx context.Context) (string, error) {
	body, err := c.do(ctx, http.MethodGet, "/api/version", nil)
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(string(body))
	if version == "" || len(version) > 128 || strings.Contains(version, "\n") {
		return "", fmt.Errorf("Admin returned an invalid version response")
	}
	return version, nil
}

// Healthy requires an authenticated read of frpc's real proxy state. The
// executable version is pinned separately with --version; frpc has no /api/version.
func (c *AdminClient) Healthy(ctx context.Context) error {
	_, err := c.Status(ctx)
	return err
}

// ServerHealthy uses frps' actual serverinfo endpoint; frps has no /api/version route.
func (c *AdminClient) ServerHealthy(ctx context.Context) error {
	info, err := c.ServerInfo(ctx)
	if err != nil {
		return err
	}
	version, ok := info["version"].(string)
	if !ok || version != EngineVersion {
		return fmt.Errorf("frps serverinfo version does not match pinned %q", EngineVersion)
	}
	return nil
}

// ServerInfo retrieves the official server information endpoint.
func (c *AdminClient) ServerInfo(ctx context.Context) (map[string]any, error) {
	body, err := c.do(ctx, http.MethodGet, "/api/serverinfo", nil)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode frps serverinfo: %w", err)
	}
	return result, nil
}

// ProxyStatus is the subset shared by frpc and frps Admin responses.
type ProxyStatus struct {
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Status          string   `json:"status"`
	LocalAddr       string   `json:"local_addr,omitempty"`
	RemoteAddr      string   `json:"remote_addr,omitempty"`
	CustomDomains   []string `json:"custom_domains,omitempty"`
	Error           string   `json:"err,omitempty"`
	TodayTrafficIn  int64    `json:"todayTrafficIn"`
	TodayTrafficOut int64    `json:"todayTrafficOut"`
}

// Proxy retrieves one frps proxy by type and name.
func (c *AdminClient) Proxy(ctx context.Context, proxyType, name string) (ProxyStatus, error) {
	if proxyType == "" || name == "" || strings.Contains(proxyType, "/") {
		return ProxyStatus{}, fmt.Errorf("invalid proxy type or name")
	}
	body, err := c.do(ctx, http.MethodGet, "/api/proxy/"+url.PathEscape(proxyType)+"/"+url.PathEscape(name), nil)
	if err != nil {
		return ProxyStatus{}, err
	}
	var result ProxyStatus
	if err := json.Unmarshal(body, &result); err != nil {
		return ProxyStatus{}, fmt.Errorf("decode frps proxy status: %w", err)
	}
	return result, nil
}

// Proxies retrieves one type's real frps proxy list.
func (c *AdminClient) Proxies(ctx context.Context, proxyType string) ([]ProxyStatus, error) {
	if proxyType == "" || strings.Contains(proxyType, "/") {
		return nil, fmt.Errorf("invalid proxy type")
	}
	body, err := c.do(ctx, http.MethodGet, "/api/proxy/"+url.PathEscape(proxyType), nil)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Proxies []ProxyStatus `json:"proxies"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Proxies != nil {
		return wrapped.Proxies, nil
	}
	var result []ProxyStatus
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode frps proxy list: %w", err)
	}
	return result, nil
}

// Status reads frpc's actual proxy state. It is never synthesized from desired config.
func (c *AdminClient) Status(ctx context.Context) (map[string][]ProxyStatus, error) {
	body, err := c.do(ctx, http.MethodGet, "/api/status", nil)
	if err != nil {
		return nil, err
	}
	var result map[string][]ProxyStatus
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("decode frpc status: %w", err)
	}
	if result == nil {
		result = make(map[string][]ProxyStatus)
	}
	return result, nil
}

// Reload asks frpc to reload proxy changes. Global changes must use a process restart.
func (c *AdminClient) Reload(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/api/reload", nil)
	return err
}

func (c *AdminClient) do(ctx context.Context, method, path string, body io.Reader) ([]byte, error) {
	requestCtx, cancel := context.WithTimeout(ctx, c.config.Timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, c.baseURL+path, body)
	if err != nil {
		return nil, err
	}
	request.SetBasicAuth(c.config.Username, c.config.Password)
	request.Header.Set("Accept", "application/json, text/plain")
	request.Header.Set("Cache-Control", "no-store")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("frp Admin %s %s: %w", method, path, err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxAdminResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read frp Admin response: %w", err)
	}
	if len(responseBody) > maxAdminResponseBytes {
		return nil, fmt.Errorf("frp Admin response exceeds size limit")
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("frp Admin %s %s returned %s: %s", method, path, response.Status, redact(strings.TrimSpace(string(responseBody)), c.config.Password))
	}
	return responseBody, nil
}
