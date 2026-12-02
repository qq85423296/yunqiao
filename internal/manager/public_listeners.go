package manager

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"time"

	"yunqiao/internal/endpoint"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

// publicListener is a manager-owned HTTP reverse proxy for an additional public
// port. It never exposes manager internals or credentials; it only forwards to
// the loopback frps vhost listener with a channel-specific internal Host.
type publicListener struct {
	server *http.Server
}

func startPublicListener(deviceID string, port int, primaryPort int, tunnel syncmodel.Tunnel) (*publicListener, error) {
	routeHost := routingCustomDomain(tunnel, primaryPort)
	if routeHost == tunnel.CustomDomain {
		return nil, fmt.Errorf("additional public port %d has no distinct internal route host", port)
	}
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(primaryPort))}
	proxy := httputil.NewSingleHostReverseProxy(target)
	originalDirector := proxy.Director
	proxy.Director = func(request *http.Request) {
		originalHost := request.Host
		originalDirector(request)
		request.Host = routeHost
		request.Header.Set("X-Forwarded-Host", originalHost)
		if request.Header.Get("X-Forwarded-For") == "" {
			request.Header.Set("X-Forwarded-For", request.RemoteAddr)
		}
	}
	server := &http.Server{
		Addr: net.JoinHostPort("0.0.0.0", strconv.Itoa(port)), Handler: proxy,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second,
		WriteTimeout: 45 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return nil, fmt.Errorf("listen for public port %d: %w", port, err)
	}
	result := &publicListener{server: server}
	go func() { _ = server.Serve(listener) }()
	return result, nil
}

func (s *Service) preparePublicListenerTransition(deviceID string, primaryPort int) error {
	s.publicMu.Lock()
	defer s.publicMu.Unlock()
	previous := s.publicPrimary[deviceID]
	listeners := s.publicListeners[deviceID]
	if previous == primaryPort {
		if listener, exists := listeners[primaryPort]; exists {
			if err := listener.server.Close(); err != nil {
				return err
			}
			delete(listeners, primaryPort)
		}
		return nil
	}
	for _, listener := range listeners {
		if err := listener.server.Close(); err != nil {
			return err
		}
	}
	delete(s.publicListeners, deviceID)
	return nil
}

func (s *Service) syncPublicListeners(device protocol.Device, envelope syncmodel.ConfigEnvelope) error {
	if s.config.SkipEngineStart {
		return nil
	}
	desired := make(map[int]syncmodel.Tunnel)
	for _, tunnel := range envelope.Tunnels {
		if !tunnel.Enabled || tunnel.Type != "http" {
			continue
		}
		entry, err := endpoint.ParseCustomDomain(tunnel.CustomDomain)
		if err != nil {
			return err
		}
		if entry.Port != 0 && entry.Port != envelope.VhostHTTPPort {
			desired[entry.Port] = tunnel
		}
	}
	s.publicMu.Lock()
	defer s.publicMu.Unlock()
	current := s.publicListeners[device.DeviceID]
	if current == nil {
		current = make(map[int]*publicListener)
		s.publicListeners[device.DeviceID] = current
	}
	for port, listener := range current {
		if _, exists := desired[port]; !exists {
			_ = listener.server.Close()
			delete(current, port)
		}
	}
	for port, tunnel := range desired {
		if _, exists := current[port]; exists {
			continue
		}
		listener, err := startPublicListener(device.DeviceID, port, envelope.VhostHTTPPort, tunnel)
		if err != nil {
			return err
		}
		current[port] = listener
	}
	s.publicPrimary[device.DeviceID] = envelope.VhostHTTPPort
	return nil
}

func (s *Service) stopPublicListeners(deviceID string) error {
	s.publicMu.Lock()
	defer s.publicMu.Unlock()
	listeners := s.publicListeners[deviceID]
	delete(s.publicListeners, deviceID)
	delete(s.publicPrimary, deviceID)
	var errs []error
	for _, listener := range listeners {
		if err := listener.server.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) stopAllPublicListeners() error {
	s.publicMu.Lock()
	defer s.publicMu.Unlock()
	var errs []error
	for deviceID, listeners := range s.publicListeners {
		for _, listener := range listeners {
			if err := listener.server.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		delete(s.publicListeners, deviceID)
		delete(s.publicPrimary, deviceID)
	}
	return errors.Join(errs...)
}
