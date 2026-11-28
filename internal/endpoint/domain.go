// Package endpoint normalizes the public HTTP entry without confusing the
// user-facing port with the host used by frp for vhost routing.
package endpoint

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// CustomDomain is a validated host[:port] public HTTP entry.
type CustomDomain struct {
	Canonical string
	Host      string
	Port      int
}

// ParseCustomDomain accepts a DNS name or IP, optionally followed by an
// explicit public port. It rejects schemes, credentials, paths and fragments.
func ParseCustomDomain(value string) (CustomDomain, error) {
	raw := strings.ToLower(strings.TrimSpace(value))
	if raw == "" || len(raw) > 270 || strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#@") {
		return CustomDomain{}, fmt.Errorf("public entry must be a host or host:port without scheme or path")
	}
	host := raw
	port := 0
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			host = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		} else {
			var err error
			host, _, err = net.SplitHostPort(raw)
			if err != nil {
				return CustomDomain{}, fmt.Errorf("invalid bracketed IP and port")
			}
			portText := strings.TrimPrefix(raw, "["+host+"]:")
			port, err = parsePort(portText)
			if err != nil {
				return CustomDomain{}, err
			}
		}
	} else if strings.Count(raw, ":") == 1 {
		parts := strings.SplitN(raw, ":", 2)
		if parts[1] == "" {
			return CustomDomain{}, fmt.Errorf("public port is required after colon")
		}
		var err error
		port, err = parsePort(parts[1])
		if err != nil {
			return CustomDomain{}, err
		}
		host = parts[0]
	} else if strings.Count(raw, ":") > 1 {
		// An unbracketed IPv6 literal has no explicit port.
		host = raw
	}
	if ip := net.ParseIP(host); ip == nil {
		if strings.HasSuffix(host, ".") {
			host = strings.TrimSuffix(host, ".")
		}
		if err := validDNS(host); err != nil {
			return CustomDomain{}, err
		}
	}
	canonical := host
	if port != 0 {
		canonical = net.JoinHostPort(host, strconv.Itoa(port))
	} else if strings.Contains(host, ":") {
		canonical = "[" + host + "]"
	}
	return CustomDomain{Canonical: canonical, Host: host, Port: port}, nil
}

func parsePort(value string) (int, error) {
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("public port must be between 1 and 65535")
	}
	return port, nil
}

func validDNS(value string) error {
	if value == "" || len(value) > 253 || strings.Contains(value, "..") {
		return fmt.Errorf("invalid public hostname")
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid public hostname label")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return fmt.Errorf("public hostname must contain only DNS letters, digits and hyphens")
			}
		}
	}
	return nil
}
