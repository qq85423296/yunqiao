package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/frp"
	"yunqiao/internal/protocol"
	"yunqiao/internal/syncmodel"
)

// reconcilePortLeases separates current proxy observations from old-listener
// cleanup. A database row alone never proves that a public port is active.
func (s *Service) reconcilePortLeases(ctx context.Context, device protocol.Device, envelope syncmodel.ConfigEnvelope, adminPort int) error {
	if s.config.SkipEngineStart {
		return nil
	}
	if err := s.channels.ReconcilePortLeases(); err != nil {
		return err
	}
	leases, err := s.channels.ListPortLeases(device.RelayInstance.RelayInstanceID)
	if err != nil || len(leases) == 0 {
		return err
	}
	admin, err := frp.NewAdminClient(frp.AdminConfig{
		Address: "127.0.0.1", Port: adminPort, Username: "yunqiao",
		Password: s.derivedSecret("frps-admin-v1", device.DeviceID), Timeout: 2 * time.Second,
	})
	if err != nil {
		return err
	}
	current := make(map[string]syncmodel.Tunnel)
	for _, tunnel := range envelope.Tunnels {
		if tunnel.Type == "tcp" && tunnel.Enabled && tunnel.RemotePort != nil {
			current[fmt.Sprintf("%s/%d", tunnel.ChannelID, *tunnel.RemotePort)] = tunnel
		}
	}
	var failures []error
	for _, lease := range leases {
		key := fmt.Sprintf("%s/%d", lease.ChannelID, lease.Port)
		if lease.State == channels.LeaseReleasing {
			closed, err := loopbackTCPListenerClosed(device.RelayInstance.RelayInstanceID, lease.Port)
			if err != nil {
				failures = append(failures, err)
				continue
			}
			if closed {
				if err := s.channels.ReleasePortLease(lease.InstanceID, lease.Port); err != nil {
					failures = append(failures, err)
				}
			}
			continue
		}
		tunnel, exists := current[key]
		if !exists {
			continue
		}
		canonical := frp.CanonicalProxyNameForType(device.DeviceID, "tcp", tunnel.ChannelID)
		wire := frp.WireProxyName(device.DeviceID, device.RelayInstance.RelayInstanceID,
			envelope.DataPlane.CredentialEpoch, canonical)
		proxy, observeErr := admin.Proxy(ctx, "tcp", wire)
		state := channels.LeaseApplying
		if observeErr == nil && (proxy.Status == "online" || proxy.Status == "running") {
			state = channels.LeaseActive
		} else if observeErr == nil && proxy.Error != "" {
			state = channels.LeaseFailed
		}
		if err := s.channels.SetPortLeaseState(lease.InstanceID, lease.Port, state, lease.OperationID); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func loopbackTCPListenerClosed(relayID string, port int) (bool, error) {
	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
	if err == nil {
		_ = connection.Close()
		return false, nil
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true, nil
	}
	// Timeouts and other errors are not proof that the old listener is gone.
	return false, fmt.Errorf("relay %s old TCP port %d close is unverified: %w", relayID, port, err)
}
