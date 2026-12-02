package manager

import (
	"fmt"
	"net/http"

	"yunqiao/internal/channels"
	"yunqiao/internal/controlplane"
	"yunqiao/internal/syncmodel"
)

// applyChannelCommand renders and publishes from the channel store's mutation
// snapshot, keeping channel, port lease and immutable revision in one transaction.
func (s *Service) applyChannelCommand(command channels.Command) (channels.Change, error) {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if replay, found, err := s.channels.Replay(command); err != nil {
		return channels.Change{}, err
	} else if found {
		return replay, nil
	}
	deviceID := command.Channel.DeviceID
	if command.Action != channels.MutationCreate {
		for _, channel := range s.mustChannels() {
			if channel.ChannelID == command.Channel.ChannelID {
				deviceID = channel.DeviceID
				break
			}
		}
	}
	device, exists := s.control.DeviceByID(deviceID)
	if !exists {
		return channels.Change{}, &controlplane.Error{Status: http.StatusNotFound, Code: "not_found", Message: "channel device was not found"}
	}
	if command.Action == channels.MutationCreate || command.Action == channels.MutationUpdate || command.Action == channels.MutationEnable {
		if device.Status != "active" || device.StartDisabled || device.ControlRevoked {
			return channels.Change{}, &controlplane.Error{Status: http.StatusConflict, Code: "device_unavailable", Message: "设备已撤销、已停用或不存在，请选择在线且未撤销的设备"}
		}
	}
	dataToken, err := s.control.DataToken(deviceID)
	if err != nil {
		return channels.Change{}, fmt.Errorf("read device data credential: %w", err)
	}
	// The request cannot select or spoof a relay. Allocation always comes from
	// the authenticated target device loaded by the manager.
	command.Relay = device.RelayInstance
	change, err := s.channels.Apply(command, func(change channels.Change) (syncmodel.ConfigEnvelope, error) {
		adminPort := s.adminPorts(s.control.Devices())[deviceID]
		if adminPort == 0 {
			return syncmodel.ConfigEnvelope{}, fmt.Errorf("no stable frpc Admin port is available")
		}
		return s.renderConfig(device, dataToken, change.Channels, adminPort, change.Revision, s.now().UTC(), nil)
	})
	if err != nil {
		return channels.Change{}, err
	}
	if change.Revision > device.DesiredRevision {
		if err := s.control.SetDesiredRevision(deviceID, change.Revision); err != nil {
			return channels.Change{}, fmt.Errorf("synchronize desired revision: %w", err)
		}
	}
	s.notifySync()
	s.RequestReconcile()
	return change, nil
}
