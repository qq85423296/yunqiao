package manager

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"

	"yunqiao/internal/channels"
	"yunqiao/internal/frp"
	"yunqiao/internal/syncmodel"
)

// recordRelayEvidence adds real relay-side stages 3 and 4. It never infers
// public reachability from the manager or the relay host itself.
func (s *Service) recordRelayEvidence(taskID, channelID string) error {
	var channel channels.Channel
	found := false
	for _, item := range s.mustChannels() {
		if item.ChannelID == channelID {
			channel = item
			found = true
			break
		}
	}
	if !found {
		return channels.ErrNotFound
	}
	device, exists := s.control.DeviceByID(channel.DeviceID)
	if !exists {
		return channels.ErrNotFound
	}
	envelope, err := s.BuildConfig(device.DeviceID)
	if err != nil {
		return err
	}
	adminPort := s.adminPorts(s.control.Devices())[device.DeviceID]
	admin, err := frp.NewAdminClient(frp.AdminConfig{
		Address: "127.0.0.1", Port: adminPort, Username: "yunqiao",
		Password: s.derivedSecret("frps-admin-v1", device.DeviceID), Timeout: 2 * time.Second,
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	observedAt := time.Now().UTC()
	wireName := frp.WireProxyName(device.DeviceID, device.RelayInstance.RelayInstanceID,
		envelope.DataPlane.CredentialEpoch, frp.CanonicalProxyNameForType(device.DeviceID, channel.Type, channel.ChannelID))
	stage3 := syncmodel.Check{
		Stage: 3, Observer: "relay:" + device.RelayInstance.RelayInstanceID,
		Source: "frps_admin", ObservedAt: observedAt, Status: "pass",
		Evidence: map[string]string{"wire_proxy_name": wireName},
	}
	proxy, err := admin.Proxy(ctx, channel.Type, wireName)
	if err != nil {
		stage3.Status = "fail"
		stage3.ErrorCode = "frps_proxy_not_registered"
		stage3.NextAction = "检查 frpc 控制连接、Server Plugin 鉴权和代理注册日志"
	} else {
		stage3.Evidence["proxy_status"] = proxy.Status
		if proxy.Status != "online" && proxy.Status != "running" {
			stage3.Status = "fail"
			stage3.ErrorCode = "frps_proxy_not_online"
			stage3.NextAction = "检查代理实际运行状态和注册错误"
		}
	}
	stage4 := syncmodel.Check{
		Stage: 4, Observer: "relay:" + device.RelayInstance.RelayInstanceID,
		Source: "listener_check+plugin_decision", ObservedAt: observedAt, Status: "pass",
		Evidence: map[string]string{
			"bind_port":        strconv.Itoa(device.RelayInstance.BindPort),
			"vhost_http_port":  strconv.Itoa(envelope.VhostHTTPPort),
			"credential_epoch": strconv.FormatUint(envelope.DataPlane.CredentialEpoch, 10),
		},
	}
	listenerPorts := []int{device.RelayInstance.BindPort, envelope.VhostHTTPPort}
	if channel.Type == "tcp" && channel.RemotePort != nil {
		listenerPorts = append(listenerPorts, *channel.RemotePort)
		stage4.Evidence["remote_port"] = strconv.Itoa(*channel.RemotePort)
	}
	for _, port := range listenerPorts {
		connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 500*time.Millisecond)
		if err != nil {
			stage4.Status = "fail"
			stage4.ErrorCode = "relay_listener_unavailable"
			stage4.NextAction = "检查专属实例进程、监听端口和主机防火墙"
			break
		}
		_ = connection.Close()
	}
	if err := admin.ServerHealthy(ctx); err != nil {
		stage4.Status = "fail"
		stage4.ErrorCode = "frps_admin_unhealthy"
		stage4.NextAction = "检查 frps 进程和 loopback Admin 状态"
	}
	policy, exists := s.plugin.Policy(device.RelayInstance.RelayInstanceID)
	if !exists || policy.DesiredState != "active" || policy.RevocationEpoch != envelope.DataPlane.CredentialEpoch {
		stage4.Status = "fail"
		stage4.ErrorCode = "relay_policy_mismatch"
		stage4.NextAction = "重新对账设备身份、实例和凭据 epoch"
	}
	result := syncmodel.DiagnosticResult{TaskID: taskID, ChannelID: channelID, Checks: []syncmodel.Check{stage3, stage4}}
	_, err = s.channels.RecordResult(result)
	return err
}

func (s *Service) diagnosticSummary(taskID string) (channels.DiagnosticSummary, error) {
	task, err := s.getDiagnosticTask(taskID)
	if err != nil {
		return channels.DiagnosticSummary{}, err
	}
	if task.ChannelID == "" {
		return channels.DiagnosticSummary{}, fmt.Errorf("diagnostic task has no channel")
	}
	if err := s.recordRelayEvidence(taskID, task.ChannelID); err != nil {
		return channels.DiagnosticSummary{}, err
	}
	return s.channels.Summary(taskID)
}

func (s *Service) getDiagnosticTask(taskID string) (channels.DiagnosticTask, error) {
	pending, err := s.channels.ListPending("")
	if err == nil {
		for _, task := range pending {
			if task.TaskID == taskID {
				return task, nil
			}
		}
	}
	summary, err := s.channels.Summary(taskID)
	if err != nil {
		return channels.DiagnosticTask{}, err
	}
	return summary.Task, nil
}
