package manager

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"yunqiao/internal/channels"
)

type tunnelWriteInput struct {
	channels.Channel
	OperationID      string  `json:"operation_id"`
	ExpectedRevision *uint64 `json:"expected_revision"`
}

type tunnelPatchInput struct {
	DeviceID         *string `json:"device_id"`
	Name             *string `json:"name"`
	Type             *string `json:"type"`
	LocalIP          *string `json:"local_ip"`
	LocalPort        *int    `json:"local_port"`
	CustomDomain     *string `json:"custom_domain"`
	RemotePort       *int    `json:"remote_port"`
	TemplateID       *string `json:"template_id"`
	TemplateVersion  *string `json:"template_version"`
	UsernameHint     *string `json:"username_hint"`
	DisplayMode      *string `json:"display_mode"`
	AppID            *string `json:"app_id"`
	Note             *string `json:"note"`
	OperationID      string  `json:"operation_id"`
	ExpectedRevision *uint64 `json:"expected_revision"`
}

func tunnelOperationID(r *http.Request, bodyValue string) (string, error) {
	headerValue := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	bodyValue = strings.TrimSpace(bodyValue)
	if headerValue != "" && bodyValue != "" && headerValue != bodyValue {
		return "", fmt.Errorf("%w: Idempotency-Key and operation_id differ", channels.ErrOperationConflict)
	}
	if headerValue != "" {
		return headerValue, nil
	}
	if bodyValue != "" {
		return bodyValue, nil
	}
	return "op_" + randomManagerID(16), nil
}

func tunnelExpectedRevision(r *http.Request, bodyValue *uint64) (*uint64, error) {
	header := strings.TrimSpace(r.Header.Get("If-Match"))
	if header == "" {
		return bodyValue, nil
	}
	header = strings.TrimPrefix(header, "W/")
	header = strings.Trim(header, "\"")
	parsed, err := strconv.ParseUint(header, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: If-Match must contain a numeric revision", channels.ErrInvalidInput)
	}
	if bodyValue != nil && *bodyValue != parsed {
		return nil, fmt.Errorf("%w: If-Match and expected_revision differ", channels.ErrRevisionConflict)
	}
	return &parsed, nil
}

func mergeTunnelPatch(existing channels.Channel, patch tunnelPatchInput) (channels.Channel, error) {
	merged := existing
	if patch.DeviceID != nil {
		if *patch.DeviceID != existing.DeviceID {
			return channels.Channel{}, fmt.Errorf("%w: channel device is immutable", channels.ErrInvalidInput)
		}
	}
	if patch.Type != nil {
		if !strings.EqualFold(strings.TrimSpace(*patch.Type), existing.Type) {
			return channels.Channel{}, fmt.Errorf("%w: channel protocol is immutable", channels.ErrInvalidInput)
		}
	}
	if patch.Name != nil {
		merged.Name = *patch.Name
	}
	if patch.LocalIP != nil {
		merged.LocalIP = *patch.LocalIP
	}
	if patch.LocalPort != nil {
		merged.LocalPort = *patch.LocalPort
	}
	if patch.CustomDomain != nil {
		merged.CustomDomain = *patch.CustomDomain
	}
	if patch.RemotePort != nil {
		merged.RemotePort = patch.RemotePort
	}
	if patch.TemplateID != nil {
		merged.TemplateID = *patch.TemplateID
	}
	if patch.TemplateVersion != nil {
		merged.TemplateVersion = *patch.TemplateVersion
	}
	if patch.UsernameHint != nil {
		merged.UsernameHint = *patch.UsernameHint
	}
	if patch.DisplayMode != nil {
		merged.DisplayMode = *patch.DisplayMode
	}
	if patch.AppID != nil {
		merged.AppID = *patch.AppID
	}
	if patch.Note != nil {
		merged.Note = *patch.Note
	}
	return merged, nil
}

func (s *Service) createTunnel(input tunnelWriteInput, r *http.Request) (channels.Change, error) {
	operationID, err := tunnelOperationID(r, input.OperationID)
	if err != nil {
		return channels.Change{}, err
	}
	expectedRevision, err := tunnelExpectedRevision(r, input.ExpectedRevision)
	if err != nil {
		return channels.Change{}, err
	}
	input.Channel.ChannelID = channelIDForOperation(operationID)
	input.Channel, err = normalizeTemplateChannel(input.Channel, nil)
	if err != nil {
		return channels.Change{}, err
	}
	input.Channel.Enabled = true
	if strings.TrimSpace(input.Channel.Type) == "" {
		input.Channel.Type = "http"
	}
	return s.applyChannelCommand(channels.Command{
		Action: channels.MutationCreate, Channel: input.Channel,
		OperationID: operationID, ExpectedRevision: expectedRevision,
	})
}

func channelIDForOperation(operationID string) string {
	digest := sha256.Sum256([]byte("yunqiao-channel\x00" + operationID))
	return "ch_" + hex.EncodeToString(digest[:])[:24]
}

func channelFromChange(change channels.Change, channelID string) (channels.Channel, bool) {
	for _, channel := range change.Channels {
		if channel.ChannelID == channelID {
			return channel, true
		}
	}
	return channels.Channel{}, false
}

func paginateTunnels(items []channels.Channel, r *http.Request) ([]channels.Channel, string, error) {
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 200 {
			return nil, "", fmt.Errorf("%w: limit must be between 1 and 200", channels.ErrInvalidInput)
		}
		limit = parsed
	}
	start := 0
	cursor := strings.TrimSpace(r.URL.Query().Get("cursor"))
	if cursor != "" {
		found := false
		for index, item := range items {
			if item.ChannelID == cursor {
				start = index + 1
				found = true
				break
			}
		}
		if !found {
			return nil, "", fmt.Errorf("%w: cursor is not in the current stable list", channels.ErrInvalidInput)
		}
	}
	end := len(items)
	if start+limit < end {
		end = start + limit
	}
	next := ""
	if end < len(items) && end > start {
		next = items[end-1].ChannelID
	}
	return items[start:end], next, nil
}
