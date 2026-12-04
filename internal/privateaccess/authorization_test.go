package privateaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAuthorizationSnapshotContractAndRedaction(t *testing.T) {
	var _ AuthorizationLoaderFunc = func(context.Context, string, string, time.Time) (AuthorizationSnapshot, error) {
		return AuthorizationSnapshot{}, ErrAuthorizationUnavailable
	}
	if got, want := ErrAuthorizationUnavailable.Error(), "private authorization snapshot unavailable"; got != want {
		t.Fatalf("sentinel text=%q, want %q", got, want)
	}

	snapshot := AuthorizationSnapshot{
		Policy: Policy{
			Purpose: PrivatePurpose, InstanceID: "instance-sensitive", DeviceID: "device-sensitive",
			ClientID: "client-sensitive", GrantID: "grant-sensitive", Epoch: 3,
			ProviderCredential: PrivateSecret{Ref: "vault:provider-ref-sensitive", Value: "provider-value-sensitive"},
			VisitorCredential:  PrivateSecret{Ref: "vault:visitor-ref-sensitive", Value: "visitor-value-sensitive"},
			GrantSecret:        PrivateSecret{Ref: "vault:grant-ref-sensitive", Value: "grant-value-sensitive"},
			ExpiresAt:          time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC),
		},
		PluginCredential:        PrivateSecret{Ref: "vault:plugin-ref-sensitive", Value: "plugin-value-sensitive"},
		Binding:                 Binding{GrantID: "grant-sensitive", ClientID: "client-sensitive", DeviceID: "device-sensitive", Epoch: 3, TargetIP: "192.0.2.123", TargetPort: 443},
		InstanceGeneration:      7,
		InstanceRevocationEpoch: 8,
		OwnerID:                 "owner-sensitive",
		ServiceID:               "service-sensitive",
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"redacted":true}`; got != want {
		t.Fatalf("JSON=%s, want %s", got, want)
	}
	outputs := map[string]string{
		"String":   snapshot.String(),
		"GoString": snapshot.GoString(),
		"value":    fmt.Sprintf("%v", snapshot),
		"plus":     fmt.Sprintf("%+v", snapshot),
		"go":       fmt.Sprintf("%#v", snapshot),
		"json":     string(encoded),
	}
	sensitive := []string{
		"sensitive", "provider-value", "visitor-value", "grant-value", "plugin-value",
		"provider-ref", "visitor-ref", "grant-ref", "plugin-ref", "192.0.2.123",
		"TargetIP", "RunID", "connected", "deadline", "lease", "permit",
	}
	for kind, output := range outputs {
		for _, marker := range sensitive {
			if strings.Contains(output, marker) {
				t.Errorf("%s leaked %q: %s", kind, marker, output)
			}
		}
	}

	typeOf := reflect.TypeOf(AuthorizationSnapshot{})
	wantFields := []string{"Policy", "PluginCredential", "Binding", "InstanceGeneration", "InstanceRevocationEpoch", "OwnerID", "ServiceID"}
	if typeOf.NumField() != len(wantFields) {
		t.Fatalf("snapshot field count=%d, want %d", typeOf.NumField(), len(wantFields))
	}
	for i, want := range wantFields {
		if got := typeOf.Field(i).Name; got != want {
			t.Errorf("snapshot field %d=%q, want %q", i, got, want)
		}
	}
	for _, forbidden := range []string{"RunID", "Deadline", "Lease", "Connected", "RuntimePermit", "Permit", "AdmissionCredential"} {
		if _, found := typeOf.FieldByName(forbidden); found {
			t.Errorf("snapshot unexpectedly carries runtime or extra secret field %q", forbidden)
		}
	}
}
