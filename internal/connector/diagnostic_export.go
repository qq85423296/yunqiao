package connector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// diagnosticsExport returns a versioned JSON package, not an environment dump.
// Secrets are removed again after serialization to guard against future fields.
func (a *Agent) diagnosticsExport() ([]byte, error) {
	status := a.status()
	a.mu.RLock()
	credentials := a.credentials
	enrollmentSecret := a.config.EnrollmentSecret
	repairToken := a.repairToken
	a.mu.RUnlock()
	secrets := []string{credentials.ControlToken, credentials.DataToken, enrollmentSecret, repairToken}
	if envelope, err := a.store.LoadLastGoodConfig(); err == nil {
		secrets = append(secrets, envelope.DataPlane.Token, envelope.FrpcAdminPassword)
	}
	encoded, err := json.Marshal(struct {
		FormatVersion string      `json:"format_version"`
		ExportedAt    time.Time   `json:"exported_at"`
		Status        localStatus `json:"status"`
	}{FormatVersion: "1", ExportedAt: time.Now().UTC(), Status: status})
	if err != nil {
		return nil, fmt.Errorf("encode diagnostics export")
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		encoded = bytes.ReplaceAll(encoded, []byte(secret), []byte("[REDACTED]"))
		if bytes.Contains(encoded, []byte(secret)) {
			return nil, fmt.Errorf("diagnostics secret scan failed")
		}
	}
	return append(encoded, '\n'), nil
}

func writeDiagnosticsExport(w http.ResponseWriter, content []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="yunqiao-connector-diagnostics.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}
