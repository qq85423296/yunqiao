package tlsconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
	"time"
)

func TestDevelopmentCertificatesAndClientPool(t *testing.T) {
	dir := t.TempDir()
	files, err := EnsureDevelopmentCertificates(dir, []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.LoadX509KeyPair(files.ServerCertFile, files.ServerKeyFile); err != nil {
		t.Fatal(err)
	}
	pool, err := ClientCertPool(files.CACertFile)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(readCertificate(t, files.ServerCertFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("localhost"); err != nil {
		t.Fatal(err)
	}
	if err := certificate.VerifyHostname("wrong.example"); err == nil {
		t.Fatal("expected wrong hostname to fail")
	}
	options := x509.VerifyOptions{Roots: pool, DNSName: "localhost", CurrentTime: time.Now().UTC()}
	if _, err := certificate.Verify(options); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(files.ServerKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %o", info.Mode().Perm())
	}
}

func TestValidateServerExposure(t *testing.T) {
	if err := ValidateServerExposure("127.0.0.1:37000", "http://127.0.0.1:37000", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := ValidateServerExposure("0.0.0.0:37000", "http://example.com", "", ""); err == nil {
		t.Fatal("expected public HTTP to be rejected")
	}
	if err := ValidateServerExposure("0.0.0.0:37000", "https://example.com", "cert.pem", "key.pem"); err != nil {
		t.Fatal(err)
	}
}

func readCertificate(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("certificate PEM is missing")
	}
	return block.Bytes
}
