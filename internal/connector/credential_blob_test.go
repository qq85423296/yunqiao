package connector

import (
	"bytes"
	"testing"
)

func TestCredentialBlobFormatValidation(t *testing.T) {
	ciphertext := []byte("dpapi-encrypted-not-plaintext")
	encoded, err := marshalCredentialBlob(ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := parseCredentialBlob(encoded)
	if err != nil || !bytes.Equal(decoded, ciphertext) {
		t.Fatalf("credential blob round trip failed: %v", err)
	}
	for _, invalid := range [][]byte{
		[]byte(`{"format_version":2,"protection":"dpapi_machine","ciphertext":"YQ=="}`),
		[]byte(`{"format_version":1,"protection":"none","ciphertext":"YQ=="}`),
		[]byte(`{"format_version":1,"protection":"dpapi_machine","ciphertext":"!"}`),
		[]byte(`{"format_version":1,"protection":"dpapi_machine","ciphertext":""}`),
		[]byte(`not-json`),
	} {
		if _, err := parseCredentialBlob(invalid); err == nil {
			t.Errorf("invalid credential blob accepted: %s", invalid)
		}
	}
}
