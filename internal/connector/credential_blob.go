package connector

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
)

const credentialBlobVersion = 1

type credentialBlob struct {
	FormatVersion int    `json:"format_version"`
	Protection    string `json:"protection"`
	Ciphertext    string `json:"ciphertext"`
}

func marshalCredentialBlob(ciphertext []byte) ([]byte, error) {
	encoded, err := json.Marshal(credentialBlob{
		FormatVersion: credentialBlobVersion, Protection: "dpapi_machine",
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	})
	if err != nil {
		return nil, err
	}
	return append(encoded, '\n'), nil
}

func parseCredentialBlob(encoded []byte) ([]byte, error) {
	if len(encoded) == 0 || len(encoded) > 1<<20 {
		return nil, fmt.Errorf("credential blob size is invalid")
	}
	var blob credentialBlob
	if err := json.Unmarshal(encoded, &blob); err != nil {
		return nil, fmt.Errorf("credential blob is malformed")
	}
	if blob.FormatVersion != credentialBlobVersion || blob.Protection != "dpapi_machine" || blob.Ciphertext == "" {
		return nil, fmt.Errorf("credential blob version or protection is unsupported")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(blob.Ciphertext)
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > 1<<20 {
		return nil, fmt.Errorf("credential blob ciphertext is invalid")
	}
	return ciphertext, nil
}
