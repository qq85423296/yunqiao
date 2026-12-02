//go:build !windows

package connector

const protectedCredentialsAvailable = false

func protectCredentialPayload(encoded []byte) (string, []byte, error) {
	return credentialsFilename, encoded, nil
}

func unprotectCredentialPayload(encoded []byte) ([]byte, error) {
	return encoded, nil
}
