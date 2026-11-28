package controlplane

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// TestDBSecret is an explicit development-only key for repeatable tests. A
// production launcher must supply a separate high-entropy -db-secret value.
const TestDBSecret = "yunqiao-explicit-test-db-secret-not-for-production-2026"

var (
	attemptKeyDomain = []byte("yunqiao/controlplane/attempt-response/v1\x00")
	dataKeyDomain    = []byte("yunqiao/controlplane/device-data-token/v1\x00")
)

func deriveAttemptKey(secret string) ([32]byte, error) {
	decoded, err := hex.DecodeString(secret)
	if err != nil || len(decoded) != 32 {
		return [32]byte{}, errors.New("invalid 256-bit enrollment secret")
	}
	input := make([]byte, 0, len(attemptKeyDomain)+len(decoded))
	input = append(input, attemptKeyDomain...)
	input = append(input, decoded...)
	return sha256.Sum256(input), nil
}

func deriveDataKey(secret string) [32]byte {
	input := make([]byte, 0, len(dataKeyDomain)+len(secret))
	input = append(input, dataKeyDomain...)
	input = append(input, []byte(secret)...)
	return sha256.Sum256(input)
}

func encryptSecret(key [32]byte, plaintext, associatedData []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = gcm.Seal(nil, nonce, plaintext, associatedData)
	return nonce, ciphertext, nil
}

func decryptSecret(key [32]byte, nonce, ciphertext, associatedData []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() || len(ciphertext) < gcm.Overhead() {
		return nil, errors.New("invalid encrypted secret envelope")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, associatedData)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret envelope: %w", err)
	}
	return plaintext, nil
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
