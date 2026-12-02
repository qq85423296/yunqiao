//go:build windows

package connector

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const protectedCredentialsAvailable = true

func protectCredentialPayload(encoded []byte) (string, []byte, error) {
	input := windows.DataBlob{Data: &encoded[0], Size: uint32(len(encoded))}
	var output windows.DataBlob
	description := windows.StringToUTF16Ptr("Yunqiao connector credentials v1")
	if err := windows.CryptProtectData(&input, description, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE, &output); err != nil {
		return "", nil, fmt.Errorf("DPAPI protect connector credentials: %w", err)
	}
	if output.Data == nil || output.Size == 0 || output.Size > 1<<20 {
		return "", nil, fmt.Errorf("DPAPI returned an invalid credential blob")
	}
	ciphertext := unsafe.Slice(output.Data, output.Size)
	blob, err := marshalCredentialBlob(ciphertext)
	_, _ = windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	if err != nil {
		return "", nil, err
	}
	return credentialBlobFilename, blob, nil
}

func unprotectCredentialPayload(encoded []byte) ([]byte, error) {
	ciphertext, err := parseCredentialBlob(encoded)
	if err != nil {
		return nil, err
	}
	input := windows.DataBlob{Data: &ciphertext[0], Size: uint32(len(ciphertext))}
	var output windows.DataBlob
	if err := windows.CryptUnprotectData(&input, nil, nil, 0, nil, 0, &output); err != nil {
		return nil, fmt.Errorf("DPAPI unprotect connector credentials: %w", err)
	}
	if output.Data == nil || output.Size == 0 || output.Size > 1<<20 {
		return nil, fmt.Errorf("DPAPI returned invalid plaintext metadata")
	}
	plaintext := append([]byte(nil), unsafe.Slice(output.Data, output.Size)...)
	_, _ = windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(output.Data))))
	return plaintext, nil
}
