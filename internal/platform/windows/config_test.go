package platform

import (
	"context"
	"errors"
	"testing"
)

func TestPortableServiceConfigValidation(t *testing.T) {
	if err := ValidateServiceName(ServiceName); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", " Yunqiao", "Yunqiao Connector", "服务", "Yunqiao;sc"} {
		if err := ValidateServiceName(name); !errors.Is(err, ErrInvalidServiceConfig) {
			t.Errorf("invalid service name %q accepted: %v", name, err)
		}
	}
	for _, path := range []string{`C:\ProgramData\Yunqiao\Connector`, `D:\云桥 数据\connector`, `Z:\Yunqiao`} {
		if err := ValidateDataDir(path); err != nil {
			t.Errorf("valid local path %q rejected: %v", path, err)
		}
	}
	for _, path := range []string{"", `C:\`, `relative\data`, `\\server\share\data`, `C:\data\..\secrets`, "C:\\data\r\nbad", `1:\data`} {
		if err := ValidateDataDir(path); err == nil {
			t.Errorf("invalid data path %q accepted", path)
		}
	}
}

func TestInteractiveRunPassesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	if err := Run(ctx, func(actual context.Context) error {
		called = true
		return actual.Err()
	}); !errors.Is(err, context.Canceled) || !called {
		t.Fatalf("interactive Run did not propagate cancellation: %v", err)
	}
}
