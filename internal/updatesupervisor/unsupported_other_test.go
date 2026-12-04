//go:build !linux

package updatesupervisor

import (
	"context"
	"errors"
	"testing"
)

func TestNonLinuxExplicitlyUnsupported(t *testing.T) {
	if _, err := New(Config{}, Dependencies{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("New error %v, want ErrUnsupported", err)
	}
	if err := Init(context.Background(), Config{}, InitOptions{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Init error %v, want ErrUnsupported", err)
	}
	if err := (&Supervisor{}).Run(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Run error %v, want ErrUnsupported", err)
	}
}
