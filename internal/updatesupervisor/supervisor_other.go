//go:build !linux

package updatesupervisor

import "context"

type Supervisor struct{}

func New(cfg Config, dependencies Dependencies) (*Supervisor, error) {
	return nil, unsupportedPlatformError()
}

func (s *Supervisor) Run(ctx context.Context) error { return unsupportedPlatformError() }

func Init(ctx context.Context, cfg Config, options InitOptions) error {
	return unsupportedPlatformError()
}
