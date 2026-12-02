//go:build !windows

package platform

import "context"

// AppFunc runs the connector until its context is cancelled or a fatal error occurs.
type AppFunc func(context.Context) error

// Run keeps the existing interactive behavior on non-Windows platforms.
func Run(ctx context.Context, app AppFunc) error { return app(ctx) }
