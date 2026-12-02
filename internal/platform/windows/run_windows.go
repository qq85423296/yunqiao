//go:build windows

package platform

import (
	"context"
	"time"

	"golang.org/x/sys/windows/svc"
)

// AppFunc runs the connector until its context is cancelled or a fatal error occurs.
type AppFunc func(context.Context) error

// Run uses the Windows service control manager when hosted as a service and
// otherwise preserves the same binary's interactive console behavior.
func Run(ctx context.Context, app AppFunc) error {
	hosted, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !hosted {
		return app(ctx)
	}
	return svc.Run(ServiceName, &serviceHandler{app: app, parent: ctx})
}

type serviceHandler struct {
	app    AppFunc
	parent context.Context
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 10000}
	ctx, cancel := context.WithCancel(h.parent)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.app(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
				select {
				case err := <-done:
					if err != nil {
						return true, 1
					}
					return false, 0
				case <-time.After(15 * time.Second):
					return true, 1
				}
			}
		}
	}
}
