//go:build windows

package service

import (
	"context"
	"log"

	"golang.org/x/sys/windows/svc"
)

type handler struct {
	fn     func(context.Context) error
	cancel context.CancelFunc
}

func (h *handler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	errCh := make(chan error, 1)
	go func() { errCh <- h.fn(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-errCh
				changes <- svc.Status{State: svc.Stopped}
				return false, 0
			}
		case err := <-errCh:
			if err != nil {
				log.Printf("service exit: %v", err)
				return true, 1
			}
			changes <- svc.Status{State: svc.Stopped}
			return false, 0
		}
	}
}

// Run hosts fn as a Windows Service when launched by SCM; otherwise foreground.
func Run(ctx context.Context, name string, fn func(context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isSvc {
		log.Printf("%s running in foreground (not under SCM)", name)
		return fn(ctx)
	}
	return svc.Run(name, &handler{fn: fn})
}
