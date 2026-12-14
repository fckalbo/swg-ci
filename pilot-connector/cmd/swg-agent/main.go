// SWG Agent service entrypoint (Windows Service / foreground daemon).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/app"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/service"
)

func main() {
	cfg := config.Load()
	a, err := app.New(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := service.Run(ctx, "SWGAgent", func(svcCtx context.Context) error {
		return a.RunService(svcCtx)
	}); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
