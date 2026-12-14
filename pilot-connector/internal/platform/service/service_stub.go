//go:build !windows

package service

import (
	"context"
	"log"
)

// Run executes fn in the foreground (Linux/macOS daemon stub).
func Run(ctx context.Context, name string, fn func(context.Context) error) error {
	log.Printf("%s running in foreground (non-Windows)", name)
	return fn(ctx)
}
