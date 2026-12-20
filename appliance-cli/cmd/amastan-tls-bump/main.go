// Command amastan-tls-bump terminates client TLS for inspected HTTPS
// destinations and forwards the decrypted requests to the inspected Envoy
// listener. See package internal/tlsbump for the behaviour contract.
//
// Usage:
//
//	amastan-tls-bump               run the service (config from BUMP_* env)
//	amastan-tls-bump -healthcheck  GET /healthz on the BUMP_HEALTH_LISTEN port
//	                               (127.0.0.1, 3 s timeout); exit 0 on 200, else 1
//
// With BUMP_CRL_HOST set (and BUMP_CRL not off), leaves carry a CRL
// Distribution Point and the health listener serves that empty CRL.
//
// The service writes nothing to disk; it only reads the CA files.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/tlsbump"
)

const shutdownGrace = 20 * time.Second

func main() {
	if len(os.Args) > 1 {
		if !isHealthcheckArg(os.Args[1]) || len(os.Args) > 2 {
			fmt.Fprintf(os.Stderr, "usage: amastan-tls-bump [-healthcheck]\n")
			os.Exit(2)
		}
		if err := healthcheck(os.Getenv); err != nil {
			fmt.Fprintf(os.Stderr, "amastan-tls-bump healthcheck: %v\n", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx, os.Getenv, os.Stderr, nil); err != nil {
		fmt.Fprintf(os.Stderr, "amastan-tls-bump: %v\n", err)
		os.Exit(1)
	}
}

// run starts both listeners and blocks until ctx is cancelled, then shuts
// down gracefully. ready, if non-nil, is called with the bound addresses.
func run(ctx context.Context, getenv func(string) string, logw io.Writer, ready func(bump, health net.Addr)) error {
	logger := log.New(logw, "", log.LstdFlags|log.LUTC)
	cfg, err := tlsbump.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	ca, err := tlsbump.LoadCAFiles(cfg.CACertPath, cfg.CAKeyPath)
	if err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	if !time.Now().Before(ca.Cert.NotAfter) {
		return fmt.Errorf("refusing to start: CA certificate expired at %s", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
	minter, err := tlsbump.NewMinter(ca, cfg.LeafDays, tlsbump.DefaultCacheSize)
	if err != nil {
		return err
	}
	if err := minter.EnableCRL(cfg.CRLHost, logger); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	srv, err := tlsbump.NewServer(cfg, minter, logger)
	if err != nil {
		return err
	}

	bumpLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	healthLn, err := net.Listen("tcp", cfg.HealthListen)
	if err != nil {
		bumpLn.Close()
		return fmt.Errorf("listen %s: %w", cfg.HealthListen, err)
	}
	health := &http.Server{
		Handler:           tlsbump.HealthHandler(minter),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		ErrorLog:          logger,
	}

	logger.Printf("tls-bump: listening bump=%s health=%s upstream=%s leaf_days=%d ca_subject=%q ca_not_after=%s",
		bumpLn.Addr(), healthLn.Addr(), cfg.Upstream.Redacted(), cfg.LeafDays,
		ca.Cert.Subject.String(), ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	if ready != nil {
		ready(bumpLn.Addr(), healthLn.Addr())
	}

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go tlsbump.WatchCAFiles(watchCtx, cfg.CACertPath, cfg.CAKeyPath, minter, logger)

	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(bumpLn) }()
	go func() {
		if err := health.Serve(healthLn); !errors.Is(err, http.ErrServerClosed) {
			errc <- fmt.Errorf("health server: %w", err)
			return
		}
		errc <- nil
	}()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Printf("tls-bump: shutting down")
	case runErr = <-errc:
		if runErr == nil {
			runErr = errors.New("listener stopped unexpectedly")
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && runErr == nil {
		runErr = fmt.Errorf("shutdown: %w", err)
	}
	if err := health.Shutdown(sctx); err != nil && runErr == nil {
		runErr = fmt.Errorf("health shutdown: %w", err)
	}
	return runErr
}

func isHealthcheckArg(a string) bool {
	return a == "-healthcheck" || a == "--healthcheck" || a == "healthcheck"
}

// healthcheck probes the local health listener; meant for a container
// HEALTHCHECK in an image without a shell.
func healthcheck(getenv func(string) string) error {
	cfg, err := tlsbump.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(cfg.HealthListen)
	if err != nil {
		return fmt.Errorf("BUMP_HEALTH_LISTEN: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
