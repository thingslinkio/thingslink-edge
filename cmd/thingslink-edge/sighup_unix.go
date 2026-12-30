//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// watchReloadSignal listens for SIGHUP on Unix systems and invokes onReload
// to trigger fail-safe ADR 0821 X.509 mTLS certificate hot-reload without restarting.
func watchReloadSignal(ctx context.Context, onReload func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				if onReload != nil {
					onReload()
				}
			}
		}
	}()
}
