//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/labyrinthdns/labyrinth/cache"
)

func setupUnixSignals(ctx context.Context, logger *slog.Logger, c *cache.Cache) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGHUP)

	go func() {
		// No signal.Stop on return: it would restore the default action, and a
		// SIGUSR1 during shutdown would kill the process.
		for {
			var sig os.Signal
			select {
			case <-ctx.Done():
				return
			case sig = <-sigCh:
			}
			switch sig {
			case syscall.SIGUSR1:
				logger.Info("flushing cache (SIGUSR1)")
				c.Flush()
				stats := c.Stats()
				logger.Info("cache flushed", "entries", stats.Entries)

			case syscall.SIGUSR2:
				stats := c.Stats()
				logger.Info("cache stats (SIGUSR2)", "entries", stats.Entries)

			case syscall.SIGHUP:
				logger.Info("config reload requested (SIGHUP)")
				// Note: full hot-reload would require re-reading the config file
				// and applying non-disruptive settings. For now, log the event.
				logger.Info("SIGHUP received — restart to apply config changes")
			}
		}
	}()
}
