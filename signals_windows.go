//go:build windows

package main

import (
	"context"
	"log/slog"

	"github.com/labyrinthdns/labyrinth/cache"
)

func setupUnixSignals(_ context.Context, _ *slog.Logger, _ *cache.Cache) {
	// SIGUSR1/SIGUSR2 are not available on Windows.
	// Cache flush can be triggered via the admin API or restart.
	return
}
