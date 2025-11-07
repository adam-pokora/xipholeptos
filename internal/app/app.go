package app

import (
	"context"
	"fmt"

	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/proxy"
)

// Run bootstraps the proxy application and blocks until the context is
// cancelled or an error occurs.
func Run(ctx context.Context, cfg *config.Config, logger logging.Logger) error {
	if cfg == nil {
		return fmt.Errorf("config is required")
	}
	if logger == nil {
		return fmt.Errorf("logger is required")
	}

	matcher, err := filter.New(cfg.Allowlist)
	if err != nil {
		return fmt.Errorf("build allowlist matcher: %w", err)
	}

	server, err := proxy.New(cfg, matcher, logger)
	if err != nil {
		return fmt.Errorf("initialise proxy server: %w", err)
	}

	return server.Run(ctx)
}
