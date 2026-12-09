package app

import (
	"context"
	"fmt"

	"xipholeptos/internal/admin"
	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/config"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/proxy"
	"xipholeptos/internal/store"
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

	var opts []proxy.Option
	if cfg.ClientAuth.Enabled {
		tokenStore := store.NewMemoryTokenStore()
		tokens, err := clienttoken.New(tokenStore, cfg.ClientAuth.Token.TTL.Duration())
		if err != nil {
			return fmt.Errorf("client token service: %w", err)
		}
		chain, err := bootstrap.NewChain(cfg.ClientAuth.Bootstrap)
		if err != nil {
			return fmt.Errorf("bootstrap authenticators: %w", err)
		}
		allowed := make(map[string]struct{}, len(cfg.Clients))
		for _, c := range cfg.Clients {
			allowed[c.ID] = struct{}{}
		}
		api := &admin.TokenAPI{
			Tokens:         tokens,
			Bootstrap:      chain,
			Logger:         logger,
			AllowedClients: allowed,
		}
		if len(allowed) == 0 {
			api.AllowedClients = nil // allow any authenticated client_id when clients[] empty
		}
		opts = append(opts,
			proxy.WithTokenService(tokens),
			proxy.WithAdminRegister(api.Register),
		)
	}

	server, err := proxy.New(cfg, matcher, logger, opts...)
	if err != nil {
		return fmt.Errorf("initialise proxy server: %w", err)
	}

	return server.Run(ctx)
}
