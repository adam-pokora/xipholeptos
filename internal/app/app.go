package app

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"xipholeptos/internal/admin"
	"xipholeptos/internal/auth/bootstrap"
	"xipholeptos/internal/auth/clienttoken"
	"xipholeptos/internal/config"
	"xipholeptos/internal/credstore"
	"xipholeptos/internal/filter"
	"xipholeptos/internal/inject"
	"xipholeptos/internal/logging"
	"xipholeptos/internal/mitm"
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
	var vaultFetcher *credstore.VaultKVv2Fetcher

	if cfg.ClientAuth.Enabled {
		tokenStore := store.NewMemoryTokenStore()
		tokens, err := clienttoken.New(tokenStore, cfg.ClientAuth.Token.TTL.Duration())
		if err != nil {
			return fmt.Errorf("client token service: %w", err)
		}
		tokens.StartCleanup(ctx, time.Minute)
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
			api.AllowedClients = nil
		}
		opts = append(opts,
			proxy.WithTokenService(tokens),
			proxy.WithAdminRegister(api.Register),
		)
	}

	if cfg.HTTPS.MITMEnabled {
		auth, err := mitm.LoadAuthority(
			cfg.HTTPS.MITMCACertFile,
			cfg.HTTPS.MITMCAKeyFile,
			cfg.HTTPS.LeafTTL.Duration(),
			cfg.HTTPS.LeafCacheMax,
		)
		if err != nil {
			return fmt.Errorf("mitm authority: %w", err)
		}
		policy := filter.NewMITMPolicy(cfg.Allowlist, true)
		opts = append(opts, proxy.WithMITM(auth, policy))
	} else {
		policy := filter.NewMITMPolicy(cfg.Allowlist, false)
		_ = policy
	}

	if len(cfg.Upstreams) > 0 || cfg.CredentialProvider.BaseURL != "" {
		fetcher, err := credstore.NewVaultKVv2(cfg.CredentialProvider)
		if err != nil {
			return fmt.Errorf("credential provider: %w", err)
		}
		vaultFetcher = fetcher
		opts = append(opts, proxy.WithCredentialFetcher(fetcher))
	}

	if len(cfg.Upstreams) > 0 || len(cfg.Clients) > 0 {
		engine, err := inject.New(cfg)
		if err != nil {
			return fmt.Errorf("inject engine: %w", err)
		}
		opts = append(opts, proxy.WithInjectEngine(engine))
	}

	if vaultFetcher != nil {
		go watchVaultTokenReload(ctx, vaultFetcher, logger)
		if vaultFetcher.RenewSelfEnabled() {
			vaultFetcher.StartRenewSelfLoop(ctx, func(msg string, args ...any) {
				logger.Warn(msg, args...)
			})
		}
	}

	server, err := proxy.New(cfg, matcher, logger, opts...)
	if err != nil {
		return fmt.Errorf("initialise proxy server: %w", err)
	}

	return server.Run(ctx)
}

func watchVaultTokenReload(ctx context.Context, f *credstore.VaultKVv2Fetcher, logger logging.Logger) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			if err := f.ReloadToken(); err != nil {
				logger.Warn("vault token reload failed", "error", err)
				continue
			}
			logger.Info("vault token reloaded")
		}
	}
}
