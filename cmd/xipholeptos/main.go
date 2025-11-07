package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"xipholeptos/internal/app"
	"xipholeptos/internal/config"
	"xipholeptos/internal/logging"
)

var (
	configPath = flag.String("config", "", "Path to configuration file")
)

func main() {
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg, err := config.Load(*configPath, config.WithEnvironment(os.Environ()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}

	logger, err := logging.New(logging.Options{
		Level:  cfg.Logging.Level,
		Format: cfg.Logging.Format,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to configure logger: %v\n", err)
		os.Exit(1)
	}

	if err := app.Run(ctx, cfg, logger); err != nil {
		logger.Error("application exited with error", "error", err)
		os.Exit(1)
	}

	// allow logs to flush if underlying implementation buffers
	time.Sleep(10 * time.Millisecond)
	logger.Info("xipholeptos exited cleanly")
}
