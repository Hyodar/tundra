// Command secret-fetch pulls guest secrets and attested volume keys from
// configured remote sources and optionally refreshes them on a schedule.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Hyodar/tundra/tools/pkg/secretfetch"
	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/spf13/cobra"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	var (
		configPath  string
		quoteSocket string
		once        bool
	)
	root := &cobra.Command{
		Use:   "secret-fetch",
		Short: "Pull guest secrets and attested volume keys from configured sources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := secretfetch.LoadConfig(configPath)
			if err != nil {
				return err
			}
			runner := &secretfetch.Runner{
				Config: cfg,
				Quoter: secretfetch.SocketQuoter{Path: quoteSocket},
				IMDS:   &secretfetch.IMDSClient{},
				Logger: logger,
			}
			ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
			defer stop()

			if once {
				pending, err := runner.RunOnce(ctx)
				if pending > 0 {
					return fmt.Errorf("%d required secret(s)/volume(s) still pending: %w", pending, err)
				}
				return nil
			}

			if _, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
				logger.Warn("no readiness notification", "error", err)
			}
			logger.Info("secret-fetch started",
				"secrets", len(cfg.Secrets), "volumes", len(cfg.Volumes))
			if err := runner.Run(ctx); err != nil && ctx.Err() == nil {
				return err
			}
			logger.Info("all configured pull secrets and volumes delivered")
			return nil
		},
	}
	root.Flags().StringVarP(&configPath, "config", "c", secretfetch.DefaultConfigPath, "pull config JSON path")
	root.Flags().StringVar(&quoteSocket, "quote-socket", secretfetch.DefaultQuoteSocket, "tdxs unix socket path")
	root.Flags().BoolVar(&once, "once", false, "attempt one fetch pass and exit")
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
