// Command ops-exec is the privileged Unix-socket executor for restricted SSH Login
// root commands. It authenticates callers with SO_PEERCRED, loads measured manifests
// from /etc/tundravm/cli/*.json at startup (authorizing only Root commands), enforces
// parameter checks and firewall mode gates as root, and streams output over a bounded
// binary protocol without sudo.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/Hyodar/tundra/tools/pkg/logincli"
	"github.com/coreos/go-systemd/v22/daemon"
)

func main() {
	cliDir := flag.String("dir", logincli.DefaultCLIDir, "directory holding measured <login>.json manifests")
	socketPath := flag.String("socket", logincli.DefaultOpsSocket, "path to Unix domain socket")
	groupName := flag.String("group", "", "group allowed to connect to the socket (0660); empty uses 0666 with SO_PEERCRED")
	eventsPath := flag.String("events", logincli.DefaultEventsPath, "path to mode-switch boot events log")
	maxPerUID := flag.Int("max-per-uid", 4, "maximum concurrent root commands per caller UID")
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "ops-exec: unexpected arguments\n")
		os.Exit(2)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(*cliDir, *socketPath, *groupName, *eventsPath, *maxPerUID, logger); err != nil {
		fmt.Fprintf(os.Stderr, "ops-exec: %v\n", err)
		os.Exit(1)
	}
}

func run(cliDir, socketPath, groupName, eventsPath string, maxPerUID int, logger *slog.Logger) error {
	programs, err := logincli.LoadRootPrograms(cliDir)
	if err != nil {
		return err
	}
	srv := &logincli.OpsServer{
		Programs:   programs,
		EventsPath: eventsPath,
		MaxPerUID:  maxPerUID,
		Logger:     logger,
	}
	if err := srv.ResolveUIDs(); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		return fmt.Errorf("creating socket directory: %w", err)
	}
	_ = os.Remove(socketPath)
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", socketPath, err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socketPath)
	}()

	mode := os.FileMode(0o660)
	if groupName != "" {
		grp, err := user.LookupGroup(groupName)
		if err != nil {
			return fmt.Errorf("looking up group %q: %w", groupName, err)
		}
		gid, err := strconv.Atoi(grp.Gid)
		if err != nil {
			return fmt.Errorf("parsing gid %q: %w", grp.Gid, err)
		}
		if err := os.Chown(socketPath, 0, gid); err != nil {
			return fmt.Errorf("chown %s: %w", socketPath, err)
		}
	} else {
		mode = 0o666
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		return fmt.Errorf("chmod %s: %w", socketPath, err)
	}

	logger.Info("ops-exec listening", "socket", socketPath, "logins", len(programs))
	if _, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
		logger.Warn("no readiness notification", "error", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return srv.Serve(ctx, listener)
}
