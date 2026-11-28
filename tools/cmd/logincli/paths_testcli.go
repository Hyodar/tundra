//go:build testcli

package main

import (
	"os"

	"github.com/Hyodar/tundra/tools/pkg/logincli"
)

func runtimePaths() (string, string) {
	cliDir := os.Getenv("TUNDRAVM_CLI_DIR")
	if cliDir == "" {
		cliDir = logincli.DefaultCLIDir
	}
	eventsPath := os.Getenv("TUNDRAVM_EVENTS_PATH")
	if eventsPath == "" {
		eventsPath = logincli.DefaultEventsPath
	}
	return cliDir, eventsPath
}
