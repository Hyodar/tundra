//go:build !testcli

package main

import "github.com/Hyodar/tundra/tools/pkg/logincli"

func runtimePaths() (string, string) {
	return logincli.DefaultCLIDir, logincli.DefaultEventsPath
}
