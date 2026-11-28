// Command logincli is the static restricted SSH dispatch binary for Login accounts.
// It resolves the caller from its effective UID, loads /etc/tundravm/cli/<user>.json,
// executes unprivileged commands directly without a shell, and delegates privileged
// commands to ops-exec over /run/tundravm/ops.sock.
package main

import "github.com/Hyodar/tundra/tools/pkg/logincli"

func main() {
	cliDir, eventsPath := runtimePaths()
	logincli.Main(cliDir, eventsPath)
}
