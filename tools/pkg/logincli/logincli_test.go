package logincli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func mustOperatorProgram(t *testing.T, withShell bool) *Program {
	t.Helper()
	p := &Program{
		Login: "operator",
		Help:  "operate the service",
		Commands: []Command{
			{
				Name: "logs", Help: "the service's logs",
				Params: []Param{
					{Name: "lines", Option: "--lines", Kind: "int", Min: 1, Max: 10000, Default: "200", Help: "lines from the end"},
					{Name: "follow", Option: "--follow", Kind: "flag", Help: "keep printing as the file grows"},
				},
				Runs: []Word{
					LitWord("/usr/bin/tail"),
					LitWord("--lines"),
					PartsWord(ParamPart("lines")),
					FlagWord("follow", "-f"),
					LitWord("/var/log/app/output.log"),
				},
			},
			{
				Name: "reboot", Help: "reboot the VM", Root: true, Modes: []string{"maintenance"},
				Runs: []Word{LitWord("/usr/bin/systemctl"), LitWord("reboot")},
			},
			{
				Name: "restart", Help: "restart the service", Root: true,
				Runs: []Word{LitWord("/usr/bin/systemctl"), LitWord("restart"), LitWord("app.service")},
			},
			{
				Name: "status", Help: "the firewall mode in force", Root: true,
				Runs: []Word{LitWord("/usr/bin/mode-switch"), LitWord("status")},
			},
			{
				Name: "toggle", Help: "switch the firewall mode", Root: true,
				Params: []Param{{Name: "mode", Kind: "choices", Choices: []string{"production", "stopped", "maintenance"}}},
				Runs:   []Word{LitWord("/usr/bin/mode-switch"), LitWord("to"), PartsWord(ParamPart("mode"))},
			},
		},
	}
	if withShell {
		p.Commands = append(p.Commands, Command{
			Name: "shell", Help: "a shell as operator",
			Runs: []Word{LitWord("/usr/bin/bash")},
		})
	}
	if err := p.Compile(); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

func mustTenantProgram(t *testing.T) *Program {
	t.Helper()
	p := &Program{
		Login: "tenant",
		Commands: []Command{
			{
				Name: "greet", Help: "greet someone",
				Params: []Param{{Name: "who", Kind: "choices", Choices: []string{"ada", "bob"}}},
				Runs:   []Word{LitWord("/usr/bin/echo"), PartsWord(LitPart("--name="), ParamPart("who"))},
			},
			{
				Name: "debug", Root: true, Modes: []string{"maintenance", "sync"},
				Runs: []Word{LitWord("/usr/bin/debug")},
			},
		},
	}
	if err := p.Compile(); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

func modeOf(name string) func() (string, error) {
	return func() (string, error) { return name, nil }
}

func unreadMode() (string, error) { return "", errors.New("permission denied") }

func TestRun(t *testing.T) {
	operator := mustOperatorProgram(t, false)
	tenant := mustTenantProgram(t)
	listing := `operator: operate the service
ssh operator@HOST COMMAND
  logs [--lines N] [--follow]  the service's logs
  reboot                       reboot the VM (as root, maintenance only)
  restart                      restart the service (as root)
  status                       the firewall mode in force (as root)
  toggle <mode>                switch the firewall mode (as root)
`
	logsHelp := `usage: ssh operator@HOST logs [--lines N] [--follow]
the service's logs
  --lines N  lines from the end (1-10000, default 200)
  --follow   keep printing as the file grows
runs: /usr/bin/tail --lines <lines> [-f] /var/log/app/output.log
`
	tail := "/usr/bin/tail --lines "
	output := " /var/log/app/output.log"
	logsFix := "fix: ssh operator@HOST logs [--lines N] [--follow]\n"

	cases := []struct {
		program *Program
		request string
		inForce func() (string, error)
		argv    string
		root    bool
		code    int
		stdout  string
		stderr  string
	}{
		{operator, "", unreadMode, "", false, 0, listing, ""},
		{operator, " help ", unreadMode, "", false, 0, listing, ""},
		{operator, "--help", unreadMode, "", false, 0, listing, ""},
		{operator, "-h", unreadMode, "", false, 0, listing, ""},
		{operator, "help logs", unreadMode, "", false, 2, "", "fix: ssh operator@HOST logs --help"},
		{tenant, "", unreadMode, "", false, 0, "  debug        (as root, maintenance or sync only)\n", ""},
		{operator, "logs --help", unreadMode, "", false, 0, logsHelp, ""},
		{operator, "logs -h", unreadMode, "", false, 0, logsHelp, ""},
		{operator, "logs --lines 5 --help", unreadMode, "", false, 0, logsHelp, ""},
		{operator, "toggle --help", unreadMode, "", false, 0, "  <mode>  (production|stopped|maintenance)\nruns: /usr/bin/mode-switch to <mode> (as root)\n", ""},
		{tenant, "greet --help", unreadMode, "", false, 0, "runs: /usr/bin/echo --name=<who>\n", ""},
		{operator, "logs", unreadMode, tail + "200" + output, false, 0, "", ""},
		{operator, "logs --lines 5 --follow", unreadMode, tail + "5 -f" + output, false, 0, "", ""},
		{operator, "logs --follow --lines=5", unreadMode, tail + "5 -f" + output, false, 0, "", ""},
		{operator, "toggle maintenance", unreadMode, "/usr/bin/mode-switch to maintenance", true, 0, "", ""},
		{operator, "restart", unreadMode, "/usr/bin/systemctl restart app.service", true, 0, "", ""},
		{tenant, "greet ada", unreadMode, "/usr/bin/echo --name=ada", false, 0, "", ""},
		{operator, "nope", unreadMode, "", false, 2, "", `operator: operator runs no "nope"` + "\nfix: ssh operator@HOST with no command"},
		{operator, "logs --lines 5 --lines=6", unreadMode, "", false, 2, "", "logs: --lines is given twice\n" + logsFix},
		{operator, "logs --follow=yes", unreadMode, "", false, 2, "", "logs: --follow takes no value\n" + logsFix},
		{operator, "logs --lines", unreadMode, "", false, 2, "", "logs: --lines needs a value (1-10000)\n" + logsFix},
		{operator, "logs --lines=", unreadMode, "", false, 2, "", "logs: --lines needs a value (1-10000)\n" + logsFix},
		{operator, "logs --lines 0", unreadMode, "", false, 2, "", "logs: --lines is 0, outside 1-10000\n" + logsFix},
		{operator, "logs --lines 03", unreadMode, "", false, 2, "", `logs: --lines is "03", not a decimal number`},
		{operator, "logs --tail 3", unreadMode, "", false, 2, "", `logs takes no "--tail"` + "\n" + logsFix},
		{operator, "logs 3", unreadMode, "", false, 2, "", `logs takes no "3"` + "\n" + logsFix},
		{operator, "logs -- --follow", unreadMode, "", false, 2, "", `logs takes no "--"` + "\n" + logsFix},
		{operator, "toggle", unreadMode, "", false, 2, "", "toggle needs <mode> (production|stopped|maintenance)\nfix: ssh operator@HOST toggle <mode>\n"},
		{operator, "toggle tdx", unreadMode, "", false, 2, "", `toggle: <mode> is "tdx", not one of production|stopped|maintenance`},
		{operator, "toggle production;id", unreadMode, "", false, 2, "", `not one of`},
		{tenant, "debug", modeOf("sync"), "/usr/bin/debug", true, 0, "", ""},
		{tenant, "debug", modeOf("production"), "", false, 1, "", "debug is offered in maintenance, sync only, and production is in force\nfix: switch to maintenance first"},
		{tenant, "debug", unreadMode, "", false, 1, "", "the mode in force is unread: permission denied\nfix: mode-switch status"},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer
		cmd, argv, _, code := c.program.Run(c.request, c.inForce, &stdout, &stderr)
		gotRoot := cmd != nil && cmd.Root
		if strings.Join(argv, " ") != c.argv || gotRoot != c.root || code != c.code ||
			!strings.Contains(stdout.String(), c.stdout) || !strings.Contains(stderr.String(), c.stderr) ||
			(c.stdout == "") != (stdout.Len() == 0) || (c.stderr == "") != (stderr.Len() == 0) {
			t.Errorf("%s %q = argv %q root=%v code=%d\nstdout:\n%s\nstderr:\n%s\nwant %q root=%v code=%d %q %q",
				c.program.Login, c.request, argv, gotRoot, code, &stdout, &stderr, c.argv, c.root, c.code, c.stdout, c.stderr)
		}
	}
}

func TestConfigValidationRejectsAmbiguousOrInvalidManifests(t *testing.T) {
	bad := map[string]string{
		"non_literal_exec": `{"login":"a","commands":[{"name":"x","params":[{"name":"p","kind":"choices","choices":["/bin/true"]}],"runs":[{"parts":[{"param":"p"}]}]}]}`,
		"ambiguous_word":   `{"login":"a","commands":[{"name":"x","params":[{"name":"f","option":"--f","kind":"flag"}],"runs":["/bin/echo",{"flag":"f","word":"-f","parts":[{"lit":"x"}]}]}]}`,
		"unknown_field":    `{"login":"a","commands":[{"name":"x","runs":["/bin/echo",{"lit":"old"}]}]}`,
		"bad_default":      `{"login":"a","commands":[{"name":"x","params":[{"name":"n","option":"--n","kind":"int","min":1,"max":10,"default":"99"}],"runs":["/bin/echo",{"parts":[{"param":"n"}]}]}]}`,
		"missing_default":  `{"login":"a","commands":[{"name":"x","params":[{"name":"n","option":"--n","kind":"int","min":1,"max":10}],"runs":["/bin/echo",{"parts":[{"param":"n"}]}]}]}`,
		"dup_param":        `{"login":"a","commands":[{"name":"x","params":[{"name":"n","kind":"int","min":1,"max":10},{"name":"n","kind":"int","min":1,"max":10}],"runs":["/bin/echo",{"parts":[{"param":"n"}]}]}]}`,
		"dup_option":       `{"login":"a","commands":[{"name":"x","params":[{"name":"a","option":"--n","kind":"int","min":1,"max":10,"default":"1"},{"name":"b","option":"--n","kind":"int","min":1,"max":10,"default":"1"}],"runs":["/bin/echo",{"parts":[{"param":"a"}]},{"parts":[{"param":"b"}]}]}]}`,
		"bad_option":       `{"login":"a","commands":[{"name":"x","params":[{"name":"a","option":"-n","kind":"flag"}],"runs":["/bin/echo",{"flag":"a","word":"-n"}]}]}`,
		"both_lit_param":   `{"login":"a","commands":[{"name":"x","params":[{"name":"a","kind":"choices","choices":["1"]}],"runs":["/bin/echo",{"parts":[{"lit":"x","param":"a"}]}]}]}`,
	}
	for name, raw := range bad {
		if _, err := ParseProgram([]byte(raw)); err == nil {
			t.Errorf("%s: expected ParseProgram error, got nil", name)
		}
	}

	// Empty literal argv elements are preserved (not silently dropped).
	prog, err := ParseProgram([]byte(`{"login":"a","commands":[{"name":"x","runs":["/bin/echo","","tail"]}]}`))
	if err != nil {
		t.Fatalf("ParseProgram empty lit: %v", err)
	}
	_, argv, _, code := prog.Run("x", unreadMode, &bytes.Buffer{}, &bytes.Buffer{})
	if code != 0 || len(argv) != 3 || argv[0] != "/bin/echo" || argv[1] != "" || argv[2] != "tail" {
		t.Fatalf("empty literal lost: code=%d argv=%q", code, argv)
	}
}

func TestRequestFrom(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }
	withOrig := func(val string) func(string) (string, bool) {
		return func(k string) (string, bool) {
			if k == "SSH_ORIGINAL_COMMAND" {
				return val, true
			}
			return "", false
		}
	}
	self := "/usr/libexec/tundravm/logincli"
	cases := []struct {
		name    string
		args    []string
		env     func(string) (string, bool)
		want    string
		wantErr bool
	}{
		{"openssh_orig", []string{self, "-c", self}, withOrig("logs --lines 5"), "logs --lines 5", false},
		{"openssh_empty", []string{self, "-c", self}, withOrig(""), "", false},
		{"dropbear_shell_cmd", []string{"logincli", "-c", "status"}, noEnv, "status", false},
		{"dropbear_forced_bare", []string{"logincli", "-c", self}, noEnv, "", false},
		{"bare_login", []string{"-logincli"}, noEnv, "", false},
		{"extra_args", []string{"logincli", "foo", "bar"}, noEnv, "", true},
	}
	for _, tc := range cases {
		got, err := RequestFrom(tc.args, tc.env, self)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("%s: RequestFrom = %q, %v; want %q, err=%v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestMatchHoldsTheWholeValue(t *testing.T) {
	cases := []struct {
		pattern, value string
		ok             bool
	}{
		{"^[0-9a-f]{4}$", "beef", true},
		{"[0-9a-f]{4}", "beef", true},
		{"[0-9a-f]{4}", "--output=beef", false},
		{"[0-9a-f]{4}", "beef\n", false},
		{"a|b", "xb", false},
	}
	for _, c := range cases {
		if err := Match(c.value, c.pattern); (err == nil) != c.ok {
			t.Errorf("Match(%q, %q) = %v; want ok %v", c.value, c.pattern, err, c.ok)
		}
	}
}

func TestModeIn(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		log, mode string
		refused   bool
	}{
		{"", "production", false},
		{"tundravm:mode:maintenance:12\n", "maintenance", false},
		{"tundravm:mode:maintenance:12\ntundravm:mode:production:30\n", "production", false},
		{"tundravm:mode:maintenance:x\n", "", true},
		{"tundravm:mode:Maint:12\n", "", true},
	}
	for i, c := range cases {
		path := filepath.Join(dir, string(rune('a'+i)))
		if err := os.WriteFile(path, []byte(c.log), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ModeIn(path)
		if got != c.mode || (err != nil) != c.refused {
			t.Errorf("ModeIn(%q) = %q, %v; want %q", c.log, got, err, c.mode)
		}
	}
	if got, err := ModeIn(filepath.Join(dir, "missing")); got != "production" || err != nil {
		t.Errorf("ModeIn(missing) = %q, %v; want production", got, err)
	}
}

func TestEnvironmentPassesTERMOnlyWhenItNamesATerminal(t *testing.T) {
	cases := map[string]string{"": "", "xterm-256color": "TERM=xterm-256color", "../x": "", "a b": "", "-x": ""}
	for term, want := range cases {
		env := Environment("/home/t", "t", term)
		got := ""
		if last := env[len(env)-1]; strings.HasPrefix(last, "TERM=") {
			got = last
		}
		if got != want || env[1] != "HOME=/home/t" {
			t.Errorf("Environment(TERM %q) = %v; want %q", term, env, want)
		}
	}
}

func TestLoadRootProgramsFiltersAndValidatesFilenames(t *testing.T) {
	dir := t.TempDir()
	op := mustOperatorProgram(t, false)
	opJSON, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "operator.json"), opJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	viewerJSON := `{"login":"viewer","commands":[{"name":"ping","runs":["/bin/true"]}]}`
	if err := os.WriteFile(filepath.Join(dir, "viewer.json"), []byte(viewerJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	roots, err := LoadRootPrograms(dir)
	if err != nil {
		t.Fatalf("LoadRootPrograms: %v", err)
	}
	if len(roots) != 1 || roots["operator"] == nil || roots["viewer"] != nil {
		t.Fatalf("expected only operator, got %v", roots)
	}
	if _, ok := roots["operator"].Find("logs"); ok {
		t.Fatal("non-root command 'logs' must be filtered out")
	}
	if _, ok := roots["operator"].Find("reboot"); !ok {
		t.Fatal("root command 'reboot' missing")
	}

	// Filename mismatch is refused.
	if err := os.WriteFile(filepath.Join(dir, "spoof.json"), opJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRootPrograms(dir); err == nil {
		t.Fatal("expected error for filename != login")
	}
}

func TestOpsServerBinaryWireAuthModesConcurrencyAndProcessGroupKill(t *testing.T) {
	dir := t.TempDir()
	cliDir := filepath.Join(dir, "cli")
	if err := os.MkdirAll(cliDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "ops.sock")
	events := filepath.Join(dir, "events")

	prog := &Program{
		Login: "operator",
		Commands: []Command{
			{
				Name: "useronly", Root: false,
				Runs: []Word{LitWord("/bin/echo"), LitWord("no")},
			},
			{
				Name: "echo", Root: true,
				Params: []Param{{Name: "word", Kind: "choices", Choices: []string{"hello", "world"}}},
				Runs:   []Word{LitWord("/bin/echo"), PartsWord(ParamPart("word"))},
			},
			{
				Name: "gated", Root: true, Modes: []string{"maintenance"},
				Runs: []Word{LitWord("/bin/echo"), LitWord("in-maintenance")},
			},
			{
				Name: "fail", Root: true,
				Runs: []Word{LitWord("/bin/false")},
			},
			{
				Name: "hang", Root: true,
				Runs: []Word{LitWord("/bin/sh"), LitWord("-c"), LitWord("echo started; sleep 30 & wait")},
			},
		},
	}
	raw, err := json.Marshal(prog)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cliDir, "operator.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	roots, err := LoadRootPrograms(cliDir)
	if err != nil {
		t.Fatalf("LoadRootPrograms: %v", err)
	}

	var currentUID atomic.Uint32
	currentUID.Store(1000)
	srv := &OpsServer{
		UIDs:       map[uint32]*Program{1000: roots["operator"]},
		EventsPath: events,
		MaxPerUID:  1,
		PeerUID:    func(*net.UnixConn) (uint32, error) { return currentUID.Load(), nil },
	}

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	// 1. Valid root command streams stdout cleanly over binary wire.
	var out, errBuf bytes.Buffer
	if code := CallOps(sock, "echo", []string{"hello"}, &out, &errBuf); code != 0 || out.String() != "hello\n" {
		t.Fatalf("echo hello: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. Non-root command from the shared manifest is rejected by ops-exec.
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "useronly", nil, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "no root command") {
		t.Fatalf("useronly: code=%d err=%q", code, errBuf.String())
	}

	// 3. Invalid param rejected server-side.
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "echo", []string{"pwned"}, &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "not one of") {
		t.Fatalf("echo pwned: code=%d err=%q", code, errBuf.String())
	}

	// 4. Mode-gated command refused in production, allowed in maintenance.
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "gated", nil, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "maintenance only") {
		t.Fatalf("gated prod: code=%d err=%q", code, errBuf.String())
	}
	if err := os.WriteFile(events, []byte("tundravm:mode:maintenance:42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "gated", nil, &out, &errBuf); code != 0 || out.String() != "in-maintenance\n" {
		t.Fatalf("gated maint: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 5. Non-zero exit code propagates.
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "fail", nil, &out, &errBuf); code != 1 {
		t.Fatalf("fail: code=%d, want 1", code)
	}

	// 6. Per-UID concurrency cap + process-group kill on client disconnect.
	req, err := encodeOpsRequest("hang", nil)
	if err != nil {
		t.Fatal(err)
	}
	hangConn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hangConn.Write(req); err != nil {
		t.Fatal(err)
	}
	// Read the first stdout frame ("started\n") to guarantee the child + sleep grandchild are running.
	var hdr [5]byte
	if _, err := hangConn.Read(hdr[:]); err != nil {
		t.Fatal(err)
	}
	// Second concurrent command for UID 1000 must be rejected immediately (MaxPerUID=1).
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "echo", []string{"hello"}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "too many concurrent") {
		t.Fatalf("concurrency cap: code=%d err=%q", code, errBuf.String())
	}
	// Closing hangConn must kill the process group (including sleep 30 grandchild) promptly and free the slot.
	_ = hangConn.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		out.Reset()
		errBuf.Reset()
		if code := CallOps(sock, "echo", []string{"world"}, &out, &errBuf); code == 0 && out.String() == "world\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slot not freed promptly after client disconnect: last err=%q", errBuf.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 7. Unauthorized UID refused immediately.
	currentUID.Store(2000)
	out.Reset()
	errBuf.Reset()
	if code := CallOps(sock, "echo", []string{"hello"}, &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "has no root commands") {
		t.Fatalf("unauthorized caller: code=%d err=%q", code, errBuf.String())
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
}
