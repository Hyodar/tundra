package logincli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

var (
	decimal   = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)
	bounds    = regexp.MustCompile(`^[0-9]+-[0-9]+$`)
	terminal  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	modeNamed = regexp.MustCompile(`^[a-z][a-z0-9]{0,23}$`)
)

// Int refuses value unless it is a decimal number from lo to hi without a sign or leading zeros.
func Int(value string, lo, hi int64) error {
	if !decimal.MatchString(value) {
		return fmt.Errorf("is %q, not a decimal number", value)
	}
	if n, _ := strconv.ParseInt(value, 10, 64); n < lo || n > hi {
		return fmt.Errorf("is %s, outside %d-%d", value, lo, hi)
	}
	return nil
}

// OneOf refuses value unless it equals one of choices.
func OneOf(value string, choices ...string) error {
	for _, c := range choices {
		if value == c {
			return nil
		}
	}
	return fmt.Errorf("is %q, not one of %s", value, strings.Join(choices, "|"))
}

// Match refuses value unless pattern matches the whole of it, anchored or not.
func Match(value, pattern string) error {
	re, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return fmt.Errorf("invalid pattern %s", pattern)
	}
	if !re.MatchString(value) {
		return fmt.Errorf("is %q, not matching %s", value, pattern)
	}
	return nil
}

// Check validates value against param's declared type and bounds.
func (param Param) Check(value string) error {
	switch param.Kind {
	case "int":
		return Int(value, param.Min, param.Max)
	case "choices":
		return OneOf(value, param.Choices...)
	case "pattern":
		if param.re != nil {
			if !param.re.MatchString(value) {
				return fmt.Errorf("is %q, not matching %s", value, param.Pattern)
			}
			return nil
		}
		return Match(value, param.Pattern)
	default:
		return fmt.Errorf("cannot check param kind %q", param.Kind)
	}
}

// Values holds validated parameter values and flags for one command invocation.
type Values struct {
	values map[string]string
	flags  map[string]bool
	shown  bool
}

// Expand turns a command's Runs template into a concrete argv (or a usage preview when v.shown).
func (c Command) Expand(v Values) []string {
	argv := make([]string, 0, len(c.Runs))
	for _, w := range c.Runs {
		switch w.kind {
		case wordLit:
			argv = append(argv, w.Lit)
		case wordFlag:
			if v.shown {
				argv = append(argv, "["+w.Lit+"]")
			} else if v.flags[w.Flag] {
				argv = append(argv, w.Lit)
			}
		case wordParts:
			var sb strings.Builder
			for _, part := range w.Parts {
				if part.Param != "" {
					sb.WriteString(v.values[part.Param])
				} else if part.Lit != nil {
					sb.WriteString(*part.Lit)
				}
			}
			argv = append(argv, sb.String())
		}
	}
	return argv
}

// Environment returns the scrubbed environment passed to executed commands.
func Environment(home, login, term string) []string {
	env := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + home,
		"USER=" + login,
		"LOGNAME=" + login,
		"LANG=C.UTF-8",
	}
	if terminal.MatchString(term) {
		env = append(env, "TERM="+term)
	}
	return env
}

// ModeIn returns the firewall mode currently in force according to the boot switch log at path
// (defaulting to "production" if no switch has been recorded yet).
func ModeIn(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "production", nil
	}
	if err != nil {
		return "", err
	}
	current := "production"
	for _, line := range strings.Fields(string(data)) {
		rest, ok := strings.CutPrefix(line, "tundravm:mode:")
		name, at, found := strings.Cut(rest, ":")
		if _, err := strconv.ParseUint(at, 10, 63); !ok || !found || err != nil || !modeNamed.MatchString(name) {
			return "", fmt.Errorf("%q is not a mode event", line)
		}
		current = name
	}
	return current, nil
}

// RequestFrom extracts the client command string across both OpenSSH and Dropbear invocations:
//   - authorized_keys command="..." / ForceCommand sets SSH_ORIGINAL_COMMAND (or passes selfPath under -c)
//   - login shell invocation under Dropbear passes ["-c", "<command>"] or just [argv0] for bare ssh
func RequestFrom(args []string, lookupEnv func(string) (string, bool), selfPath string) (string, error) {
	if req, ok := lookupEnv("SSH_ORIGINAL_COMMAND"); ok {
		return req, nil
	}
	if len(args) <= 1 {
		return "", nil
	}
	if len(args) == 3 && args[1] == "-c" {
		if selfPath != "" && strings.TrimSpace(args[2]) == selfPath {
			return "", nil
		}
		return args[2], nil
	}
	return "", fmt.Errorf("unexpected arguments %q", strings.Join(args[1:], " "))
}

// Main runs the static logincli binary for the current effective UID.
func Main(cliDir, eventsPath string) {
	me, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "logincli: who am I: %v\n", err)
		os.Exit(2)
	}
	manifest := filepath.Join(cliDir, me.Username+".json")
	prog, err := LoadProgram(manifest)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: cannot load %s: %v\n", me.Username, manifest, err)
		os.Exit(2)
	}
	selfPath, _ := os.Executable()
	request, err := RequestFrom(os.Args, os.LookupEnv, selfPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", prog.Login, err)
		os.Exit(2)
	}
	inForce := func() (string, error) { return ModeIn(eventsPath) }
	cmd, argv, rawArgs, code := prog.Run(request, inForce, os.Stdout, os.Stderr)
	if cmd == nil {
		os.Exit(code)
	}
	if cmd.Root {
		os.Exit(CallOps(prog.OpsSocket, cmd.Name, rawArgs, os.Stdout, os.Stderr))
	}
	err = syscall.Exec(argv[0], argv, Environment(me.HomeDir, me.Username, os.Getenv("TERM")))
	fmt.Fprintf(os.Stderr, "%s: %s: %v\n", prog.Login, argv[0], err)
	os.Exit(2)
}

// Refusal describes a rejected request, its remediation hint, and exit code.
type Refusal struct {
	What string
	Fix  string
	Code int
}

// Run parses and validates request against p. When a command should execute, it returns the
// matched Command, its expanded argv, and the raw user arguments (for forwarding to ops-exec).
// Otherwise cmd is nil and stdout/stderr already hold the listing, help, or refusal.
func (p *Program) Run(request string, inForce func() (string, error), stdout, stderr io.Writer) (*Command, []string, []string, int) {
	cmd, argv, rawArgs, refused := p.Parse(strings.Fields(request), inForce, stdout)
	if refused != nil {
		fmt.Fprintf(stderr, "%s: %s\nfix: %s\n", p.Login, refused.What, refused.Fix)
		return nil, nil, nil, refused.Code
	}
	return cmd, argv, rawArgs, 0
}

// Parse resolves words against p's command table, writing listing or help to stdout when requested.
func (p *Program) Parse(words []string, inForce func() (string, error), stdout io.Writer) (*Command, []string, []string, *Refusal) {
	if len(words) == 0 || isHelp(words[0]) {
		if len(words) > 1 {
			return nil, nil, nil, &Refusal{
				What: fmt.Sprintf("%s takes no %q", words[0], strings.Join(words[1:], " ")),
				Fix:  fmt.Sprintf("ssh %s@HOST %s --help prints one command's help", p.Login, words[1]),
				Code: 2,
			}
		}
		fmt.Fprint(stdout, p.Listing())
		return nil, nil, nil, nil
	}
	c, ok := p.Find(words[0])
	if !ok {
		return nil, nil, nil, &Refusal{
			What: fmt.Sprintf("%s runs no %q", p.Login, words[0]),
			Fix:  fmt.Sprintf("ssh %s@HOST with no command lists what it runs", p.Login),
			Code: 2,
		}
	}
	for _, w := range words[1:] {
		if isHelp(w) {
			fmt.Fprint(stdout, p.HelpText(c))
			return nil, nil, nil, nil
		}
	}
	if refused := c.Offered(inForce); refused != nil {
		return nil, nil, nil, refused
	}
	v, what := c.Values(words[1:])
	if what != "" {
		return nil, nil, nil, &Refusal{
			What: what,
			Fix:  fmt.Sprintf("ssh %s@HOST %s", p.Login, c.Usage()),
			Code: 2,
		}
	}
	rawArgs := append([]string(nil), words[1:]...)
	return &c, c.Expand(v), rawArgs, nil
}

func isHelp(word string) bool { return word == "help" || word == "--help" || word == "-h" }

// Find returns the named Command in p.
func (p *Program) Find(name string) (Command, bool) {
	for _, c := range p.Commands {
		if c.Name == name {
			return c, true
		}
	}
	return Command{}, false
}

// Values parses and validates raw user words against c's declared parameters.
func (c Command) Values(words []string) (Values, string) {
	v := Values{values: map[string]string{}, flags: map[string]bool{}}
	given := map[string]bool{}
	var positional []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w == "--" {
			return v, fmt.Sprintf("%s takes no %q", c.Name, w)
		}
		if !strings.HasPrefix(w, "--") {
			positional = append(positional, w)
			continue
		}
		option, value, hasValue := strings.Cut(w, "=")
		param, ok := c.option(option)
		switch {
		case !ok:
			return v, fmt.Sprintf("%s takes no %q", c.Name, option)
		case given[option]:
			return v, fmt.Sprintf("%s: %s is given twice", c.Name, option)
		case param.Kind == "flag" && hasValue:
			return v, fmt.Sprintf("%s: %s takes no value", c.Name, option)
		case param.Kind == "flag":
			given[option] = true
			continue
		case !hasValue && i+1 < len(words):
			i++
			value = words[i]
		}
		if value == "" {
			return v, fmt.Sprintf("%s: %s needs a value (%s)", c.Name, option, param.Usage)
		}
		if err := param.Check(value); err != nil {
			return v, fmt.Sprintf("%s: %s %v", c.Name, option, err)
		}
		given[option] = true
		v.values[param.Name] = value
	}
	for _, param := range c.Params {
		switch {
		case param.Kind == "flag":
			v.flags[param.Name] = given[param.Option]
		case param.Option != "":
			if !given[param.Option] {
				v.values[param.Name] = param.Default
			}
		case len(positional) == 0:
			return v, fmt.Sprintf("%s needs <%s> (%s)", c.Name, param.Name, param.Usage)
		default:
			if err := param.Check(positional[0]); err != nil {
				return v, fmt.Sprintf("%s: <%s> %v", c.Name, param.Name, err)
			}
			v.values[param.Name] = positional[0]
			positional = positional[1:]
		}
	}
	if len(positional) > 0 {
		return v, fmt.Sprintf("%s takes no %q", c.Name, strings.Join(positional, " "))
	}
	return v, ""
}

func (c Command) option(name string) (Param, bool) {
	for _, param := range c.Params {
		if param.Option != "" && param.Option == name {
			return param, true
		}
	}
	return Param{}, false
}

// Offered refuses a mode-gated command unless one of its allowed modes is currently in force.
func (c Command) Offered(inForce func() (string, error)) *Refusal {
	if len(c.Modes) == 0 {
		return nil
	}
	only := strings.Join(c.Modes, ", ")
	current, err := inForce()
	if err != nil {
		return &Refusal{
			What: fmt.Sprintf("%s is offered in %s only, and the mode in force is unread: %v", c.Name, only, err),
			Fix:  "mode-switch status says which mode is in force",
			Code: 1,
		}
	}
	for _, m := range c.Modes {
		if m == current {
			return nil
		}
	}
	return &Refusal{
		What: fmt.Sprintf("%s is offered in %s only, and %s is in force", c.Name, only, current),
		Fix:  fmt.Sprintf("switch to %s first (tundravm run switch INSTANCE %s)", c.Modes[0], c.Modes[0]),
		Code: 1,
	}
}

// Usage formats a command's synopsis line, e.g. "logs [--lines N] [--follow]".
func (c Command) Usage() string {
	words := []string{c.Name}
	for _, param := range c.Params {
		words = append(words, param.usage(true))
	}
	return strings.Join(words, " ")
}

func (param Param) usage(bracketed bool) string {
	var spelled string
	switch {
	case param.Option == "":
		return "<" + param.Name + ">"
	case param.Kind == "flag":
		spelled = param.Option
	case bounds.MatchString(param.Usage):
		spelled = param.Option + " N"
	default:
		spelled = param.Option + " " + strings.ToUpper(param.Name)
	}
	if bracketed {
		return "[" + spelled + "]"
	}
	return spelled
}

func (c Command) notes(root bool) string {
	var notes []string
	if root && c.Root {
		notes = append(notes, "as root")
	}
	if len(c.Modes) > 0 {
		notes = append(notes, strings.Join(c.Modes, " or ")+" only")
	}
	return annotated(c.Help, notes)
}

func annotated(help string, notes []string) string {
	if len(notes) == 0 {
		return help
	}
	return strings.TrimSpace(help + " (" + strings.Join(notes, ", ") + ")")
}

// Listing formats the program's top-level help listing, sorted by command name.
func (p *Program) Listing() string {
	commands := append([]Command(nil), p.Commands...)
	sort.Slice(commands, func(i, j int) bool { return commands[i].Name < commands[j].Name })
	var b strings.Builder
	if p.Help != "" {
		fmt.Fprintf(&b, "%s: %s\n", p.Login, p.Help)
	} else {
		fmt.Fprintf(&b, "%s\n", p.Login)
	}
	fmt.Fprintf(&b, "ssh %s@HOST COMMAND\n", p.Login)
	var rows [][2]string
	for _, c := range commands {
		rows = append(rows, [2]string{c.Usage(), c.notes(true)})
	}
	b.WriteString(table(rows))
	return b.String()
}

// HelpText formats one command's --help output.
func (p *Program) HelpText(c Command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: ssh %s@HOST %s\n", p.Login, c.Usage())
	if notes := c.notes(false); notes != "" {
		b.WriteString(notes + "\n")
	}
	var rows [][2]string
	shown := Values{values: map[string]string{}, flags: map[string]bool{}, shown: true}
	for _, param := range c.Params {
		var domain []string
		if param.Usage != "" {
			domain = append(domain, param.Usage)
		}
		if param.Default != "" {
			domain = append(domain, "default "+param.Default)
		}
		rows = append(rows, [2]string{param.usage(false), annotated(param.Help, domain)})
		if param.Kind == "flag" {
			shown.flags[param.Name] = true
		} else {
			shown.values[param.Name] = "<" + param.Name + ">"
		}
	}
	b.WriteString(table(rows))
	runs := "runs: " + strings.Join(c.Expand(shown), " ")
	if c.Root {
		runs += " (as root)"
	}
	b.WriteString(runs + "\n")
	return b.String()
}

func table(rows [][2]string) string {
	width := 0
	for _, r := range rows {
		width = max(width, len(r[0]))
	}
	var b strings.Builder
	for _, r := range rows {
		line := "  " + r[0]
		if r[1] != "" {
			line += strings.Repeat(" ", width-len(r[0])) + "  " + r[1]
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
