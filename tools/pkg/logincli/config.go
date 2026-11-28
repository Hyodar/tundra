package logincli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// DefaultCLIDir holds each login's measured JSON manifest (<login>.json).
	DefaultCLIDir = "/etc/tundravm/cli"
	// DefaultOpsSocket is the Unix domain socket served by ops-exec.
	DefaultOpsSocket = "/run/tundravm/ops.sock"
	// DefaultEventsPath is the mode-switch boot event log.
	DefaultEventsPath = "/run/tundravm/mode-events"
)

// Program is one login's measured command manifest (/etc/tundravm/cli/<login>.json),
// shared by logincli (all declared commands) and ops-exec (root commands only).
type Program struct {
	Login     string    `json:"login"`
	Help      string    `json:"help,omitempty"`
	OpsSocket string    `json:"ops_socket,omitempty"`
	Commands  []Command `json:"commands"`
}

// Command is one subcommand declared on a Login.
type Command struct {
	Name   string   `json:"name"`
	Help   string   `json:"help,omitempty"`
	Root   bool     `json:"root,omitempty"`
	Modes  []string `json:"modes,omitempty"`
	Params []Param  `json:"params,omitempty"`
	Runs   []Word   `json:"runs"`
}

// Param is one positional argument, option with value, or boolean flag.
type Param struct {
	Name    string   `json:"name"`
	Option  string   `json:"option,omitempty"`
	Kind    string   `json:"kind"` // "int", "choices", "pattern", "flag"
	Min     int64    `json:"min,omitempty"`
	Max     int64    `json:"max,omitempty"`
	Choices []string `json:"choices,omitempty"`
	Pattern string   `json:"pattern,omitempty"`
	Usage   string   `json:"usage,omitempty"`
	Default string   `json:"default,omitempty"`
	Help    string   `json:"help,omitempty"`

	re *regexp.Regexp
}

type wordKind uint8

const (
	wordUnset wordKind = iota
	wordLit
	wordFlag
	wordParts
)

// Word is one argv slot in Command.Runs. Exactly one representation is valid:
//   - a JSON string: literal word (including empty string)
//   - {"flag": "name", "word": "-f"}: emitted only when the boolean flag is set
//   - {"parts": [{"lit": "--n="}, {"param": "lines"}]}: concatenated literals and params
type Word struct {
	Lit   string
	Flag  string
	Parts []WordPart
	kind  wordKind
}

// WordPart is one piece of a concatenated parameterized Word (strictly Lit or Param).
type WordPart struct {
	Lit    *string `json:"lit,omitempty"`
	Param  string  `json:"param,omitempty"`
	hasLit bool
}

// LitWord constructs a literal Word.
func LitWord(s string) Word { return Word{Lit: s, kind: wordLit} }

// FlagWord constructs a conditional flag Word.
func FlagWord(flag, word string) Word { return Word{Flag: flag, Lit: word, kind: wordFlag} }

// PartsWord constructs a concatenated parameterized Word.
func PartsWord(parts ...WordPart) Word { return Word{Parts: parts, kind: wordParts} }

// ParamPart constructs a WordPart referencing param.
func ParamPart(name string) WordPart { return WordPart{Param: name} }

// LitPart constructs a literal WordPart.
func LitPart(s string) WordPart { return WordPart{Lit: &s, hasLit: true} }

// IsLiteral reports whether w is exclusively a literal word.
func (w Word) IsLiteral() bool { return w.kind == wordLit }

// UnmarshalJSON enforces strict mutual exclusivity between literal, flag, and parts words.
func (w *Word) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty word")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*w = Word{Lit: s, kind: wordLit}
		return nil
	}
	var raw struct {
		Flag  string     `json:"flag"`
		Word  string     `json:"word"`
		Parts []WordPart `json:"parts"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	switch {
	case raw.Flag != "":
		if raw.Word == "" || len(raw.Parts) > 0 {
			return fmt.Errorf("flag word %q must set non-empty word and no parts", raw.Flag)
		}
		*w = Word{Flag: raw.Flag, Lit: raw.Word, kind: wordFlag}
	case len(raw.Parts) > 0:
		if raw.Word != "" {
			return fmt.Errorf("parts word must not set word")
		}
		for i := range raw.Parts {
			p := &raw.Parts[i]
			p.hasLit = p.Lit != nil
			if p.hasLit == (p.Param != "") {
				return fmt.Errorf("word part must set exactly one of lit or param")
			}
		}
		*w = Word{Parts: raw.Parts, kind: wordParts}
	default:
		return fmt.Errorf("word object must specify flag or parts")
	}
	return nil
}

// MarshalJSON encodes Word in its canonical normalized form.
func (w Word) MarshalJSON() ([]byte, error) {
	switch w.kind {
	case wordLit:
		return json.Marshal(w.Lit)
	case wordFlag:
		return json.Marshal(struct {
			Flag string `json:"flag"`
			Word string `json:"word"`
		}{Flag: w.Flag, Word: w.Lit})
	case wordParts:
		return json.Marshal(struct {
			Parts []WordPart `json:"parts"`
		}{Parts: w.Parts})
	default:
		return nil, fmt.Errorf("uninitialized Word")
	}
}

// LoadProgram reads, parses, and compiles one login manifest JSON file.
func LoadProgram(path string) (*Program, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseProgram(data)
}

// ParseProgram decodes and validates a login manifest JSON blob.
func ParseProgram(data []byte) (*Program, error) {
	var p Program
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if err := p.Compile(); err != nil {
		return nil, err
	}
	return &p, nil
}

// LoadRootPrograms reads every <login>.json manifest in dir and returns a map of
// login -> compiled Program restricted to Root commands (omitting logins with none).
func LoadRootPrograms(dir string) (map[string]*Program, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*Program)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		expectedLogin := strings.TrimSuffix(entry.Name(), ".json")
		prog, err := LoadProgram(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if prog.Login != expectedLogin {
			return nil, fmt.Errorf("%s: login %q does not match filename", entry.Name(), prog.Login)
		}
		var rootCmds []Command
		for _, c := range prog.Commands {
			if c.Root {
				rootCmds = append(rootCmds, c)
			}
		}
		if len(rootCmds) > 0 {
			prog.Commands = rootCmds
			out[prog.Login] = prog
		}
	}
	return out, nil
}

// Compile validates a Program and pre-compiles all parameter validators.
func (p *Program) Compile() error {
	if p.Login == "" {
		return fmt.Errorf("login name is required")
	}
	if p.OpsSocket == "" {
		p.OpsSocket = DefaultOpsSocket
	}
	seenCmd := make(map[string]bool, len(p.Commands))
	for ci := range p.Commands {
		c := &p.Commands[ci]
		if c.Name == "" || seenCmd[c.Name] {
			return fmt.Errorf("invalid or duplicate command %q", c.Name)
		}
		seenCmd[c.Name] = true
		if err := c.compile(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Command) compile() error {
	if len(c.Runs) == 0 || !c.Runs[0].IsLiteral() || !filepath.IsAbs(c.Runs[0].Lit) {
		return fmt.Errorf("command %q must start with an absolute literal executable", c.Name)
	}
	params := make(map[string]Param, len(c.Params))
	seenOpt := make(map[string]bool, len(c.Params))
	for pi := range c.Params {
		param := &c.Params[pi]
		if param.Name == "" {
			return fmt.Errorf("command %q has unnamed param", c.Name)
		}
		if _, dup := params[param.Name]; dup {
			return fmt.Errorf("command %q declares param %q twice", c.Name, param.Name)
		}
		if param.Option != "" {
			if !strings.HasPrefix(param.Option, "--") || len(param.Option) <= 2 {
				return fmt.Errorf("command %q param %q has malformed option %q", c.Name, param.Name, param.Option)
			}
			if seenOpt[param.Option] {
				return fmt.Errorf("command %q declares option %q twice", c.Name, param.Option)
			}
			seenOpt[param.Option] = true
		}
		if err := param.compile(); err != nil {
			return fmt.Errorf("command %q param %q: %w", c.Name, param.Name, err)
		}
		params[param.Name] = *param
	}
	for _, w := range c.Runs {
		if err := validateWord(c.Name, w, params); err != nil {
			return err
		}
	}
	return nil
}

func validateWord(cmdName string, w Word, params map[string]Param) error {
	switch w.kind {
	case wordLit:
		return nil
	case wordFlag:
		if pr, ok := params[w.Flag]; !ok || pr.Kind != "flag" {
			return fmt.Errorf("command %q references unknown flag %q", cmdName, w.Flag)
		}
		if w.Lit == "" {
			return fmt.Errorf("command %q flag %q has empty word", cmdName, w.Flag)
		}
		return nil
	case wordParts:
		if len(w.Parts) == 0 {
			return fmt.Errorf("command %q has empty parts word", cmdName)
		}
		for _, part := range w.Parts {
			if part.hasLit == (part.Param != "") {
				return fmt.Errorf("command %q has invalid word part", cmdName)
			}
			if part.Param != "" {
				if pr, ok := params[part.Param]; !ok || pr.Kind == "flag" {
					return fmt.Errorf("command %q references unknown non-flag param %q", cmdName, part.Param)
				}
			}
		}
		return nil
	default:
		return fmt.Errorf("command %q has uninitialized word", cmdName)
	}
}

func (param *Param) compile() error {
	switch param.Kind {
	case "int":
		if param.Min > param.Max {
			return fmt.Errorf("min %d > max %d", param.Min, param.Max)
		}
		if param.Usage == "" {
			param.Usage = fmt.Sprintf("%d-%d", param.Min, param.Max)
		}
	case "choices":
		if len(param.Choices) == 0 {
			return fmt.Errorf("choices must be non-empty")
		}
		if param.Usage == "" {
			param.Usage = strings.Join(param.Choices, "|")
		}
	case "pattern":
		if param.Pattern == "" {
			return fmt.Errorf("pattern must be non-empty")
		}
		re, err := regexp.Compile(`^(?:` + param.Pattern + `)$`)
		if err != nil {
			return fmt.Errorf("invalid pattern %q: %w", param.Pattern, err)
		}
		param.re = re
	case "flag":
		if param.Option == "" {
			return fmt.Errorf("flag must have an option name")
		}
		if param.Default != "" {
			return fmt.Errorf("flag must not have a default")
		}
		return nil
	default:
		return fmt.Errorf("unsupported param kind %q", param.Kind)
	}
	if param.Option == "" {
		if param.Default != "" {
			return fmt.Errorf("positional param must not have a default")
		}
		return nil
	}
	if param.Default == "" {
		return fmt.Errorf("option %s must have a default", param.Option)
	}
	if err := param.Check(param.Default); err != nil {
		return fmt.Errorf("invalid default %q: %w", param.Default, err)
	}
	return nil
}
