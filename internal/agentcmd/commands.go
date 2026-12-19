package agentcmd

import (
	"fmt"
	"strings"
)

// Surface identifies which interactive client surface parses or displays a command.
type Surface uint8

const (
	SurfaceTUI Surface = 1 << iota
	SurfaceWeb
	SurfaceBoth = SurfaceTUI | SurfaceWeb
)

// CommandSpec describes one canonical managed-agent slash command shared across
// TUI (yoke attach) and Web UI composer surfaces.
type CommandSpec struct {
	Name        string   `json:"name"`
	Aliases     []string `json:"aliases,omitempty"`
	Usage       string   `json:"usage"`
	Summary     string   `json:"summary"`
	Destructive bool     `json:"destructive"`
	AcceptsArgs bool     `json:"accepts_args"`
	Surfaces    Surface  `json:"-"`
}

// SyntaxSpec describes a non-slash composer prefix (such as !<cmd> or //<text>).
type SyntaxSpec struct {
	Usage    string  `json:"usage"`
	Summary  string  `json:"summary"`
	Surfaces Surface `json:"-"`
}

// KeepAliveAction is the parsed argument for /keepalive [on|off].
type KeepAliveAction string

const (
	KeepAliveToggle KeepAliveAction = "toggle"
	KeepAliveOn     KeepAliveAction = "on"
	KeepAliveOff    KeepAliveAction = "off"
)

// RewindArgs holds parsed arguments for /rewind [turn:N|snap:ID|undo] [--code|--conversation|--both] [--discard-unsnapshotted].
type RewindArgs struct {
	ListOnly             bool   `json:"list_only,omitempty"`
	IsUndo               bool   `json:"is_undo,omitempty"`
	Target               string `json:"target,omitempty"`
	Mode                 string `json:"mode,omitempty"`
	DiscardUnsnapshotted bool   `json:"discard_unsnapshotted,omitempty"`
}

// InputKind classifies a line entered into a managed-agent composer.
type InputKind string

const (
	KindEmpty           InputKind = "empty"
	KindPrompt          InputKind = "prompt"
	KindSlash           InputKind = "slash"
	KindSlashError      InputKind = "slash_error"
	KindUnknownSlash    InputKind = "unknown_slash"
	KindBang            InputKind = "bang"
	KindUnsupportedBang InputKind = "unsupported_bang"
)

// ParsedInput is the result of parsing a raw composer line for a specific Surface.
type ParsedInput struct {
	Kind            InputKind
	Command         string
	RawToken        string
	Args            string
	Text            string
	EscapedSlash    bool
	Spec            *CommandSpec
	Destructive     bool
	RequiresConfirm bool
	KeepAlive       KeepAliveAction
	Rewind          *RewindArgs
	Error           string
}

var canonicalCommands = []CommandSpec{
	{
		Name:        "status",
		Usage:       "/status",
		Summary:     "Show agent, placement, sandbox, snapshot, cost, and error summary",
		Destructive: false,
		AcceptsArgs: false,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "diff",
		Usage:       "/diff",
		Summary:     "Show read-only verified snapshot diff + patch",
		Destructive: false,
		AcceptsArgs: false,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "promote",
		Usage:       "/promote [branch]",
		Summary:     "Promote verified snapshot to host git branch (exact canonical ID)",
		Destructive: true,
		AcceptsArgs: true,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "rewind",
		Usage:       "/rewind [turn:N|snap:ID|undo]",
		Summary:     "List rewind points or rewind Code/Conversation/Both (or undo)",
		Destructive: true,
		AcceptsArgs: true,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "steer",
		Usage:       "/steer <msg>",
		Summary:     "Steer active turn at next tool boundary",
		Destructive: false,
		AcceptsArgs: true,
		Surfaces:    SurfaceTUI,
	},
	{
		Name:        "interrupt",
		Aliases:     []string{"cancel"},
		Usage:       "/interrupt | /cancel",
		Summary:     "Interrupt active turn",
		Destructive: false,
		AcceptsArgs: false,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "keepalive",
		Usage:       "/keepalive [on|off]",
		Summary:     "Toggle TTL heartbeat keep-awake lease",
		Destructive: false,
		AcceptsArgs: true,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "retire",
		Usage:       "/retire",
		Summary:     "Retire agent",
		Destructive: true,
		AcceptsArgs: false,
		Surfaces:    SurfaceBoth,
	},
	{
		Name:        "detach",
		Aliases:     []string{"quit", "exit"},
		Usage:       "/detach | /quit",
		Summary:     "Detach safely (agent keeps running in yoke serve)",
		Destructive: false,
		AcceptsArgs: false,
		Surfaces:    SurfaceTUI,
	},
	{
		Name:        "help",
		Usage:       "/help",
		Summary:     "Show this help",
		Destructive: false,
		AcceptsArgs: false,
		Surfaces:    SurfaceBoth,
	},
}

var canonicalSyntax = []SyntaxSpec{
	{
		Usage:    "!<cmd>",
		Summary:  "Run a one-shot command in the remote sandbox (ephemeral; 0 model tokens; remote agents only)",
		Surfaces: SurfaceBoth,
	},
	{
		Usage:    "//<text>",
		Summary:  "Escape a literal leading '/' prompt sent to the agent (e.g. //foo sends /foo)",
		Surfaces: SurfaceBoth,
	},
}

// CanonicalCommands returns a copy of all managed-agent commands across all surfaces.
func CanonicalCommands() []CommandSpec {
	out := make([]CommandSpec, len(canonicalCommands))
	for i, c := range canonicalCommands {
		cp := c
		if len(c.Aliases) > 0 {
			cp.Aliases = append([]string(nil), c.Aliases...)
		}
		out[i] = cp
	}
	return out
}

// CommandsForSurface returns the canonical slash commands supported on surface.
func CommandsForSurface(surface Surface) []CommandSpec {
	var out []CommandSpec
	for _, c := range canonicalCommands {
		if c.Surfaces&surface == 0 {
			continue
		}
		cp := c
		if len(c.Aliases) > 0 {
			cp.Aliases = append([]string(nil), c.Aliases...)
		}
		out = append(out, cp)
	}
	return out
}

// SyntaxForSurface returns the canonical non-slash syntax entries for surface.
func SyntaxForSurface(surface Surface) []SyntaxSpec {
	var out []SyntaxSpec
	for _, s := range canonicalSyntax {
		if s.Surfaces&surface == 0 {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Lookup returns the canonical CommandSpec matching name (without leading '/') or any alias on surface.
func Lookup(name string, surface Surface) (CommandSpec, bool) {
	key := strings.TrimSpace(strings.TrimPrefix(name, "/"))
	if key == "" {
		return CommandSpec{}, false
	}
	for _, c := range canonicalCommands {
		if c.Surfaces&surface == 0 {
			continue
		}
		if c.Name == key {
			cp := c
			if len(c.Aliases) > 0 {
				cp.Aliases = append([]string(nil), c.Aliases...)
			}
			return cp, true
		}
		for _, a := range c.Aliases {
			if a == key {
				cp := c
				cp.Aliases = append([]string(nil), c.Aliases...)
				return cp, true
			}
		}
	}
	return CommandSpec{}, false
}

// HelpText formats the canonical help text for surface.
func HelpText(surface Surface) string {
	var b strings.Builder
	if surface == SurfaceWeb {
		b.WriteString("Managed-agent composer commands:\n")
	} else {
		b.WriteString("Managed-agent attach commands:\n")
	}
	cmds := CommandsForSurface(surface)
	syns := SyntaxForSurface(surface)

	maxUsage := 0
	for _, c := range cmds {
		if len(c.Usage) > maxUsage {
			maxUsage = len(c.Usage)
		}
	}
	for _, s := range syns {
		if len(s.Usage) > maxUsage {
			maxUsage = len(s.Usage)
		}
	}

	for _, c := range cmds {
		pad := strings.Repeat(" ", maxUsage-len(c.Usage)+2)
		summary := c.Summary
		if surface == SurfaceTUI && c.Name == "rewind" {
			summary = "Open rewind picker or rewind Code/Conversation/Both (Normal: u or Esc Esc)"
		} else if surface == SurfaceTUI && c.Name == "retire" {
			summary = "Retire agent and exit attach"
		} else if surface == SurfaceWeb && c.Destructive {
			summary += " [requires confirmation]"
		}
		fmt.Fprintf(&b, "  %s%s%s\n", c.Usage, pad, summary)
	}
	for _, s := range syns {
		pad := strings.Repeat(" ", maxUsage-len(s.Usage)+2)
		fmt.Fprintf(&b, "  %s%s%s\n", s.Usage, pad, s.Summary)
	}
	if surface == SurfaceWeb {
		b.WriteString("Tip: Enter sends or steers during an active turn; /<cmd> and !<cmd> never send tokens to the model.")
	} else {
		b.WriteString("Tip: typing + Enter while a turn is busy steers at the next tool boundary; !<cmd> runs an independent sandbox exec.")
	}
	return b.String()
}

// ParseKeepAliveArg validates the optional argument to /keepalive [on|off].
func ParseKeepAliveArg(raw string) (KeepAliveAction, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return KeepAliveToggle, nil
	case "on", "true", "1":
		return KeepAliveOn, nil
	case "off", "false", "0":
		return KeepAliveOff, nil
	default:
		return "", fmt.Errorf("Usage: /keepalive [on|off]")
	}
}

const rewindUsage = "Usage: /rewind <turn:N|snap:ID> [--code|--conversation|--both] | /rewind undo"

// ParseRewindArgs parses arguments passed after /rewind.
func ParseRewindArgs(raw string) (RewindArgs, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return RewindArgs{ListOnly: true}, nil
	}

	var (
		out     RewindArgs
		modeSet int
	)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		switch f {
		case "undo", "--undo":
			out.IsUndo = true
		case "--code":
			out.Mode = "code"
			modeSet++
		case "--conversation":
			out.Mode = "conversation"
			modeSet++
		case "--both":
			out.Mode = "both"
			modeSet++
		case "--discard-unsnapshotted":
			out.DiscardUnsnapshotted = true
		case "--to":
			if i+1 >= len(fields) {
				return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
			}
			i++
			if out.Target != "" {
				return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
			}
			out.Target = fields[i]
		default:
			if strings.HasPrefix(f, "--to=") {
				val := strings.TrimPrefix(f, "--to=")
				if val == "" || out.Target != "" {
					return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
				}
				out.Target = val
			} else if strings.HasPrefix(f, "-") {
				return RewindArgs{}, fmt.Errorf("Unknown /rewind option %q", f)
			} else if out.Target == "" {
				out.Target = f
			} else {
				return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
			}
		}
	}
	if modeSet > 1 {
		return RewindArgs{}, fmt.Errorf("Specify at most one of --code, --conversation, or --both")
	}
	if out.IsUndo {
		if out.Target != "" || modeSet > 0 {
			return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
		}
		return out, nil
	}
	if out.Target == "" {
		return RewindArgs{}, fmt.Errorf("%s", rewindUsage)
	}
	return out, nil
}

func splitFirstToken(s string) (tok string, rest string) {
	idx := strings.IndexAny(s, " \t\n\r")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

// Parse classifies a raw composer line for surface.
//
// Security invariants:
//   - Any input beginning with single '/' that is not a known command on surface returns
//     KindUnknownSlash (or KindSlashError on invalid args) and NEVER falls through to KindPrompt.
//   - Leading "//" escapes a single literal slash (e.g. "//foo" -> KindPrompt with Text "/foo").
//   - Any input beginning with '!' returns KindBang (or KindUnsupportedBang) and NEVER falls
//     through to KindPrompt. On SurfaceWeb, "!!<cmd>" returns KindUnsupportedBang.
func Parse(raw string, surface Surface) ParsedInput {
	line := strings.TrimSpace(raw)
	if line == "" {
		return ParsedInput{Kind: KindEmpty}
	}

	// Literal slash escape: //foo -> prompt "/foo".
	if strings.HasPrefix(line, "//") {
		return ParsedInput{
			Kind:         KindPrompt,
			Text:         line[1:],
			EscapedSlash: true,
		}
	}

	// Bang commands: !<cmd> (remote sandbox exec; never sent to model).
	if strings.HasPrefix(line, "!") {
		if surface == SurfaceWeb && strings.HasPrefix(line, "!!") {
			return ParsedInput{
				Kind:     KindUnsupportedBang,
				RawToken: "!!",
				Error:    "!!<cmd> is not supported yet; use !<cmd> for ephemeral remote sandbox exec",
			}
		}
		cmdStr := strings.TrimSpace(strings.TrimPrefix(line, "!"))
		if cmdStr == "" {
			return ParsedInput{
				Kind:     KindUnsupportedBang,
				RawToken: "!",
				Error:    "Usage: !<command>",
			}
		}
		return ParsedInput{
			Kind:     KindBang,
			Command:  "exec",
			RawToken: "!",
			Args:     cmdStr,
		}
	}

	// Slash commands: /<cmd> [args].
	if strings.HasPrefix(line, "/") {
		rawTok, rest := splitFirstToken(line)
		spec, ok := Lookup(rawTok, surface)
		if !ok {
			return ParsedInput{
				Kind:     KindUnknownSlash,
				RawToken: rawTok,
				Args:     rest,
				Error:    fmt.Sprintf("Unknown command %q (type /help for commands)", rawTok),
			}
		}
		spCopy := spec
		if !spec.AcceptsArgs && rest != "" {
			return ParsedInput{
				Kind:     KindSlashError,
				Command:  spec.Name,
				RawToken: rawTok,
				Args:     rest,
				Spec:     &spCopy,
				Error:    "Usage: " + spec.Usage,
			}
		}

		res := ParsedInput{
			Kind:        KindSlash,
			Command:     spec.Name,
			RawToken:    rawTok,
			Args:        rest,
			Spec:        &spCopy,
			Destructive: spec.Destructive,
		}

		switch spec.Name {
		case "promote":
			if len(strings.Fields(rest)) > 1 {
				return ParsedInput{
					Kind:     KindSlashError,
					Command:  spec.Name,
					RawToken: rawTok,
					Args:     rest,
					Spec:     &spCopy,
					Error:    "Usage: /promote [branch]",
				}
			}
			res.RequiresConfirm = true

		case "retire":
			res.RequiresConfirm = true

		case "keepalive":
			act, err := ParseKeepAliveArg(rest)
			if err != nil {
				return ParsedInput{
					Kind:     KindSlashError,
					Command:  spec.Name,
					RawToken: rawTok,
					Args:     rest,
					Spec:     &spCopy,
					Error:    err.Error(),
				}
			}
			res.KeepAlive = act

		case "rewind":
			rw, err := ParseRewindArgs(rest)
			if err != nil {
				return ParsedInput{
					Kind:     KindSlashError,
					Command:  spec.Name,
					RawToken: rawTok,
					Args:     rest,
					Spec:     &spCopy,
					Error:    err.Error(),
				}
			}
			res.Rewind = &rw
			res.RequiresConfirm = !rw.ListOnly

		case "steer":
			if rest == "" {
				return ParsedInput{
					Kind:     KindSlashError,
					Command:  spec.Name,
					RawToken: rawTok,
					Spec:     &spCopy,
					Error:    "Usage: /steer <message>",
				}
			}
		}
		return res
	}

	return ParsedInput{
		Kind: KindPrompt,
		Text: line,
	}
}
