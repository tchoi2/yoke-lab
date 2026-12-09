package viewprofile

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultAPIVersion = "fabric.tawl/v1"
	DefaultKind       = "ViewProfile"

	SourceBuiltin = "builtin"
	SourceFile    = "file"
)

// PaneKind enumerates the ONLY three pane types allowed inside a declarative ViewProfile.
type PaneKind string

const (
	PaneKindC5Read PaneKind = "c5_read"
	PaneKindAttach PaneKind = "attach"
	PaneKindShell  PaneKind = "shell"
)

// Allowed tmux layout modes.
const (
	LayoutMainVertical   = "main-vertical"
	LayoutMainHorizontal = "main-horizontal"
	LayoutTiled          = "tiled"
	LayoutEvenHorizontal = "even-horizontal"
	LayoutEvenVertical   = "even-vertical"
	LayoutCustom         = "custom"
)

// Allowed read-only C5 views for c5_read panes.
const (
	ViewAgentsInspect   = "agents.inspect"
	ViewAgentsTree      = "agents.tree"
	ViewAgentsList      = "agents.list"
	ViewSessionsInspect = "sessions.inspect"
	ViewSessionsEvents  = "sessions.events"
	ViewTasksList       = "tasks.list"
	ViewStatus          = "status"
	ViewResolve         = "resolve"
)

var (
	ErrNotFound            = errors.New("view profile not found")
	ErrInvalidProfile      = errors.New("invalid view profile")
	ErrForbiddenEnv        = errors.New("forbidden environment variable in view profile")
	ErrForbiddenCommand    = errors.New("forbidden approval or mutating command in view profile")
	ErrUnsafeInterpolation = errors.New("unsafe control character or shell metacharacter in interpolation value")
)

// Metadata holds identity and descriptive fields for a ViewProfile.
type Metadata struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// StringOrSlice unmarshals either a YAML sequence of strings (preferred argv form)
// or a single YAML scalar string (validated strictly against shell metacharacters).
type StringOrSlice []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *StringOrSlice) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		var out []string
		if err := value.Decode(&out); err != nil {
			return err
		}
		*s = out
		return nil
	case yaml.ScalarNode:
		var raw string
		if err := value.Decode(&raw); err != nil {
			return err
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			*s = nil
			return nil
		}
		// Preserve raw string as single token if it contains unsafe shell syntax so
		// ValidateStartupCommand fails closed with an explicit error instead of splitting it away.
		if containsShellMeta(raw) || containsControlChar(raw) {
			*s = []string{raw}
			return nil
		}
		*s = strings.Fields(raw)
		return nil
	default:
		return fmt.Errorf("%w: startup command must be a string list or string", ErrInvalidProfile)
	}
}

// C5ReadSpec configures a read-only C5 API/CLI inspection pane.
type C5ReadSpec struct {
	View     string `yaml:"view" json:"view"`
	Interval string `yaml:"interval,omitempty" json:"interval,omitempty"`
	Depth    int    `yaml:"depth,omitempty" json:"depth,omitempty"`
	Tail     int    `yaml:"tail,omitempty" json:"tail,omitempty"`
	Limit    int    `yaml:"limit,omitempty" json:"limit,omitempty"`
	Format   string `yaml:"format,omitempty" json:"format,omitempty"` // "" | "table" | "json"
	Ref      string `yaml:"ref,omitempty" json:"ref,omitempty"`
	Tag      string `yaml:"tag,omitempty" json:"tag,omitempty"`
}

// AttachSpec configures an agent/session attach pane.
type AttachSpec struct {
	Mode      string `yaml:"mode,omitempty" json:"mode,omitempty"`               // "" | "inline" | "split"
	OnNoAgent string `yaml:"on_no_agent,omitempty" json:"on_no_agent,omitempty"` // "" | "skip" | "shell" | "placeholder"
}

// ShellSpec configures a plain workspace shell pane.
type ShellSpec struct {
	Cwd            string        `yaml:"cwd,omitempty" json:"cwd,omitempty"`
	StartupCommand StringOrSlice `yaml:"startup_command,omitempty" json:"startup_command,omitempty"`
	Command        StringOrSlice `yaml:"command,omitempty" json:"command,omitempty"`
}

// EffectiveStartupCommand returns the declared startup command argv, if any.
func (s *ShellSpec) EffectiveStartupCommand() []string {
	if s == nil {
		return nil
	}
	if len(s.StartupCommand) > 0 {
		return s.StartupCommand
	}
	return s.Command
}

// PaneSpec declares one pane inside a ViewProfile.
type PaneSpec struct {
	ID     string            `yaml:"id" json:"id"`
	Title  string            `yaml:"title,omitempty" json:"title,omitempty"`
	Kind   PaneKind          `yaml:"kind" json:"kind"`
	Split  string            `yaml:"split,omitempty" json:"split,omitempty"` // "" | "horizontal" | "vertical"
	Size   string            `yaml:"size,omitempty" json:"size,omitempty"`   // e.g. "40%" or "30"
	Focus  bool              `yaml:"focus,omitempty" json:"focus,omitempty"`
	Env    map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	C5Read *C5ReadSpec       `yaml:"c5_read,omitempty" json:"c5_read,omitempty"`
	Attach *AttachSpec       `yaml:"attach,omitempty" json:"attach,omitempty"`
	Shell  *ShellSpec        `yaml:"shell,omitempty" json:"shell,omitempty"`
}

// ViewProfile is a pure declarative YAML multiplexer layout recipe.
type ViewProfile struct {
	APIVersion string            `yaml:"api_version,omitempty" json:"api_version,omitempty"`
	Kind       string            `yaml:"kind,omitempty" json:"kind,omitempty"`
	Metadata   Metadata          `yaml:"metadata" json:"metadata"`
	Layout     string            `yaml:"layout,omitempty" json:"layout,omitempty"`
	WindowName string            `yaml:"window_name,omitempty" json:"window_name,omitempty"`
	Env        map[string]string `yaml:"env,omitempty" json:"env,omitempty"`
	Panes      []PaneSpec        `yaml:"panes" json:"panes"`
}

// Clone returns a deep copy of the ViewProfile.
func (p ViewProfile) Clone() ViewProfile {
	out := p
	if p.Env != nil {
		out.Env = make(map[string]string, len(p.Env))
		for k, v := range p.Env {
			out.Env[k] = v
		}
	}
	if p.Panes != nil {
		out.Panes = make([]PaneSpec, len(p.Panes))
		for i, pane := range p.Panes {
			cp := pane
			if pane.Env != nil {
				cp.Env = make(map[string]string, len(pane.Env))
				for k, v := range pane.Env {
					cp.Env[k] = v
				}
			}
			if pane.C5Read != nil {
				v := *pane.C5Read
				cp.C5Read = &v
			}
			if pane.Attach != nil {
				v := *pane.Attach
				cp.Attach = &v
			}
			if pane.Shell != nil {
				v := *pane.Shell
				if pane.Shell.StartupCommand != nil {
					v.StartupCommand = append(StringOrSlice(nil), pane.Shell.StartupCommand...)
				}
				if pane.Shell.Command != nil {
					v.Command = append(StringOrSlice(nil), pane.Shell.Command...)
				}
				cp.Shell = &v
			}
			out.Panes[i] = cp
		}
	}
	return out
}

// Normalize fills safe defaults for omitted optional fields.
func (p *ViewProfile) Normalize() {
	p.APIVersion = strings.TrimSpace(p.APIVersion)
	if p.APIVersion == "" {
		p.APIVersion = DefaultAPIVersion
	}
	p.Kind = strings.TrimSpace(p.Kind)
	if p.Kind == "" {
		p.Kind = DefaultKind
	}
	p.Metadata.Name = strings.TrimSpace(p.Metadata.Name)
	p.Metadata.Description = strings.TrimSpace(p.Metadata.Description)
	p.Layout = strings.ToLower(strings.TrimSpace(p.Layout))
	if p.Layout == "" {
		p.Layout = LayoutMainVertical
	}
	p.WindowName = strings.TrimSpace(p.WindowName)
	for i := range p.Panes {
		pane := &p.Panes[i]
		pane.ID = strings.TrimSpace(pane.ID)
		pane.Title = strings.TrimSpace(pane.Title)
		pane.Kind = PaneKind(strings.ToLower(strings.TrimSpace(string(pane.Kind))))
		pane.Split = strings.ToLower(strings.TrimSpace(pane.Split))
		pane.Size = strings.TrimSpace(pane.Size)
		if pane.C5Read != nil {
			pane.C5Read.View = strings.ToLower(strings.TrimSpace(pane.C5Read.View))
			pane.C5Read.Interval = strings.TrimSpace(pane.C5Read.Interval)
			pane.C5Read.Format = strings.ToLower(strings.TrimSpace(pane.C5Read.Format))
			pane.C5Read.Ref = strings.TrimSpace(pane.C5Read.Ref)
			pane.C5Read.Tag = strings.TrimSpace(pane.C5Read.Tag)
		}
		if pane.Attach != nil {
			pane.Attach.Mode = strings.ToLower(strings.TrimSpace(pane.Attach.Mode))
			pane.Attach.OnNoAgent = strings.ToLower(strings.TrimSpace(pane.Attach.OnNoAgent))
		}
		if pane.Shell != nil {
			pane.Shell.Cwd = strings.TrimSpace(pane.Shell.Cwd)
		}
	}
}

// FullContentHash computes the 64-char lowercase hex git-blob SHA-256 digest of raw bytes.
func FullContentHash(raw []byte) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(raw))
	_, _ = h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

// ContentHash computes the 12-char short git-blob SHA-256 digest of raw bytes.
func ContentHash(raw []byte) string {
	return FullContentHash(raw)[:12]
}

// ParseBytes strictly decodes and validates a YAML ViewProfile (failing closed on unknown fields or security violations).
func ParseBytes(raw []byte) (ViewProfile, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ViewProfile{}, fmt.Errorf("%w: empty YAML document", ErrInvalidProfile)
	}
	var p ViewProfile
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return ViewProfile{}, fmt.Errorf("%w: decode YAML: %v", ErrInvalidProfile, err)
	}
	// Reject trailing extra YAML documents so hidden content cannot bypass validation.
	var extra any
	if err := dec.Decode(&extra); err != nil && !errors.Is(err, io.EOF) {
		return ViewProfile{}, fmt.Errorf("%w: unexpected trailing YAML content: %v", ErrInvalidProfile, err)
	} else if err == nil {
		return ViewProfile{}, fmt.Errorf("%w: multiple YAML documents in one file are not allowed", ErrInvalidProfile)
	}
	p.Normalize()
	if err := p.Validate(); err != nil {
		return ViewProfile{}, err
	}
	return p, nil
}

// ParseFile reads, decodes, and strictly validates a YAML ViewProfile file from disk.
func ParseFile(path string) (ViewProfile, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ViewProfile{}, nil, fmt.Errorf("read view profile %q: %w", path, err)
	}
	p, err := ParseBytes(raw)
	if err != nil {
		return ViewProfile{}, nil, fmt.Errorf("view profile %q: %w", path, err)
	}
	return p, raw, nil
}
