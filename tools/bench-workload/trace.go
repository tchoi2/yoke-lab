package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

// ValidPhases lists all workload benchmark phase identifiers defined in proposal Section 3.
var ValidPhases = map[string]bool{
	"PH1":      true,
	"PH2":      true,
	"PH2:hot":  true,
	"PH2:warm": true,
	"PH2:cold": true,
	"PH3":      true,
	"PH4":      true,
	"PH5":      true,
	"PH6a":     true,
	"PH6b":     true,
	"PH7":      true,
	"PH8":      true,
	"PH9":      true,
	"PH10":     true,
}

// DefaultP0Phases is the ordered phase list executed in Phase P0.
var DefaultP0Phases = []string{"PH1", "PH3", "PH4", "PH5", "PH6a", "PH6b", "PH7", "PH9"}

// DefaultP1Phases is the ordered phase list executed in Phase P1.
var DefaultP1Phases = []string{"PH1", "PH2", "PH3", "PH4", "PH5", "PH6a", "PH6b", "PH7", "PH8", "PH9", "PH10"}

// ValidOps lists all trace step operations defined in proposal Section 4.2.
var ValidOps = map[string]bool{
	"exec":       true,
	"read":       true,
	"write":      true,
	"edit":       true,
	"upload":     true,
	"download":   true,
	"model_call": true,
	"cred_call":  true,
}

// AllowedPlaceholders enumerates the ONLY template placeholders permitted in traces.
var AllowedPlaceholders = map[string]bool{
	"WORKDIR":       true,
	"HOME":          true,
	"CORPUS_MIRROR": true,
}

var placeholderRE = regexp.MustCompile(`\$\{([^}]*)\}`)

// TraceStep represents one line in a deterministic JSONL workload trace.
type TraceStep struct {
	Phase    string            `json:"phase"`
	Op       string            `json:"op"`
	Argv     []string          `json:"argv,omitempty"`
	Cwd      string            `json:"cwd,omitempty"`
	Env      map[string]string `json:"env,omitempty"`
	Path     string            `json:"path,omitempty"`
	DestPath string            `json:"dest_path,omitempty"`
	Paths    []string          `json:"paths,omitempty"`
	Offset   int64             `json:"offset,omitempty"`
	Limit    int64             `json:"limit,omitempty"`
	Content  string            `json:"content,omitempty"`
	Edits    []TraceEditOp     `json:"edits,omitempty"`
	Route    string            `json:"route,omitempty"`
	Fixture  string            `json:"fixture,omitempty"`
	TimeoutS int               `json:"timeout_s,omitempty"`
	Expect   *TraceExpect      `json:"expect,omitempty"`
}

// TraceEditOp mirrors executor.EditOp in trace JSONL.
type TraceEditOp struct {
	OldText    string `json:"old_text"`
	NewText    string `json:"new_text"`
	ReplaceAll bool   `json:"replace_all,omitempty"`
}

// TraceExpect defines the readiness verification rule for a trace step (proposal Section 3).
type TraceExpect struct {
	ExitCode       *int    `json:"exit_code,omitempty"`
	Status         *int    `json:"status,omitempty"`
	StdoutContains string  `json:"stdout_contains,omitempty"`
	StdoutEquals   *string `json:"stdout_equals,omitempty"`
	StdoutSHA256   string  `json:"stdout_sha256,omitempty"`
}

// Trace holds a parsed, validated trace file and its canonical SHA-256 digest.
type Trace struct {
	Path   string
	SHA256 string
	Steps  []TraceStep
}

// LoadTraceFile reads, parses, and validates a JSONL trace file.
func LoadTraceFile(filePath string) (*Trace, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read trace %q: %w", filePath, err)
	}
	tr, err := ParseTrace(strings.NewReader(string(raw)), raw)
	if err != nil {
		return nil, fmt.Errorf("parse trace %q: %w", filePath, err)
	}
	tr.Path = filePath
	return tr, nil
}

// ParseTrace decodes JSONL trace lines and validates every step fail-closed.
func ParseTrace(r io.Reader, rawForDigest []byte) (*Trace, error) {
	var rawBuf strings.Builder
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var steps []TraceStep
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if rawForDigest == nil {
			rawBuf.WriteString(line)
			rawBuf.WriteByte('\n')
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		var step TraceStep
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&step); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if err := ValidateTraceStep(step); err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		steps = append(steps, step)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan trace: %w", err)
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("trace contains zero steps")
	}

	digestBytes := rawForDigest
	if digestBytes == nil {
		digestBytes = []byte(rawBuf.String())
	}
	sum := sha256.Sum256(digestBytes)
	return &Trace{
		SHA256: hex.EncodeToString(sum[:]),
		Steps:  steps,
	}, nil
}

// ValidateTraceStep enforces phase, op, placeholder, path, and readiness rules.
func ValidateTraceStep(s TraceStep) error {
	if !ValidPhases[s.Phase] {
		return fmt.Errorf("invalid phase %q", s.Phase)
	}
	if !ValidOps[s.Op] {
		return fmt.Errorf("invalid op %q", s.Op)
	}
	if s.TimeoutS < 0 {
		return fmt.Errorf("timeout_s must be non-negative, got %d", s.TimeoutS)
	}

	// Validate placeholders across all string fields.
	for _, a := range s.Argv {
		if err := validatePlaceholdersOnly(a); err != nil {
			return fmt.Errorf("argv %q: %w", a, err)
		}
	}
	if err := validatePlaceholdersOnly(s.Cwd); err != nil {
		return fmt.Errorf("cwd %q: %w", s.Cwd, err)
	}
	if err := validatePlaceholdersOnly(s.Path); err != nil {
		return fmt.Errorf("path %q: %w", s.Path, err)
	}
	if err := validatePlaceholdersOnly(s.DestPath); err != nil {
		return fmt.Errorf("dest_path %q: %w", s.DestPath, err)
	}
	for k, v := range s.Env {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("env contains empty key")
		}
		if err := validatePlaceholdersOnly(v); err != nil {
			return fmt.Errorf("env[%q]: %w", k, err)
		}
	}
	for _, p := range s.Paths {
		if err := validatePlaceholdersOnly(p); err != nil {
			return fmt.Errorf("paths %q: %w", p, err)
		}
	}

	switch s.Op {
	case "exec":
		if len(s.Argv) == 0 || strings.TrimSpace(s.Argv[0]) == "" {
			return fmt.Errorf("exec step requires non-empty argv")
		}
		if s.Cwd != "" {
			if _, err := ToWorkspaceRelativePath(s.Cwd); err != nil {
				return fmt.Errorf("cwd: %w", err)
			}
		}
		if s.Expect == nil || s.Expect.ExitCode == nil {
			return fmt.Errorf("exec step must declare expect.exit_code (readiness rule)")
		}
	case "read":
		if _, err := ToWorkspaceRelativePath(s.Path); err != nil {
			return fmt.Errorf("read path: %w", err)
		}
	case "write":
		if _, err := ToWorkspaceRelativePath(s.Path); err != nil {
			return fmt.Errorf("write path: %w", err)
		}
	case "edit":
		if _, err := ToWorkspaceRelativePath(s.Path); err != nil {
			return fmt.Errorf("edit path: %w", err)
		}
		if len(s.Edits) == 0 {
			return fmt.Errorf("edit step requires at least one edit op")
		}
		for i, e := range s.Edits {
			if e.OldText == "" {
				return fmt.Errorf("edit[%d] requires non-empty old_text", i)
			}
		}
	case "upload":
		target := s.DestPath
		if target == "" {
			target = s.Path
		}
		if _, err := ToWorkspaceRelativePath(target); err != nil {
			return fmt.Errorf("upload dest_path: %w", err)
		}
	case "download":
		for _, p := range s.Paths {
			if _, err := ToWorkspaceRelativePath(p); err != nil {
				return fmt.Errorf("download path %q: %w", p, err)
			}
		}
	case "model_call":
		if s.Route != "gateway" {
			return fmt.Errorf("model_call route must be \"gateway\", got %q", s.Route)
		}
		if strings.TrimSpace(s.Fixture) == "" {
			return fmt.Errorf("model_call requires non-empty fixture")
		}
		if s.Expect == nil || s.Expect.Status == nil || *s.Expect.Status <= 0 {
			return fmt.Errorf("model_call step must declare expect.status")
		}
	case "cred_call":
		if strings.TrimSpace(s.Route) == "" {
			return fmt.Errorf("cred_call requires non-empty route")
		}
		if s.Expect == nil || s.Expect.Status == nil || *s.Expect.Status <= 0 {
			return fmt.Errorf("cred_call step must declare expect.status")
		}
	}
	return nil
}

func validatePlaceholdersOnly(s string) error {
	for _, m := range placeholderRE.FindAllStringSubmatch(s, -1) {
		name := m[1]
		if !AllowedPlaceholders[name] {
			return fmt.Errorf("unknown placeholder ${%s} (only WORKDIR, HOME, CORPUS_MIRROR allowed)", name)
		}
	}
	return nil
}

// ToWorkspaceRelativePath converts a trace path (either "${WORKDIR}/..." or a
// clean workspace-relative path) into a canonical workspace-relative C2 path.
// Absolute host paths (e.g. "/etc/passwd") and path traversals ("..") are rejected.
func ToWorkspaceRelativePath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty workspace path")
	}
	if strings.ContainsRune(s, 0) || strings.ContainsRune(s, '\\') {
		return "", fmt.Errorf("invalid characters in path %q", raw)
	}
	switch {
	case s == "${WORKDIR}":
		return ".", nil
	case strings.HasPrefix(s, "${WORKDIR}/"):
		s = strings.TrimPrefix(s, "${WORKDIR}/")
	case strings.HasPrefix(s, "/"):
		return "", fmt.Errorf("absolute host path %q is forbidden in traces (use ${WORKDIR}/...)", raw)
	case strings.Contains(s, "${"):
		return "", fmt.Errorf("workspace path %q may only use ${WORKDIR} prefix", raw)
	}
	if strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("absolute path %q is forbidden in traces", raw)
	}
	cleaned := path.Clean(s)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path %q escapes workspace", raw)
	}
	return cleaned, nil
}

// ExpandPlaceholders substitutes ${WORKDIR}, ${HOME}, and ${CORPUS_MIRROR} in s.
func ExpandPlaceholders(s string, vars map[string]string) string {
	return placeholderRE.ReplaceAllStringFunc(s, func(match string) string {
		name := match[2 : len(match)-1]
		if val, ok := vars[name]; ok {
			return val
		}
		return match
	})
}

// StepsByPhase groups trace steps by phase while preserving phase first-seen order.
func (t *Trace) StepsByPhase() ([]string, map[string][]TraceStep) {
	var order []string
	byPhase := make(map[string][]TraceStep)
	for _, st := range t.Steps {
		if _, ok := byPhase[st.Phase]; !ok {
			order = append(order, st.Phase)
		}
		byPhase[st.Phase] = append(byPhase[st.Phase], st)
	}
	return order, byPhase
}
