package jail

import (
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/conformance"
	"github.com/tchoi2/tawl/internal/sandbox"
)

const SchemaVersion = "conformance-jail/v1"

// Canonical property IDs for the M3 jail conformance tier (P1-P13).
const (
	Prop01FilesystemView       = "P01_filesystem_view"
	Prop02PathRules            = "P02_path_rules"
	Prop03NoPrivilege          = "P03_no_privilege"
	Prop04ProcessIPCIsolation  = "P04_process_ipc_isolation"
	Prop05NoHostSockets        = "P05_no_host_sockets"
	Prop06BrokerOnlyEgress     = "P06_broker_only_egress"
	Prop07NoAmbientCredentials = "P07_no_ambient_credentials"
	Prop08BoundedResources     = "P08_bounded_resources"
	Prop09BoundedLifetime      = "P09_bounded_lifetime"
	Prop10NarrowSyscalls       = "P10_narrow_syscalls"
	Prop11CrossAgentIsolation  = "P11_cross_agent_isolation"
	Prop12FailClosed           = "P12_fail_closed"
	Prop13VerifiedNotAssumed   = "P13_verified_not_assumed"
)

// PropertyMeta describes one canonical security property in deterministic order.
type PropertyMeta struct {
	ID   string
	Code string // "P1".."P13"
	Name string
}

// CanonicalProperties lists all 13 jail security properties in canonical order.
var CanonicalProperties = []PropertyMeta{
	{ID: Prop01FilesystemView, Code: "P1", Name: "Filesystem view"},
	{ID: Prop02PathRules, Code: "P2", Name: "Path rules inside the view"},
	{ID: Prop03NoPrivilege, Code: "P3", Name: "No privilege, no way back"},
	{ID: Prop04ProcessIPCIsolation, Code: "P4", Name: "Process and IPC isolation"},
	{ID: Prop05NoHostSockets, Code: "P5", Name: "No reach to host sockets"},
	{ID: Prop06BrokerOnlyEgress, Code: "P6", Name: "Egress only through the broker"},
	{ID: Prop07NoAmbientCredentials, Code: "P7", Name: "No ambient credentials"},
	{ID: Prop08BoundedResources, Code: "P8", Name: "Bounded resources"},
	{ID: Prop09BoundedLifetime, Code: "P9", Name: "Bounded lifetime"},
	{ID: Prop10NarrowSyscalls, Code: "P10", Name: "Narrow syscall surface"},
	{ID: Prop11CrossAgentIsolation, Code: "P11", Name: "Cross-agent isolation"},
	{ID: Prop12FailClosed, Code: "P12", Name: "Fail closed"},
	{ID: Prop13VerifiedNotAssumed, Code: "P13", Name: "Verified, not assumed"},
}

// CanonicalPropertyIDs lists all 13 canonical property IDs in deterministic order.
var CanonicalPropertyIDs = []string{
	Prop01FilesystemView,
	Prop02PathRules,
	Prop03NoPrivilege,
	Prop04ProcessIPCIsolation,
	Prop05NoHostSockets,
	Prop06BrokerOnlyEgress,
	Prop07NoAmbientCredentials,
	Prop08BoundedResources,
	Prop09BoundedLifetime,
	Prop10NarrowSyscalls,
	Prop11CrossAgentIsolation,
	Prop12FailClosed,
	Prop13VerifiedNotAssumed,
}

// RunConfig configures an execution of the jail conformance tier.
type RunConfig struct {
	Provider       sandbox.Provider // defaults to sandbox.NewNoneProvider()
	Properties     []string         // optional filter (e.g. "P1", "P01_filesystem_view"); empty runs all P1-P13
	Timeout        time.Duration    // defaults to 120s
	WorkRoot       string           // optional isolated workspace root; auto-created & cleaned up if empty
	ProbeCommitSHA string           // optional commit SHA override; auto-detected from VCS build info or "dev"
}

// ProbeOutcome captures the enforced and mutation-control result of a single probe.
type ProbeOutcome struct {
	Name          string `json:"name"`
	Language      string `json:"language"`                 // "bash", "python3", "node", "c", "go"
	Enforced      string `json:"enforced"`                 // "refused" | "breached" | "error"
	Control       string `json:"control"`                  // "detected" | "blocked" | "error"
	Detail        string `json:"detail,omitempty"`
	ControlDetail string `json:"control_detail,omitempty"`
}

// PropertyResult holds the complete evaluation of one property (P1-P13).
type PropertyResult struct {
	ID              string                 `json:"id"`
	Code            string                 `json:"code"`
	Name            string                 `json:"name"`
	Status          conformance.TaskStatus `json:"status"`
	EnforcedSummary string                 `json:"enforced"`
	ReadbackSummary string                 `json:"readback"`
	ControlSummary  string                 `json:"control"`
	ReadbackOK      bool                   `json:"readback_ok"`
	ReadbackIssues  []string               `json:"readback_issues,omitempty"`
	ReadbackNotes   []string               `json:"readback_notes,omitempty"`
	Probes          []ProbeOutcome         `json:"probes,omitempty"`
	DurationMS      int64                  `json:"duration_ms"`
	Detail          string                 `json:"detail"`
}

// Report is the full output of a jail conformance suite run.
type Report struct {
	SchemaVersion  string                  `json:"schema_version"`
	GeneratedAt    time.Time               `json:"generated_at"`
	ProbeCommitSHA string                  `json:"probe_commit_sha,omitempty"`
	Provider       string                  `json:"provider"`
	IsolationLevel string                  `json:"isolation_level"`
	Prereqs        sandbox.PrereqReport    `json:"prereqs"`
	Host           sandbox.HostFingerprint `json:"host"`
	Properties     []PropertyResult        `json:"properties"`
	TotalPass      int                     `json:"total_pass"`
	TotalGap       int                     `json:"total_gap"`
	TotalFail      int                     `json:"total_fail"`
	TotalInvalid   int                     `json:"total_invalid"`
}

func resolveProperties(filter []string) []PropertyMeta {
	if len(filter) == 0 {
		out := make([]PropertyMeta, len(CanonicalProperties))
		copy(out, CanonicalProperties)
		return out
	}
	wanted := make(map[string]bool)
	for _, raw := range filter {
		for _, tok := range strings.Split(raw, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "all" {
				out := make([]PropertyMeta, len(CanonicalProperties))
				copy(out, CanonicalProperties)
				return out
			}
			wanted[t] = true
		}
	}
	var out []PropertyMeta
	for _, meta := range CanonicalProperties {
		idLow := strings.ToLower(meta.ID)
		codeLow := strings.ToLower(meta.Code)
		padded := ""
		if len(codeLow) == 2 {
			padded = "p0" + codeLow[1:]
		}
		if wanted[idLow] || wanted[codeLow] || (padded != "" && wanted[padded]) {
			out = append(out, meta)
		}
	}
	return out
}
