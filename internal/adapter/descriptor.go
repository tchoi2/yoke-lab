package adapter

import (
	"encoding/json"
	"fmt"
	"os"
)

// PolicySlotLevel describes how a harness enforces an execution contract knob.
type PolicySlotLevel string

const (
	SlotNative      PolicySlotLevel = "native"
	SlotExtension   PolicySlotLevel = "extension"
	SlotMeasured    PolicySlotLevel = "measured"
	SlotUnsupported PolicySlotLevel = "unsupported"
)

// LoopLocation identifies where the agent loop executes.
const (
	LoopLocationControlPlane = "control_plane"
	LoopLocationWorkspace    = "workspace"
)

// Capabilities declares the native control features supported by a harness adapter.
type Capabilities struct {
	Steer               bool `json:"steer"`
	Interrupt           bool `json:"interrupt"`
	PTYAttach           bool `json:"pty_attach"`
	Fork                bool `json:"fork"`
	ForkAtTurn          bool `json:"fork_at_turn,omitempty"`
	NativeResume        bool `json:"native_resume"`
	PermissionSTDIO     bool `json:"permission_stdio"`
	RemoteExecutor      bool `json:"remote_executor,omitempty"`
	RemoteProcTransport bool `json:"remote_proc_transport,omitempty"`
}

// HarnessDescriptor is pure data describing a harness's transport, policy slots, and capabilities.
type HarnessDescriptor struct {
	HarnessID       string                     `json:"harness_id"`
	LoopLocation    string                     `json:"loop_location"`
	InstructionFile string                     `json:"instruction_file"`
	Slots           map[string]PolicySlotLevel `json:"slots"`
	Capabilities    Capabilities               `json:"capabilities"`
}

// Clone returns a deep copy of the descriptor so callers cannot mutate registry state.
func (d HarnessDescriptor) Clone() HarnessDescriptor {
	out := d
	if d.Slots != nil {
		out.Slots = make(map[string]PolicySlotLevel, len(d.Slots))
		for k, v := range d.Slots {
			out.Slots[k] = v
		}
	}
	return out
}

// Validate checks required descriptor fields and slot level values.
func (d HarnessDescriptor) Validate() error {
	if d.HarnessID == "" {
		return fmt.Errorf("harness descriptor: missing harness_id")
	}
	if d.LoopLocation != "" && d.LoopLocation != LoopLocationControlPlane && d.LoopLocation != LoopLocationWorkspace {
		return fmt.Errorf("harness descriptor %q: invalid loop_location %q", d.HarnessID, d.LoopLocation)
	}
	for slot, lvl := range d.Slots {
		switch lvl {
		case SlotNative, SlotExtension, SlotMeasured, SlotUnsupported:
		default:
			return fmt.Errorf("harness descriptor %q: invalid level %q for slot %q", d.HarnessID, lvl, slot)
		}
	}
	return nil
}

// PolicyProfile is the compiled Contract C7 handoff from Zone 1 to a Zone 3 adapter.
// Zone 1 compiles launch policies; the adapter only executes them.
type PolicyProfile struct {
	Model                    string            `json:"model,omitempty"`
	AuthMode                 string            `json:"auth_mode,omitempty"`
	PermissionMode           string            `json:"permission_mode,omitempty"`
	AllowedTools             []string          `json:"allowed_tools,omitempty"`
	DisallowedTools          []string          `json:"disallowed_tools,omitempty"`
	MCPConfigJSON            string            `json:"mcp_config_json,omitempty"`
	SettingsJSON             string            `json:"settings_json,omitempty"`
	ReportCapBytes           int               `json:"report_cap_bytes,omitempty"`
	Trimmed                  bool              `json:"trimmed,omitempty"`
	TrustWorkspaceExtensions bool              `json:"trust_workspace_extensions,omitempty"`
	Env                      map[string]string `json:"env,omitempty"`
}

// LoadDescriptorOverride reads and validates a local JSON HarnessDescriptor override file (Q3.1).
func LoadDescriptorOverride(path string) (HarnessDescriptor, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return HarnessDescriptor{}, fmt.Errorf("read descriptor override %q: %w", path, err)
	}
	var d HarnessDescriptor
	if err := json.Unmarshal(b, &d); err != nil {
		return HarnessDescriptor{}, fmt.Errorf("parse descriptor override %q: %w", path, err)
	}
	if err := d.Validate(); err != nil {
		return HarnessDescriptor{}, err
	}
	return d, nil
}
