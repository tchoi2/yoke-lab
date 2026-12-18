// Command openrpcgen generates the committed OpenRPC 1.3.2 wire specification
// (pkg/sandboxdriver/openrpc.json) directly from pkg/sandboxdriver's exported
// protocol registry and Go struct types.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/invopop/jsonschema"
	"github.com/tchoi2/yoke/pkg/sandboxdriver"
)

const regenerateCmdHint = "just openrpc-gen (or: cd tools/openrpcgen && go run . --out ../../pkg/sandboxdriver/openrpc.json)"

// OpenRPCDoc models the OpenRPC 1.3.2 specification document emitted for
// yoke.sandbox.driver/v1.
type OpenRPCDoc struct {
	OpenRPC        string            `json:"openrpc"`
	Info           OpenRPCInfo       `json:"info"`
	Methods        []OpenRPCMethod   `json:"methods"`
	Components     OpenRPCComponents `json:"components"`
	XNotifications []OpenRPCMethod   `json:"x-notifications,omitempty"`
	XTransport     map[string]any    `json:"x-transport,omitempty"`
}

// OpenRPCInfo describes the protocol metadata header.
type OpenRPCInfo struct {
	Title       string `json:"title"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
}

// OpenRPCMethod describes an RPC method or x-notification entry.
type OpenRPCMethod struct {
	Name           string               `json:"name"`
	Summary        string               `json:"summary,omitempty"`
	Description    string               `json:"description,omitempty"`
	ParamStructure string               `json:"paramStructure,omitempty"`
	Params         []OpenRPCContentDesc `json:"params"`
	Result         *OpenRPCContentDesc  `json:"result,omitempty"`
	Errors         []OpenRPCErrorRef    `json:"errors,omitempty"`
	XCapability    string               `json:"x-capability,omitempty"`
	XDirection     string               `json:"x-direction,omitempty"`
}

// OpenRPCContentDesc describes a named parameter or result schema.
type OpenRPCContentDesc struct {
	Name        string `json:"name"`
	Summary     string `json:"summary,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Schema      any    `json:"schema"`
}

// OpenRPCErrorRef references a reusable error under components.errors.
type OpenRPCErrorRef struct {
	Ref string `json:"$ref"`
}

// OpenRPCError describes a structured JSON-RPC 2.0 error entry.
type OpenRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// OpenRPCComponents holds shared JSON Schema definitions and error objects.
type OpenRPCComponents struct {
	Schemas map[string]any          `json:"schemas"`
	Errors  map[string]OpenRPCError `json:"errors"`
}

// rewriteRefs recursively rewrites "#/$defs/X" -> "#/components/schemas/X".
func rewriteRefs(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if k == "$ref" {
				if s, ok := val.(string); ok {
					const prefix = "#/$defs/"
					if strings.HasPrefix(s, prefix) {
						out[k] = "#/components/schemas/" + strings.TrimPrefix(s, prefix)
						continue
					}
				}
			}
			out[k] = rewriteRefs(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = rewriteRefs(val)
		}
		return out
	default:
		return v
	}
}

func reflectToGeneric(r *jsonschema.Reflector, sample any) (root map[string]any, defs map[string]any, err error) {
	s := r.Reflect(sample)
	b, err := json.Marshal(s)
	if err != nil {
		return nil, nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, nil, err
	}
	if d, ok := m["$defs"].(map[string]any); ok {
		defs = rewriteRefs(d).(map[string]any)
		delete(m, "$defs")
	}
	delete(m, "$schema")
	delete(m, "$id")
	root = rewriteRefs(m).(map[string]any)
	return root, defs, nil
}

// applyProtocolConstraints enriches reflected JSON Schemas with enum, nullable,
// and envelope constraints that plain Go string/pointer types do not emit on
// their own.
func applyProtocolConstraints(schemas map[string]any) {
	setProp := func(schemaName, propName string, patch map[string]any) {
		sc, ok := schemas[schemaName].(map[string]any)
		if !ok {
			return
		}
		props, ok := sc["properties"].(map[string]any)
		if !ok {
			return
		}
		prop, ok := props[propName].(map[string]any)
		if !ok {
			// Replace boolean schema (e.g. `true` from json.RawMessage or any) with an object schema.
			prop = map[string]any{}
			props[propName] = prop
		}
		for k, v := range patch {
			prop[k] = v
		}
	}

	states := []string{
		sandboxdriver.StateRunning,
		sandboxdriver.StateStopped,
		sandboxdriver.StateCrashed,
		sandboxdriver.StateSuspended,
		sandboxdriver.StateUnknown,
	}
	isoLevels := []string{"I0", "I1", "I2", "I3", "I4"}
	attSources := []string{
		sandboxdriver.AttestationSourceControlPlane,
		sandboxdriver.AttestationSourceDriverProbe,
	}
	pathPolicies := []string{
		"",
		sandboxdriver.PathPolicyNone,
		sandboxdriver.PathPolicyROMounts,
		sandboxdriver.PathPolicyEnforced,
	}

	setProp("Capabilities", "path_policy", map[string]any{"enum": pathPolicies})
	setProp("Capabilities", "git_workspace", map[string]any{"type": []string{"boolean", "null"}, "default": true})
	setProp("Attestation", "source", map[string]any{"enum": attSources})
	setProp("Attestation", "tier", map[string]any{"enum": isoLevels})
	setProp("CreateSandboxReq", "min_isolation", map[string]any{"enum": isoLevels})
	setProp("CreateSandboxResp", "realized_isolation", map[string]any{"enum": isoLevels})
	setProp("CreateSandboxResp", "state", map[string]any{"enum": states})
	setProp("CreateSandboxResp", "effective_uid", map[string]any{"minimum": 0})
	setProp("StatusSandboxResp", "state", map[string]any{"enum": states})
	setProp("StatusSandboxResp", "exit_code", map[string]any{"type": []string{"integer", "null"}})
	setProp("StreamAttachResp", "exit_code", map[string]any{"type": []string{"integer", "null"}})
	setProp("SandboxStateNotif", "exit_code", map[string]any{"type": []string{"integer", "null"}})
	setProp("SuspendSandboxResp", "state", map[string]any{"enum": states})
	setProp("ResumeSandboxResp", "state", map[string]any{"enum": states})
	setProp("SandboxStateNotif", "state", map[string]any{"enum": states})
	setProp("DownloadEntry", "kind", map[string]any{"enum": []string{"file", "symlink", "dir", "other"}})
	setProp("NetworkConfig", "egress_profile", map[string]any{"maxLength": sandboxdriver.MaxEgressProfileLen})
	setProp("HandshakeResp", "keepalive_interval_sec", map[string]any{
		"minimum": int(sandboxdriver.MinKeepaliveInterval.Seconds()),
		"maximum": int(sandboxdriver.MaxKeepaliveInterval.Seconds()),
	})
	if hr, ok := schemas["HandshakeResp"].(map[string]any); ok {
		if props, ok := hr["properties"].(map[string]any); ok {
			if il, ok := props["isolation_levels"].(map[string]any); ok {
				if items, ok := il["items"].(map[string]any); ok {
					items["enum"] = isoLevels
				}
			}
		}
	}

	// Sleep-tier enums. Request and advert tiers must be a known tier; the empty
	// string is not a wire value (absent means "driver default"), so it is omitted.
	sleepTiers := []string{sandboxdriver.SleepTierHot, sandboxdriver.SleepTierWarm, sandboxdriver.SleepTierCold}
	survives := []string{sandboxdriver.SurvivesDriverRestart, sandboxdriver.SurvivesNodeReboot, sandboxdriver.SurvivesNodeLoss}
	demotionStates := []string{sandboxdriver.DemotionStateInProgress, sandboxdriver.DemotionStateCommitted}
	demotionReasons := []string{sandboxdriver.DemotionReasonMemoryPressure, sandboxdriver.DemotionReasonNodeDrain}
	setProp("SleepTierAdvert", "tier", map[string]any{"enum": sleepTiers})
	setProp("SleepTierAdvert", "survives", map[string]any{"enum": survives})
	setProp("SuspendSandboxReq", "tier", map[string]any{"enum": sleepTiers})
	setProp("SuspendSandboxResp", "tier", map[string]any{"enum": sleepTiers})
	setProp("ResumeSandboxResp", "resumed_from_tier", map[string]any{"enum": sleepTiers})
	for _, name := range []string{"StatusSandboxResp", "ListedSandbox", "SandboxStateNotif"} {
		setProp(name, "tier", map[string]any{"enum": sleepTiers})
		setProp(name, "demotion_target_tier", map[string]any{"enum": sleepTiers})
		setProp(name, "demotion_state", map[string]any{"enum": demotionStates})
	}
	setProp("SandboxStateNotif", "reason", map[string]any{"enum": demotionReasons})
	setProp("StateErrorData", "tier", map[string]any{"enum": sleepTiers})

	// Normalize boolean schema `true` on RPCError.data to a portable object schema.
	setProp("RPCError", "data", map[string]any{"description": "Optional structured error payload."})

	// Enrich WireMessage json.RawMessage fields and mutually exclusive 4-way oneOf union.
	setProp("WireMessage", "jsonrpc", map[string]any{"const": "2.0"})
	setProp("WireMessage", "id", map[string]any{
		"oneOf": []map[string]any{
			{"type": "string"},
			{"type": "integer"},
			{"type": "null"},
		},
	})
	setProp("WireMessage", "params", map[string]any{"type": []string{"object", "array", "null"}})
	setProp("WireMessage", "result", map[string]any{"description": "Arbitrary JSON result value on success responses."})
	if wm, ok := schemas["WireMessage"].(map[string]any); ok {
		wm["oneOf"] = []map[string]any{
			{
				"title":    "Request",
				"required": []string{"jsonrpc", "id", "method"},
				"not": map[string]any{
					"anyOf": []map[string]any{
						{"required": []string{"result"}},
						{"required": []string{"error"}},
					},
				},
			},
			{
				"title":    "Notification",
				"required": []string{"jsonrpc", "method"},
				"not": map[string]any{
					"anyOf": []map[string]any{
						{"required": []string{"id"}},
						{"required": []string{"result"}},
						{"required": []string{"error"}},
					},
				},
			},
			{
				"title":    "SuccessResponse",
				"required": []string{"jsonrpc", "id", "result"},
				"not": map[string]any{
					"anyOf": []map[string]any{
						{"required": []string{"method"}},
						{"required": []string{"error"}},
					},
				},
			},
			{
				"title":    "ErrorResponse",
				"required": []string{"jsonrpc", "id", "error"},
				"not": map[string]any{
					"anyOf": []map[string]any{
						{"required": []string{"method"}},
						{"required": []string{"result"}},
					},
				},
			},
		}
	}
}

// structParams extracts OpenRPC by-name ContentDescriptors from a reflected struct schema.
func structParams(schemaMap map[string]any) []OpenRPCContentDesc {
	props, _ := schemaMap["properties"].(map[string]any)
	reqSet := map[string]bool{}
	if reqs, ok := schemaMap["required"].([]any); ok {
		for _, r := range reqs {
			if s, ok := r.(string); ok {
				reqSet[s] = true
			}
		}
	}
	names := make([]string, 0, len(props))
	for k := range props {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]OpenRPCContentDesc, 0, len(names))
	for _, k := range names {
		out = append(out, OpenRPCContentDesc{
			Name:     k,
			Required: reqSet[k],
			Schema:   props[k],
		})
	}
	return out
}

// GenerateOpenRPC produces the canonical OpenRPC 1.3.2 JSON specification from
// pkg/sandboxdriver's exported protocol registry and wire types.
func GenerateOpenRPC(yokeRepoRoot string) ([]byte, error) {
	r := &jsonschema.Reflector{
		Anonymous:                 true,
		AllowAdditionalProperties: true, // Additive v1 compatibility: peers ignore unknown JSON fields.
	}
	if yokeRepoRoot != "" {
		origWD, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		if err := os.Chdir(yokeRepoRoot); err != nil {
			return nil, fmt.Errorf("chdir %s: %w", yokeRepoRoot, err)
		}
		err = r.AddGoComments("github.com/tchoi2/yoke", "./pkg/sandboxdriver")
		_ = os.Chdir(origWD)
		if err != nil {
			return nil, fmt.Errorf("AddGoComments: %w", err)
		}
	}

	schemas := map[string]any{}
	collect := func(sample any) (string, error) {
		if sample == nil {
			return "", fmt.Errorf("cannot reflect nil schema prototype")
		}
		t := reflect.TypeOf(sample)
		_, defs, err := reflectToGeneric(r, sample)
		if err != nil {
			return "", err
		}
		for k, v := range defs {
			schemas[k] = v
		}
		return t.Name(), nil
	}

	// Collect wire envelope and error structs explicitly.
	for _, extra := range []any{
		sandboxdriver.WireMessage{},
		sandboxdriver.RPCError{},
		// Shape of the data member of STATE_LOST, STATE_CORRUPT, and STATE_UNCLEAN.
		sandboxdriver.StateErrorData{},
	} {
		if _, err := collect(extra); err != nil {
			return nil, err
		}
	}

	methods := sandboxdriver.ProtocolMethods()
	notifs := sandboxdriver.ProtocolNotifications()
	errSpecs := sandboxdriver.ProtocolErrors()

	for _, m := range methods {
		if _, err := collect(m.ParamsType); err != nil {
			return nil, fmt.Errorf("reflect method %s params: %w", m.Name, err)
		}
		if _, err := collect(m.ResultType); err != nil {
			return nil, fmt.Errorf("reflect method %s result: %w", m.Name, err)
		}
	}
	for _, n := range notifs {
		if _, err := collect(n.PayloadType); err != nil {
			return nil, fmt.Errorf("reflect notification %s payload: %w", n.Name, err)
		}
	}

	applyProtocolConstraints(schemas)

	errorsMap := make(map[string]OpenRPCError, len(errSpecs))
	for _, e := range errSpecs {
		errorsMap[e.Name] = OpenRPCError{
			Code:    e.Code,
			Message: e.Summary,
		}
	}

	doc := OpenRPCDoc{
		OpenRPC: "1.3.2",
		Info: OpenRPCInfo{
			Title:       "yoke Remote Sandbox Driver Protocol",
			Version:     sandboxdriver.ProtocolVersion,
			Description: "Published stdio NDJSON JSON-RPC 2.0 protocol for out-of-process remote sandbox drivers.",
		},
		Methods: make([]OpenRPCMethod, 0, len(methods)),
		Components: OpenRPCComponents{
			Schemas: schemas,
			Errors:  errorsMap,
		},
		XNotifications: make([]OpenRPCMethod, 0, len(notifs)),
		XTransport: map[string]any{
			"framing":           "ndjson-stdio",
			"max_message_bytes": sandboxdriver.DefaultMaxMessageBytes,
			"jsonrpc_version":   "2.0",
		},
	}

	for _, m := range methods {
		reqName := reflect.TypeOf(m.ParamsType).Name()
		respName := reflect.TypeOf(m.ResultType).Name()
		reqSchema, _ := schemas[reqName].(map[string]any)
		om := OpenRPCMethod{
			Name:           m.Name,
			Summary:        m.Summary,
			ParamStructure: "by-name",
			Params:         structParams(reqSchema),
			Result: &OpenRPCContentDesc{
				Name:     respName,
				Required: true,
				Schema:   map[string]any{"$ref": "#/components/schemas/" + respName},
			},
			XCapability: m.Capability,
			XDirection:  string(m.Direction),
		}
		for _, errName := range m.Errors {
			om.Errors = append(om.Errors, OpenRPCErrorRef{Ref: "#/components/errors/" + errName})
		}
		doc.Methods = append(doc.Methods, om)
	}

	for _, n := range notifs {
		payloadName := reflect.TypeOf(n.PayloadType).Name()
		payloadSchema, _ := schemas[payloadName].(map[string]any)
		doc.XNotifications = append(doc.XNotifications, OpenRPCMethod{
			Name:           n.Name,
			Summary:        n.Summary,
			ParamStructure: "by-name",
			Params:         structParams(payloadSchema),
			XCapability:    n.Capability,
			XDirection:     string(n.Direction),
		})
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func resolveRepoRoot(explicit string) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	for _, candidate := range []string{"../..", "."} {
		probe := filepath.Join(candidate, "pkg", "sandboxdriver", "protocol.go")
		if _, err := os.Stat(probe); err == nil {
			return filepath.Abs(candidate)
		}
	}
	return "", fmt.Errorf("could not locate yoke repo root; pass --repo-root explicitly")
}

func main() {
	outFlag := flag.String("out", "", "output path for openrpc.json (defaults to <repo-root>/pkg/sandboxdriver/openrpc.json)")
	repoRootFlag := flag.String("repo-root", "", "path to yoke repository root for Go doc comments")
	checkFlag := flag.Bool("check", false, "verify that --out matches freshly generated OpenRPC output without modifying it")
	flag.Parse()

	repoRoot, err := resolveRepoRoot(*repoRootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openrpcgen: %v\n", err)
		os.Exit(1)
	}
	outPath := *outFlag
	if outPath == "" {
		outPath = filepath.Join(repoRoot, "pkg", "sandboxdriver", "openrpc.json")
	}

	data, err := GenerateOpenRPC(repoRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "openrpcgen: generate failed: %v\n", err)
		os.Exit(1)
	}

	if *checkFlag {
		committed, err := os.ReadFile(outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "openrpcgen: read %s: %v\n", outPath, err)
			os.Exit(1)
		}
		if !bytes.Equal(committed, data) {
			fmt.Fprintf(os.Stderr, "openrpcgen: %s has drifted from pkg/sandboxdriver; regenerate with: %s\n", outPath, regenerateCmdHint)
			os.Exit(1)
		}
		return
	}

	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "openrpcgen: write %s: %v\n", outPath, err)
		os.Exit(1)
	}
	abs, _ := filepath.Abs(outPath)
	fmt.Printf("wrote %s (%d bytes)\n", abs, len(data))
}
