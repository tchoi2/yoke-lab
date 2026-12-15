package bwrap

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

func TestExecConfigBridgeFieldsRoundTrip(t *testing.T) {
	in := ExecConfig{
		MaxFileSizeBytes:  8 << 20,
		EnableLandlock:    true,
		LandlockMinABI:    4,
		LandlockRules:     []LandlockRule{{Path: "/usr", Writable: false}, {Path: "/run/yoke/broker.sock", Writable: true}},
		NoNewPrivs:        true,
		Chdir:             "/work",
		BrokerSocket:      broker.InJailBrokerSocket,
		BrokerPort:        broker.DefaultBridgePort,
		InboundSocket:     "/run/yoke/inbound/serve.sock",
		InboundTargetPort: 19081,
		Argv:              []string{"/bin/echo", "hello"},
	}

	raw, err := in.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	for _, want := range []string{
		"BROKER_SOCKET /run/yoke/broker.sock\n",
		"BROKER_PORT 18080\n",
		"INBOUND_SOCKET /run/yoke/inbound/serve.sock\n",
		"INBOUND_TARGET_PORT 19081\n",
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("encoded ExecConfig missing %q:\n%s", want, string(raw))
		}
	}

	out, err := ParseExecConfig(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseExecConfig: %v", err)
	}
	if out.BrokerSocket != in.BrokerSocket || out.BrokerPort != in.BrokerPort ||
		out.InboundSocket != in.InboundSocket || out.InboundTargetPort != in.InboundTargetPort {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}

	// Reject out-of-range ports and control characters.
	for _, bad := range []ExecConfig{
		{BrokerPort: -1},
		{BrokerPort: 70000},
		{InboundTargetPort: 70000},
		{BrokerSocket: "/run/yoke/bad\nsock"},
		{InboundSocket: "/run/yoke/bad\x00sock"},
	} {
		if _, err := bad.Encode(); err == nil {
			t.Fatalf("expected Encode error for %+v", bad)
		}
	}

	// Zero bridge fields must emit zero broker/inbound directives (backwards compatibility).
	plain := ExecConfig{NoNewPrivs: true, EnableLandlock: false, Argv: []string{"/bin/true"}}
	plainBytes, err := plain.Encode()
	if err != nil {
		t.Fatalf("Encode plain: %v", err)
	}
	for _, forbidden := range []string{"BROKER_SOCKET", "BROKER_PORT", "INBOUND_SOCKET", "INBOUND_TARGET_PORT"} {
		if strings.Contains(string(plainBytes), forbidden) {
			t.Fatalf("plain ExecConfig unexpectedly emitted %s:\n%s", forbidden, string(plainBytes))
		}
	}
}

func TestBuildPlanBrokerAndInboundValidation(t *testing.T) {
	ws := t.TempDir()
	brokerSock := filepath.Join(ws, "broker.sock")
	inboundDir := filepath.Join(ws, "inbound")

	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/yoke",
		BwrapVersion: BwrapVersion{0, 6, 1},
		TargetArch:   "amd64",
	}

	// Condition 5: loopback and raw IP BrokerHost MUST fail closed.
	for _, badHost := range []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"[::1]",
		"localhost",
		"LOCALHOST",
		"sub.localhost",
		"10.0.0.1",
		"169.254.169.254",
		"broker host",
		"broker\nhost",
	} {
		t.Run("reject_broker_host_"+strings.ReplaceAll(badHost, "\n", "nl"), func(t *testing.T) {
			_, err := BuildPlan(sandbox.LaunchSpec{
				WorkDir: ws,
				Network: sandbox.NetworkSpec{
					BrokerSocket: brokerSock,
					BrokerHost:   badHost,
				},
			}, []string{"/bin/true"}, opts)
			if err == nil {
				t.Fatalf("BuildPlan accepted forbidden BrokerHost %q", badHost)
			}
			if !errors.Is(err, sandbox.ErrInvalidSpec) {
				t.Fatalf("expected ErrInvalidSpec for BrokerHost %q, got %v", badHost, err)
			}
		})
	}

	// Reject loopback VirtualHosts and loopback BrokerURL.
	if _, err := BuildPlan(sandbox.LaunchSpec{
		WorkDir: ws,
		Network: sandbox.NetworkSpec{
			BrokerSocket: brokerSock,
			VirtualHosts: []string{"replay.yoke.internal", "127.0.0.1"},
		},
	}, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for loopback virtual host, got %v", err)
	}
	for _, badURL := range []string{"http://127.0.0.1:18080", "http://localhost:18080", "http://[::1]:18080", "ftp://broker.yoke.internal"} {
		if _, err := BuildPlan(sandbox.LaunchSpec{
			WorkDir: ws,
			Network: sandbox.NetworkSpec{
				BrokerSocket: brokerSock,
				BrokerURL:    badURL,
			},
		}, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for BrokerURL %q, got %v", badURL, err)
		}
	}

	// Reject port collision between BrokerPort and InboundTargetPort.
	if _, err := BuildPlan(sandbox.LaunchSpec{
		WorkDir: ws,
		Network: sandbox.NetworkSpec{
			BrokerSocket:      brokerSock,
			BrokerPort:        18080,
			InboundSocketDir:  inboundDir,
			InboundTargetPort: 18080,
		},
	}, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for colliding broker/inbound ports, got %v", err)
	}

	// Reject path traversal in InboundSocketName.
	for _, badName := range []string{"../escape.sock", "a/b.sock", "..", "."} {
		if _, err := BuildPlan(sandbox.LaunchSpec{
			WorkDir: ws,
			Network: sandbox.NetworkSpec{
				InboundSocketDir:  inboundDir,
				InboundSocketName: badName,
				InboundTargetPort: 19090,
			},
		}, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for InboundSocketName %q, got %v", badName, err)
		}
	}

	// Reject bridge configuration when --unshare-net is omitted (never expose TCP bridge on host loopback).
	if _, err := buildPlan(sandbox.LaunchSpec{
		WorkDir: ws,
		Network: sandbox.NetworkSpec{
			BrokerSocket: brokerSock,
		},
	}, []string{"/bin/true"}, opts, planMutation{Mount: mountMutation{OmitUnshareNet: true}}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for broker bridge without --unshare-net, got %v", err)
	}
	if _, err := buildPlan(sandbox.LaunchSpec{
		WorkDir: ws,
		Network: sandbox.NetworkSpec{
			InboundSocketDir:  inboundDir,
			InboundTargetPort: 19090,
		},
	}, []string{"/bin/true"}, opts, planMutation{Mount: mountMutation{OmitUnshareNet: true}}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec for inbound bridge without --unshare-net, got %v", err)
	}

	// Valid broker + virtual hosts + inbound bridge.
	plan, err := BuildPlan(sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			BrokerSocket:      brokerSock,
			VirtualHosts:      []string{"replay.yoke.internal", "Broker.Yoke.Internal"},
			InboundSocketDir:  inboundDir,
			InboundTargetPort: 19090,
		},
	}, []string{"/bin/true"}, opts)
	if err != nil {
		t.Fatalf("BuildPlan valid broker+inbound: %v", err)
	}

	wantHosts := "127.0.0.1 localhost broker.yoke.internal replay.yoke.internal\n::1 localhost\n"
	if string(plan.SyntheticHostsBytes) != wantHosts {
		t.Fatalf("SyntheticHostsBytes = %q, want %q", string(plan.SyntheticHostsBytes), wantHosts)
	}
	if plan.HostsFD != DefaultHostsFD {
		t.Fatalf("HostsFD = %d, want %d", plan.HostsFD, DefaultHostsFD)
	}
	if !hasArgSeq(plan.BwrapArgs, "--ro-bind-data", strconv.Itoa(plan.HostsFD), "/etc/hosts") {
		t.Fatalf("BwrapArgs missing --ro-bind-data %d /etc/hosts: %v", plan.HostsFD, plan.BwrapArgs)
	}
	if hasArgSeq(plan.BwrapArgs, "--ro-bind", "/etc/hosts", "/etc/hosts") {
		t.Fatalf("BwrapArgs must replace host /etc/hosts bind when SyntheticHostsBytes is set: %v", plan.BwrapArgs)
	}
	if !hasArgSeq(plan.BwrapArgs, "--ro-bind", brokerSock, broker.InJailBrokerSocket) {
		t.Fatalf("BwrapArgs missing read-only broker socket bind: %v", plan.BwrapArgs)
	}
	if !hasArgSeq(plan.BwrapArgs, "--bind", inboundDir, broker.InJailInboundDir) {
		t.Fatalf("BwrapArgs missing inbound dir bind: %v", plan.BwrapArgs)
	}
	if plan.ExecConfig.BrokerSocket != broker.InJailBrokerSocket || plan.ExecConfig.BrokerPort != broker.DefaultBridgePort {
		t.Fatalf("unexpected ExecConfig broker fields: %+v", plan.ExecConfig)
	}
	if plan.ExecConfig.InboundSocket != "/run/yoke/inbound/serve.sock" || plan.ExecConfig.InboundTargetPort != 19090 {
		t.Fatalf("unexpected ExecConfig inbound fields: %+v", plan.ExecConfig)
	}

	hasBrokerLL := false
	hasInboundLL := false
	for _, r := range plan.ExecConfig.LandlockRules {
		if r.Path == broker.InJailBrokerSocket && r.Writable {
			hasBrokerLL = true
		}
		if r.Path == broker.InJailInboundDir && r.Writable {
			hasInboundLL = true
		}
	}
	if !hasBrokerLL || !hasInboundLL {
		t.Fatalf("missing Landlock RW rules for broker=%v inbound=%v (rules=%+v)", hasBrokerLL, hasInboundLL, plan.ExecConfig.LandlockRules)
	}

	// Zero overhead when neither BrokerSocket nor InboundSocketDir is configured.
	plainPlan, err := BuildPlan(sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
	}, []string{"/bin/true"}, opts)
	if err != nil {
		t.Fatalf("BuildPlan plain: %v", err)
	}
	if len(plainPlan.SyntheticHostsBytes) != 0 || plainPlan.HostsFD != 0 {
		t.Fatalf("plain plan should not synthesize /etc/hosts: len=%d hostsFD=%d", len(plainPlan.SyntheticHostsBytes), plainPlan.HostsFD)
	}
	if slices.Contains(plainPlan.BwrapArgs, "--ro-bind-data") {
		t.Fatalf("plain plan should not emit --ro-bind-data: %v", plainPlan.BwrapArgs)
	}
	if plainPlan.ExecConfig.BrokerSocket != "" || plainPlan.ExecConfig.InboundSocket != "" {
		t.Fatalf("plain plan should leave ExecConfig bridge fields empty: %+v", plainPlan.ExecConfig)
	}
}
