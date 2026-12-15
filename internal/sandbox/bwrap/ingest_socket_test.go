package bwrap

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func TestBuildPlanIngestSocketBindAndValidation(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	sockDir := filepath.Join(dir, "run")
	for _, d := range []string{ws, sockDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	ingestSock := filepath.Join(sockDir, "ingest.sock")
	ln, err := net.Listen("unix", ingestSock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", ingestSock, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	apiSock := filepath.Join(sockDir, "api.sock")
	apiLn, err := net.Listen("unix", apiSock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", apiSock, err)
	}
	t.Cleanup(func() { _ = apiLn.Close() })

	customCP := filepath.Join(sockDir, "custom-cp.sock")
	cpLn, err := net.Listen("unix", customCP)
	if err != nil {
		t.Fatalf("listen unix %s: %v", customCP, err)
	}
	t.Cleanup(func() { _ = cpLn.Close() })
	t.Setenv("YOKE_SOCKET", customCP)

	symSock := filepath.Join(sockDir, "sym.sock")
	if err := os.Symlink(ingestSock, symSock); err != nil {
		t.Fatal(err)
	}

	regularFile := filepath.Join(sockDir, "not-a-sock")
	if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := BuildOptions{
		ExecPath:     "/usr/local/bin/yoke",
		BwrapVersion: BwrapVersion{0, 9, 0},
		TargetArch:   "amd64",
	}

	// 1. Valid ingest.sock binds ONLY that single socket to /run/yoke/ingest.sock + Landlock LL_RW.
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
			IngestSocket:      ingestSock,
		},
		Env: map[string]string{
			"PATH":                   "/usr/bin:/bin",
			"HOME":                   "/tmp",
			"YOKE_WSD_INGEST_SOCKET": InJailIngestSocket,
			"YOKE_WSD_TOKEN":         "yoke_c9_testtoken",
		},
	}
	plan, err := BuildPlan(spec, []string{"/bin/true"}, opts)
	if err != nil {
		t.Fatalf("BuildPlan(valid IngestSocket): %v", err)
	}
	if !hasArgSeq(plan.BwrapArgs, "--ro-bind", ingestSock, InJailIngestSocket) {
		t.Fatalf("expected --ro-bind %s %s in bwrap args: %v", ingestSock, InJailIngestSocket, plan.BwrapArgs)
	}
	if hasArgPair(plan.BwrapArgs, "--bind", sockDir) {
		t.Fatalf("must NOT bind host socket parent dir %s into jail: %v", sockDir, plan.BwrapArgs)
	}
	foundLL := false
	for _, r := range plan.ExecConfig.LandlockRules {
		if r.Path == InJailIngestSocket && r.Writable && !r.Optional {
			foundLL = true
			break
		}
	}
	if !foundLL {
		t.Fatalf("missing Landlock LL_RW rule for %s: %+v", InJailIngestSocket, plan.ExecConfig.LandlockRules)
	}

	// 2. Negative fail-closed validation cases for IngestSocket.
	badSockets := []struct {
		name string
		path string
		spec func(sandbox.LaunchSpec) sandbox.LaunchSpec
	}{
		{name: "relative", path: "ingest.sock"},
		{name: "traversal", path: sockDir + "/../run/ingest.sock"},
		{name: "api_sock_basename", path: apiSock},
		{name: "matches_yoke_socket", path: customCP},
		{name: "symlink", path: symSock},
		{name: "regular_file", path: regularFile},
		{name: "directory", path: sockDir},
		{name: "nonexistent", path: filepath.Join(sockDir, "missing.sock")},
		{name: "newline", path: ingestSock + "\n"},
		{
			name: "collides_with_broker",
			path: ingestSock,
			spec: func(s sandbox.LaunchSpec) sandbox.LaunchSpec {
				s.Network.BrokerSocket = ingestSock
				return s
			},
		},
	}
	for _, tc := range badSockets {
		s := spec
		s.Network.IngestSocket = tc.path
		if tc.spec != nil {
			s = tc.spec(s)
		}
		_, err := BuildPlan(s, []string{"/bin/true"}, opts)
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Errorf("case %s (%q): expected ErrInvalidSpec, got %v", tc.name, tc.path, err)
		}
	}

	// 3. D8.9 env hygiene: passing control-plane env vars in spec.Env fails closed.
	for _, forbiddenKey := range []string{"YOKE_SOCKET", "YOKE_AUTH_TOKEN", "YOKE_TOKEN", "YOKE_CONFIG", "YOKE_HOME", "YOKE_DATA_DIR", "YOKE_SERVER"} {
		s := spec
		s.Env = map[string]string{
			"PATH":       "/usr/bin:/bin",
			forbiddenKey: "should-never-enter-jail",
		}
		_, err := BuildPlan(s, []string{"/bin/true"}, opts)
		if !errors.Is(err, sandbox.ErrInvalidSpec) {
			t.Errorf("forbidden env %s: expected ErrInvalidSpec, got %v", forbiddenKey, err)
		}
	}
}

func TestBuildPlanForbiddenSocketsRejectsCustomControlPlaneSocket(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	sockDir := filepath.Join(dir, "run")
	for _, d := range []string{ws, sockDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("YOKE_SOCKET", "")

	// Custom control-plane socket not named api.sock and not in YOKE_SOCKET env.
	customCP := filepath.Join(sockDir, "daemon-control.sock")
	cpLn, err := net.Listen("unix", customCP)
	if err != nil {
		t.Fatalf("listen %s: %v", customCP, err)
	}
	t.Cleanup(func() { _ = cpLn.Close() })

	// Legitimate distinct ingest socket.
	ingestSock := filepath.Join(sockDir, "ingest.sock")
	inLn, err := net.Listen("unix", ingestSock)
	if err != nil {
		t.Fatalf("listen %s: %v", ingestSock, err)
	}
	t.Cleanup(func() { _ = inLn.Close() })

	opts := BuildOptions{
		ExecPath:         "/usr/local/bin/yoke",
		BwrapVersion:     BwrapVersion{0, 9, 0},
		TargetArch:       "amd64",
		ForbiddenSockets: []string{customCP},
	}

	baseSpec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
		},
		Env: map[string]string{
			"PATH": "/usr/bin:/bin",
			"HOME": "/tmp",
		},
	}

	// Passing customCP as IngestSocket MUST fail closed via ForbiddenSockets.
	badSpec := baseSpec
	badSpec.Network.IngestSocket = customCP
	if _, err := BuildPlan(badSpec, []string{"/bin/true"}, opts); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected ErrInvalidSpec when IngestSocket matches ForbiddenSockets entry %q, got %v", customCP, err)
	}

	// Distinct ingest.sock continues to succeed.
	goodSpec := baseSpec
	goodSpec.Network.IngestSocket = ingestSock
	if _, err := BuildPlan(goodSpec, []string{"/bin/true"}, opts); err != nil {
		t.Fatalf("expected distinct ingest socket to succeed with ForbiddenSockets set, got %v", err)
	}

	// WithForbiddenSockets records configured paths on Provider.
	prov := NewProvider(WithForbiddenSockets(customCP))
	if len(prov.forbiddenSockets) != 1 || prov.forbiddenSockets[0] != customCP {
		t.Fatalf("WithForbiddenSockets did not wire paths onto Provider: %+v", prov.forbiddenSockets)
	}
}
