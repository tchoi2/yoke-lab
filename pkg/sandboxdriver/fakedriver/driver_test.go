package fakedriver_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tchoi2/yoke/pkg/sandboxdriver"
	"github.com/tchoi2/yoke/pkg/sandboxdriver/fakedriver"
)

func startInProcessFake(t *testing.T, cfg fakedriver.Config) *sandboxdriver.Client {
	t.Helper()
	drv, err := fakedriver.New(cfg)
	if err != nil {
		t.Fatalf("fakedriver.New: %v", err)
	}
	srv := drv.NewServer()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, c2sR, s2cW)
		_ = s2cW.Close()
	}()

	cli, err := sandboxdriver.NewClientFromStreams(s2cR, c2sW, sandboxdriver.ClientConfig{
		DisableKeepalive: true,
	})
	if err != nil {
		cancel()
		t.Fatalf("NewClientFromStreams: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cli.Close()
		<-done
	})
	return cli
}

func TestFakeDriverSymlinkEscapeAndUnsupportedSuspendAndGitBundleDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg := fakedriver.DefaultConfig()
	cfg.SupportSuspendResume = false
	cli := startInProcessFake(t, cfg)

	hs, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if hs.Capabilities.SuspendResume {
		t.Fatalf("expected SuspendResume=false")
	}

	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I3"})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	if _, err := cli.SuspendSandbox(ctx, sb.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("SuspendSandbox: want ErrNotSupported, got %v", err)
	}
	if _, err := cli.ResumeSandbox(ctx, sb.SandboxID); !errors.Is(err, sandboxdriver.ErrNotSupported) {
		t.Fatalf("ResumeSandbox: want ErrNotSupported, got %v", err)
	}

	// Create an escaping symlink via exec.run, then verify fs.read/fs.write/fs.upload refuse it.
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", "ln -s /etc/passwd escape_link"},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("create symlink: resp=%+v err=%v", resp, err)
	}

	if _, err := cli.FSRead(ctx, sandboxdriver.FSReadReq{SandboxID: sb.SandboxID, Path: "escape_link"}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSRead through escaping symlink: want ErrPathViolation, got %v", err)
	}
	if _, err := cli.FSWrite(ctx, sandboxdriver.FSWriteReq{
		SandboxID: sb.SandboxID,
		Path:      "escape_link",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("nope")),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSWrite through symlink: want ErrPathViolation, got %v", err)
	}
	if _, err := cli.FSUpload(ctx, sandboxdriver.FSUploadReq{
		SandboxID: sb.SandboxID,
		DestPath:  "escape_link",
		DataB64:   base64.StdEncoding.EncodeToString([]byte("nope")),
	}); !errors.Is(err, sandboxdriver.ErrPathViolation) {
		t.Fatalf("FSUpload through symlink: want ErrPathViolation, got %v", err)
	}

	// Initialize a small git repo inside the sandbox and verify AsGitBundle download.
	initCmd := `rm -f escape_link && git init -q && printf 'hello\n' > hello.txt && git add hello.txt && git -c user.name=test -c user.email=test@example.com commit -q -m init`
	if resp, err := cli.ExecRun(ctx, sandboxdriver.ExecRunReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh", "-c", initCmd},
	}); err != nil || resp.ExitCode != 0 {
		t.Fatalf("git init in sandbox: resp=%+v err=%v", resp, err)
	}

	dl, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
		SandboxID:   sb.SandboxID,
		AsGitBundle: true,
		BaseRef:     "HEAD",
	})
	if err != nil {
		t.Fatalf("FSDownload(AsGitBundle): %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(dl.DataB64)
	if err != nil || !strings.HasPrefix(string(raw), "# v2 git bundle") && !strings.HasPrefix(string(raw), "# v3 git bundle") {
		t.Fatalf("unexpected git bundle header: err=%v prefix=%q", err, string(raw[:min(32, len(raw))]))
	}
	if dl.SHA256 == "" {
		t.Fatalf("expected non-empty SHA256 on git bundle download")
	}
}

func TestFakeDriverStreamResumeReplayTruncationAndOwnership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Bounded capacity of 3 events so we deterministically exercise truncation/gap reporting!
	cfg := fakedriver.DefaultConfig()
	cfg.StreamReplayCapacity = 3
	cli := startInProcessFake(t, cfg)

	hs, err := cli.Handshake(ctx)
	if err != nil {
		t.Fatalf("Handshake: %v", err)
	}
	if !hs.Capabilities.StreamResume {
		t.Fatalf("expected StreamResume=true by default")
	}

	sb1, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	sb2, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}

	ptyResp, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sb1.SandboxID,
		Argv:      []string{"/bin/sh"},
	})
	if err != nil {
		t.Fatalf("PTYOpen: %v", err)
	}
	if ptyResp.StreamID == "" {
		t.Fatalf("expected non-empty StreamID from PTYOpen")
	}

	// Drive 5 distinct output chunks + 1 exit = 6 events (with capacity 3 -> retains seq 4, 5, 6).
	var mu sync.Mutex
	var allSeqs []uint64
	chunkDone := make(chan int, 10)
	exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsub := cli.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			mu.Lock()
			allSeqs = append(allSeqs, n.Seq)
			count := len(allSeqs)
			mu.Unlock()
			select {
			case chunkDone <- count:
			default:
			}
		},
		func(n sandboxdriver.PTYExitNotif) {
			exitCh <- n
		},
		nil,
	)

	for i := 1; i <= 5; i++ {
		wantCount := i
		cmd := fmt.Sprintf("echo RING_MSG_%d\n", i)
		if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
			SandboxID: sb1.SandboxID,
			PTYID:     ptyResp.PTYID,
			DataB64:   base64.StdEncoding.EncodeToString([]byte(cmd)),
		}); err != nil {
			unsub()
			t.Fatalf("PTYWrite %d: %v", i, err)
		}
		deadline := time.After(5 * time.Second)
		for {
			mu.Lock()
			cur := len(allSeqs)
			mu.Unlock()
			if cur >= wantCount {
				break
			}
			select {
			case <-chunkDone:
			case <-deadline:
				unsub()
				t.Fatalf("timed out waiting for chunk %d", i)
			}
		}
	}

	// Exit the PTY cleanly.
	if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sb1.SandboxID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("exit 0\n")),
	}); err != nil {
		unsub()
		t.Fatalf("PTYWrite exit: %v", err)
	}
	var origExit sandboxdriver.PTYExitNotif
	select {
	case origExit = <-exitCh:
	case <-time.After(5 * time.Second):
		unsub()
		t.Fatalf("timed out waiting for pty.exit")
	}
	unsub()

	// Total events >= 6, ring buffer capacity = 3 -> earliestSeq = origExit.Seq - 2 (>= 4).
	expectedEarliest := origExit.Seq - 2

	// 1. after_seq=1 is older than earliestSeq-1 -> MUST report Truncated=true + EarliestSeq (never silent gap!).
	var rMu sync.Mutex
	var replayedSeqs []uint64
	var replayedOut bytes.Buffer
	rExitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsubR1 := cli.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
			rMu.Lock()
			replayedSeqs = append(replayedSeqs, n.Seq)
			replayedOut.Write(raw)
			rMu.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			rExitCh <- n
		},
		nil,
	)

	att1, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb1.SandboxID,
		StreamID:  ptyResp.StreamID,
		AfterSeq:  1,
	})
	if err != nil {
		unsubR1()
		t.Fatalf("StreamAttach(after_seq=1): %v", err)
	}
	if !att1.Truncated || att1.EarliestSeq != expectedEarliest {
		unsubR1()
		t.Fatalf("StreamAttach(after_seq=1): want Truncated=true EarliestSeq=%d, got %+v", expectedEarliest, att1)
	}
	if !att1.Exited || att1.ExitCode == nil || *att1.ExitCode != 0 || att1.NextSeq != origExit.Seq+1 {
		unsubR1()
		t.Fatalf("StreamAttach(after_seq=1) unexpected metadata: %+v", att1)
	}
	select {
	case rex := <-rExitCh:
		if rex.Seq != origExit.Seq {
			unsubR1()
			t.Fatalf("replayed exit seq=%d, want %d", rex.Seq, origExit.Seq)
		}
	case <-time.After(5 * time.Second):
		unsubR1()
		t.Fatalf("timed out waiting for replayed exit")
	}
	unsubR1()

	rMu.Lock()
	if len(replayedSeqs) != 2 || replayedSeqs[0] != expectedEarliest || replayedSeqs[1] != expectedEarliest+1 {
		t.Fatalf("expected replayed output seqs [%d %d], got %v", expectedEarliest, expectedEarliest+1, replayedSeqs)
	}
	rMu.Unlock()

	// 2. after_seq = earliestSeq - 1 -> exact boundary, MUST report Truncated=false!
	att2, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb1.SandboxID,
		StreamID:  ptyResp.StreamID,
		AfterSeq:  expectedEarliest - 1,
	})
	if err != nil {
		t.Fatalf("StreamAttach(exact boundary): %v", err)
	}
	if att2.Truncated {
		t.Fatalf("expected Truncated=false at exact boundary after_seq=%d earliest=%d, got %+v",
			expectedEarliest-1, expectedEarliest, att2)
	}

	// 2b. after_seq = math.MaxUint64 on evicted ring buffer MUST NOT wrap uint64 to report Truncated=true!
	for _, huge := range []uint64{math.MaxUint64, math.MaxUint64 - 1} {
		attHuge, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
			SandboxID: sb1.SandboxID,
			StreamID:  ptyResp.StreamID,
			AfterSeq:  huge,
		})
		if err != nil {
			t.Fatalf("StreamAttach(after_seq=%d): %v", huge, err)
		}
		if attHuge.Truncated {
			t.Fatalf("uint64 wraparound: StreamAttach(after_seq=%d) with earliestSeq=%d falsely reported Truncated=true: %+v",
				huge, expectedEarliest, attHuge)
		}
	}

	// 3. Cross-sandbox stream ownership mismatch and unknown stream MUST return ErrNotFound (-32003).
	if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb2.SandboxID,
		StreamID:  ptyResp.StreamID,
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("cross-sandbox StreamAttach: want ErrNotFound, got %v", err)
	}
	if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb1.SandboxID,
		StreamID:  "str_missing",
	}); !errors.Is(err, sandboxdriver.ErrNotFound) {
		t.Fatalf("unknown stream StreamAttach: want ErrNotFound, got %v", err)
	}
}

func TestFakeDriverStreamAttachLiveContinuationNoLossNoDuplication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cli := startInProcessFake(t, fakedriver.DefaultConfig())
	if _, err := cli.Handshake(ctx); err != nil {
		t.Fatal(err)
	}
	sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
	if err != nil {
		t.Fatal(err)
	}
	ptyResp, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
		SandboxID: sb.SandboxID,
		Argv:      []string{"/bin/sh"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Capture chunk 1, then detach while PTY is STILL running.
	var mu1 sync.Mutex
	var out1 bytes.Buffer
	chunk1Ch := make(chan uint64, 1)
	unsub1 := cli.SubscribeStream(ptyResp.StreamID, func(n sandboxdriver.PTYOutputNotif) {
		raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
		mu1.Lock()
		out1.Write(raw)
		if strings.Contains(out1.String(), "LIVE_BEFORE_ATTACH") {
			select {
			case chunk1Ch <- n.Seq:
			default:
			}
		}
		mu1.Unlock()
	}, nil, nil)

	if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sb.SandboxID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo LIVE_BEFORE_ATTACH\n")),
	}); err != nil {
		unsub1()
		t.Fatal(err)
	}
	afterSeq := <-chunk1Ch
	unsub1()

	// Emit chunk 2 while detached!
	if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sb.SandboxID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo MISSED_WHILE_DETACHED\n")),
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// Reattach while PTY is STILL running!
	var mu2 sync.Mutex
	var seqs []uint64
	var out2 bytes.Buffer
	exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
	unsub2 := cli.SubscribeStream(
		ptyResp.StreamID,
		func(n sandboxdriver.PTYOutputNotif) {
			raw, _ := base64.StdEncoding.DecodeString(n.DataB64)
			mu2.Lock()
			seqs = append(seqs, n.Seq)
			out2.Write(raw)
			mu2.Unlock()
		},
		func(n sandboxdriver.PTYExitNotif) {
			exitCh <- n
		},
		nil,
	)
	defer unsub2()

	att, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
		SandboxID: sb.SandboxID,
		StreamID:  ptyResp.StreamID,
		AfterSeq:  afterSeq,
	})
	if err != nil {
		t.Fatalf("StreamAttach(live): %v", err)
	}
	if att.Exited || att.Truncated {
		t.Fatalf("expected live non-truncated attach, got %+v", att)
	}

	// Emit chunk 3 live AFTER reattaching and exit!
	if _, err := cli.PTYWrite(ctx, sandboxdriver.PTYWriteReq{
		SandboxID: sb.SandboxID,
		PTYID:     ptyResp.PTYID,
		DataB64:   base64.StdEncoding.EncodeToString([]byte("echo LIVE_AFTER_ATTACH\nexit 0\n")),
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case ex := <-exitCh:
		if ex.ExitCode != 0 {
			t.Fatalf("live resumed exit code=%d", ex.ExitCode)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for live resumed exit")
	}

	mu2.Lock()
	gotSeqs := append([]uint64(nil), seqs...)
	gotText := out2.String()
	mu2.Unlock()

	if strings.Contains(gotText, "LIVE_BEFORE_ATTACH") {
		t.Fatalf("resumed live stream duplicated pre-cursor output: %q", gotText)
	}
	if !strings.Contains(gotText, "MISSED_WHILE_DETACHED") || !strings.Contains(gotText, "LIVE_AFTER_ATTACH") {
		t.Fatalf("resumed live stream missed expected output: %q", gotText)
	}
	prev := afterSeq
	for _, s := range gotSeqs {
		if s != prev+1 {
			t.Fatalf("non-contiguous or duplicate seq in live resumed stream: got=%v afterSeq=%d", gotSeqs, afterSeq)
		}
		prev = s
	}
}

func TestFakeDriverDisableFlagsAndCapabilityToggles(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Disabled stream_resume, named_egress_profiles, git_workspace; default egress_credential_injection=false.
	t.Run("disabled_capabilities_reject_with_not_supported", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.DisableStreamResume = true
		cfg.DisableNamedEgressProfiles = true
		cfg.DisableGitWorkspace = true
		cfg.PathPolicy = sandboxdriver.PathPolicyROMounts
		cfg.AttestationSource = sandboxdriver.AttestationSourceDriverProbe
		cli := startInProcessFake(t, cfg)

		hs, err := cli.Handshake(ctx)
		if err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if hs.Capabilities.StreamResume || hs.Capabilities.NamedEgressProfiles ||
			hs.Capabilities.EgressCredentialInjection || hs.Capabilities.SupportsGitWorkspace() {
			t.Fatalf("unexpected capabilities: %+v", hs.Capabilities)
		}
		if hs.Capabilities.PathPolicy != sandboxdriver.PathPolicyROMounts {
			t.Fatalf("PathPolicy=%q, want ro_mounts", hs.Capabilities.PathPolicy)
		}

		if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "offline"},
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled named_egress_profiles: want ErrNotSupported, got %v", err)
		}
		if _, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled egress_credential_injection: want ErrNotSupported, got %v", err)
		}

		sb, err := cli.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{MinIsolation: "I4"})
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		if sb.Attestation == nil || sb.Attestation.Source != sandboxdriver.AttestationSourceDriverProbe {
			t.Fatalf("expected driver_probe attestation, got %+v", sb.Attestation)
		}

		// PTYOpen omits stream_id and notifications omit stream_id/seq when disabled.
		ptyResp, err := cli.PTYOpen(ctx, sandboxdriver.PTYOpenReq{
			SandboxID: sb.SandboxID,
			Argv:      []string{"/bin/sh", "-c", "echo LEGACY_PTY"},
		})
		if err != nil {
			t.Fatalf("PTYOpen: %v", err)
		}
		if ptyResp.StreamID != "" {
			t.Fatalf("expected empty StreamID when stream_resume disabled, got %q", ptyResp.StreamID)
		}
		gotOutCh := make(chan sandboxdriver.PTYOutputNotif, 4)
		exitCh := make(chan sandboxdriver.PTYExitNotif, 1)
		unsub := cli.SubscribePTY(ptyResp.PTYID,
			func(n sandboxdriver.PTYOutputNotif) { gotOutCh <- n },
			func(n sandboxdriver.PTYExitNotif) { exitCh <- n },
			nil,
		)
		defer unsub()
		ex := <-exitCh
		if ex.StreamID != "" || ex.Seq != 0 {
			t.Fatalf("expected empty StreamID and Seq=0 on disabled stream_resume exit, got %+v", ex)
		}
		select {
		case out := <-gotOutCh:
			if out.StreamID != "" || out.Seq != 0 {
				t.Fatalf("expected empty StreamID and Seq=0 on disabled stream_resume output, got %+v", out)
			}
		default:
		}
		if _, err := cli.StreamAttach(ctx, sandboxdriver.StreamAttachReq{
			SandboxID: sb.SandboxID,
			StreamID:  "str_any",
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled stream_resume StreamAttach: want ErrNotSupported, got %v", err)
		}

		// git_workspace=false rejects as_git_bundle, include_git_internals, and bundle uploads.
		if _, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
			SandboxID:           sb.SandboxID,
			IncludeGitInternals: true,
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled git_workspace IncludeGitInternals: want ErrNotSupported, got %v", err)
		}
		if _, err := cli.FSDownload(ctx, sandboxdriver.FSDownloadReq{
			SandboxID:   sb.SandboxID,
			AsGitBundle: true,
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled git_workspace AsGitBundle: want ErrNotSupported, got %v", err)
		}
		if _, err := cli.FSUpload(ctx, sandboxdriver.FSUploadReq{
			SandboxID: sb.SandboxID,
			DestPath:  "repo.bundle",
			DataB64:   base64.StdEncoding.EncodeToString([]byte("x")),
			IsBundle:  true,
		}); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("disabled git_workspace IsBundle: want ErrNotSupported, got %v", err)
		}
	})

	// 2. Enabled egress_credential_injection + named_egress_profiles records requested fields.
	t.Run("enabled_egress_profile_and_delegated_creds", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.EnableEgressCredentialInjection = true
		cfg.AttestationSource = sandboxdriver.AttestationSourceControlPlane
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = drv.Close() }()

		sb, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I4",
			Network: sandboxdriver.NetworkConfig{
				EgressProfile:             "git-pr",
				DelegateEgressCredentials: true,
			},
		}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox: %v", err)
		}
		if prof, ok := drv.SandboxEgressProfile(sb.SandboxID); !ok || prof != "git-pr" {
			t.Fatalf("SandboxEgressProfile = (%q, %v), want (git-pr, true)", prof, ok)
		}
		if del, ok := drv.SandboxDelegateEgressCredentials(sb.SandboxID); !ok || !del {
			t.Fatalf("SandboxDelegateEgressCredentials = (%v, %v), want (true, true)", del, ok)
		}
		if sb.EffectiveEgress == nil || sb.EffectiveEgress.Profile != "git-pr" || len(sb.EffectiveEgress.PolicyRefs) != 1 || sb.EffectiveEgress.PolicyRefs[0] != "policy-git-pr@1" {
			t.Fatalf("unexpected EffectiveEgress: %+v", sb.EffectiveEgress)
		}
		if refs, ok := drv.SandboxEffectivePolicyRefs(sb.SandboxID); !ok || len(refs) != 1 || refs[0] != "policy-git-pr@1" {
			t.Fatalf("SandboxEffectivePolicyRefs = (%v, %v), want ([policy-git-pr@1], true)", refs, ok)
		}
	})

	// 3. Configurable profile map, unknown profile rejection, DelegateEgressCredentials without profile,
	//    fail-closed readback mismatch destroy, and reattach mismatch detection.
	t.Run("profile_map_readback_mismatch_and_reattach_drift", func(t *testing.T) {
		cfg := fakedriver.DefaultConfig()
		cfg.EnableEgressCredentialInjection = true
		cfg.EgressProfiles = map[string][]string{
			"git-ro":  {"my-git-ro@3", "my-pkgs"},
			"offline": {},
		}
		drv, err := fakedriver.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = drv.Close() }()

		// Unknown profile fails closed.
		if _, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "missing-profile"},
		}, nil); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("unknown profile: want ErrNotSupported, got %v", err)
		}

		// DelegateEgressCredentials without profile fails closed.
		if _, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{DelegateEgressCredentials: true},
		}, nil); !errors.Is(err, sandboxdriver.ErrNotSupported) {
			t.Fatalf("DelegateEgressCredentials without profile: want ErrNotSupported, got %v", err)
		}

		// Known profile succeeds and returns effective refs on create and status.
		sb, err := drv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, nil)
		if err != nil {
			t.Fatalf("CreateSandbox(git-ro): %v", err)
		}
		if sb.EffectiveEgress == nil || strings.Join(sb.EffectiveEgress.PolicyRefs, ",") != "my-git-ro@3,my-pkgs" {
			t.Fatalf("unexpected EffectiveEgress: %+v", sb.EffectiveEgress)
		}

		// Mutating profile refs triggers mismatch on SandboxStatus with EgressProfile.
		drv.SetEgressProfileRefs("git-ro", []string{"my-git-ro@4", "my-pkgs"})
		st, err := drv.SandboxStatus(ctx, sandboxdriver.StatusSandboxReq{
			SandboxID:     sb.SandboxID,
			RemoteRef:     sb.RemoteRef,
			EgressProfile: "git-ro",
		})
		if err != nil || st.State != sandboxdriver.StateUnknown || st.EffectiveEgress == nil || !st.EffectiveEgress.Mismatch {
			t.Fatalf("expected egress mismatch on drifted profile, got st=%+v err=%v", st, err)
		}

		// Readback mismatch fault knob destroys sandbox fail-closed (0 active sandboxes).
		faultCfg := fakedriver.DefaultConfig()
		faultCfg.EgressProfiles = map[string][]string{"git-ro": {"my-git-ro@3"}}
		faultCfg.FaultEgressReadbackMismatch = true
		faultDrv, err := fakedriver.New(faultCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = faultDrv.Close() }()
		if _, err := faultDrv.CreateSandbox(ctx, sandboxdriver.CreateSandboxReq{
			MinIsolation: "I3",
			Network:      sandboxdriver.NetworkConfig{EgressProfile: "git-ro"},
		}, nil); err == nil {
			t.Fatal("expected FaultEgressReadbackMismatch to fail closed, got nil")
		}
		if faultDrv.ActiveSandboxCount() != 0 {
			t.Fatalf("expected 0 active sandboxes after readback mismatch destroy, got %d", faultDrv.ActiveSandboxCount())
		}
	})
}
