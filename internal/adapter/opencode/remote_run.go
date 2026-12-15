package opencode

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/tchoi2/yoke/internal/adapter"
)

const (
	remoteRunMaxScannerBytes      = 16 * 1024 * 1024
	remoteRunMaxRawPayloadBytes   = 8 * 1024
	remoteRunMaxMalformedRawBytes = 4 * 1024
	remoteRunMaxMalformedEvents   = 64
	remoteRunMaxEventTextBytes    = 16 * 1024
	remoteRunMaxIDBytes           = 256
	remoteRunMaxDistinctIDs       = 4096
	remoteRunMaxErrorBytes        = 16 * 1024
)

func effectiveReportCap(maxBytes int) int {
	limit := maxBytes
	if limit <= 0 {
		limit = adapter.DefaultReportCapBytes
	}
	if limit < adapter.MinReportCapBytes {
		limit = adapter.MinReportCapBytes
	}
	if limit > adapter.MaxReportCapBytes {
		limit = adapter.MaxReportCapBytes
	}
	return limit
}

func trimUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func truncateUTF8WithMarker(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	maxMarker := fmt.Sprintf("... [truncated %d bytes]", len(s))
	avail := maxBytes - len(maxMarker)
	if avail <= 0 {
		return trimUTF8Prefix(s, maxBytes)
	}
	head := trimUTF8Prefix(s, avail)
	omitted := len(s) - len(head)
	return head + fmt.Sprintf("... [truncated %d bytes]", omitted)
}

func boundedRawPayload(line string, maxBytes int) json.RawMessage {
	if maxBytes <= 0 || len(line) <= maxBytes {
		return json.RawMessage(append([]byte(nil), line...))
	}
	preview := trimUTF8Prefix(line, min(1024, maxBytes/4))
	raw, err := json.Marshal(map[string]any{
		"_truncated": true,
		"bytes":      len(line),
		"preview":    preview,
	})
	if err != nil {
		return json.RawMessage(`{"_truncated":true}`)
	}
	return json.RawMessage(raw)
}

// boundedTextAcc accumulates streamed text for the active message up to reportCap
// bytes, stopping further buffer growth once full so hostile stdout cannot exhaust
// daemon heap.
type boundedTextAcc struct {
	limit      int
	buf        []byte
	totalBytes int64
	truncated  bool
}

func newBoundedTextAcc(reportCap int) boundedTextAcc {
	return boundedTextAcc{limit: effectiveReportCap(reportCap)}
}

func (b *boundedTextAcc) Reset() {
	b.buf = b.buf[:0]
	b.totalBytes = 0
	b.truncated = false
}

func (b *boundedTextAcc) WriteString(s string) {
	if len(s) == 0 {
		return
	}
	b.totalBytes += int64(len(s))
	if b.truncated {
		return
	}
	rem := b.limit - len(b.buf)
	if len(s) <= rem {
		b.buf = append(b.buf, s...)
		return
	}
	if rem > 0 {
		b.buf = append(b.buf, s[:rem]...)
	}
	b.truncated = true
}

func (b *boundedTextAcc) Result() (string, bool) {
	if !b.truncated {
		return string(b.buf), false
	}
	rawHead := string(b.buf)
	maxMarker := fmt.Sprintf("\n\n[... truncated %d bytes ...]", b.totalBytes)
	avail := b.limit - len(maxMarker)
	if avail <= 0 {
		return trimUTF8Prefix(rawHead, b.limit), true
	}
	head := trimUTF8Prefix(rawHead, avail)
	omitted := b.totalBytes - int64(len(head))
	if omitted < 0 {
		omitted = 0
	}
	marker := fmt.Sprintf("\n\n[... truncated %d bytes ...]", omitted)
	out := head + marker
	if len(out) > b.limit {
		return trimUTF8Prefix(out, b.limit), true
	}
	return out, true
}

func generateRemoteOpencodeSessionID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate opencode session id: %w", err)
	}
	return "ses_" + hex.EncodeToString(raw[:]), nil
}

func isValidOpencodeSessionID(id string) bool {
	s := strings.TrimSpace(id)
	return strings.HasPrefix(s, "ses") && len(s) >= 6 && !strings.ContainsAny(s, " \t\r\n\x00/")
}

func (a *Adapter) startOrWakeRemote(ctx context.Context, req adapter.StartOrWakeReq, compiled CompiledPolicy) (adapter.StartOrWakeResp, error) {
	lock := a.agentLock(req.AgentID)
	lock.Lock()
	defer lock.Unlock()

	if existing := a.getWorker(req.AgentID); existing != nil {
		existing.mu.Lock()
		closed := existing.closed
		nsid := existing.nativeSessionID
		isRemote := existing.isRemoteRun
		if !closed && isRemote {
			existing.transport = req.Transport
			existing.policy = req.Policy
			existing.compiled = compiled
			existing.workDir = req.WorkDir
			existing.blockedEnv = append([]string(nil), req.BlockedEnv...)
			if req.SessionID != "" {
				existing.sessionID = req.SessionID
			}
			if isValidOpencodeSessionID(req.NativeSessionID) && req.WakeMode == adapter.WakeModeResume {
				existing.nativeSessionID = strings.TrimSpace(req.NativeSessionID)
				nsid = existing.nativeSessionID
			}
		}
		existing.mu.Unlock()
		if !closed {
			return adapter.StartOrWakeResp{
				NativeSessionID: nsid,
				SessionKey:      existing.sessionKey,
				LeaseToken:      existing.fenceToken,
				PID:             0,
				Resumed:         false,
			}, nil
		}
		select {
		case <-existing.exitedCh:
		case <-ctx.Done():
			return adapter.StartOrWakeResp{}, ctx.Err()
		}
	}

	var (
		nativeSID string
		resumed   bool
	)
	reqSID := strings.TrimSpace(req.NativeSessionID)
	switch req.WakeMode {
	case adapter.WakeModeResume:
		if !isValidOpencodeSessionID(reqSID) {
			return adapter.StartOrWakeResp{}, fmt.Errorf("opencode remote wake_mode=resume requires valid native_session_id starting with 'ses' (got %q)", req.NativeSessionID)
		}
		nativeSID = reqSID
		resumed = true
	case adapter.WakeModeFresh:
		id, err := generateRemoteOpencodeSessionID()
		if err != nil {
			return adapter.StartOrWakeResp{}, err
		}
		nativeSID = id
	case "", adapter.WakeModeAuto:
		if isValidOpencodeSessionID(reqSID) {
			nativeSID = reqSID
			resumed = true
		} else {
			id, err := generateRemoteOpencodeSessionID()
			if err != nil {
				return adapter.StartOrWakeResp{}, err
			}
			nativeSID = id
		}
	default:
		return adapter.StartOrWakeResp{}, fmt.Errorf("opencode remote StartOrWake: unsupported wake_mode %q", req.WakeMode)
	}

	sessionKey := resolveSessionKey(req.SessionKey, nativeSID, req.SessionID, req.AgentID)
	holderID := req.HolderID
	if holderID == "" {
		holderID = "headless:" + uuid.NewString()
	}

	lease, err := a.cfg.Store.AcquireSessionLeaseWithRole(sessionKey, holderID, "headless", req.Role, a.cfg.LeaseTTL, a.now())
	if err != nil {
		return adapter.StartOrWakeResp{}, fmt.Errorf("acquire opencode remote session lease: %w", err)
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	w := &worker{
		adapter:         a,
		agentID:         req.AgentID,
		sessionID:       req.SessionID,
		sessionKey:      sessionKey,
		holderID:        holderID,
		fenceToken:      lease.FenceToken,
		workDir:         req.WorkDir,
		policy:          req.Policy,
		compiled:        compiled,
		isRemoteRun:     true,
		transport:       req.Transport,
		blockedEnv:      append([]string(nil), req.BlockedEnv...),
		streamCtx:       streamCtx,
		streamCancel:    streamCancel,
		nativeSessionID: nativeSID,
		pendingPerms:    make(map[string]*pendingPerm),
		streamConnected: true,
		streamReadyCh:   make(chan struct{}),
		exitedCh:        make(chan struct{}),
		renewStopCh:     make(chan struct{}),
		renewDoneCh:     make(chan struct{}),
	}
	close(w.streamReadyCh)

	a.mu.Lock()
	a.workers[req.AgentID] = w
	a.mu.Unlock()

	go w.runRenewer()

	return adapter.StartOrWakeResp{
		NativeSessionID: nativeSID,
		SessionKey:      sessionKey,
		LeaseToken:      lease.FenceToken,
		PID:             0,
		Resumed:         resumed,
	}, nil
}

type opencodeRunWireEvent struct {
	Type      string          `json:"type"`
	Timestamp int64           `json:"timestamp"`
	SessionID string          `json:"sessionID"`
	Part      json.RawMessage `json:"part"`
	Error     *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
		Status  int    `json:"status"`
	} `json:"error"`
}

type opencodeRunTextPart struct {
	ID        string `json:"id"`
	SessionID string `json:"sessionID"`
	MessageID string `json:"messageID"`
	Type      string `json:"type"`
	Text      string `json:"text"`
}

type opencodeRunToolPart struct {
	PartID    string `json:"partID"`
	ID        string `json:"id"`
	SessionID string `json:"sessionID"`
	MessageID string `json:"messageID"`
	Type      string `json:"type"`
	Tool      string `json:"tool"`
	State     struct {
		Status string          `json:"status"`
		Input  json.RawMessage `json:"input"`
		Output string          `json:"output"`
		Error  string          `json:"error"`
		Title  string          `json:"title"`
	} `json:"state"`
}

type opencodeRunStepFinishPart struct {
	ID        string  `json:"id"`
	SessionID string  `json:"sessionID"`
	MessageID string  `json:"messageID"`
	Type      string  `json:"type"`
	Reason    string  `json:"reason"`
	Cost      float64 `json:"cost"`
	Tokens    *struct {
		Input     int64 `json:"input"`
		Output    int64 `json:"output"`
		Reasoning int64 `json:"reasoning"`
		Cache     *struct {
			Read  int64 `json:"read"`
			Write int64 `json:"write"`
		} `json:"cache"`
	} `json:"tokens"`
}

func (a *Adapter) runRemoteTask(ctx context.Context, w *worker, req adapter.RunTaskReq, sink adapter.EventSink) (adapter.TaskOutcome, error) {
	prompt := coalescePrompt(req)
	if strings.TrimSpace(prompt) == "" {
		return adapter.TaskOutcome{}, fmt.Errorf("run task: empty prompt and inbox_batch")
	}

	sessionID := req.SessionID
	if sessionID == "" {
		sessionID = w.sessionID
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return adapter.TaskOutcome{}, adapter.ErrNotAwake
	}
	if w.turnActive {
		w.mu.Unlock()
		return adapter.TaskOutcome{}, adapter.ErrTurnActive
	}
	w.turnSeq++
	turnSeq := w.turnSeq
	turn := &activeTurn{
		taskID:          req.TaskID,
		sessionID:       sessionID,
		turnSeq:         turnSeq,
		sink:            sink,
		finishedCh:      make(chan struct{}),
		model:           w.policy.Model,
		startedAt:       a.now(),
		toolNames:       make(map[string]string),
		emittedToolCall: make(map[string]bool),
		emittedToolRes:  make(map[string]bool),
		usage: usageAcc{
			stepCosts:  make(map[string]float64),
			stepTokens: make(map[string]tokenCounts),
		},
	}
	if mr := parseModelRef(w.policy.Model); mr != nil {
		turn.provider = mr.ProviderID
	}
	w.turnActive = true
	w.currentTask = turn
	nativeSID := w.nativeSessionID
	tr := w.transport
	workDir := w.workDir
	model := strings.TrimSpace(w.policy.Model)
	extraEnv := w.policy.Env
	blockedEnv := append([]string(nil), w.blockedEnv...)
	reportCap := w.policy.ReportCapBytes
	w.mu.Unlock()

	defer func() {
		w.mu.Lock()
		w.activeProc = nil
		if w.currentTask == turn {
			w.turnActive = false
			w.currentTask = nil
		}
		w.mu.Unlock()
		turn.markFinished()
	}()

	if sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerLifecycle,
			Type:          "turn.started",
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"idempotency_key": req.IdempotencyKey,
			},
		})
	}

	pinnedSID := strings.TrimSpace(nativeSID)
	if !isValidOpencodeSessionID(pinnedSID) {
		err := fmt.Errorf("opencode remote run requires a valid pre-assigned session ID (got %q)", nativeSID)
		outcome := adapter.TaskOutcome{
			Status:          adapter.TaskFailed,
			TurnSeq:         turnSeq,
			NativeSessionID: pinnedSID,
			Error:           err.Error(),
		}
		a.emitRemoteTurnEnd(sink, req.AgentID, req.TaskID, sessionID, turnSeq, pinnedSID, outcome, "invalid_session_id")
		return outcome, err
	}
	nativeSID = pinnedSID

	argv := []string{a.cfg.Binary, "run", "--standalone", "--format", "json", "--session", pinnedSID}
	if model != "" {
		argv = append(argv, "--model", model)
	}

	proc, err := tr.Start(ctx, adapter.ProcessSpec{
		Argv:       argv,
		Env:        extraEnv,
		WorkDir:    workDir,
		AgentID:    req.AgentID,
		BlockedEnv: blockedEnv,
	})
	if err != nil {
		outcome := adapter.TaskOutcome{
			Status:          adapter.TaskFailed,
			TurnSeq:         turnSeq,
			NativeSessionID: nativeSID,
			Error:           err.Error(),
		}
		a.emitRemoteTurnEnd(sink, req.AgentID, req.TaskID, sessionID, turnSeq, nativeSID, outcome, "spawn_failed")
		return outcome, err
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		_ = proc.Kill()
		_ = proc.Close()
		return adapter.TaskOutcome{
			Status:          adapter.TaskCanceled,
			TurnSeq:         turnSeq,
			NativeSessionID: nativeSID,
			Error:           "worker closed",
		}, adapter.ErrNotAwake
	}
	w.activeProc = proc
	w.mu.Unlock()

	// Deliver prompt over binary-safe stdin and close stdin so opencode run starts immediately
	// without exposing prompts in argv or hitting ARG_MAX.
	stdinDone := make(chan error, 1)
	go func() {
		var werr error
		if sw := proc.Stdin(); sw != nil {
			if _, err := io.WriteString(sw, prompt); err != nil {
				werr = err
			}
			if cerr := sw.Close(); werr == nil && cerr != nil {
				werr = cerr
			}
		}
		stdinDone <- werr
	}()

	stderrBuf := &cappedBuffer{max: maxStderrBytes}
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		if sr := proc.Stderr(); sr != nil {
			_, _ = io.Copy(stderrBuf, sr)
		}
	}()

	// Fast cancel/kill bridge: if turnCtx is canceled (e.g. mid-turn budget overrun or caller cancel),
	// immediately kill the remote process group via proc.Kill().
	watchStop := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			w.mu.Lock()
			if w.currentTask == turn {
				turn.canceled = true
			}
			w.mu.Unlock()
			_ = proc.Kill()
		case <-watchStop:
		}
	}()

	var (
		lastMsgID          string
		runningCost        float64
		sawAnyCost         bool
		sawAnyTokens       bool
		sawSubagentSpawn   bool
		stepInFlight       bool
		stepSeq            int
		malformedCount     int
		sessionMismatchErr error
		streamLimitErr     error
	)
	textAcc := newBoundedTextAcc(reportCap)

	emitMalformed := func(errMsg, rawLine string) {
		malformedCount++
		if sink == nil || malformedCount > remoteRunMaxMalformedEvents {
			return
		}
		payload := map[string]any{
			"error": truncateUTF8WithMarker(errMsg, remoteRunMaxErrorBytes),
			"raw":   truncateUTF8WithMarker(rawLine, remoteRunMaxMalformedRawBytes),
		}
		if malformedCount == remoteRunMaxMalformedEvents {
			payload["further_malformed_suppressed"] = true
		}
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerHarness,
			Type:          "native.malformed",
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload:       payload,
		})
	}

	scanner := bufio.NewScanner(proc.Stdout())
	scanner.Buffer(make([]byte, 64*1024), remoteRunMaxScannerBytes)
scanLoop:
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev opencodeRunWireEvent
		if uerr := json.Unmarshal([]byte(line), &ev); uerr != nil {
			emitMalformed(uerr.Error(), line)
			continue
		}

		// Never adopt sandbox-reported session IDs: startOrWakeRemote always assigns
		// a valid ses* ID passed via --session, so any differing ID fails immediately.
		if gotSID := strings.TrimSpace(ev.SessionID); gotSID != "" && gotSID != pinnedSID {
			sessionMismatchErr = fmt.Errorf("opencode run reported unexpected session_id %q (expected %q)",
				truncateUTF8WithMarker(gotSID, remoteRunMaxIDBytes), pinnedSID)
			_ = proc.Kill()
			break scanLoop
		}

		var rawLine json.RawMessage
		if sink != nil {
			rawLine = boundedRawPayload(line, remoteRunMaxRawPayloadBytes)
		}

		switch ev.Type {
		case "step_start":
			stepInFlight = true
			w.mu.Lock()
			turn.sawProgress = true
			w.mu.Unlock()

		case "text":
			var tp opencodeRunTextPart
			if json.Unmarshal(ev.Part, &tp) != nil {
				continue
			}
			if tp.Text == "" {
				continue
			}
			msgID := strings.TrimSpace(tp.MessageID)
			if msgID == "" {
				msgID = strings.TrimSpace(tp.ID)
			}
			msgID = truncateUTF8WithMarker(msgID, remoteRunMaxIDBytes)
			if msgID != "" && msgID == lastMsgID {
				textAcc.WriteString(tp.Text)
			} else {
				textAcc.Reset()
				textAcc.WriteString(tp.Text)
				lastMsgID = msgID
			}
			w.mu.Lock()
			turn.sawProgress = true
			w.mu.Unlock()

			if sink != nil {
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerTrajectory,
					Type:          "llm.response",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     nativeSID,
					Trusted:       true,
					Payload: map[string]any{
						"message_id": msgID,
						"model":      model,
						"text":       truncateUTF8WithMarker(tp.Text, remoteRunMaxEventTextBytes),
					},
					RawPayload: rawLine,
				})
			}

		case "tool_use":
			var toolPart opencodeRunToolPart
			if json.Unmarshal(ev.Part, &toolPart) != nil {
				continue
			}
			callID := strings.TrimSpace(toolPart.ID)
			if callID == "" {
				callID = strings.TrimSpace(toolPart.PartID)
			}
			if len(callID) > remoteRunMaxIDBytes {
				emitMalformed(fmt.Sprintf("tool_use id length %d exceeds max %d bytes", len(callID), remoteRunMaxIDBytes), line)
				continue
			}
			rawToolName := strings.TrimSpace(toolPart.Tool)
			switch strings.ToLower(rawToolName) {
			case "task", "subagent", "agent":
				sawSubagentSpawn = true
			}
			toolName := truncateUTF8WithMarker(rawToolName, remoteRunMaxIDBytes)

			status := strings.ToLower(strings.TrimSpace(toolPart.State.Status))
			w.mu.Lock()
			turn.sawProgress = true
			emitCall := callID != "" && !turn.emittedToolCall[callID]
			if emitCall {
				if len(turn.emittedToolCall) >= remoteRunMaxDistinctIDs {
					w.mu.Unlock()
					streamLimitErr = fmt.Errorf("opencode run exceeded max distinct tool call IDs per turn (%d)", remoteRunMaxDistinctIDs)
					_ = proc.Kill()
					break scanLoop
				}
				turn.emittedToolCall[callID] = true
			}
			emitRes := callID != "" && (status == "completed" || status == "error") && !turn.emittedToolRes[callID]
			if emitRes {
				if len(turn.emittedToolRes) >= remoteRunMaxDistinctIDs {
					w.mu.Unlock()
					streamLimitErr = fmt.Errorf("opencode run exceeded max distinct tool result IDs per turn (%d)", remoteRunMaxDistinctIDs)
					_ = proc.Kill()
					break scanLoop
				}
				turn.emittedToolRes[callID] = true
			}
			w.mu.Unlock()

			if sink != nil && emitCall {
				var parsedInput any
				if len(toolPart.State.Input) > remoteRunMaxEventTextBytes {
					parsedInput = map[string]any{"_truncated": true, "bytes": len(toolPart.State.Input)}
				} else {
					parsedInput = parseRawAny(toolPart.State.Input)
				}
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerTrajectory,
					Type:          "tool.called",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     nativeSID,
					Trusted:       true,
					Payload: map[string]any{
						"tool_use_id": callID,
						"tool_name":   toolName,
						"input":       parsedInput,
					},
					RawPayload: rawLine,
				})
			}
			if sink != nil && emitRes {
				isErr := status == "error"
				content := toolPart.State.Output
				if isErr && toolPart.State.Error != "" {
					content = toolPart.State.Error
				}
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerTrajectory,
					Type:          "tool.result",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     nativeSID,
					Trusted:       true,
					Payload: map[string]any{
						"tool_use_id": callID,
						"tool_name":   toolName,
						"is_error":    isErr,
						"content":     truncateUTF8WithMarker(content, remoteRunMaxEventTextBytes),
					},
					RawPayload: rawLine,
				})
			}

		case "step_finish":
			var sf opencodeRunStepFinishPart
			if json.Unmarshal(ev.Part, &sf) != nil {
				continue
			}
			stepInFlight = false
			stepSeq++
			stepKey := strings.TrimSpace(sf.ID)
			if stepKey == "" {
				stepKey = strings.TrimSpace(sf.MessageID)
			}
			if stepKey == "" {
				stepKey = fmt.Sprintf("step_%d", stepSeq)
			}
			if len(stepKey) > remoteRunMaxIDBytes {
				emitMalformed(fmt.Sprintf("step_finish id length %d exceeds max %d bytes", len(stepKey), remoteRunMaxIDBytes), line)
				continue
			}

			var tc tokenCounts
			if sf.Tokens != nil {
				tc.input = sf.Tokens.Input
				tc.output = sf.Tokens.Output + sf.Tokens.Reasoning
				if sf.Tokens.Cache != nil {
					tc.cacheRead = sf.Tokens.Cache.Read
					tc.cacheWrite5m = sf.Tokens.Cache.Write
				}
				if tc.input > 0 || tc.output > 0 || tc.cacheRead > 0 || tc.cacheWrite5m > 0 {
					sawAnyTokens = true
				}
			}
			if sf.Cost > 0 {
				sawAnyCost = true
			}

			w.mu.Lock()
			turn.sawProgress = true
			if _, exists := turn.usage.stepCosts[stepKey]; !exists && len(turn.usage.stepCosts) >= remoteRunMaxDistinctIDs {
				w.mu.Unlock()
				streamLimitErr = fmt.Errorf("opencode run exceeded max distinct step IDs per turn (%d)", remoteRunMaxDistinctIDs)
				_ = proc.Kill()
				break scanLoop
			}
			prevStepCost := turn.usage.stepCosts[stepKey]
			if sf.Cost > prevStepCost || prevStepCost == 0 {
				if _, exists := turn.usage.stepCosts[stepKey]; !exists || sf.Cost > prevStepCost {
					turn.usage.stepCosts[stepKey] = sf.Cost
				}
			}
			if sf.Tokens != nil {
				if _, exists := turn.usage.stepTokens[stepKey]; !exists && len(turn.usage.stepTokens) >= remoteRunMaxDistinctIDs {
					w.mu.Unlock()
					streamLimitErr = fmt.Errorf("opencode run exceeded max distinct step token IDs per turn (%d)", remoteRunMaxDistinctIDs)
					_ = proc.Kill()
					break scanLoop
				}
				turn.usage.stepTokens[stepKey] = tc
			}
			var sumCost float64
			for _, c := range turn.usage.stepCosts {
				sumCost += c
			}
			deltaCost := sumCost - runningCost
			if deltaCost < 0 {
				deltaCost = 0
			}
			runningCost = sumCost
			w.mu.Unlock()

			if sink != nil && (deltaCost > 0 || sumCost > 0 || sf.Tokens != nil) {
				payload := map[string]any{
					"step_id":        stepKey,
					"cost_usd":       deltaCost,
					"total_cost_usd": sumCost,
				}
				if sf.Tokens != nil {
					payload["input_tokens"] = tc.input
					payload["output_tokens"] = tc.output
					payload["cache_read_tokens"] = tc.cacheRead
				}
				sink.EmitEvent(adapter.Event{
					SchemaVersion: adapter.SchemaVersionC6,
					Timestamp:     a.now(),
					Layer:         adapter.LayerHarness,
					Type:          "usage.step",
					AgentID:       req.AgentID,
					TaskID:        req.TaskID,
					SessionID:     sessionID,
					TurnSeq:       turnSeq,
					Harness:       HarnessID,
					NativeRef:     nativeSID,
					Trusted:       true,
					Payload:       payload,
					RawPayload:    rawLine,
				})
			}

		case "error":
			msg := ""
			if ev.Error != nil {
				msg = strings.TrimSpace(ev.Error.Message)
				if msg == "" {
					msg = strings.TrimSpace(ev.Error.Type)
				}
			}
			if msg == "" {
				msg = "opencode run returned error event"
			}
			msg = truncateUTF8WithMarker(msg, remoteRunMaxErrorBytes)
			w.mu.Lock()
			turn.turnErr = msg
			w.mu.Unlock()
		}
	}
	scanErr := scanner.Err()

	exitCode, waitErr := proc.Wait()
	close(watchStop)
	<-watchDone
	_ = proc.Close()
	<-stderrDone
	select {
	case <-stdinDone:
	case <-time.After(1 * time.Second):
	}

	w.mu.Lock()
	canceled := turn.canceled
	interrupted := turn.interrupted
	turnErr := turn.turnErr
	var stepCostSum float64
	for _, c := range turn.usage.stepCosts {
		stepCostSum += c
	}
	var totalTokens tokenCounts
	for _, tc := range turn.usage.stepTokens {
		totalTokens.input += tc.input
		totalTokens.output += tc.output
		totalTokens.cacheRead += tc.cacheRead
		totalTokens.cacheWrite5m += tc.cacheWrite5m
		totalTokens.cacheWrite1h += tc.cacheWrite1h
	}
	startedAt := turn.startedAt
	providerName := turn.provider
	nativeSID = w.nativeSessionID
	w.mu.Unlock()

	if nativeSID == "" {
		nativeSID = w.sessionKey
	}

	prevTotal, hadPrev, _ := a.cfg.Store.GetCostWatermark(HarnessID, nativeSID)
	curTotalUSD := prevTotal + stepCostSum
	deltaUSD, reset, _ := a.cfg.Store.RecordCumulativeCost(HarnessID, nativeSID, curTotalUSD, a.now())
	if reset && sink != nil {
		sink.EmitEvent(adapter.Event{
			SchemaVersion: adapter.SchemaVersionC6,
			Timestamp:     a.now(),
			Layer:         adapter.LayerHarness,
			Type:          "cost.watermark_reset",
			AgentID:       req.AgentID,
			TaskID:        req.TaskID,
			SessionID:     sessionID,
			TurnSeq:       turnSeq,
			Harness:       HarnessID,
			NativeRef:     nativeSID,
			Trusted:       true,
			Payload: map[string]any{
				"harness":        HarnessID,
				"native_id":      nativeSID,
				"prev_total_usd": prevTotal,
				"cur_total_usd":  curTotalUSD,
				"delta_usd":      deltaUSD,
				"had_prior":      hadPrev,
			},
		})
	}

	latencyMS := a.now().Sub(startedAt).Milliseconds()
	if latencyMS < 0 {
		latencyMS = 0
	}

	killedMidStep := canceled || interrupted || ctx.Err() != nil
	costUntracked := sawAnyTokens && !sawAnyCost
	costUntrackedReason := ""
	if costUntracked {
		costUntrackedReason = "opencode run reported zero cost for non-zero token usage"
	} else if killedMidStep && (stepInFlight || !sawAnyCost) {
		costUntracked = true
		costUntrackedReason = "opencode run terminated mid-step before reporting cost"
	}
	if sawSubagentSpawn {
		costUntracked = true
		if costUntrackedReason == "" {
			costUntrackedReason = "turn spawned subagent(s) whose model cost is not reported in parent stream"
		}
	}

	usageRec := adapter.UsageRecord{
		SchemaVersion:       adapter.SchemaVersionC8,
		CostSource:          adapter.CostSourceAdapter,
		AgentID:             req.AgentID,
		TaskID:              req.TaskID,
		SessionID:           sessionID,
		TurnSeq:             turnSeq,
		InputTokens:         totalTokens.input,
		OutputTokens:        totalTokens.output,
		CacheReadTokens:     totalTokens.cacheRead,
		CacheWrite5mTokens:  totalTokens.cacheWrite5m,
		CacheWrite1hTokens:  totalTokens.cacheWrite1h,
		CostUSD:             deltaUSD,
		CostUntracked:       costUntracked,
		CostUntrackedReason: costUntrackedReason,
		LatencyMS:           latencyMS,
		Harness:             HarnessID,
		Model:               model,
		Provider:            providerName,
	}
	if sink != nil {
		sink.EmitUsage(usageRec)
	}

	cappedReport, truncated := textAcc.Result()

	var (
		status    adapter.TaskStatus
		errText   string
		retErr    error
		endReason string
	)
	switch {
	case sessionMismatchErr != nil:
		status = adapter.TaskFailed
		errText = sessionMismatchErr.Error()
		retErr = sessionMismatchErr
		endReason = "session_id_mismatch"
	case streamLimitErr != nil:
		status = adapter.TaskFailed
		errText = streamLimitErr.Error()
		retErr = streamLimitErr
		endReason = "stream_limit_exceeded"
	case canceled || ctx.Err() != nil:
		status = adapter.TaskCanceled
		if ctx.Err() != nil {
			retErr = ctx.Err()
			errText = ctx.Err().Error()
		} else {
			errText = "turn canceled"
			retErr = context.Canceled
		}
		endReason = "canceled"
	case interrupted:
		status = adapter.TaskFailed
		errText = "interrupted"
		endReason = "interrupted"
	case turnErr != "":
		status = adapter.TaskFailed
		errText = turnErr
		endReason = "error_event"
	case waitErr != nil:
		status = adapter.TaskFailed
		errText = waitErr.Error()
		if s := stderrBuf.String(); s != "" {
			errText += ": " + s
		}
		retErr = waitErr
		endReason = "process_wait_error"
	case exitCode != 0:
		status = adapter.TaskFailed
		errText = fmt.Sprintf("opencode run exited with code %d", exitCode)
		if s := stderrBuf.String(); s != "" {
			errText += ": " + s
		}
		retErr = errors.New(errText)
		endReason = "non_zero_exit"
	case scanErr != nil:
		status = adapter.TaskFailed
		errText = fmt.Sprintf("read opencode run stdout: %v", scanErr)
		retErr = scanErr
		endReason = "stdout_scan_error"
	default:
		status = adapter.TaskCompleted
		endReason = "completed"
	}

	outcome := adapter.TaskOutcome{
		Status:          status,
		Report:          cappedReport,
		ReportTruncated: truncated,
		UsageDelta:      usageRec,
		TurnSeq:         turnSeq,
		NativeSessionID: nativeSID,
		Error:           errText,
	}
	a.emitRemoteTurnEnd(sink, req.AgentID, req.TaskID, sessionID, turnSeq, nativeSID, outcome, endReason)
	return outcome, retErr
}

func (a *Adapter) emitRemoteTurnEnd(sink adapter.EventSink, agentID, taskID, sessionID string, turnSeq int, nativeSID string, outcome adapter.TaskOutcome, reason string) {
	if sink == nil {
		return
	}
	evType := "task.completed"
	payload := map[string]any{
		"status":           string(outcome.Status),
		"report":           outcome.Report,
		"report_truncated": outcome.ReportTruncated,
		"reason":           reason,
	}
	if outcome.Status != adapter.TaskCompleted {
		evType = "task.failed"
		payload["error"] = outcome.Error
	}
	sink.EmitEvent(adapter.Event{
		SchemaVersion: adapter.SchemaVersionC6,
		Timestamp:     a.now(),
		Layer:         adapter.LayerLifecycle,
		Type:          evType,
		AgentID:       agentID,
		TaskID:        taskID,
		SessionID:     sessionID,
		TurnSeq:       turnSeq,
		Harness:       HarnessID,
		NativeRef:     nativeSID,
		Trusted:       true,
		Payload:       payload,
	})
}

func (a *Adapter) stopRemoteWorker(ctx context.Context, w *worker) error {
	w.mu.Lock()
	w.closed = true
	proc := w.activeProc
	turn := w.currentTask
	w.mu.Unlock()

	if proc != nil {
		_ = proc.Kill()
	}
	if turn != nil && turn.finishedCh != nil {
		if ctx != nil {
			select {
			case <-turn.finishedCh:
			case <-ctx.Done():
			}
		} else {
			<-turn.finishedCh
		}
	}

	w.streamCancel()
	w.stopRenewer()
	w.releaseLease()

	a.mu.Lock()
	if a.workers[w.agentID] == w {
		delete(a.workers, w.agentID)
	}
	a.mu.Unlock()

	w.remoteCloseOnce.Do(func() {
		close(w.exitedCh)
	})
	return nil
}
