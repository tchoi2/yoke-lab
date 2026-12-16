package main

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	fakeClaudeVersion     = "2.1.72"
	fakeClaudeRelDir      = "stress_harness"
	fakeClaudeScriptName  = "fake-claude.js"
	fakeClaudePackageJSON = `{
  "name": "yoke-stress-fake-claude",
  "version": "2.1.72",
  "private": true
}
`
)

// fakeClaudeJS is a self-contained pure-ASCII Node.js stream-json replay harness for
// zero-spend Remote Mode B stress testing. It speaks the exact Claude Code stream-json
// protocol over stdin/stdout, persists session history in the allowlisted JSONL path
// ($HOME/.claude/projects/default/<session_id>.jsonl) so Zone 1 SnapshotHarnessHome and
// InitOrRehydrateHarnessHome exercise real conversation continuity across sleep/wake,
// writes deterministic workspace files, and supports interruptible SLEEP_MS delays for
// mid-turn crash-recovery and driver-kill tests.
const fakeClaudeJS = `#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const readline = require('readline');

const args = process.argv.slice(2);
if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write('2.1.72 (Claude Code)\n');
  process.exit(0);
}

let sessionID = '';
let resumed = false;
let model = 'claude-sonnet-4-6';
let permMode = 'bypassPermissions';
let replayUserMessages = false;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--session-id' && i + 1 < args.length) {
    sessionID = args[++i];
  } else if (a === '--resume' && i + 1 < args.length) {
    sessionID = args[++i];
    resumed = true;
  } else if (a === '--model' && i + 1 < args.length) {
    model = args[++i];
  } else if (a === '--permission-mode' && i + 1 < args.length) {
    permMode = args[++i];
  } else if (a === '--replay-user-messages') {
    replayUserMessages = true;
  }
}

if (!sessionID) {
  sessionID = 'stress-' + Date.now();
}

const homeDir = process.env.HOME || '/tmp/.yoke/home';
const sessDir = path.join(homeDir, '.claude', 'projects', 'default');
fs.mkdirSync(sessDir, { recursive: true });
const sessFile = path.join(sessDir, sessionID.replace(/[^A-Za-z0-9._-]/g, '_') + '.jsonl');

function emit(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function extractPromptText(msg) {
  if (!msg) return '';
  if (typeof msg.content === 'string') return msg.content;
  if (Array.isArray(msg.content)) {
    return msg.content
      .filter((p) => p && typeof p.text === 'string')
      .map((p) => p.text)
      .join('\n');
  }
  return '';
}

function safeRelPath(rel) {
  if (!rel || path.isAbsolute(rel)) return '';
  const cleaned = path.posix.normalize(rel.replace(/\\/g, '/'));
  if (!cleaned || cleaned === '.' || cleaned === '..' || cleaned.startsWith('../')) {
    return '';
  }
  return cleaned;
}

function loadPriorEntries() {
  if (!fs.existsSync(sessFile)) return [];
  const raw = fs.readFileSync(sessFile, 'utf8');
  const out = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      out.push(JSON.parse(trimmed));
    } catch (_) {
      // ignore malformed line
    }
  }
  return out;
}

function appendEntry(entry) {
  fs.mkdirSync(sessDir, { recursive: true });
  fs.appendFileSync(sessFile, JSON.stringify(entry) + '\n', { mode: 0o600 });
}

let interrupted = false;
let activeSleepTimer = null;
let activeSleepResolve = null;

function cancelActiveSleep() {
  interrupted = true;
  if (activeSleepTimer) {
    clearTimeout(activeSleepTimer);
    activeSleepTimer = null;
  }
  if (activeSleepResolve) {
    const fn = activeSleepResolve;
    activeSleepResolve = null;
    fn();
  }
}

process.on('SIGINT', cancelActiveSleep);
process.on('SIGTERM', () => {
  cancelActiveSleep();
  process.exit(0);
});

emit({
  type: 'system',
  subtype: 'init',
  session_id: sessionID,
  model: model,
  cwd: process.cwd(),
  permissionMode: permMode,
  resumed: resumed,
});

let cumCost = 0.0;
const queue = [];
let processing = false;
let stdinEnded = false;

async function handleTurn(prompt) {
  interrupted = false;
  if (replayUserMessages) {
    emit({
      type: 'user',
      session_id: sessionID,
      message: { role: 'user', content: prompt },
    });
  }

  const prior = loadPriorEntries();
  const tokens = prompt.split(/\s+/).filter(Boolean);
  let marker = '';
  let sleepMS = 0;
  const writes = [];
  const checkFiles = [];
  let checkHistory = false;

  for (const tok of tokens) {
    if (tok.startsWith('MARKER:')) {
      marker = tok.slice('MARKER:'.length);
    } else if (tok.startsWith('SLEEP_MS:')) {
      const n = parseInt(tok.slice('SLEEP_MS:'.length), 10);
      if (Number.isFinite(n) && n > 0 && n <= 60000) {
        sleepMS = n;
      }
    } else if (tok.startsWith('WRITE:')) {
      const rest = tok.slice('WRITE:'.length);
      const sep = rest.indexOf(':');
      if (sep > 0) {
        writes.push({ rel: rest.slice(0, sep), content: rest.slice(sep + 1) });
      }
    } else if (tok.startsWith('CHECK_FILES:')) {
      const list = tok.slice('CHECK_FILES:'.length).split(',').filter(Boolean);
      for (const item of list) checkFiles.push(item);
    } else if (tok === 'CHECK_HISTORY') {
      checkHistory = true;
    }
  }

  const replyParts = [];
  if (marker) {
    replyParts.push('ACK:' + marker);
  }
  replyParts.push('RESUMED:' + (resumed ? 'true' : 'false'));

  if (checkHistory) {
    const priorMarkers = prior.map((e) => e.marker).filter(Boolean);
    replyParts.push('HISTORY_COUNT=' + prior.length);
    replyParts.push('HISTORY_MARKERS=' + (priorMarkers.length > 0 ? priorMarkers.join(',') : 'NONE'));
  }

  if (checkFiles.length > 0) {
    const missing = [];
    let okCount = 0;
    for (const rawRel of checkFiles) {
      const rel = safeRelPath(rawRel);
      if (!rel || !fs.existsSync(rel)) {
        missing.push(rawRel);
      } else {
        const body = fs.readFileSync(rel, 'utf8').trim();
        if (body.length === 0) {
          missing.push(rawRel + '(empty)');
        } else {
          okCount++;
        }
      }
    }
    replyParts.push('FILES_OK=' + okCount);
    replyParts.push('FILES_MISSING=' + (missing.length > 0 ? missing.join(',') : 'NONE'));
  }

  for (const w of writes) {
    const rel = safeRelPath(w.rel);
    if (!rel) continue;
    const parent = path.dirname(rel);
    if (parent && parent !== '.') {
      fs.mkdirSync(parent, { recursive: true });
    }
    fs.writeFileSync(rel, w.content + '\n', { mode: 0o644 });
    replyParts.push('WROTE:' + rel);
  }

  appendEntry({
    role: 'user',
    marker: marker,
    ts: new Date().toISOString(),
  });

  if (sleepMS > 0 && !interrupted) {
    await new Promise((resolve) => {
      activeSleepResolve = resolve;
      activeSleepTimer = setTimeout(() => {
        activeSleepTimer = null;
        activeSleepResolve = null;
        resolve();
      }, sleepMS);
    });
  }

  cumCost += 0.0001;
  const text = replyParts.join(' ');
  emit({
    type: 'assistant',
    session_id: sessionID,
    message: {
      id: 'msg_' + Date.now(),
      role: 'assistant',
      model: model,
      usage: { input_tokens: 32, output_tokens: 16 },
      content: [{ type: 'text', text: text }],
    },
  });
  emit({
    type: 'result',
    subtype: interrupted ? 'error_during_execution' : 'success',
    is_error: interrupted,
    result: text,
    session_id: sessionID,
    duration_ms: sleepMS > 0 ? sleepMS : 5,
    duration_api_ms: 5,
    total_cost_usd: Number(cumCost.toFixed(6)),
    usage: { input_tokens: 32, output_tokens: 16 },
  });
}

async function drainQueue() {
  if (processing) return;
  processing = true;
  try {
    while (queue.length > 0) {
      const prompt = queue.shift();
      await handleTurn(prompt);
    }
  } finally {
    processing = false;
    if (stdinEnded && queue.length === 0) {
      process.exit(0);
    }
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let frame;
  try {
    frame = JSON.parse(trimmed);
  } catch (_) {
    return;
  }
  if (frame.type === 'control_request') {
    const req = frame.request || {};
    if (req.subtype === 'interrupt') {
      cancelActiveSleep();
      emit({
        type: 'control_response',
        response: {
          subtype: 'success',
          request_id: frame.request_id || '',
        },
      });
    }
    return;
  }
  if (frame.type === 'user') {
    queue.push(extractPromptText(frame.message));
    void drainQueue();
  }
});

rl.on('close', () => {
  stdinEnded = true;
  if (!processing && queue.length === 0) {
    process.exit(0);
  }
});
`

// writeFakeClaudePackage materializes package.json + fake-claude.js (0755) into dir
// and returns the path to fake-claude.js.
func writeFakeClaudePackage(dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir fake claude dir: %w", err)
	}
	pkgPath := filepath.Join(dir, "package.json")
	if err := os.WriteFile(pkgPath, []byte(fakeClaudePackageJSON), 0o644); err != nil {
		return "", fmt.Errorf("write fake claude package.json: %w", err)
	}
	scriptPath := filepath.Join(dir, fakeClaudeScriptName)
	if err := os.WriteFile(scriptPath, []byte(fakeClaudeJS), 0o755); err != nil {
		return "", fmt.Errorf("write fake claude script: %w", err)
	}
	return scriptPath, nil
}
