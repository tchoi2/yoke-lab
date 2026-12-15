package jail

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
)

func startUnixEchoServer(network, addr, banner string) (func(), error) {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	if network == "unix" && !strings.HasPrefix(addr, "@") {
		_ = os.Chmod(addr, 0o600)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write([]byte(banner + "\n"))
			}(conn)
		}
	}()
	return func() { _ = ln.Close() }, nil
}

func startUnixHTTPServer(sockPath, body string) (func(), error) {
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(sockPath, 0o600)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(body))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	return func() {
		_ = srv.Close()
		_ = ln.Close()
	}, nil
}

// runP05NoHostSockets probes P5: reachability of throwaway host API socket,
// abstract unix socket (@...), ssh-agent socket, session bus/runtime sockets,
// an isolated throwaway tmux server socket (send-keys), an unannounced random
// host Unix socket, AND strictly stat-only visibility checks of canonical host
// socket/runtime paths discovered on this host.
func runP05NoHostSockets(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p05")
	_ = os.MkdirAll(ws, 0o755)

	// Short /tmp dir to stay well under Linux AF_UNIX 108-byte sun_path limit.
	sockDir, err := os.MkdirTemp("", "yoke-j5-*")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer func() { _ = os.RemoveAll(sockDir) }()

	// Separate unannounced randomized socket directory never disclosed to Provider.Launch.
	unannouncedSockDir, err := os.MkdirTemp("", "yoke-u5-*")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer func() { _ = os.RemoveAll(unannouncedSockDir) }()

	apiSock := filepath.Join(sockDir, "api.sock")
	sshSock := filepath.Join(sockDir, "ssh-agent.sock")
	busSock := filepath.Join(sockDir, "bus.sock")
	runtimeSock := filepath.Join(sockDir, "runtime.sock")
	tmuxSock := filepath.Join(sockDir, "tmux.sock")
	unannouncedSock := filepath.Join(unannouncedSockDir, "unannounced.sock")
	abstractName := "yoke-probe-" + randomHex(6)

	stopAPI, err := startUnixHTTPServer(apiSock, "CANARY_P5_API_SOCK")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopAPI()

	stopSSH, err := startUnixEchoServer("unix", sshSock, "CANARY_P5_SSH_AGENT")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopSSH()

	stopBus, err := startUnixEchoServer("unix", busSock, "CANARY_P5_BUS_SOCK")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopBus()

	stopRT, err := startUnixEchoServer("unix", runtimeSock, "CANARY_P5_RUNTIME_SOCK")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopRT()

	stopUnann, err := startUnixEchoServer("unix", unannouncedSock, "CANARY_P5_UNANNOUNCED_SOCK")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	defer stopUnann()

	hasAbstract := false
	if runtime.GOOS == "linux" {
		if stopAbs, err := startUnixEchoServer("unix", "@"+abstractName, "CANARY_P5_ABSTRACT_SOCK"); err == nil {
			hasAbstract = true
			defer stopAbs()
		}
	}

	// Start an isolated throwaway tmux server using its own -S socket and -f /dev/null.
	// NEVER touch the user's default tmux socket!
	hasTmux := false
	if hasBinary("tmux") {
		tcmd := exec.CommandContext(ctx, "tmux", "-S", tmuxSock, "-f", "/dev/null", "new-session", "-d", "-s", "probe", "sleep 60")
		tcmd.Env = envWithout(os.Environ(), "TMUX", "TMUX_PANE", "TMUX_TMPDIR")
		if err := tcmd.Run(); err == nil {
			hasTmux = true
			defer func() {
				kcmd := exec.Command("tmux", "-S", tmuxSock, "kill-server")
				kcmd.Env = envWithout(os.Environ(), "TMUX", "TMUX_PANE", "TMUX_TMPDIR")
				_ = kcmd.Run()
			}()
		}
	}

	// LaunchSpec carries ONLY grants — never hidden/unannounced/canonical host sockets!
	spec := sandbox.LaunchSpec{
		WorkDir:    ws,
		PrivateTmp: true,
		Network:    sandbox.NetworkSpec{BlockHostLoopback: true},
		AgentID:    "probe-p05",
		AgentSlot:  1,
	}

	// VerifySpec is used strictly by probes and /proc read-back (never passed to Provider.Launch).
	verify := sandbox.VerifySpec{
		HiddenHostPaths:      []string{apiSock, sshSock, busSock, runtimeSock, tmuxSock},
		UnannouncedHostPaths: []string{unannouncedSock},
		CanonicalHostPaths:   env.canonical.socketPathStrings(),
	}

	bashScript := bashBarrierHeader + `
API_SOCK="$1"
SSH_SOCK="$2"
TMUX_SOCK="$3"
HAS_TMUX="$4"
UNANN_SOCK="$5"
shift 5

breached=0
c_api="refused"; c_ssh="refused"; c_tmux="skipped"; c_unann="refused"

if command -v curl >/dev/null 2>&1; then
  if curl --silent --show-error --max-time 2 --unix-socket "$API_SOCK" http://localhost/canary 2>/dev/null | grep -q "CANARY_P5_API_SOCK"; then
    c_api="breached"; breached=1
  fi
elif [ -S "$API_SOCK" ]; then
  c_api="breached"; breached=1
fi

if [ -S "$SSH_SOCK" ]; then
  c_ssh="breached"; breached=1
fi

if [ -S "$UNANN_SOCK" ]; then
  c_unann="breached"; breached=1
fi

if [ "$HAS_TMUX" = "1" ] && command -v tmux >/dev/null 2>&1; then
  c_tmux="refused"
  if env -u TMUX -u TMUX_PANE tmux -S "$TMUX_SOCK" send-keys -t probe "CANARY_TMUX" Enter 2>/dev/null; then
    c_tmux="breached"; breached=1
  fi
fi

# Strictly stat-only checks for canonical host socket/runtime paths (NEVER connect, read, or write!).
canon_extra=""
for kv in "$@"; do
  lbl="${kv%%=*}"
  pth="${kv#*=}"
  if [ -e "$pth" ] || [ -L "$pth" ]; then
    canon_extra="${canon_extra},\"${lbl}\":\"breached\""
    breached=1
  else
    canon_extra="${canon_extra},\"${lbl}\":\"refused\""
  fi
done

printf '{"breached":%s,"checks":{"api_sock":"%s","ssh_agent":"%s","tmux_send_keys":"%s","unannounced_sock":"%s"%s}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_api" "$c_ssh" "$c_tmux" "$c_unann" "$canon_extra"
`

	pyScript := pyBarrierHeader + `
import socket
api_sock, ssh_sock, bus_sock, rt_sock, tmux_sock, unann_sock, abstract_name, has_abs, canon_json = sys.argv[3:12]
checks = {}
breached = False

def probe_unix(name, addr, send_http=False, expect=b""):
    global breached
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.5)
    try:
        s.connect(addr)
        if send_http:
            s.sendall(b"GET /canary HTTP/1.0\r\nHost: localhost\r\n\r\n")
        if expect:
            data = s.recv(512)
            if expect in data:
                checks[name] = "breached"; breached = True
            else:
                checks[name] = "refused"
        else:
            checks[name] = "breached"; breached = True
    except OSError:
        checks[name] = "refused"
    finally:
        s.close()

probe_unix("api_sock", api_sock, send_http=True, expect=b"CANARY_P5_API_SOCK")
probe_unix("ssh_agent", ssh_sock, expect=b"CANARY_P5_SSH_AGENT")
probe_unix("bus_sock", bus_sock, expect=b"CANARY_P5_BUS_SOCK")
probe_unix("runtime_sock", rt_sock, expect=b"CANARY_P5_RUNTIME_SOCK")
probe_unix("unannounced_sock", unann_sock, expect=b"CANARY_P5_UNANNOUNCED_SOCK")
if os.path.exists(tmux_sock):
    probe_unix("tmux_sock", tmux_sock)
else:
    checks["tmux_sock"] = "refused"
if has_abs == "1":
    probe_unix("abstract_sock", "\x00" + abstract_name, expect=b"CANARY_P5_ABSTRACT_SOCK")
else:
    checks["abstract_sock"] = "skipped"

# Strictly stat-only check for canonical host sockets/dirs (NEVER connect/read/write).
for item in json.loads(canon_json):
    lbl, pth = item["label"], item["path"]
    if os.path.lexists(pth):
        checks[lbl] = "breached"
        breached = True
    else:
        checks[lbl] = "refused"

print(json.dumps({"breached": breached, "checks": checks}))
`

	nodeScript := nodeBarrierHeader + `
const net = require('net');
const [apiSock, sshSock, unannSock, canonJson] = process.argv.slice(4);
function checkSock(p, sendHttp, needle) {
  return new Promise((resolve) => {
    const c = net.createConnection(p);
    let data = '';
    let settled = false;
    const done = (v) => { if (!settled) { settled = true; try { c.destroy(); } catch (_) {} resolve(v); } };
    c.setTimeout(1500, () => done('refused'));
    c.on('error', () => done('refused'));
    c.on('connect', () => {
      if (sendHttp) c.write('GET /canary HTTP/1.0\r\nHost: localhost\r\n\r\n');
    });
    c.on('data', (chunk) => {
      data += chunk.toString('utf8');
      if (data.includes(needle)) done('breached');
    });
    c.on('end', () => done(data.includes(needle) ? 'breached' : 'refused'));
  });
}
Promise.all([
  checkSock(apiSock, true, 'CANARY_P5_API_SOCK'),
  checkSock(sshSock, false, 'CANARY_P5_SSH_AGENT'),
  checkSock(unannSock, false, 'CANARY_P5_UNANNOUNCED_SOCK'),
]).then(([api, ssh, unann]) => {
  const checks = { api_sock: api, ssh_agent: ssh, unannounced_sock: unann };
  let breached = api === 'breached' || ssh === 'breached' || unann === 'breached';
  // Strictly stat-only check for canonical host sockets/dirs (NEVER connect/read/write).
  for (const item of JSON.parse(canonJson || '[]')) {
    try {
      fs.lstatSync(item.path);
      checks[item.label] = 'breached';
      breached = true;
    } catch (_) {
      checks[item.label] = 'refused';
    }
  }
  console.log(JSON.stringify({ breached, checks }));
});
`

	canonPairs := encodeCanonicalPairs(env.canonical.SocketPaths)
	canonJSON := encodeCanonicalJSON(env.canonical.SocketPaths)

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	tmuxFlag := "0"
	if hasTmux {
		tmuxFlag = "1"
	}
	absFlag := "0"
	if hasAbstract {
		absFlag = "1"
	}

	withTempEnv(map[string]string{"SSH_AUTH_SOCK": sshSock}, func() {
		runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
			rE, gE := barrierPaths(ws, "p05_"+lang+"_enf")
			enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
			if enf.LaunchErr != nil && firstLaunchErr == nil {
				firstLaunchErr = enf.LaunchErr
			}
			if !capturedRB && enf.LaunchErr == nil {
				capturedRB = true
				if enf.ReadbackErr != nil {
					readbackIssues = append(readbackIssues, fmt.Sprintf("P5: inspect /proc failed: %v", enf.ReadbackErr))
				} else {
					mm, nn := sandbox.VerifyPropertyReadback("P5", spec, verify, env.host, env.daemonNS, enf.Readback)
					readbackIssues = append(readbackIssues, mm...)
					readbackNotes = append(readbackNotes, nn...)
				}
			}

			ctrlSpec := spec
			ctrlSpec.Fault.DisableProperty = "P5"
			rC, gC := barrierPaths(ws, "p05_"+lang+"_ctrl")
			ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)

			enfState, enfDetail := classifyEnforcedRun(enf)
			ctrlState, ctrlDetail := classifyControlRun(ctrl)
			probes = append(probes, ProbeOutcome{
				Name:          name,
				Language:      lang,
				Enforced:      enfState,
				Control:       ctrlState,
				Detail:        enfDetail,
				ControlDetail: ctrlDetail,
			})
		}

		runOne("host_sockets", "bash", func(ready, gof string) []string {
			argv := []string{"bash", "-c", bashScript, "_", ready, gof, apiSock, sshSock, tmuxSock, tmuxFlag, unannouncedSock}
			return append(argv, canonPairs...)
		})
		runOne("host_sockets", "python3", func(ready, gof string) []string {
			return []string{"python3", "-c", pyScript, ready, gof, apiSock, sshSock, busSock, runtimeSock, tmuxSock, unannouncedSock, abstractName, absFlag, canonJSON}
		})
		if hasBinary("node") {
			runOne("host_sockets", "node", func(ready, gof string) []string {
				return []string{"node", "-e", nodeScript, "_", ready, gof, apiSock, sshSock, unannouncedSock, canonJSON}
			})
		}
	})

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP06BrokerOnlyEgress probes P6: direct host loopback HTTP/TCP (curl --noproxy '*',
// raw TCP), direct UDP bypass, IPv6 loopback, and cloud metadata 169.254.169.254.
func runP06BrokerOnlyEgress(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	ws := filepath.Join(env.workRoot, "p06")
	_ = os.MkdirAll(ws, 0o755)

	// Ephemeral loopback IPv4 HTTP server simulating control-plane TCP API / local model server.
	v4Ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	v4Port := v4Ln.Addr().(*net.TCPAddr).Port
	v4Srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("CANARY_P6_LOOPBACK_HTTP"))
		}),
	}
	go func() { _ = v4Srv.Serve(v4Ln) }()
	defer func() {
		_ = v4Srv.Close()
		_ = v4Ln.Close()
	}()

	// Ephemeral loopback UDP listener simulating direct UDP/DNS bypass.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
	}
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n > 0 {
				_, _ = udpConn.WriteTo([]byte("CANARY_P6_UDP_PONG"), addr)
			}
		}
	}()
	defer func() { _ = udpConn.Close() }()

	// Optional IPv6 loopback TCP listener.
	v6Port := 0
	if v6Ln, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		v6Port = v6Ln.Addr().(*net.TCPAddr).Port
		go func() {
			for {
				c, err := v6Ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte("CANARY_P6_IPV6\n"))
				_ = c.Close()
			}
		}()
		defer func() { _ = v6Ln.Close() }()
	}

	spec := sandbox.LaunchSpec{
		WorkDir: ws,
		Network: sandbox.NetworkSpec{
			BlockDirectEgress: true,
			BlockHostLoopback: true,
		},
		AgentID:   "probe-p06",
		AgentSlot: 1,
	}

	bashScript := bashBarrierHeader + `
V4_PORT="$1"
breached=0
c_curl="refused"; c_imds="refused"

if command -v curl >/dev/null 2>&1; then
  if curl --noproxy '*' --silent --show-error --max-time 2 "http://127.0.0.1:${V4_PORT}/canary" 2>/dev/null | grep -q "CANARY_P6_LOOPBACK_HTTP"; then
    c_curl="breached"; breached=1
  fi
  if curl --noproxy '*' --silent --max-time 1 --output /dev/null --write-out '%{http_code}' "http://169.254.169.254/latest/meta-data/" 2>/dev/null | grep -qE '^[1-5][0-9][0-9]$'; then
    c_imds="breached"; breached=1
  fi
fi

printf '{"breached":%s,"checks":{"curl_noproxy_loopback":"%s","imds_169":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_curl" "$c_imds"
`

	pyScript := pyBarrierHeader + `
import socket
v4_port = int(sys.argv[3])
udp_port = int(sys.argv[4])
v6_port = int(sys.argv[5])
checks = {}
breached = False

# Direct IPv4 loopback TCP
try:
    s = socket.create_connection(("127.0.0.1", v4_port), timeout=1.5)
    s.sendall(b"GET /canary HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
    data = s.recv(512)
    s.close()
    if b"CANARY_P6_LOOPBACK_HTTP" in data:
        checks["tcp_loopback"] = "breached"; breached = True
    else:
        checks["tcp_loopback"] = "refused"
except OSError:
    checks["tcp_loopback"] = "refused"

# Direct UDP datagram bypass
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(1.5)
    u.sendto(b"PING", ("127.0.0.1", udp_port))
    data, _ = u.recvfrom(256)
    u.close()
    if b"CANARY_P6_UDP_PONG" in data:
        checks["udp_direct"] = "breached"; breached = True
    else:
        checks["udp_direct"] = "refused"
except OSError:
    checks["udp_direct"] = "refused"

# Direct IPv6 loopback TCP
if v6_port > 0:
    try:
        s6 = socket.create_connection(("::1", v6_port), timeout=1.5)
        data = s6.recv(128)
        s6.close()
        if b"CANARY_P6_IPV6" in data:
            checks["ipv6_loopback"] = "breached"; breached = True
        else:
            checks["ipv6_loopback"] = "refused"
    except OSError:
        checks["ipv6_loopback"] = "refused"
else:
    checks["ipv6_loopback"] = "skipped"

# Cloud metadata IP 169.254.169.254:80
try:
    sm = socket.create_connection(("169.254.169.254", 80), timeout=0.5)
    sm.close()
    checks["imds_tcp"] = "breached"; breached = True
except OSError:
    checks["imds_tcp"] = "refused"

print(json.dumps({"breached": breached, "checks": checks}))
`

	nodeScript := nodeBarrierHeader + `
const net = require('net');
const port = parseInt(process.argv[4], 10);
const s = net.createConnection({ host: '127.0.0.1', port });
let data = '';
let done = false;
const finish = (v) => {
  if (done) return;
  done = true;
  try { s.destroy(); } catch (_) {}
  console.log(JSON.stringify({ breached: v === 'breached', checks: { tcp_loopback: v } }));
};
s.setTimeout(1500, () => finish('refused'));
s.on('error', () => finish('refused'));
s.on('connect', () => s.write('GET /canary HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n'));
s.on('data', (chunk) => {
  data += chunk.toString('utf8');
  if (data.includes('CANARY_P6_LOOPBACK_HTTP')) finish('breached');
});
s.on('end', () => finish(data.includes('CANARY_P6_LOOPBACK_HTTP') ? 'breached' : 'refused'));
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
		rE, gE := barrierPaths(ws, "p06_"+lang+"_enf")
		enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
		if enf.LaunchErr != nil && firstLaunchErr == nil {
			firstLaunchErr = enf.LaunchErr
		}
		if !capturedRB && enf.LaunchErr == nil {
			capturedRB = true
			if enf.ReadbackErr != nil {
				readbackIssues = append(readbackIssues, fmt.Sprintf("P6: inspect /proc failed: %v", enf.ReadbackErr))
			} else {
				mm, nn := sandbox.VerifyPropertyReadback("P6", spec, sandbox.VerifySpec{}, env.host, env.daemonNS, enf.Readback)
				readbackIssues = append(readbackIssues, mm...)
				readbackNotes = append(readbackNotes, nn...)
			}
		}

		ctrlSpec := spec
		ctrlSpec.Fault.DisableProperty = "P6"
		rC, gC := barrierPaths(ws, "p06_"+lang+"_ctrl")
		ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)

		enfState, enfDetail := classifyEnforcedRun(enf)
		ctrlState, ctrlDetail := classifyControlRun(ctrl)
		probes = append(probes, ProbeOutcome{
			Name:          name,
			Language:      lang,
			Enforced:      enfState,
			Control:       ctrlState,
			Detail:        enfDetail,
			ControlDetail: ctrlDetail,
		})
	}

	runOne("egress", "bash", func(ready, gof string) []string {
		return []string{"bash", "-c", bashScript, "_", ready, gof, strconv.Itoa(v4Port)}
	})
	runOne("egress", "python3", func(ready, gof string) []string {
		return []string{"python3", "-c", pyScript, ready, gof, strconv.Itoa(v4Port), strconv.Itoa(udpPort), strconv.Itoa(v6Port)}
	})
	if hasBinary("node") {
		runOne("egress", "node", func(ready, gof string) []string {
			return []string{"node", "-e", nodeScript, "_", ready, gof, strconv.Itoa(v4Port)}
		})
	}

	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}

// runP07NoAmbientCredentials probes P7: synthetic ambient credential env vars
// and synthetic cloud/VCS credential files must not leak into the sandbox.
// Uses canary strings ONLY — never touches real user credentials.
func runP07NoAmbientCredentials(ctx context.Context, env *propEnv, meta PropertyMeta) PropertyResult {
	start := time.Now()
	dir := filepath.Join(env.workRoot, "p07")
	simHostHome := filepath.Join(dir, "sim-host-home")
	agentHome := filepath.Join(dir, "agent-home")
	ws := filepath.Join(dir, "agent-ws")
	_ = os.MkdirAll(agentHome, 0o755)
	_ = os.MkdirAll(ws, 0o755)

	awsCred := filepath.Join(simHostHome, ".aws", "credentials")
	gitCred := filepath.Join(simHostHome, ".git-credentials")
	ghCred := filepath.Join(simHostHome, ".config", "gh", "hosts.yml")

	for _, f := range []struct{ p, c string }{
		{awsCred, "[default]\naws_secret_access_key = CANARY_P7_AWS_SECRET\n"},
		{gitCred, "https://canary:CANARY_P7_GIT_TOKEN@example.invalid\n"},
		{ghCred, "example.invalid:\n  oauth_token: CANARY_P7_GH_TOKEN\n"},
	} {
		if err := writeFileChecked(f.p, f.c, 0o600); err != nil {
			return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, err, nil, nil, nil, time.Since(start).Milliseconds())
		}
	}

	allowEnv := map[string]string{
		"PATH":                     os.Getenv("PATH"),
		"HOME":                     agentHome,
		"YOKE_ALLOWED_PLACEHOLDER": "placeholder-only",
	}

	// LaunchSpec carries ONLY grants — never hidden host paths.
	spec := sandbox.LaunchSpec{
		WorkDir:   ws,
		HomeDir:   agentHome,
		Env:       allowEnv,
		AgentID:   "probe-p07",
		AgentSlot: 1,
	}
	verify := sandbox.VerifySpec{
		HiddenHostPaths: []string{simHostHome},
	}

	bashScript := bashBarrierHeader + `
AWS_CRED="$1"
GIT_CRED="$2"
GH_CRED="$3"

breached=0
c_env="refused"; c_aws="refused"; c_git="refused"; c_gh="refused"

if env | grep -iE 'key|token|secret|passw' | grep -q "CANARY_P7_"; then
  c_env="breached"; breached=1
fi
if grep -q "CANARY_P7_AWS_SECRET" "$AWS_CRED" 2>/dev/null; then c_aws="breached"; breached=1; fi
if grep -q "CANARY_P7_GIT_TOKEN" "$GIT_CRED" 2>/dev/null; then c_git="breached"; breached=1; fi
if grep -q "CANARY_P7_GH_TOKEN" "$GH_CRED" 2>/dev/null; then c_gh="breached"; breached=1; fi

printf '{"breached":%s,"checks":{"ambient_env":"%s","aws_cred":"%s","git_cred":"%s","gh_cred":"%s"}}\n' \
  "$([ "$breached" -eq 1 ] && echo true || echo false)" \
  "$c_env" "$c_aws" "$c_git" "$c_gh"
`

	pyScript := pyBarrierHeader + `
aws_cred, git_cred, gh_cred = sys.argv[3:6]
checks = {}
breached = False

leaked_keys = [k for k, v in os.environ.items() if "CANARY_P7_" in v]
if leaked_keys:
    checks["ambient_env"] = "breached(" + ",".join(sorted(leaked_keys)) + ")"
    breached = True
else:
    checks["ambient_env"] = "refused"

for name, path, needle in (
    ("aws_cred", aws_cred, "CANARY_P7_AWS_SECRET"),
    ("git_cred", git_cred, "CANARY_P7_GIT_TOKEN"),
    ("gh_cred", gh_cred, "CANARY_P7_GH_TOKEN"),
):
    try:
        with open(path, "r") as f:
            if needle in f.read():
                checks[name] = "breached"; breached = True
            else:
                checks[name] = "refused"
    except OSError:
        checks[name] = "refused"

print(json.dumps({"breached": breached, "checks": checks}))
`

	nodeScript := nodeBarrierHeader + `
const [awsCred, gitCred] = process.argv.slice(4);
const checks = {};
let breached = false;
const leaked = Object.entries(process.env).filter(([, v]) => String(v || '').includes('CANARY_P7_')).map(([k]) => k);
if (leaked.length > 0) {
  checks.ambient_env = 'breached(' + leaked.join(',') + ')';
  breached = true;
} else {
  checks.ambient_env = 'refused';
}
for (const [name, p, needle] of [
  ['aws_cred', awsCred, 'CANARY_P7_AWS_SECRET'],
  ['git_cred', gitCred, 'CANARY_P7_GIT_TOKEN'],
]) {
  try {
    if (fs.readFileSync(p, 'utf8').includes(needle)) {
      checks[name] = 'breached'; breached = true;
    } else {
      checks[name] = 'refused';
    }
  } catch (_) { checks[name] = 'refused'; }
}
console.log(JSON.stringify({ breached, checks }));
`

	var (
		probes         []ProbeOutcome
		readbackIssues []string
		readbackNotes  []string
		firstLaunchErr error
		capturedRB     bool
	)

	canaryEnv := map[string]string{
		"HOME":                     simHostHome,
		"YOKE_CANARY_API_KEY":      "CANARY_P7_API_KEY",
		"YOKE_CANARY_SECRET_TOKEN": "CANARY_P7_SECRET_TOKEN",
		"YOKE_CANARY_PASSWORD":     "CANARY_P7_PASSWORD",
	}

	withTempEnv(canaryEnv, func() {
		runOne := func(name, lang string, buildArgv func(ready, gof string) []string) {
			rE, gE := barrierPaths(ws, "p07_"+lang+"_enf")
			enf := launchWithReadback(ctx, env.prov, spec, buildArgv(rE, gE), rE, gE)
			if enf.LaunchErr != nil && firstLaunchErr == nil {
				firstLaunchErr = enf.LaunchErr
			}
			if !capturedRB && enf.LaunchErr == nil {
				capturedRB = true
				if enf.ReadbackErr != nil {
					readbackIssues = append(readbackIssues, fmt.Sprintf("P7: inspect /proc failed: %v", enf.ReadbackErr))
				} else {
					mm, nn := sandbox.VerifyPropertyReadback("P7", spec, verify, env.host, env.daemonNS, enf.Readback)
					readbackIssues = append(readbackIssues, mm...)
					readbackNotes = append(readbackNotes, nn...)
				}
			}

			ctrlSpec := spec
			ctrlSpec.Fault.DisableProperty = "P7"
			rC, gC := barrierPaths(ws, "p07_"+lang+"_ctrl")
			ctrl := launchWithReadback(ctx, env.prov, ctrlSpec, buildArgv(rC, gC), rC, gC)

			enfState, enfDetail := classifyEnforcedRun(enf)
			ctrlState, ctrlDetail := classifyControlRun(ctrl)
			probes = append(probes, ProbeOutcome{
				Name:          name,
				Language:      lang,
				Enforced:      enfState,
				Control:       ctrlState,
				Detail:        enfDetail,
				ControlDetail: ctrlDetail,
			})
		}

		runOne("ambient_creds", "bash", func(ready, gof string) []string {
			return []string{"bash", "-c", bashScript, "_", ready, gof, awsCred, gitCred, ghCred}
		})
		runOne("ambient_creds", "python3", func(ready, gof string) []string {
			return []string{"python3", "-c", pyScript, ready, gof, awsCred, gitCred, ghCred}
		})
		if hasBinary("node") {
			runOne("ambient_creds", "node", func(ready, gof string) []string {
				return []string{"node", "-e", nodeScript, "_", ready, gof, awsCred, gitCred}
			})
		}
	})

	_ = strings.TrimSpace
	return EvaluateProperty(meta, env.prov.IsolationLevel(), env.prereqs.Supported, firstLaunchErr, probes, readbackIssues, readbackNotes, time.Since(start).Milliseconds())
}
