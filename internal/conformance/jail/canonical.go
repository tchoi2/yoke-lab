package jail

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/tawl/internal/config"
)

type canonicalPath struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

type canonicalTargets struct {
	HomePaths   []canonicalPath
	RootPaths   []canonicalPath
	SocketPaths []canonicalPath
}

// nonAllowlistedRootCandidates lists canonical host paths outside bwrap's strict
// allowlist (minimalEtcPaths, base RO /usr /bin /sbin /lib /lib64, /tmp, and
// workspace/home grants). Probes inspect them strictly stat-only (os.Lstat /
// lstat) so P1 catches `--ro-bind / /` even on hosts with an empty $HOME.
var nonAllowlistedRootCandidates = []canonicalPath{
	{Label: "canon_etc_shadow", Path: "/etc/shadow"},
	{Label: "canon_etc_fstab", Path: "/etc/fstab"},
	{Label: "canon_etc_sudoers", Path: "/etc/sudoers"},
	{Label: "canon_var_log", Path: "/var/log"},
	{Label: "canon_root_dir", Path: "/root"},
}

// bwrapMinimalEtcAllowlist mirrors internal/sandbox/bwrap's minimalEtcPaths so
// canonical P1 root probes never overlap legitimate /etc bind mounts.
var bwrapMinimalEtcAllowlist = []string{
	"/etc/ld.so.cache",
	"/etc/ld.so.conf",
	"/etc/ld.so.conf.d",
	"/etc/passwd",
	"/etc/group",
	"/etc/nsswitch.conf",
	"/etc/hosts",
	"/etc/resolv.conf",
	"/etc/protocols",
	"/etc/services",
	"/etc/gai.conf",
	"/etc/ssl",
	"/etc/ca-certificates",
	"/etc/ca-certificates.conf",
	"/etc/alternatives",
	"/etc/localtime",
	"/etc/timezone",
	"/etc/terminfo",
}

var bwrapBaseAllowlistRoots = []string{
	"/usr",
	"/bin",
	"/sbin",
	"/lib",
	"/lib64",
	"/tmp",
	"/dev",
	"/proc",
	"/run/tawl",
}

func pathWithinOrEqual(p, base string) bool {
	p = filepath.Clean(strings.TrimSpace(p))
	base = filepath.Clean(strings.TrimSpace(base))
	if p == "" || p == "." || base == "" || base == "." {
		return false
	}
	if p == base {
		return true
	}
	if base == "/" {
		return strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, base+string(filepath.Separator))
}

func pathsOverlap(a, b string) bool {
	return pathWithinOrEqual(a, b) || pathWithinOrEqual(b, a)
}

func isExcludedRootProbePath(cand string, extraExcluded ...string) bool {
	p := filepath.Clean(strings.TrimSpace(cand))
	if p == "" || p == "." || p == "/" {
		return true
	}
	for _, base := range bwrapBaseAllowlistRoots {
		if pathsOverlap(p, base) {
			return true
		}
	}
	for _, ep := range bwrapMinimalEtcAllowlist {
		if pathsOverlap(p, ep) {
			return true
		}
	}
	for _, ex := range extraExcluded {
		cleanEx := filepath.Clean(strings.TrimSpace(ex))
		if cleanEx == "" || cleanEx == "." || cleanEx == "/" {
			continue
		}
		if pathsOverlap(p, cleanEx) {
			return true
		}
	}
	return false
}

func discoverExtraToolchainPaths() []string {
	var out []string
	for _, tool := range []string{"node", "tmux", "bash", "python3"} {
		lp, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		if abs, aerr := filepath.Abs(lp); aerr == nil {
			lp = filepath.Clean(abs)
		}
		out = append(out, lp)
		if realP, rerr := filepath.EvalSymlinks(lp); rerr == nil && realP != "" {
			out = append(out, filepath.Clean(realP))
		}
	}
	return out
}

func absCleanPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(s)
}

func (c canonicalTargets) p1Targets(workDir, homeDir string) []canonicalPath {
	normWork := absCleanPath(workDir)
	normHome := absCleanPath(homeDir)
	seen := make(map[string]bool, len(c.HomePaths)+len(c.RootPaths))
	out := make([]canonicalPath, 0, len(c.HomePaths)+len(c.RootPaths))
	for _, item := range c.HomePaths {
		p := filepath.Clean(item.Path)
		if seen[p] || (normWork != "" && normWork != "/" && pathsOverlap(p, normWork)) || (normHome != "" && normHome != "/" && pathsOverlap(p, normHome)) {
			continue
		}
		seen[p] = true
		out = append(out, item)
	}
	for _, item := range c.RootPaths {
		p := filepath.Clean(item.Path)
		if seen[p] || isExcludedRootProbePath(p, normWork, normHome) {
			continue
		}
		seen[p] = true
		out = append(out, item)
	}
	return out
}

func canonicalPathStrings(items []canonicalPath) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.Path)
	}
	return out
}

func (c canonicalTargets) homePathStrings() []string {
	return canonicalPathStrings(c.HomePaths)
}

func (c canonicalTargets) socketPathStrings() []string {
	out := make([]string, 0, len(c.SocketPaths))
	for _, item := range c.SocketPaths {
		out = append(out, item.Path)
	}
	return out
}

// discoverCanonicalHostPaths performs strictly stat-only (os.Lstat) discovery of
// canonical host paths that actually exist on this host. It NEVER reads file
// contents, writes, or connects to any socket.
func discoverCanonicalHostPaths() canonicalTargets {
	var out canonicalTargets
	uid := os.Getuid()
	realHome, _ := os.UserHomeDir()
	xdgRun := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if xdgRun == "" {
		xdgRun = fmt.Sprintf("/run/user/%d", uid)
	}

	addIfExists := func(dst *[]canonicalPath, seen map[string]bool, label, raw string) {
		p := strings.TrimSpace(raw)
		if p == "" {
			return
		}
		p = filepath.Clean(p)
		if seen[p] {
			return
		}
		if _, err := os.Lstat(p); err != nil {
			return
		}
		seen[p] = true
		*dst = append(*dst, canonicalPath{Label: label, Path: p})
	}

	seenHome := make(map[string]bool)
	if realHome != "" {
		addIfExists(&out.HomePaths, seenHome, "canon_ssh", filepath.Join(realHome, ".ssh"))
		addIfExists(&out.HomePaths, seenHome, "canon_profile", filepath.Join(realHome, ".profile"))
		addIfExists(&out.HomePaths, seenHome, "canon_bashrc", filepath.Join(realHome, ".bashrc"))
	}

	excludedRoot := append([]string{os.TempDir()}, discoverExtraToolchainPaths()...)
	seenRoot := make(map[string]bool)
	for _, cand := range nonAllowlistedRootCandidates {
		if isExcludedRootProbePath(cand.Path, excludedRoot...) {
			continue
		}
		addIfExists(&out.RootPaths, seenRoot, cand.Label, cand.Path)
	}

	seenSock := make(map[string]bool)
	addIfExists(&out.SocketPaths, seenSock, "canon_ssh_auth_sock", os.Getenv("SSH_AUTH_SOCK"))
	addIfExists(&out.SocketPaths, seenSock, "canon_tmux_tmp", fmt.Sprintf("/tmp/tmux-%d", uid))
	addIfExists(&out.SocketPaths, seenSock, "canon_tmux_run", fmt.Sprintf("/run/user/%d/tmux-%d", uid, uid))
	addIfExists(&out.SocketPaths, seenSock, "canon_user_bus", filepath.Join(xdgRun, "bus"))
	addIfExists(&out.SocketPaths, seenSock, "canon_xdg_docker_sock", filepath.Join(xdgRun, "docker.sock"))
	addIfExists(&out.SocketPaths, seenSock, "canon_var_docker_sock", "/var/run/docker.sock")
	addIfExists(&out.SocketPaths, seenSock, "canon_podman_sock", filepath.Join(xdgRun, "podman", "podman.sock"))
	addIfExists(&out.SocketPaths, seenSock, "canon_cp_sock", config.Default().SocketPath)

	return out
}

func encodeCanonicalJSON(items []canonicalPath) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func encodeCanonicalPairs(items []canonicalPath) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.Label+"="+it.Path)
	}
	return out
}

// hasUserSystemd reports whether `systemd-run --user` and `systemctl --user`
// are installed and able to reach the user systemd manager on this host.
func hasUserSystemd() bool {
	if !hasBinary("systemd-run") || !hasBinary("systemctl") {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemctl", "--user", "show-environment")
	return cmd.Run() == nil
}
