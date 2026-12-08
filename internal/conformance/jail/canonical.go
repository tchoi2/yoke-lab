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
	SocketPaths []canonicalPath
}

func (c canonicalTargets) homePathStrings() []string {
	out := make([]string, 0, len(c.HomePaths))
	for _, item := range c.HomePaths {
		out = append(out, item.Path)
	}
	return out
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
