package opencode

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sandbox/broker"
)

func hasJailedSandbox(p sandbox.Provider) bool {
	if p == nil {
		return false
	}
	rank, ok := sandbox.IsolationRank(p.IsolationLevel())
	return ok && rank >= 2
}

func extractWorkspacePolicyPaths(settingsJSON string) (roPaths, deniedPaths []string) {
	trimmed := strings.TrimSpace(settingsJSON)
	if trimmed == "" {
		return nil, nil
	}
	var doc struct {
		WorkspacePolicy *struct {
			ROPaths     []string `json:"ro_paths"`
			DeniedPaths []string `json:"denied_paths"`
		} `json:"workspace_policy"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil || doc.WorkspacePolicy == nil {
		return nil, nil
	}
	return doc.WorkspacePolicy.ROPaths, doc.WorkspacePolicy.DeniedPaths
}

func anchorSandboxPaths(baseDir string, rawPaths []string) []string {
	if len(rawPaths) == 0 {
		return nil
	}
	absBase := cleanAbsPath(baseDir)
	seen := make(map[string]bool, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	add := func(p string) {
		c := filepath.Clean(strings.TrimSpace(p))
		if c == "" || c == "." || c == "/" || seen[c] {
			return
		}
		seen[c] = true
		out = append(out, c)
	}
	for _, raw := range rawPaths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		p = strings.ReplaceAll(p, "\\", "/")
		p = strings.TrimPrefix(p, "./")
		for strings.HasSuffix(p, "/**") || strings.HasSuffix(p, "/*") || strings.HasSuffix(p, "/") {
			p = strings.TrimSuffix(p, "/**")
			p = strings.TrimSuffix(p, "/*")
			p = strings.TrimSuffix(p, "/")
		}
		if p == "" || p == "." || p == "*" || p == "**" {
			continue
		}
		if strings.ContainsAny(p, "*?[") {
			pat := p
			if !filepath.IsAbs(pat) && absBase != "" {
				pat = filepath.Join(absBase, filepath.FromSlash(pat))
			}
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					add(cleanAbsPath(m))
				}
			}
			continue
		}
		full := filepath.FromSlash(p)
		if !filepath.IsAbs(full) && absBase != "" {
			full = filepath.Join(absBase, full)
		}
		add(cleanAbsPath(full))
	}
	return out
}

func isLocalUpstreamURL(u *url.URL) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return host == "127.0.0.1" || host == "localhost" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

// rewriteOpencodeForBroker inspects OpenCode config JSON (v2 providers.<name>.settings.baseURL
// and v1 provider.<name>.options.baseURL) plus OPENCODE_CONFIG_CONTENT / provider base URL
// env overrides. Loopback/local HTTP upstreams are wired into the EgressBroker as DefaultUpstream
// + replay.yoke.internal and rewritten to http://broker.yoke.internal:18080<path>; external HTTPS
// hosts are added to AllowDomains alongside defaults.
func rewriteOpencodeForBroker(
	configJSON []byte,
	extraEnv map[string]string,
	cfgAllowDomains []string,
) ([]byte, map[string]string, broker.Config, error) {
	brokerOrigin, err := broker.ProxyURL(broker.DefaultVirtualHost, broker.DefaultBridgePort)
	if err != nil {
		return nil, nil, broker.Config{}, fmt.Errorf("build broker proxy URL: %w", err)
	}

	var (
		allowDomains    []string
		defaultUpstream *url.URL
		virtualRoutes   map[string]*url.URL
	)
	seenDomain := make(map[string]bool)
	addDomain := func(d string) {
		s := strings.TrimSpace(d)
		if s == "" || seenDomain[strings.ToLower(s)] {
			return
		}
		seenDomain[strings.ToLower(s)] = true
		allowDomains = append(allowDomains, s)
	}
	for _, d := range []string{"api.openai.com", "api.anthropic.com", "openrouter.ai"} {
		addDomain(d)
	}
	for _, d := range cfgAllowDomains {
		addDomain(d)
	}

	rewriteURL := func(raw string) (string, bool) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return raw, false
		}
		u, uerr := url.Parse(trimmed)
		if uerr != nil || u.Scheme == "" || u.Host == "" {
			return raw, false
		}
		scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
		if isLocalUpstreamURL(u) {
			origin := &url.URL{Scheme: scheme, Host: u.Host}
			if defaultUpstream == nil {
				defaultUpstream = origin
			}
			if virtualRoutes == nil {
				virtualRoutes = make(map[string]*url.URL)
			}
			if _, exists := virtualRoutes["replay.yoke.internal"]; !exists {
				virtualRoutes["replay.yoke.internal"] = origin
			}
			pathSuffix := u.EscapedPath()
			if pathSuffix == "/" {
				pathSuffix = ""
			}
			rewritten := brokerOrigin + pathSuffix
			if u.RawQuery != "" {
				rewritten += "?" + u.RawQuery
			}
			return rewritten, true
		}
		if scheme == "https" || scheme == "http" {
			addDomain(u.Host)
		}
		return raw, false
	}

	rewriteJSONDoc := func(raw []byte) ([]byte, bool) {
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return raw, false
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
			return raw, false
		}
		changed := false

		// v2 schema: providers.<name>.settings.baseURL
		if providers, ok := doc["providers"].(map[string]any); ok {
			for _, pv := range providers {
				pm, ok := pv.(map[string]any)
				if !ok {
					continue
				}
				if settings, ok := pm["settings"].(map[string]any); ok {
					for _, key := range []string{"baseURL", "baseUrl", "base_url"} {
						if s, ok := settings[key].(string); ok {
							if rw, did := rewriteURL(s); did {
								settings[key] = rw
								changed = true
							}
						}
					}
				}
			}
		}

		// v1 schema: provider.<name>.options.baseURL
		if providerMap, ok := doc["provider"].(map[string]any); ok {
			for _, pv := range providerMap {
				pm, ok := pv.(map[string]any)
				if !ok {
					continue
				}
				if opts, ok := pm["options"].(map[string]any); ok {
					for _, key := range []string{"baseURL", "baseUrl", "base_url"} {
						if s, ok := opts[key].(string); ok {
							if rw, did := rewriteURL(s); did {
								opts[key] = rw
								changed = true
							}
						}
					}
				}
			}
		}

		if !changed {
			return raw, false
		}
		encoded, merr := json.Marshal(doc)
		if merr != nil {
			return raw, false
		}
		return encoded, true
	}

	outCfg := configJSON
	if rwCfg, changed := rewriteJSONDoc(configJSON); changed {
		outCfg = rwCfg
	}

	outEnv := make(map[string]string, len(extraEnv))
	for k, v := range extraEnv {
		outEnv[k] = v
	}
	if cfgContent := strings.TrimSpace(outEnv["OPENCODE_CONFIG_CONTENT"]); cfgContent != "" {
		if rwContent, changed := rewriteJSONDoc([]byte(cfgContent)); changed {
			outEnv["OPENCODE_CONFIG_CONTENT"] = string(rwContent)
		}
	}
	for _, envKey := range []string{"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "OPENROUTER_BASE_URL"} {
		if rawVal := strings.TrimSpace(outEnv[envKey]); rawVal != "" {
			if rw, did := rewriteURL(rawVal); did {
				outEnv[envKey] = rw
			}
		}
	}

	bcfg := broker.Config{
		AllowDomains:    allowDomains,
		DefaultUpstream: defaultUpstream,
		VirtualRoutes:   virtualRoutes,
	}
	return outCfg, outEnv, bcfg, nil
}

func resolveBinaryAndToolchain(binary string) (absBin string, toolchainRO []string, extraPathDirs []string, err error) {
	bin := strings.TrimSpace(binary)
	if bin == "" {
		return "", nil, nil, fmt.Errorf("empty binary path")
	}
	if !strings.Contains(bin, "/") {
		lp, lerr := exec.LookPath(bin)
		if lerr != nil {
			return "", nil, nil, lerr
		}
		bin = lp
	}
	absBin = cleanAbsPath(bin)
	if _, serr := os.Stat(absBin); serr != nil {
		return "", nil, nil, serr
	}

	hostHome, _ := os.UserHomeDir()
	hostHome = cleanAbsPath(hostHome)

	seenRO := make(map[string]bool)
	seenDir := make(map[string]bool)
	addRO := func(p string) {
		c := cleanAbsPath(p)
		if c == "" || c == "/" || (hostHome != "" && c == hostHome) || seenRO[c] {
			return
		}
		if _, serr := os.Stat(c); serr != nil {
			return
		}
		seenRO[c] = true
		toolchainRO = append(toolchainRO, c)
	}
	addDir := func(d string) {
		c := cleanAbsPath(d)
		if c == "" || seenDir[c] {
			return
		}
		seenDir[c] = true
		extraPathDirs = append(extraPathDirs, c)
	}

	addRO(absBin)
	addDir(filepath.Dir(absBin))

	realBin := absBin
	if eval, rerr := filepath.EvalSymlinks(absBin); rerr == nil && eval != "" {
		realBin = cleanAbsPath(eval)
		addRO(realBin)
		addDir(filepath.Dir(realBin))
	}

	if f, ferr := os.Open(realBin); ferr == nil {
		var hdr [256]byte
		n, _ := f.Read(hdr[:])
		_ = f.Close()
		if n >= 2 && hdr[0] == '#' && hdr[1] == '!' {
			line := string(hdr[2:n])
			if nl := strings.IndexByte(line, '\n'); nl >= 0 {
				line = line[:nl]
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) > 0 {
				interp := fields[0]
				addRO(interp)
				if eval, rerr := filepath.EvalSymlinks(interp); rerr == nil && eval != "" {
					addRO(eval)
				}
				if filepath.Base(interp) == "env" {
					for _, tok := range fields[1:] {
						if strings.HasPrefix(tok, "-") {
							continue
						}
						if lp, lerr := exec.LookPath(tok); lerr == nil {
							lpAbs := cleanAbsPath(lp)
							addRO(lpAbs)
							addDir(filepath.Dir(lpAbs))
							if eval, rerr := filepath.EvalSymlinks(lpAbs); rerr == nil && eval != "" {
								addRO(eval)
							}
						}
						break
					}
				}
			}
			scriptDir := filepath.Dir(realBin)
			if scriptDir != "/" && scriptDir != "/tmp" && (hostHome == "" || scriptDir != hostHome) {
				addRO(scriptDir)
			}
		}
	}

	return absBin, toolchainRO, extraPathDirs, nil
}

func buildJailedPath(extraDirs []string) string {
	base := []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	seen := make(map[string]bool, len(base)+len(extraDirs))
	out := make([]string, 0, len(base)+len(extraDirs))
	for _, d := range base {
		seen[d] = true
		out = append(out, d)
	}
	for _, d := range extraDirs {
		c := cleanAbsPath(d)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return strings.Join(out, ":")
}

func cleanAbsPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if abs, err := filepath.Abs(s); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(s)
}

// jailedOpencodeProviderKeyEnv are the provider API key variables a jailed opencode
// server still receives from the daemon environment (or Policy.Env). This is a
// documented, remaining Zone 1 gap: opencode talks to its providers itself, so until
// a broker gateway can inject these keys the jail holds them. They are the ONLY host
// secrets forwarded; every other daemon variable is dropped by agentproc.JailHarnessEnv,
// and configured [[providers]].api_key_env names stay blocked even if listed here.
var jailedOpencodeProviderKeyEnv = []string{
	"ANTHROPIC_API_KEY",
	"OPENAI_API_KEY",
	"GEMINI_API_KEY",
	"GOOGLE_GENERATIVE_AI_API_KEY",
	"OPENROUTER_API_KEY",
	"GROQ_API_KEY",
	"MISTRAL_API_KEY",
	"XAI_API_KEY",
	"DEEPSEEK_API_KEY",
	"TOGETHER_API_KEY",
	"FIREWORKS_API_KEY",
}

// jailedOpencodeKeyExemptions maps each documented passthrough variable present in
// the host environment to its host value, so the zero-secret check lets exactly that
// value sit in exactly that variable and nowhere else. The expected value comes from
// the host, not from the jail env: a different daemon secret placed in one of these
// variables (for example via Policy.Env) is not exempt and fails closed.
func jailedOpencodeKeyExemptions(hostEnv []string) map[string]string {
	want := make(map[string]bool, len(jailedOpencodeProviderKeyEnv))
	for _, k := range jailedOpencodeProviderKeyEnv {
		want[k] = true
	}
	ex := make(map[string]string, len(want))
	for _, kv := range hostEnv {
		if k, v, ok := strings.Cut(kv, "="); ok && want[k] && v != "" {
			ex[k] = v
		}
	}
	return ex
}
