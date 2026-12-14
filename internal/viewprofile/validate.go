package viewprofile

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	profileNameRe          = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	paneIDRe               = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	envKeyRe               = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	placeholderRe          = regexp.MustCompile(`\{\{([^}]*)\}\}`)
	safeIdentRe            = regexp.MustCompile(`^[A-Za-z0-9._:@/-]+$`)
	versionedInterpreterRe = regexp.MustCompile(`^(?:sh|bash|zsh|dash|ksh|csh|tcsh|fish|python|pypy|perl|ruby|node|lua|php|pip)[0-9.]*$`)
)

var allowedTemplateVars = map[string]bool{
	"ref":            true,
	"canonical_ref":  true,
	"agent_id":       true,
	"agent_name":     true,
	"session_id":     true,
	"work_dir":       true,
	"workspace_id":   true,
	"workspace_name": true,
	"tag":            true,
	"server_url":     true,
	"target_label":   true,
}

var allowedC5Views = map[string]bool{
	ViewAgentsInspect:   true,
	ViewAgentsTree:      true,
	ViewAgentsList:      true,
	ViewSessionsInspect: true,
	ViewSessionsEvents:  true,
	ViewTasksList:       true,
	ViewStatus:          true,
	ViewResolve:         true,
}

var allowedLayouts = map[string]bool{
	LayoutMainVertical:   true,
	LayoutMainHorizontal: true,
	LayoutTiled:          true,
	LayoutEvenHorizontal: true,
	LayoutEvenVertical:   true,
	LayoutCustom:         true,
}

var forbiddenEnvExact = map[string]bool{
	"KEY":                    true,
	"TOKEN":                  true,
	"SECRET":                 true,
	"PASSWORD":               true,
	"PASSWD":                 true,
	"CREDENTIAL":             true,
	"CREDENTIALS":            true,
	"AUTHORIZATION":          true,
	"YOKE_TOKEN":             true,
	"YOKE_AUTH_TOKEN":        true,
	"YOKE_AGENT_TOKEN":       true,
	"YOKE_CONFIG":            true,
	"YOKE_HOME":              true,
	"YOKE_SOCKET":            true,
	"YOKE_SERVER":            true,
	"YOKE_VIEW_PROFILES_DIR": true,
	"YOKE_SPECS_DIR":         true,
	"GOOGLE_API_KEY":         true,
	"LOCAL_API_KEY":          true,
	"GITHUB_TOKEN":           true,
	"GH_TOKEN":               true,
	"KUBECONFIG":             true,
	"PATH":                   true,
	"SHELL":                  true,
	"IFS":                    true,
	"CDPATH":                 true,
	"FPATH":                  true,
	"LD_PRELOAD":             true,
	"LD_LIBRARY_PATH":        true,
	"LD_AUDIT":               true,
	"LD_CONFIG":              true,
	"DYLD_INSERT_LIBRARIES":  true,
	"DYLD_LIBRARY_PATH":      true,
	"DYLD_FRAMEWORK_PATH":    true,
	"BASH_ENV":               true,
	"ENV":                    true,
	"PROMPT_COMMAND":         true,
	"ZDOTDIR":                true,
	"PYTHONSTARTUP":          true,
	"PYTHONPATH":             true,
	"NODE_OPTIONS":           true,
	"RUBYOPT":                true,
	"PERL5OPT":               true,
	"PERL5LIB":               true,
	"GIT_SSH_COMMAND":        true,
	"GIT_EXTERNAL_DIFF":      true,
	"GIT_EXEC_PATH":          true,
	"GIT_CONFIG_PARAMETERS":  true,
	"GIT_CONFIG_GLOBAL":      true,
	"GIT_CONFIG_SYSTEM":      true,
	"HTTP_PROXY":             true,
	"HTTPS_PROXY":            true,
	"ALL_PROXY":              true,
	"SSL_CERT_FILE":          true,
	"REQUESTS_CA_BUNDLE":     true,
	"NODE_EXTRA_CA_CERTS":    true,
}

var forbiddenEnvSuffixes = []string{
	"_KEY",
	"_TOKEN",
	"_SECRET",
	"_PASSWORD",
	"_PASSWD",
	"_CREDENTIAL",
	"_CREDENTIALS",
	"_AUTH",
	"_COOKIE",
	"_PRIVATE_KEY",
	"_ACCESS_KEY",
}

var forbiddenEnvPrefixes = []string{
	"AWS_",
	"ANTHROPIC_",
	"OPENAI_",
	"GEMINI_",
	"GOOGLE_API_",
	"SSH_AUTH",
}

var forbiddenSecretValuePrefixes = []string{
	"sk-",
	"aiza",
	"ghp_",
	"github_pat_",
	"akia",
	"bearer ",
	"-----begin ",
}

// forbiddenStartupPrograms blocks shells, exec-chaining wrappers, script interpreters,
// raw HTTP/socket/remote tools, container/build tools, privilege escalation, and destructive binaries.
var forbiddenStartupPrograms = map[string]bool{
	"sh":         true,
	"bash":       true,
	"zsh":        true,
	"dash":       true,
	"ksh":        true,
	"csh":        true,
	"tcsh":       true,
	"fish":       true,
	"eval":       true,
	"exec":       true,
	"source":     true,
	"env":        true,
	"timeout":    true,
	"nohup":      true,
	"nice":       true,
	"renice":     true,
	"setsid":     true,
	"stdbuf":     true,
	"ionice":     true,
	"chrt":       true,
	"taskset":    true,
	"script":     true,
	"expect":     true,
	"unshare":    true,
	"nsenter":    true,
	"bwrap":      true,
	"busybox":    true,
	"toybox":     true,
	"strace":     true,
	"ltrace":     true,
	"gdb":        true,
	"lldb":       true,
	"watch":      true,
	"awk":        true,
	"gawk":       true,
	"mawk":       true,
	"nawk":       true,
	"find":       true,
	"curl":       true,
	"wget":       true,
	"http":       true,
	"httpie":     true,
	"nc":         true,
	"ncat":       true,
	"netcat":     true,
	"socat":      true,
	"ssh":        true,
	"scp":        true,
	"sftp":       true,
	"rsync":      true,
	"telnet":     true,
	"ftp":        true,
	"openssl":    true,
	"python":     true,
	"python3":    true,
	"perl":       true,
	"ruby":       true,
	"node":       true,
	"deno":       true,
	"bun":        true,
	"lua":        true,
	"luajit":     true,
	"php":        true,
	"tclsh":      true,
	"wish":       true,
	"rscript":    true,
	"julia":      true,
	"osascript":  true,
	"pwsh":       true,
	"powershell": true,
	"cmd":        true,
	"go":         true,
	"make":       true,
	"cmake":      true,
	"npm":        true,
	"npx":        true,
	"yarn":       true,
	"pnpm":       true,
	"pip":        true,
	"pip3":       true,
	"uv":         true,
	"cargo":      true,
	"docker":     true,
	"podman":     true,
	"kubectl":    true,
	"helm":       true,
	"terraform":  true,
	"open":       true,
	"xdg-open":   true,
	"at":         true,
	"batch":      true,
	"crontab":    true,
	"screen":     true,
	"sudo":       true,
	"su":         true,
	"doas":       true,
	"kill":       true,
	"pkill":      true,
	"killall":    true,
	"rm":         true,
	"dd":         true,
	"mkfs":       true,
	"chmod":      true,
	"chown":      true,
	"xargs":      true,
	"tmux":       true,
	"systemctl":  true,
	"launchctl":  true,
	"approve":    true,
}

// forbiddenCommandSubstrings blocks approval endpoints, mutating C5 REST paths, and privilege verbs.
var forbiddenCommandSubstrings = []string{
	"/v1/approvals",
	"/approvals/",
	"/v1/providers/keys",
	"/retire",
	"/terminate",
	"/interrupt",
	"/rollover",
	"/inbox",
	"/steer",
	"/wake",
	"/submissions",
	"/cancel",
	"/archive",
	"/compact",
	"/resume",
	"send-keys",
	"can_use_tool",
	"respond_permission",
}

// forbiddenCommandTokens blocks approval and mutating control-plane tokens anywhere in startup_command.
var forbiddenCommandTokens = map[string]bool{
	"approve":          true,
	"approvals":        true,
	"approval":         true,
	"resolve-approval": true,
	"retire":           true,
	"kill":             true,
	"terminate":        true,
	"interrupt":        true,
	"spawn":            true,
	"rollover":         true,
	"fork":             true,
	"upgrade-spec":     true,
	"steer":            true,
	"wake":             true,
	"inbox":            true,
	"post":             true,
	"put":              true,
	"patch":            true,
	"delete":           true,
}

// Validate enforces the strict declarative data and privilege boundaries of a ViewProfile.
// Any violation fails closed with ErrInvalidProfile (and a specific sentinel when applicable).
func (p ViewProfile) Validate() error {
	if p.APIVersion != "" && p.APIVersion != DefaultAPIVersion {
		return fmt.Errorf("%w: unsupported api_version %q (expected %q)", ErrInvalidProfile, p.APIVersion, DefaultAPIVersion)
	}
	if p.Kind != "" && p.Kind != DefaultKind {
		return fmt.Errorf("%w: unsupported kind %q (expected %q)", ErrInvalidProfile, p.Kind, DefaultKind)
	}
	if !profileNameRe.MatchString(p.Metadata.Name) {
		return fmt.Errorf("%w: metadata.name %q must match %s", ErrInvalidProfile, p.Metadata.Name, profileNameRe.String())
	}
	if containsControlChar(p.Metadata.Description) {
		return fmt.Errorf("%w: metadata.description contains control characters", ErrInvalidProfile)
	}
	layout := p.Layout
	if layout == "" {
		layout = LayoutMainVertical
	}
	if !allowedLayouts[layout] {
		return fmt.Errorf("%w: unsupported layout %q (expected main-vertical|main-horizontal|tiled|even-horizontal|even-vertical|custom)", ErrInvalidProfile, p.Layout)
	}
	if err := validateTemplateString("window_name", p.WindowName); err != nil {
		return err
	}
	if err := ValidateEnv(p.Env); err != nil {
		return err
	}
	if len(p.Panes) == 0 {
		return fmt.Errorf("%w: panes must declare at least one pane", ErrInvalidProfile)
	}
	if len(p.Panes) > 16 {
		return fmt.Errorf("%w: panes count %d exceeds maximum of 16", ErrInvalidProfile, len(p.Panes))
	}

	seenIDs := make(map[string]bool, len(p.Panes))
	focusCount := 0
	for i, pane := range p.Panes {
		if !paneIDRe.MatchString(pane.ID) {
			return fmt.Errorf("%w: panes[%d].id %q must match %s", ErrInvalidProfile, i, pane.ID, paneIDRe.String())
		}
		if seenIDs[pane.ID] {
			return fmt.Errorf("%w: duplicate pane id %q", ErrInvalidProfile, pane.ID)
		}
		seenIDs[pane.ID] = true

		if err := validateTemplateString(fmt.Sprintf("panes[%d].title", i), pane.Title); err != nil {
			return err
		}
		if pane.Split != "" && pane.Split != "horizontal" && pane.Split != "vertical" {
			return fmt.Errorf("%w: panes[%d].split %q must be horizontal or vertical", ErrInvalidProfile, i, pane.Split)
		}
		if pane.Size != "" {
			if err := validatePaneSize(pane.Size); err != nil {
				return fmt.Errorf("%w: panes[%d].size: %v", ErrInvalidProfile, i, err)
			}
		}
		if pane.Focus {
			focusCount++
			if focusCount > 1 {
				return fmt.Errorf("%w: at most one pane may set focus: true", ErrInvalidProfile)
			}
		}
		if err := ValidateEnv(pane.Env); err != nil {
			return fmt.Errorf("panes[%d] (%s): %w", i, pane.ID, err)
		}

		switch pane.Kind {
		case PaneKindC5Read:
			if pane.Attach != nil || pane.Shell != nil {
				return fmt.Errorf("%w: panes[%d] (%s): c5_read pane must not set attach or shell config", ErrInvalidProfile, i, pane.ID)
			}
			if err := validateC5ReadSpec(pane.C5Read); err != nil {
				return fmt.Errorf("panes[%d] (%s): %w", i, pane.ID, err)
			}
		case PaneKindAttach:
			if pane.C5Read != nil || pane.Shell != nil {
				return fmt.Errorf("%w: panes[%d] (%s): attach pane must not set c5_read or shell config", ErrInvalidProfile, i, pane.ID)
			}
			if err := validateAttachSpec(pane.Attach); err != nil {
				return fmt.Errorf("panes[%d] (%s): %w", i, pane.ID, err)
			}
		case PaneKindShell:
			if pane.C5Read != nil || pane.Attach != nil {
				return fmt.Errorf("%w: panes[%d] (%s): shell pane must not set c5_read or attach config", ErrInvalidProfile, i, pane.ID)
			}
			if err := validateShellSpec(pane.Shell); err != nil {
				return fmt.Errorf("panes[%d] (%s): %w", i, pane.ID, err)
			}
		default:
			return fmt.Errorf("%w: panes[%d] (%s): unsupported pane kind %q (allowed: c5_read, attach, shell)", ErrInvalidProfile, i, pane.ID, pane.Kind)
		}
	}
	return nil
}

func validateC5ReadSpec(spec *C5ReadSpec) error {
	if spec == nil {
		return fmt.Errorf("%w: c5_read pane requires c5_read configuration", ErrInvalidProfile)
	}
	if !allowedC5Views[spec.View] {
		return fmt.Errorf("%w: %w: c5_read view %q is not an allowed read-only C5 view", ErrInvalidProfile, ErrForbiddenCommand, spec.View)
	}
	if spec.Interval != "" && spec.Interval != "0" && spec.Interval != "0s" {
		d, err := time.ParseDuration(spec.Interval)
		if err != nil {
			return fmt.Errorf("%w: invalid c5_read.interval %q: %v", ErrInvalidProfile, spec.Interval, err)
		}
		if d < 250*time.Millisecond || d > time.Hour {
			return fmt.Errorf("%w: c5_read.interval %q must be between 250ms and 1h (or 0)", ErrInvalidProfile, spec.Interval)
		}
	}
	if spec.Depth < 0 || spec.Depth > 10 {
		return fmt.Errorf("%w: c5_read.depth %d must be between 0 and 10", ErrInvalidProfile, spec.Depth)
	}
	if spec.Tail < 0 || spec.Tail > 500 {
		return fmt.Errorf("%w: c5_read.tail %d must be between 0 and 500", ErrInvalidProfile, spec.Tail)
	}
	if spec.Limit < 0 || spec.Limit > 500 {
		return fmt.Errorf("%w: c5_read.limit %d must be between 0 and 500", ErrInvalidProfile, spec.Limit)
	}
	if spec.Format != "" && spec.Format != "table" && spec.Format != "json" {
		return fmt.Errorf("%w: c5_read.format %q must be table or json", ErrInvalidProfile, spec.Format)
	}
	if err := validateTemplateString("c5_read.ref", spec.Ref); err != nil {
		return err
	}
	if err := validateTemplateString("c5_read.tag", spec.Tag); err != nil {
		return err
	}
	if spec.Ref != "" {
		if stripped := placeholderRe.ReplaceAllString(spec.Ref, "VAL"); containsShellMeta(stripped) {
			return fmt.Errorf("%w: %w: c5_read.ref %q contains forbidden shell metacharacters", ErrInvalidProfile, ErrUnsafeInterpolation, spec.Ref)
		}
	}
	if spec.Tag != "" {
		if stripped := placeholderRe.ReplaceAllString(spec.Tag, "VAL"); containsShellMeta(stripped) {
			return fmt.Errorf("%w: %w: c5_read.tag %q contains forbidden shell metacharacters", ErrInvalidProfile, ErrUnsafeInterpolation, spec.Tag)
		}
	}
	return nil
}

func validateAttachSpec(spec *AttachSpec) error {
	if spec == nil {
		return nil
	}
	if spec.Mode != "" && spec.Mode != "inline" && spec.Mode != "split" {
		return fmt.Errorf("%w: attach.mode %q must be inline or split", ErrInvalidProfile, spec.Mode)
	}
	if spec.OnNoAgent != "" && spec.OnNoAgent != "skip" && spec.OnNoAgent != "shell" && spec.OnNoAgent != "placeholder" {
		return fmt.Errorf("%w: attach.on_no_agent %q must be skip, shell, or placeholder", ErrInvalidProfile, spec.OnNoAgent)
	}
	return nil
}

func validateShellSpec(spec *ShellSpec) error {
	if spec == nil {
		return nil
	}
	if len(spec.StartupCommand) > 0 && len(spec.Command) > 0 {
		return fmt.Errorf("%w: shell pane must set at most one of startup_command or command", ErrInvalidProfile)
	}
	if err := validateTemplateString("shell.cwd", spec.Cwd); err != nil {
		return err
	}
	if spec.Cwd != "" {
		if stripped := placeholderRe.ReplaceAllString(spec.Cwd, "VAL"); containsShellMeta(stripped) {
			return fmt.Errorf("%w: %w: shell.cwd %q contains forbidden shell metacharacters", ErrInvalidProfile, ErrUnsafeInterpolation, spec.Cwd)
		}
	}
	if cmd := spec.EffectiveStartupCommand(); len(cmd) > 0 {
		if err := ValidateStartupCommand(cmd); err != nil {
			return err
		}
	}
	return nil
}

func validatePaneSize(size string) error {
	if strings.HasSuffix(size, "%") {
		numStr := strings.TrimSuffix(size, "%")
		n, err := strconv.Atoi(numStr)
		if err != nil || n < 5 || n > 95 {
			return fmt.Errorf("percentage %q must be between 5%% and 95%%", size)
		}
		return nil
	}
	n, err := strconv.Atoi(size)
	if err != nil || n < 5 || n > 500 {
		return fmt.Errorf("size %q must be a percentage (5%%-95%%) or positive cell count (5-500)", size)
	}
	return nil
}

// ValidateEnv rejects any secret, credential, token, provider key, or shell-hook hijack env variable.
func ValidateEnv(env map[string]string) error {
	for k, v := range env {
		if !envKeyRe.MatchString(k) {
			return fmt.Errorf("%w: %w: invalid env key %q", ErrInvalidProfile, ErrForbiddenEnv, k)
		}
		upper := strings.ToUpper(k)
		if forbiddenEnvExact[upper] {
			return fmt.Errorf("%w: %w: env key %q is forbidden", ErrInvalidProfile, ErrForbiddenEnv, k)
		}
		for _, suf := range forbiddenEnvSuffixes {
			if strings.HasSuffix(upper, suf) {
				return fmt.Errorf("%w: %w: env key %q matches forbidden secret pattern *%s", ErrInvalidProfile, ErrForbiddenEnv, k, suf)
			}
		}
		for _, pre := range forbiddenEnvPrefixes {
			if strings.HasPrefix(upper, pre) {
				return fmt.Errorf("%w: %w: env key %q matches forbidden secret prefix %s*", ErrInvalidProfile, ErrForbiddenEnv, k, pre)
			}
		}
		for _, sub := range []string{"_SECRET_", "_TOKEN_", "_PASSWORD_", "_API_KEY"} {
			if strings.Contains(upper, sub) {
				return fmt.Errorf("%w: %w: env key %q matches forbidden secret pattern *%s*", ErrInvalidProfile, ErrForbiddenEnv, k, sub)
			}
		}
		if containsControlChar(v) {
			return fmt.Errorf("%w: %w: env value for %q contains control characters", ErrInvalidProfile, ErrForbiddenEnv, k)
		}
		if err := validateTemplateString("env."+k, v); err != nil {
			return err
		}
		lowerVal := strings.ToLower(strings.TrimSpace(v))
		for _, sp := range forbiddenSecretValuePrefixes {
			if strings.HasPrefix(lowerVal, sp) {
				return fmt.Errorf("%w: %w: env value for %q appears to contain a secret or credential", ErrInvalidProfile, ErrForbiddenEnv, k)
			}
		}
	}
	return nil
}

// ValidateStartupCommand strictly validates an optional shell pane startup argv slice.
// It fails closed on shell metacharacters, shell wrappers, HTTP/socket mutation clients,
// approval commands/endpoints, and mutating control-plane verbs.
func ValidateStartupCommand(argv []string) error {
	if len(argv) == 0 {
		return nil
	}
	if len(argv) > 32 {
		return fmt.Errorf("%w: %w: startup command has too many arguments (%d > 32)", ErrInvalidProfile, ErrForbiddenCommand, len(argv))
	}

	prog := strings.TrimSpace(argv[0])
	if prog == "" {
		return fmt.Errorf("%w: %w: empty startup command executable", ErrInvalidProfile, ErrForbiddenCommand)
	}
	if strings.HasPrefix(prog, "-") {
		return fmt.Errorf("%w: %w: startup command executable %q must not start with '-'", ErrInvalidProfile, ErrForbiddenCommand, prog)
	}
	if strings.Contains(prog, "=") {
		return fmt.Errorf("%w: %w: startup command executable %q must not contain '='", ErrInvalidProfile, ErrForbiddenCommand, prog)
	}

	// Validate every token for control chars, shell metacharacters, unknown placeholders,
	// approval/mutation URL paths, and forbidden verbs.
	lowerTokens := make([]string, len(argv))
	for i, tok := range argv {
		if containsControlChar(tok) {
			return fmt.Errorf("%w: %w: startup command arg[%d] contains control characters", ErrInvalidProfile, ErrForbiddenCommand, i)
		}
		if err := validateTemplateString(fmt.Sprintf("startup_command[%d]", i), tok); err != nil {
			return err
		}
		// Strip valid {{var}} placeholders before checking for shell metacharacters (such as '{' and '}').
		stripped := placeholderRe.ReplaceAllString(tok, "VAL")
		if containsShellMeta(stripped) {
			return fmt.Errorf("%w: %w: startup command arg[%d] %q contains forbidden shell metacharacters", ErrInvalidProfile, ErrForbiddenCommand, i, tok)
		}
		lt := strings.ToLower(strings.TrimSpace(tok))
		lowerTokens[i] = lt
		for _, sub := range forbiddenCommandSubstrings {
			if strings.Contains(lt, sub) {
				return fmt.Errorf("%w: %w: startup command references forbidden endpoint/action %q", ErrInvalidProfile, ErrForbiddenCommand, sub)
			}
		}
		if forbiddenCommandTokens[lt] {
			return fmt.Errorf("%w: %w: startup command references forbidden approval or mutating verb %q", ErrInvalidProfile, ErrForbiddenCommand, tok)
		}
	}

	baseProg := strings.TrimSuffix(strings.ToLower(filepath.Base(prog)), ".exe")
	if forbiddenStartupPrograms[baseProg] || versionedInterpreterRe.MatchString(baseProg) {
		return fmt.Errorf("%w: %w: executable %q is not allowed in a ViewProfile shell startup command", ErrInvalidProfile, ErrForbiddenCommand, prog)
	}

	// Check multi-token dangerous patterns like "providers keys", "agents retire", etc.
	joined := strings.Join(lowerTokens, " ")
	for _, phrase := range []string{
		"providers keys",
		"keys set",
		"approvals resolve",
		"send-keys",
		"send_keys",
	} {
		if strings.Contains(joined, phrase) {
			return fmt.Errorf("%w: %w: startup command references forbidden control-plane action %q", ErrInvalidProfile, ErrForbiddenCommand, phrase)
		}
	}

	// If invoking yoke directly, enforce a strict read-only subcommand allowlist!
	if baseProg == "yoke" {
		if err := validateReadOnlyYokeArgv(lowerTokens[1:]); err != nil {
			return err
		}
	}

	// If invoking git directly, restrict to strictly read-only inspection subcommands and flags!
	if baseProg == "git" {
		if err := validateReadOnlyGitArgv(argv[1:]); err != nil {
			return err
		}
	}

	return nil
}

var forbiddenYokeFlags = map[string]bool{
	"steer":      true,
	"message":    true,
	"prompt":     true,
	"config":     true,
	"token":      true,
	"auth-token": true,
	"decision":   true,
	"approve":    true,
	"deny":       true,
	"execute":    true,
	"apply":      true,
	"delete":     true,
	"force":      true,
}

var allowedReadOnlyGitSubcommands = map[string]bool{
	"status":    true,
	"log":       true,
	"diff":      true,
	"show":      true,
	"branch":    true,
	"tag":       true,
	"rev-parse": true,
	"describe":  true,
	"shortlog":  true,
	"ls-files":  true,
	"grep":      true,
}

func validateReadOnlyGitArgv(args []string) error {
	for _, raw := range args {
		a := strings.TrimSpace(raw)
		la := strings.ToLower(a)
		if a == "-c" || strings.HasPrefix(a, "-c") {
			return fmt.Errorf("%w: %w: git config override flag %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, a)
		}
		for _, badLong := range []string{
			"--config-env",
			"--exec-path",
			"--git-dir",
			"--work-tree",
			"--upload-pack",
			"--receive-pack",
			"--output",
		} {
			if la == badLong || strings.HasPrefix(la, badLong+"=") {
				return fmt.Errorf("%w: %w: git flag %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, a)
			}
		}
	}

	sub := ""
	subIdx := -1
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "-C" {
			i++ // skip directory argument
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		sub = strings.ToLower(a)
		subIdx = i
		break
	}
	if sub == "" {
		return fmt.Errorf("%w: %w: bare git invocation is not allowed in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand)
	}
	if !allowedReadOnlyGitSubcommands[sub] {
		return fmt.Errorf("%w: %w: git subcommand %q is not an allowed read-only inspection command", ErrInvalidProfile, ErrForbiddenCommand, sub)
	}

	if sub == "branch" || sub == "tag" {
		hasListFlag := false
		var posArgs []string
		for _, raw := range args[subIdx+1:] {
			a := strings.TrimSpace(raw)
			if a == "" {
				continue
			}
			la := strings.ToLower(a)
			if la == "--list" || a == "-l" {
				hasListFlag = true
				continue
			}
			if strings.HasPrefix(a, "--") {
				flagName, _, _ := strings.Cut(la, "=")
				switch flagName {
				case "--delete", "--force", "--move", "--copy", "--set-upstream-to", "--unset-upstream",
					"--edit-description", "--create-reflog", "--annotate", "--sign", "--local-user",
					"--message", "--file", "--cleanup":
					return fmt.Errorf("%w: %w: mutating git %s flag %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, sub, a)
				}
				continue
			}
			if strings.HasPrefix(a, "-") && len(a) > 1 {
				for _, ch := range a[1:] {
					switch ch {
					case 'd', 'D', 'm', 'M', 'f', 'c', 'C', 'u':
						return fmt.Errorf("%w: %w: mutating git %s flag %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, sub, a)
					case 'a', 's', 'F':
						if sub == "tag" {
							return fmt.Errorf("%w: %w: mutating git tag flag %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, a)
						}
					case 'l':
						hasListFlag = true
					}
				}
				continue
			}
			posArgs = append(posArgs, a)
		}
		if len(posArgs) > 0 && !hasListFlag {
			return fmt.Errorf("%w: %w: git %s with positional argument %q requires --list/-l to stay read-only", ErrInvalidProfile, ErrForbiddenCommand, sub, posArgs[0])
		}
	}
	return nil
}

// validateReadOnlyYokeArgv allows ONLY strictly read-only yoke CLI commands.
func validateReadOnlyYokeArgv(args []string) error {
	// Skip leading global connection flags (--server <url>, --socket <path>).
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--server" || a == "-server" || a == "--socket" || a == "-socket":
			i++ // skip value
		case strings.HasPrefix(a, "--server=") || strings.HasPrefix(a, "--socket="):
		case strings.HasPrefix(a, "-"):
			flagName := strings.TrimLeft(a, "-")
			flagName, _, _ = strings.Cut(flagName, "=")
			if forbiddenYokeFlags[flagName] {
				return fmt.Errorf("%w: %w: forbidden yoke flag %q in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, a)
			}
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return fmt.Errorf("%w: %w: bare yoke invocation is not allowed in shell startup_command", ErrInvalidProfile, ErrForbiddenCommand)
	}
	switch pos[0] {
	case "version", "models":
		return nil
	case "providers":
		if len(pos) == 1 {
			return nil
		}
		return fmt.Errorf("%w: %w: yoke providers %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, pos[1])
	case "agents", "agent":
		if len(pos) >= 2 && (pos[1] == "ls" || pos[1] == "list" || pos[1] == "inspect" || pos[1] == "tree") {
			return nil
		}
		return fmt.Errorf("%w: %w: only read-only yoke agents subcommands (ls|inspect|tree) are allowed", ErrInvalidProfile, ErrForbiddenCommand)
	case "sessions", "session":
		if len(pos) >= 2 && (pos[1] == "ls" || pos[1] == "list" || pos[1] == "inspect" || pos[1] == "status") {
			return nil
		}
		return fmt.Errorf("%w: %w: only read-only yoke sessions subcommands (ls|inspect|status) are allowed", ErrInvalidProfile, ErrForbiddenCommand)
	case "specs", "spec":
		if len(pos) >= 2 && (pos[1] == "ls" || pos[1] == "list" || pos[1] == "inspect" || pos[1] == "get" || pos[1] == "show") {
			return nil
		}
		return fmt.Errorf("%w: %w: only read-only yoke specs subcommands (ls|inspect) are allowed", ErrInvalidProfile, ErrForbiddenCommand)
	case "view", "views":
		if len(pos) >= 2 && (pos[1] == "ls" || pos[1] == "list" || pos[1] == "profiles" || pos[1] == "inspect" || pos[1] == "read") {
			return nil
		}
		return fmt.Errorf("%w: %w: only read-only yoke view subcommands (ls|inspect|read) are allowed", ErrInvalidProfile, ErrForbiddenCommand)
	default:
		return fmt.Errorf("%w: %w: yoke subcommand %q is forbidden in ViewProfile", ErrInvalidProfile, ErrForbiddenCommand, pos[0])
	}
}

func validateTemplateString(field, s string) error {
	if s == "" {
		return nil
	}
	if containsControlChar(s) {
		return fmt.Errorf("%w: %s contains control characters", ErrInvalidProfile, field)
	}
	matches := placeholderRe.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		key := strings.TrimSpace(m[1])
		if !allowedTemplateVars[key] {
			return fmt.Errorf("%w: %s references unknown template placeholder %q", ErrInvalidProfile, field, "{{"+m[1]+"}}")
		}
	}
	return nil
}

// ValidateRefInput rejects control characters and shell metacharacters in raw user ref inputs.
func ValidateRefInput(ref string) error {
	if containsControlChar(ref) || containsShellMeta(ref) {
		return fmt.Errorf("%w: ref %q contains forbidden control characters or shell metacharacters", ErrUnsafeInterpolation, ref)
	}
	if strings.HasPrefix(strings.TrimSpace(ref), "-") {
		return fmt.Errorf("%w: ref %q must not start with '-'", ErrUnsafeInterpolation, ref)
	}
	return nil
}

// ValidateInterpIdentifier validates identifier template values (agent_id, session_id, workspace_id, tag).
func ValidateInterpIdentifier(field, val string) error {
	if val == "" {
		return nil
	}
	if containsControlChar(val) || containsShellMeta(val) {
		return fmt.Errorf("%w: %s %q contains forbidden control characters or shell metacharacters", ErrUnsafeInterpolation, field, val)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("%w: %s %q must not start with '-'", ErrUnsafeInterpolation, field, val)
	}
	if strings.Contains(val, "..") {
		return fmt.Errorf("%w: %s %q must not contain path traversal '..'", ErrUnsafeInterpolation, field, val)
	}
	if !safeIdentRe.MatchString(val) {
		return fmt.Errorf("%w: %s %q contains disallowed characters", ErrUnsafeInterpolation, field, val)
	}
	return nil
}

// ValidateInterpPath validates filesystem path template values (work_dir, socket_path).
func ValidateInterpPath(field, val string) error {
	if val == "" {
		return nil
	}
	if containsControlChar(val) || containsShellMeta(val) {
		return fmt.Errorf("%w: %s %q contains forbidden control characters or shell metacharacters", ErrUnsafeInterpolation, field, val)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("%w: %s %q must not start with '-'", ErrUnsafeInterpolation, field, val)
	}
	return nil
}

// ValidateInterpServerURL validates server_url template values (strict http/https URL, no embedded userinfo).
func ValidateInterpServerURL(val string) error {
	if val == "" {
		return nil
	}
	if containsControlChar(val) || containsShellMeta(val) || strings.ContainsAny(val, " \t") {
		return fmt.Errorf("%w: server_url %q contains forbidden characters", ErrUnsafeInterpolation, val)
	}
	u, err := url.Parse(val)
	if err != nil {
		return fmt.Errorf("%w: invalid server_url %q: %v", ErrUnsafeInterpolation, val, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: server_url %q must use http or https scheme", ErrUnsafeInterpolation, val)
	}
	if u.Host == "" {
		return fmt.Errorf("%w: server_url %q must include host", ErrUnsafeInterpolation, val)
	}
	if u.User != nil {
		return fmt.Errorf("%w: server_url must not contain embedded credentials", ErrUnsafeInterpolation)
	}
	return nil
}

// ValidateInterpLabel validates display label values (agent_name, workspace_name, target_label).
func ValidateInterpLabel(field, val string) error {
	if val == "" {
		return nil
	}
	if containsControlChar(val) || containsShellMeta(val) {
		return fmt.Errorf("%w: %s %q contains forbidden control characters or shell metacharacters", ErrUnsafeInterpolation, field, val)
	}
	return nil
}

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func containsShellMeta(s string) bool {
	return strings.ContainsAny(s, ";|&`$'\"<>\\!(){}[]*?")
}
