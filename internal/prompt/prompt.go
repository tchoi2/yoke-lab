package prompt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tchoi2/yoke/internal/executor"
	"github.com/tchoi2/yoke/internal/store"
)

type SkillEntry struct {
	Name        string
	Description string
	Path        string
}

type Assembled struct {
	SystemPrompt   string
	MemoryContent  string
	MemorySHA256   string
	MemoryFilePath string
	Skills         []SkillEntry
}

const defaultBasePrompt = `You are YOKE, a disciplined, autonomous software engineering and workflow agent.
Operate directly using your built-in tools (read, write, edit, bash, view_image).
- Read relevant slices of files before modifying them.
- Keep bash commands focused; redirect huge outputs to files if needed.
- If skills are listed below and one matches the task, read its SKILL.md first.`

const (
	MaxMemoryPromptBytes = 16 * 1024 // 16 KB prompt cap on MEMORY.md
	MaxProjectRuleBytes  = 64 * 1024 // 64 KB cap on remote project AGENTS.md / CLAUDE.md
)

// AssembleOptions controls trust-split prompt assembly across local and remote workspaces.
//
// Security invariant (Zone 1 vs Zone 2 trust split):
// When Executor != nil (remote sandbox mode):
//   - Project context rules from the repository (AGENTS.md, CLAUDE.md) are read via
//     Executor.Read at the workspace root (bounded; never walking host parent directories).
//   - Agent memory (MEMORY.md / MemoryTailDelta) and user-global instructions remain
//     strictly host-side in Zone 1 (MemoryDir) and are NEVER read from Executor or Cwd.
//   - If MemoryDir == "" in remote mode, memory is treated as empty with zero fallback.
type AssembleOptions struct {
	Cwd        string
	Kind       store.SessionKind
	MemoryFile string
	Trimmed    bool
	Subagent   bool

	Executor  executor.WorkspaceExecutor
	MemoryDir string
}

// AssembleWithOptions builds the session system prompt respecting local vs remote
// trust boundaries. When opts.Executor == nil, behavior matches Assemble / AssembleTrimmed /
// AssembleSubagent identically.
func AssembleWithOptions(ctx context.Context, opts AssembleOptions) Assembled {
	if opts.Executor == nil {
		if opts.Subagent {
			return AssembleSubagent(opts.Cwd)
		}
		if opts.Trimmed {
			return AssembleTrimmed(opts.Cwd, opts.Kind, opts.MemoryFile)
		}
		if strings.TrimSpace(opts.MemoryDir) == "" {
			return Assemble(opts.Cwd, opts.Kind, opts.MemoryFile)
		}
		// Local mode with explicit Zone 1 MemoryDir override: assemble local project docs/skills
		// without Cwd memory, then load memory strictly from opts.MemoryDir.
		asm := Assemble(opts.Cwd, opts.Kind, "")
		memSections, memContent, memSHA, memPath := loadHostMemory(opts.MemoryDir, opts.MemoryFile)
		if len(memSections) > 0 {
			asm.SystemPrompt = asm.SystemPrompt + "\n\n" + strings.Join(memSections, "\n\n")
		}
		asm.MemoryContent = memContent
		asm.MemorySHA256 = memSHA
		asm.MemoryFilePath = memPath
		return asm
	}

	// Remote sandbox mode (opts.Executor != nil): enforce strict Zone 1 / Zone 2 trust split.
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	memDir := strings.TrimSpace(opts.MemoryDir)
	var sections []string

	// 1. Base prompt (Zone 1 only: never read SYSTEM.md from remote workspace or opts.Cwd).
	if !opts.Trimmed && !opts.Subagent && memDir != "" {
		if b, err := os.ReadFile(filepath.Join(memDir, "SYSTEM.md")); err == nil && strings.TrimSpace(string(b)) != "" {
			sections = append(sections, strings.TrimSpace(string(b)))
		}
	}
	if len(sections) == 0 {
		base := defaultBasePrompt
		if !opts.Subagent && opts.Kind == store.KindWorker {
			base += "\n\n[WORKER SESSION CONCISENESS RULE]\nYour parent session receives at most 2,000 bytes of your final reply. Begin your final answer with `done: ...`, `partial: ...`, or `blocked: ...` and keep it concise (< 1,500 chars)."
		}
		sections = append(sections, base)
	}

	// 2. Host Zone 1 user-global instructions (optional, never from sandbox).
	if !opts.Trimmed && memDir != "" {
		globalPath := filepath.Join(memDir, "AGENTS.md")
		if b, err := os.ReadFile(globalPath); err == nil && strings.TrimSpace(string(b)) != "" {
			sections = append(sections, fmt.Sprintf("<context_rules path=%q>\n%s\n</context_rules>", globalPath, strings.TrimSpace(string(b))))
		}
	}

	// 3. Project context rules from the remote repo via Executor.Read (bounded; no host upward walk).
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		resp, err := opts.Executor.Read(readCtx, executor.ReadReq{
			Path:  name,
			Limit: MaxProjectRuleBytes,
		})
		if err != nil {
			continue
		}
		body := strings.TrimSpace(string(resp.Data))
		if body != "" {
			sections = append(sections, fmt.Sprintf("<context_rules path=%q>\n%s\n</context_rules>", name, body))
		}
	}

	// 4. Agent memory (MEMORY.md) strictly from host Zone 1 MemoryDir.
	// NEVER read MEMORY.md from Executor or from opts.Cwd!
	var out Assembled
	if !opts.Subagent && !opts.Trimmed && strings.TrimSpace(opts.MemoryFile) != "" && memDir != "" {
		memSections, memContent, memSHA, memPath := loadHostMemory(memDir, opts.MemoryFile)
		sections = append(sections, memSections...)
		out.MemoryContent = memContent
		out.MemorySHA256 = memSHA
		out.MemoryFilePath = memPath
	}

	out.SystemPrompt = strings.Join(sections, "\n\n")
	return out
}

// resolveHostMemoryPath resolves a configured memory file path strictly within
// baseDir, refusing absolute paths, relative ".." traversal, and symlinks that escape baseDir.
func resolveHostMemoryPath(baseDir, mf string) (string, bool) {
	baseDir = strings.TrimSpace(baseDir)
	mf = strings.TrimSpace(mf)
	if baseDir == "" || mf == "" || strings.ContainsRune(mf, 0) || strings.ContainsRune(mf, '\\') {
		return "", false
	}
	if filepath.IsAbs(mf) || strings.HasPrefix(mf, "/") {
		return "", false
	}
	cleanRel := filepath.Clean(mf)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || filepath.IsAbs(cleanRel) {
		return "", false
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", false
	}
	candidate := filepath.Join(absBase, cleanRel)
	rel, err := filepath.Rel(absBase, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	realBase := absBase
	if rb, rerr := filepath.EvalSymlinks(absBase); rerr == nil {
		realBase = rb
	}
	if linfo, lerr := os.Lstat(candidate); lerr == nil {
		resolved, rerr := filepath.EvalSymlinks(candidate)
		if rerr != nil {
			// Refuse dangling or unreadable symlinks.
			if linfo.Mode()&os.ModeSymlink != 0 {
				return "", false
			}
			return "", false
		}
		realRel, rerr := filepath.Rel(realBase, resolved)
		if rerr != nil || realRel == "." || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) || filepath.IsAbs(realRel) {
			return "", false
		}
		return resolved, true
	}
	// Candidate does not exist yet: verify its deepest existing ancestor stays within realBase.
	cur := filepath.Dir(candidate)
	for {
		if _, serr := os.Lstat(cur); serr == nil {
			resolvedDir, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return "", false
			}
			dirRel, rerr := filepath.Rel(realBase, resolvedDir)
			if rerr != nil || dirRel == ".." || strings.HasPrefix(dirRel, ".."+string(filepath.Separator)) || filepath.IsAbs(dirRel) {
				return "", false
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return candidate, true
}

var (
	ignoredMemoryWarnMu sync.Mutex
	ignoredMemoryWarned = make(map[string]struct{})
)

func warnIgnoredMemoryFileOnce(baseDir, mf string) {
	key := baseDir + "\x00" + mf
	ignoredMemoryWarnMu.Lock()
	if _, ok := ignoredMemoryWarned[key]; ok {
		ignoredMemoryWarnMu.Unlock()
		return
	}
	if len(ignoredMemoryWarned) >= 4096 {
		ignoredMemoryWarnMu.Unlock()
		return
	}
	ignoredMemoryWarned[key] = struct{}{}
	ignoredMemoryWarnMu.Unlock()
	log.Printf("prompt: ignoring memory_file %q outside %q (must be a workspace-relative path without '..' or escaping symlinks)", mf, baseDir)
}

func loadHostMemory(memoryDir, memoryFile string) (sections []string, content, shaHex, firstPath string) {
	if strings.TrimSpace(memoryDir) == "" || strings.TrimSpace(memoryFile) == "" {
		return nil, "", "", ""
	}
	var combinedHashInput strings.Builder
	for _, rawPart := range strings.Split(memoryFile, ",") {
		mf := strings.TrimSpace(rawPart)
		if mf == "" {
			continue
		}
		memPath, ok := resolveHostMemoryPath(memoryDir, mf)
		if !ok {
			warnIgnoredMemoryFileOnce(memoryDir, mf)
			continue
		}
		if firstPath == "" {
			firstPath = memPath
		}
		if mb, err := os.ReadFile(memPath); err == nil && len(mb) > 0 {
			combinedHashInput.Write(mb)
			capped := capMemoryPrompt(string(mb))
			content = capped
			sections = append(sections, fmt.Sprintf("<memory memory_file_path=%q>\n%s\n</memory>", mf, capped))
		} else {
			sections = append(sections, fmt.Sprintf("<memory memory_file_path=%q status=\"empty\" />", mf))
		}
	}
	if combinedHashInput.Len() > 0 {
		sum := sha256.Sum256([]byte(combinedHashInput.String()))
		shaHex = hex.EncodeToString(sum[:])
	}
	return sections, content, shaHex, firstPath
}

// MemoryTailDeltaForOptions checks for host-side MEMORY.md changes while enforcing
// the remote trust split: when opts.Executor != nil, memory is read strictly from
// opts.MemoryDir (Zone 1) and NEVER from opts.Executor or opts.Cwd; when
// opts.MemoryDir == "" in remote mode, it returns empty with zero fallback.
func MemoryTailDeltaForOptions(opts AssembleOptions, lastSeenSHA256 string) (deltaBlock string, newSHA256 string) {
	if strings.TrimSpace(opts.MemoryFile) == "" {
		return "", lastSeenSHA256
	}
	if opts.Executor != nil {
		memDir := strings.TrimSpace(opts.MemoryDir)
		if memDir == "" {
			return "", lastSeenSHA256
		}
		var combined bytes.Buffer
		var blocks []string
		for _, rawPart := range strings.Split(opts.MemoryFile, ",") {
			mf := strings.TrimSpace(rawPart)
			if mf == "" {
				continue
			}
			memPath, ok := resolveHostMemoryPath(memDir, mf)
			if !ok {
				warnIgnoredMemoryFileOnce(memDir, mf)
				continue
			}
			mb, err := os.ReadFile(memPath)
			if err != nil {
				continue
			}
			combined.Write(mb)
			blocks = append(blocks, fmt.Sprintf("<memory_reloaded memory_file_path=%q>\n%s\n</memory_reloaded>", mf, capMemoryPrompt(string(mb))))
		}
		if combined.Len() == 0 {
			return "", lastSeenSHA256
		}
		sum := sha256.Sum256(combined.Bytes())
		h := hex.EncodeToString(sum[:])
		if h == lastSeenSHA256 {
			return "", h
		}
		return strings.Join(blocks, "\n") + "\n\n", h
	}
	baseDir := opts.Cwd
	if md := strings.TrimSpace(opts.MemoryDir); md != "" {
		baseDir = md
	}
	return MemoryTailDelta(baseDir, opts.MemoryFile, lastSeenSHA256)
}

func capMemoryPrompt(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= MaxMemoryPromptBytes {
		return s
	}
	return s[:MaxMemoryPromptBytes] + "\n...[MEMORY.md truncated at 16 KB prompt cap — prune older items to memory/YYYY-MM-DD.md]..."
}

// AssembleTrimmed builds a hermetically trimmed session prefix that never reads
// user-home skill registries (~/.yoke/skills, ~/.gemini/config/skills.json) or
// parent directories above cwd.
func AssembleTrimmed(cwd string, kind store.SessionKind, memoryFile string) Assembled {
	var sections []string

	base := defaultBasePrompt
	if kind == store.KindWorker {
		base += "\n\n[WORKER SESSION CONCISENESS RULE]\nYour parent session receives at most 2,000 bytes of your final reply. Begin your final answer with `done: ...`, `partial: ...`, or `blocked: ...` and keep it concise (< 1,500 chars)."
	}
	sections = append(sections, base)

	// Read workspace-local AGENTS.md / CLAUDE.md only (no upward traversal or escaping symlinks).
	if abs, err := filepath.Abs(cwd); err == nil {
		for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
			p, ok := resolveHostMemoryPath(abs, name)
			if !ok {
				continue
			}
			if b, rerr := os.ReadFile(p); rerr == nil && strings.TrimSpace(string(b)) != "" {
				sections = append(sections, fmt.Sprintf("<context_rules path=%q>\n%s\n</context_rules>", p, strings.TrimSpace(string(b))))
			}
		}
	}

	return Assembled{
		SystemPrompt: strings.Join(sections, "\n\n"),
	}
}

// Assemble builds the immutable session prefix:
// 1. .yoke/SYSTEM.md (overrides base prompt when present)
// 2. Hierarchical AGENTS.md / CLAUDE.md walking up from cwd to filesystem root
// 3. Compact lazy skill index (name, description, path ONLY)
// 4. Baseline MEMORY.md snapshot (when memoryFile is configured and exists, capped at 16 KB)
func Assemble(cwd string, kind store.SessionKind, memoryFile string) Assembled {
	var sections []string

	_, isBotDirErr := os.Stat(filepath.Join(cwd, ".yoke", "session.json"))
	skipBotPersona := (kind == store.KindWorker && isBotDirErr == nil)
	if !skipBotPersona {
		if sysOverride, ok := resolveHostMemoryPath(cwd, filepath.Join(".yoke", "SYSTEM.md")); ok {
			if b, err := os.ReadFile(sysOverride); err == nil && strings.TrimSpace(string(b)) != "" {
				sections = append(sections, strings.TrimSpace(string(b)))
			}
		}
		if len(sections) == 0 {
			if awlOverride, ok := resolveHostMemoryPath(cwd, filepath.Join(".awl", "SYSTEM.md")); ok {
				if b2, err2 := os.ReadFile(awlOverride); err2 == nil && strings.TrimSpace(string(b2)) != "" {
					sections = append(sections, strings.TrimSpace(string(b2)))
				}
			}
		}
	}
	if len(sections) == 0 {
		base := defaultBasePrompt
		if kind == store.KindWorker {
			base += "\n\n[WORKER SESSION CONCISENESS RULE]\nYour parent session receives at most 2,000 bytes of your final reply. Begin your final answer with `done: ...`, `partial: ...`, or `blocked: ...` and keep it concise (< 1,500 chars)."
		}
		sections = append(sections, base)
	}

	// Walk up directory tree for AGENTS.md and CLAUDE.md (root-down order)
	for _, doc := range collectUpwardDocs(cwd) {
		sections = append(sections, fmt.Sprintf("<context_rules path=%q>\n%s\n</context_rules>", doc.path, doc.body))
	}

	// Compact lazy skill index
	skills := DiscoverSkills(cwd)
	if len(skills) > 0 {
		var sb strings.Builder
		sb.WriteString("<available_skills>\nThe following skills are indexed lazily. Use `read` on a skill's SKILL.md path ONLY when relevant:\n")
		for _, sk := range skills {
			sb.WriteString(fmt.Sprintf("- %s (%s): %s\n", sk.Name, sk.Path, sk.Description))
		}
		sb.WriteString("</available_skills>")
		sections = append(sections, sb.String())
	}

	var out Assembled
	out.Skills = skills
	if strings.TrimSpace(memoryFile) != "" {
		var combinedHashInput strings.Builder
		for _, rawPart := range strings.Split(memoryFile, ",") {
			mf := strings.TrimSpace(rawPart)
			if mf == "" {
				continue
			}
			memPath, ok := resolveHostMemoryPath(cwd, mf)
			if !ok {
				warnIgnoredMemoryFileOnce(cwd, mf)
				continue
			}
			if out.MemoryFilePath == "" {
				out.MemoryFilePath = memPath
			}
			if mb, err := os.ReadFile(memPath); err == nil && len(mb) > 0 {
				combinedHashInput.Write(mb)
				capped := capMemoryPrompt(string(mb))
				out.MemoryContent = capped
				sections = append(sections, fmt.Sprintf("<memory memory_file_path=%q>\n%s\n</memory>", mf, capped))
			} else {
				sections = append(sections, fmt.Sprintf("<memory memory_file_path=%q status=\"empty\" />", mf))
			}
		}
		if combinedHashInput.Len() > 0 {
			sum := sha256.Sum256([]byte(combinedHashInput.String()))
			out.MemorySHA256 = hex.EncodeToString(sum[:])
		}
	}

	out.SystemPrompt = strings.Join(sections, "\n\n")
	return out
}

// AssembleSubagent builds a clean worker prompt for in-session `spawn_agent` calls without inheriting any parent bot `.yoke/SYSTEM.md` persona.
func AssembleSubagent(cwd string) Assembled {
	var sections []string
	sections = append(sections, defaultBasePrompt)
	for _, doc := range collectUpwardDocs(cwd) {
		sections = append(sections, fmt.Sprintf("<context_rules path=%q>\n%s\n</context_rules>", doc.path, doc.body))
	}
	skills := DiscoverSkills(cwd)
	if len(skills) > 0 {
		var sb strings.Builder
		sb.WriteString("<available_skills>\nThe following skills are indexed lazily. Use `read` on a skill's SKILL.md path ONLY when relevant:\n")
		for _, sk := range skills {
			sb.WriteString(fmt.Sprintf("- %s (%s): %s\n", sk.Name, sk.Path, sk.Description))
		}
		sb.WriteString("</available_skills>")
		sections = append(sections, sb.String())
	}
	return Assembled{
		SystemPrompt: strings.Join(sections, "\n\n"),
		Skills:       skills,
	}
}

// MemoryTailDelta checks if memoryFile(s) changed on disk relative to lastSeenSHA256.
// Injecting changes at the tail preserves 100% of prefix cache on prior conversation turns!
func MemoryTailDelta(cwd, memoryFile, lastSeenSHA256 string) (deltaBlock string, newSHA256 string) {
	if strings.TrimSpace(memoryFile) == "" {
		return "", lastSeenSHA256
	}
	var combined bytes.Buffer
	var blocks []string
	for _, rawPart := range strings.Split(memoryFile, ",") {
		mf := strings.TrimSpace(rawPart)
		if mf == "" {
			continue
		}
		memPath, ok := resolveHostMemoryPath(cwd, mf)
		if !ok {
			warnIgnoredMemoryFileOnce(cwd, mf)
			continue
		}
		mb, err := os.ReadFile(memPath)
		if err != nil {
			continue
		}
		combined.Write(mb)
		blocks = append(blocks, fmt.Sprintf("<memory_reloaded memory_file_path=%q>\n%s\n</memory_reloaded>", mf, capMemoryPrompt(string(mb))))
	}
	if combined.Len() == 0 {
		return "", lastSeenSHA256
	}
	sum := sha256.Sum256(combined.Bytes())
	h := hex.EncodeToString(sum[:])
	if h == lastSeenSHA256 {
		return "", h
	}
	return strings.Join(blocks, "\n") + "\n\n", h
}

type pathDoc struct {
	path string
	body string
}

func collectUpwardDocs(cwd string) []pathDoc {
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return nil
	}
	var dirs []string
	cur := abs
	for {
		dirs = append(dirs, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// Reverse to root-down so inner directories override outer directories naturally.
	// Enforce per-directory symlink containment so a symlinked AGENTS.md/CLAUDE.md cannot read arbitrary host files.
	var docs []pathDoc
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
			p, ok := resolveHostMemoryPath(d, name)
			if !ok {
				continue
			}
			if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
				docs = append(docs, pathDoc{path: p, body: strings.TrimSpace(string(b))})
			}
		}
	}
	return docs
}

// DiscoverSkills scans .yoke/skills, upward .agents/skills, and ~/.gemini/config/skills.json for SKILL.md frontmatter.
func DiscoverSkills(cwd string) []SkillEntry {
	var roots []string
	abs, err := filepath.Abs(cwd)
	if err == nil {
		cur := abs
		for {
			roots = append(roots, filepath.Join(cur, ".yoke", "skills"))
			roots = append(roots, filepath.Join(cur, ".agents", "skills"))
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		roots = append(roots, filepath.Join(home, ".yoke", "skills"))
		skillsJSON := filepath.Join(home, ".gemini", "config", "skills.json")
		if b, err := os.ReadFile(skillsJSON); err == nil {
			var cfg struct {
				Entries []struct {
					Path string `json:"path"`
				} `json:"entries"`
			}
			if json.Unmarshal(b, &cfg) == nil {
				for _, e := range cfg.Entries {
					p := e.Path
					if strings.HasPrefix(p, "~/") {
						p = filepath.Join(home, p[2:])
					}
					roots = append(roots, p)
				}
			}
		}
	}

	seen := make(map[string]SkillEntry)
	for _, r := range roots {
		entries, err := os.ReadDir(r)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			skFile, ok := resolveHostMemoryPath(r, filepath.Join(ent.Name(), "SKILL.md"))
			if !ok {
				continue
			}
			name, desc, ok := parseSkillFrontmatter(skFile, ent.Name())
			if ok {
				if _, exists := seen[name]; !exists {
					seen[name] = SkillEntry{Name: name, Description: desc, Path: skFile}
				}
			}
		}
	}
	out := make([]SkillEntry, 0, len(seen))
	for _, v := range seen {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func parseSkillFrontmatter(path, fallbackName string) (string, string, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	txt := string(b)
	name := fallbackName
	desc := ""
	if strings.HasPrefix(txt, "---\n") {
		end := strings.Index(txt[4:], "\n---")
		if end >= 0 {
			fm := txt[4 : 4+end]
			lines := strings.Split(fm, "\n")
			for i := 0; i < len(lines); i++ {
				ln := strings.TrimSpace(lines[i])
				if strings.HasPrefix(ln, "name:") {
					name = strings.Trim(strings.TrimSpace(strings.TrimPrefix(ln, "name:")), `"'`)
				} else if strings.HasPrefix(ln, "description:") {
					val := strings.TrimSpace(strings.TrimPrefix(ln, "description:"))
					if val == ">-" || val == ">" || val == "|" {
						var dparts []string
						for i+1 < len(lines) && (strings.HasPrefix(lines[i+1], " ") || strings.HasPrefix(lines[i+1], "\t")) {
							i++
							dparts = append(dparts, strings.TrimSpace(lines[i]))
						}
						desc = strings.Join(dparts, " ")
					} else {
						desc = strings.Trim(val, `"'`)
					}
				}
			}
		}
	}
	if desc == "" {
		desc = "Domain skill instructions"
	}
	if len(desc) > 220 {
		desc = desc[:217] + "..."
	}
	return name, desc, true
}
