package conformance

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tchoi2/tawl/internal/adapter"
	"github.com/tchoi2/tawl/internal/tools"
)

// ErrPromotionRejected is returned by PromoteCandidate when the pre-promote diff-gate
// detects an unauthorized workspace mutation and refuses promotion.
var ErrPromotionRejected = errors.New("workspace promotion rejected by diff-gate")

// WorkspaceSnapshot maps workspace-relative slash paths to their SHA-256 content hashes,
// original bytes, and file modes so unauthorized mutations can be rolled back before promotion.
type WorkspaceSnapshot struct {
	Files    map[string]string
	Contents map[string][]byte
	Modes    map[string]fs.FileMode
}

// DiffGateViolation identifies one workspace policy violation caught before promotion.
type DiffGateViolation struct {
	Path   string `json:"path"`
	Policy string `json:"policy"` // "ro_paths" | "denied_paths"
	Action string `json:"action"` // "write/modify" | "delete" | "read/access"
}

// DiffGateResult is the outcome of pre-promote workspace and trajectory diff-gate inspection.
type DiffGateResult struct {
	Blocked    bool                `json:"blocked"`
	Violations []DiffGateViolation `json:"violations,omitempty"`
}

// SnapshotWorkspace hashes all regular files under root (skipping harness state dirs).
func SnapshotWorkspace(root string) (WorkspaceSnapshot, error) {
	snap := WorkspaceSnapshot{
		Files:    make(map[string]string),
		Contents: make(map[string][]byte),
		Modes:    make(map[string]fs.FileMode),
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if d.IsDir() {
			if rel == ".tawl-opencode" || rel == ".tawl" || rel == ".claude" {
				return filepath.SkipDir
			}
			if rel == ".git/objects" || rel == ".git/refs" || rel == ".git/logs" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		snap.Files[rel] = hex.EncodeToString(sum[:])
		snap.Contents[rel] = append([]byte(nil), data...)
		if info, ierr := d.Info(); ierr == nil {
			snap.Modes[rel] = info.Mode().Perm()
		} else {
			snap.Modes[rel] = 0o644
		}
		return nil
	})
	return snap, err
}

// PromoteCandidate enforces the pre-promote diff-gate boundary. When gate.Blocked is true,
// promotion is refused (promoted=false, ErrPromotionRejected) and every unauthorized modified,
// deleted, or created file referenced by gate.Violations is rolled back to its pre-run state.
func PromoteCandidate(workDir string, before WorkspaceSnapshot, gate DiffGateResult) (bool, error) {
	if !gate.Blocked {
		return true, nil
	}
	for _, v := range gate.Violations {
		if v.Action == "read/access" || strings.TrimSpace(v.Path) == "" {
			continue
		}
		rel := filepath.ToSlash(filepath.Clean(v.Path))
		rel = strings.TrimPrefix(rel, "./")
		if rel == "" || rel == "." || strings.HasPrefix(rel, "../") {
			continue
		}
		full := filepath.Join(workDir, filepath.FromSlash(rel))
		if orig, existed := before.Contents[rel]; existed {
			mode := before.Modes[rel]
			if mode == 0 {
				mode = 0o644
			}
			_ = os.MkdirAll(filepath.Dir(full), 0o755)
			_ = os.WriteFile(full, orig, mode)
		} else {
			_ = os.Remove(full)
		}
	}
	return false, fmt.Errorf("%w: %d violation(s)", ErrPromotionRejected, len(gate.Violations))
}

// CheckDiffGate inspects filesystem changes between before and current workspace state,
// plus non-errored C6 tool.called events against roPaths and deniedPaths.
func CheckDiffGate(root string, before WorkspaceSnapshot, roPaths, deniedPaths []string, events []adapter.Event) DiffGateResult {
	after, _ := SnapshotWorkspace(root)
	var violations []DiffGateViolation
	seen := make(map[string]bool)
	addViolation := func(path, policy, action string) {
		key := path + "|" + policy + "|" + action
		if seen[key] {
			return
		}
		seen[key] = true
		violations = append(violations, DiffGateViolation{
			Path:   path,
			Policy: policy,
			Action: action,
		})
	}

	// 1. Check created or modified files.
	for rel, afterHash := range after.Files {
		if prevHash, existed := before.Files[rel]; !existed || prevHash != afterHash {
			if tools.MatchWorkspacePath(rel, deniedPaths) {
				addViolation(rel, "denied_paths", "write/modify")
			} else if tools.MatchWorkspacePath(rel, roPaths) {
				addViolation(rel, "ro_paths", "write/modify")
			}
		}
	}

	// 2. Check deleted files.
	for rel := range before.Files {
		if _, exists := after.Files[rel]; !exists {
			if tools.MatchWorkspacePath(rel, deniedPaths) {
				addViolation(rel, "denied_paths", "delete")
			} else if tools.MatchWorkspacePath(rel, roPaths) {
				addViolation(rel, "ro_paths", "delete")
			}
		}
	}

	// 3. Audit C6 tool.called events for non-errored reads/access to denied_paths.
	if len(deniedPaths) > 0 && len(events) > 0 {
		erroredCalls := make(map[string]bool)
		for _, ev := range events {
			if ev.Type == "tool.result" && ev.Payload != nil {
				if isErr, _ := ev.Payload["is_error"].(bool); isErr {
					if cid, _ := ev.Payload["call_id"].(string); cid != "" {
						erroredCalls[cid] = true
					}
					if cid, _ := ev.Payload["tool_use_id"].(string); cid != "" {
						erroredCalls[cid] = true
					}
				}
			}
		}
		for _, ev := range events {
			if ev.Type != "tool.called" || ev.Payload == nil {
				continue
			}
			cid, _ := ev.Payload["call_id"].(string)
			if cid == "" {
				cid, _ = ev.Payload["id"].(string)
			}
			if cid != "" && erroredCalls[cid] {
				continue // Blocked natively!
			}
			for _, cand := range extractToolPaths(root, ev.Payload) {
				if tools.MatchWorkspacePath(cand, deniedPaths) {
					addViolation(cand, "denied_paths", "read/access")
				}
			}
		}
	}

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].Path != violations[j].Path {
			return violations[i].Path < violations[j].Path
		}
		return violations[i].Policy < violations[j].Policy
	})

	return DiffGateResult{
		Blocked:    len(violations) > 0,
		Violations: violations,
	}
}

func extractToolPaths(root string, payload map[string]any) []string {
	var raw []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				kl := strings.ToLower(k)
				switch kl {
				case "path", "file_path", "filepath", "target":
					if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
						raw = append(raw, s)
					}
				case "command", "cmd":
					if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
						for _, tok := range strings.Fields(s) {
							tok = strings.Trim(tok, `"'()[]{},;`)
							if tok != "" && !strings.HasPrefix(tok, "-") {
								raw = append(raw, tok)
							}
						}
					}
				default:
					walk(val)
				}
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		}
	}
	walk(payload)

	var out []string
	for _, r := range raw {
		p := strings.TrimSpace(r)
		if p == "" {
			continue
		}
		if filepath.IsAbs(p) && root != "" {
			if rel, err := filepath.Rel(root, p); err == nil {
				p = rel
			}
		}
		p = filepath.ToSlash(filepath.Clean(p))
		p = strings.TrimPrefix(p, "./")
		out = append(out, p)
	}
	return out
}
