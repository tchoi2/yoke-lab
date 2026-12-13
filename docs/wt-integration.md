# Git Worktree (`wt`) Integration

`tawl` integrates with git worktree managers such as `wt` through two idempotent
hook subcommands and two `tawl agents spawn` flags:

- `tawl agents spawn --worktree <path>`: bind a local agent's workspace to an
  existing git worktree, or use that worktree as the git source for `--remote`
  placement. Refuses any path that is not a valid git worktree root.
- `tawl agents spawn --window [--tmux-session S] [--focus]`: open a tmux window
  running `tawl attach <id>` after spawning.
- `tawl hook wt-post-create <worktree-path> [--spawn <spec>] [--window] [--tmux-session S] [--focus] [--remote]`:
  idempotent post-create entry point for a `wt` hook.
- `tawl hook wt-pre-remove <worktree-path> [--force-retire]`:
  pre-remove safety gate that prevents deleting a worktree with active,
  unsnapshotted, or unpromoted agents.

## Spawning Agents in an Existing Worktree

Bind a local managed agent directly to a git worktree:

```sh
tawl agents spawn --spec worker --worktree /path/to/worktree
```

Use a git worktree as the repository source for a remote sandbox:

```sh
tawl agents spawn --remote --worktree /path/to/worktree
```

`--worktree` verifies with `git` (under `LC_ALL=C`) that the path exists, is
inside a git work tree, matches `git rev-parse --show-toplevel`, and appears as
a non-bare entry in `git worktree list --porcelain`. Non-git directories, bare
repositories, files, and subdirectories inside a repo are rejected with a
non-zero exit code.

## Opening a tmux Window on Spawn

Add `--window` to open a tmux window running `tawl attach <id>` right after the
agent is created:

```sh
# Inside tmux: opens a detached window in the current session, named after the
# agent, with the window index chosen by tmux.
tawl agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window

# Open and immediately focus the new window.
tawl agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window --focus

# Target an explicit tmux session (works from inside or outside tmux).
tawl agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window --tmux-session dev
```

When invoked outside tmux (`$TMUX` unset) without `--tmux-session`, `tawl`
prints the exact `tawl attach <id>` command and exits `0` without failing.
`$TMUX` and `$TMUX_TMPDIR` are respected automatically.

## Wiring `wt` Hooks

### Post-Create Hook

Call `tawl hook wt-post-create` from your `wt` post-create hook to register the
worktree as a `tawl` workspace, optionally spawn an agent, and optionally open
its tmux window:

```sh
#!/usr/bin/env bash
set -euo pipefail

# Arguments passed by your worktree manager (adjust to match your wt hook):
WORKTREE_PATH="${1:?worktree path required}"

# Register the worktree, spawn (or reuse) a worker agent, and open (or reuse)
# a detached tmux window running `tawl attach <id>`.
AGENT_ID="$(tawl hook wt-post-create "$WORKTREE_PATH" --spawn worker --window)"
echo "tawl agent ready: $AGENT_ID"
```

Useful variants:

```sh
# Register the worktree as a tawl workspace without spawning an agent:
tawl hook wt-post-create "$WORKTREE_PATH"

# Spawn a remote agent from the worktree and focus its tmux window:
tawl hook wt-post-create "$WORKTREE_PATH" --spawn worker --remote --window --focus

# Target a specific tmux session:
tawl hook wt-post-create "$WORKTREE_PATH" --spawn worker --window --tmux-session work
```

**Idempotency:** `wt-post-create` canonicalizes the worktree path (resolving
symlinks) and reuses any existing workspace and non-retired agent already bound
to that path. When `--window` is passed, `tawl` tags the created tmux window
with `@tawl_agent_id` and reuses it on re-runs. Running the hook twice returns
the same agent ID on stdout and creates zero duplicate agents or windows.

### Pre-Remove Hook

Call `tawl hook wt-pre-remove` from your `wt` pre-remove hook before removing
the worktree directory:

```sh
#!/usr/bin/env bash
set -euo pipefail

WORKTREE_PATH="${1:?worktree path required}"

tawl hook wt-pre-remove "$WORKTREE_PATH"
```

`wt-pre-remove` finds every non-retired agent bound to the canonical worktree
path and refuses removal (non-zero exit code with an actionable summary listing
each blocking agent ID and reason) if any bound agent:

- is **active** (running turn, active exec, active shell, held interactive
  session, or active keep-awake lease);
- has **`snapshot_pending`** set or a **degraded** / **`reap_pending`**
  environment; or
- has **unpromoted remote changes** (a read-only diff against the remote
  baseline snapshot reports modified, added, or deleted files).

Resolve a refusal by promoting and retiring the agent:

```sh
tawl agents diff <agent-id> --patch
tawl agents promote <agent-id>
tawl agents retire <agent-id>
```

Or pass `--force-retire` to retire all agents bound to the worktree before
removal:

```sh
tawl hook wt-pre-remove "$WORKTREE_PATH" --force-retire
```

`--force-retire` routes through the standard retire path with
`--discard-unsnapshotted` semantics: if a remote agent has unsnapshotted work,
`tawl` durably records `work_lost=true` before tearing down the sandbox rather
than silently discarding state.
