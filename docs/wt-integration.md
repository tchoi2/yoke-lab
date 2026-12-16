# Git Worktree (`wt`) Integration

`yoke` integrates with git worktree managers such as `wt` through two idempotent
hook subcommands and two `yoke agents spawn` flags:

- `yoke agents spawn --worktree <path>`: bind a local agent's workspace to an
  existing git worktree, or use that worktree as the git source for `--remote`
  placement. Refuses any path that is not a valid git worktree root.
- `yoke agents spawn --window [--tmux-session S] [--focus]`: open a tmux window
  running `yoke attach <id>` after spawning.
- `yoke hook wt-post-create <worktree-path> [--spawn <spec>] [--window] [--tmux-session S] [--focus] [--remote]`:
  idempotent post-create entry point for a `wt` hook.
- `yoke hook wt-pre-remove <worktree-path> [--force-retire]`:
  pre-remove safety gate that prevents deleting a worktree with active,
  unsnapshotted, or unpromoted agents.

## Spawning Agents in an Existing Worktree

Bind a local managed agent directly to a git worktree:

```sh
yoke agents spawn --spec worker --worktree /path/to/worktree
```

Use a git worktree as the repository source for a remote sandbox:

```sh
yoke agents spawn --remote --worktree /path/to/worktree
```

`--worktree` verifies with `git` (under `LC_ALL=C`) that the path exists, is
inside a git work tree, matches `git rev-parse --show-toplevel`, and appears as
a non-bare entry in `git worktree list --porcelain`. Non-git directories, bare
repositories, files, and subdirectories inside a repo are rejected with a
non-zero exit code.

## Opening a tmux Window on Spawn

Add `--window` to open a tmux window running `yoke attach <id>` right after the
agent is created:

```sh
# Inside tmux: opens a detached window in the current session, named after the
# agent, with the window index chosen by tmux.
yoke agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window

# Open and immediately focus the new window.
yoke agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window --focus

# Target an explicit tmux session (works from inside or outside tmux).
yoke agents spawn --spec worker --name feat-auth --worktree /path/to/worktree --window --tmux-session dev
```

When invoked outside tmux (`$TMUX` unset) without `--tmux-session`, `yoke`
prints the exact `yoke attach <id>` command and exits `0` without failing.
`$TMUX` and `$TMUX_TMPDIR` are respected automatically.

## Wiring `wt` Hooks

### Post-Create Hook

Call `yoke hook wt-post-create` from your `wt` post-create hook to register the
worktree as a `yoke` workspace, optionally spawn an agent, and optionally open
its tmux window:

```sh
#!/usr/bin/env bash
set -euo pipefail

# Arguments passed by your worktree manager (adjust to match your wt hook):
WORKTREE_PATH="${1:?worktree path required}"

# Register the worktree, spawn (or reuse) a worker agent, and open (or reuse)
# a detached tmux window running `yoke attach <id>`.
AGENT_ID="$(yoke hook wt-post-create "$WORKTREE_PATH" --spawn worker --window)"
echo "yoke agent ready: $AGENT_ID"
```

Useful variants:

```sh
# Register the worktree as a yoke workspace without spawning an agent:
yoke hook wt-post-create "$WORKTREE_PATH"

# Spawn a remote agent from the worktree and focus its tmux window:
yoke hook wt-post-create "$WORKTREE_PATH" --spawn worker --remote --window --focus

# Target a specific tmux session:
yoke hook wt-post-create "$WORKTREE_PATH" --spawn worker --window --tmux-session work
```

**Idempotency:** `wt-post-create` canonicalizes the worktree path (resolving
symlinks) and reuses any existing workspace and non-retired agent already bound
to that path. When `--window` is passed, `yoke` tags the created tmux window
with `@yoke_agent_id` and reuses it on re-runs. Running the hook twice returns
the same agent ID on stdout and creates zero duplicate agents or windows.

### Pre-Remove Hook

Call `yoke hook wt-pre-remove` from your `wt` pre-remove hook before removing
the worktree directory:

```sh
#!/usr/bin/env bash
set -euo pipefail

WORKTREE_PATH="${1:?worktree path required}"

yoke hook wt-pre-remove "$WORKTREE_PATH"
```

`wt-pre-remove` finds every non-retired agent bound to the canonical worktree
path and refuses removal (non-zero exit code with an actionable summary listing
each blocking agent ID and reason) if any bound agent:

- is **active** (running turn, active exec, active shell, held interactive
  session, or active keep-awake lease);
- has **`snapshot_pending`** set or a **degraded** / **`reap_pending`**
  environment; or
- has **unpromoted remote changes**: a read-only diff from the last promoted
  snapshot (or the workspace baseline snapshot when the agent was never
  promoted) to the latest verified snapshot reports modified, added, or deleted
  files. A snapshot whose tree equals the promoted tree, such as the result of
  a no-op turn, counts as clean; any later edit counts as unpromoted again.

When every bound agent passes these checks, the hook also retires them
(idle, sleeping, or idle-warm agents with nothing unpromoted), so removing the
worktree destroys their remote sandboxes and private stores instead of
orphaning them. If any agent blocks, nothing is retired.

A sleeping remote agent whose idle-sleep snapshots are verified (nothing pending or
degraded) retires without needing a reachable sandbox; any pending, degraded, or
unverified state still refuses.

Retirement happens inside the pre-remove hook, before `wt` removes anything.
If `wt`'s own removal fails afterwards, the agents are already retired: the
worktree files survive, but the agents' yoke history and remote sandboxes do
not. Retiring purges each agent's private workspace history, so it can no
longer be exported or promoted afterwards. Promote (or export) anything you
want to keep before removing the worktree.

On success the hook lists every retired agent with its ID, name, and
`work_lost` flag: one `Retired <id> (name=<name> work_lost=<bool>)` line each on
stderr, or the `retired` array with `agent_id`, `name`, and `work_lost` under
`--json`.

Resolve a refusal by promoting (which records the promoted snapshot) and then
re-running the hook, or by promoting and retiring the agent explicitly:

```sh
yoke agents diff <agent-id> --patch
yoke agents promote <agent-id>
yoke agents retire <agent-id>
```

Note: `yoke agents retire` permanently purges the retired agent's private
Zone 1 workspace snapshot history once no other non-retired agent shares that
workspace (while leaving the attached local git worktree directory on disk for
`wt` to manage). Promote or export before retiring, or use
`yoke sessions export --no-workspace` afterwards.

Or pass `--force-retire` to retire all agents bound to the worktree before
removal:

```sh
yoke hook wt-pre-remove "$WORKTREE_PATH" --force-retire
```

`--force-retire` routes through the standard retire path with
`--discard-unsnapshotted` semantics: if a remote agent has unsnapshotted work,
`yoke` durably records `work_lost=true` before tearing down the sandbox rather
than silently discarding state.
