# Session Export and Import

`yoke` supports exporting a settled `yoke-native` session into a portable,
scrubbed `.yokesession` archive and importing it into another `yoke` daemon.
The imported session is owned by the importing human principal, starts private
and idle, and continues with the exported conversation history and workspace
snapshot.

## Scope

- Supported harness: `yoke-native` (sessions whose transcript lives in
  `session.db`). Exporting `claude-code` or `opencode` sessions is refused
  with an explicit error because those harnesses store transcripts outside
  `session.db`.
- Cut boundary: exports cut at a settled turn boundary (no active or settling
  run). Omit `--at-turn` to cut at the last settled turn, or pass `--at-turn N`
  to cut after settled turn `N`. When exporting a workspace with `--at-turn N`,
  a verified turn checkpoint snapshot recorded for turn `N` is required; if no
  checkpoint exists for turn `N`, export is refused (pass `--no-workspace` for
  transcript-only export or omit `--at-turn`).
- Retired agents: retiring an agent permanently purges its private workspace
  snapshot history (while keeping conversation transcripts, memory, and graph
  records in `daemon.db`). Export any desired workspace snapshot before calling
  `yoke agents retire`, or pass `--no-workspace` to export a retired agent's
  transcript only.

## Bundle Format (`.yokesession`)

A `.yokesession` file is a gzip-compressed tar archive containing members in
fixed order:

1. `manifest.json`: format `yoke.session-bundle/v1`, `yoke` version, harness,
   cut (`turn_seq`, `run_id`), timestamp, free-text exporter display name (not
   a principal), source title, model, message/run counts, `spec_pin`,
   `scrub_report_sha256`, optional workspace metadata (`tree_oid`,
   `object_format`, `base_commit`, `bundle_ref`), and SHA-256 + byte size for
   every other member.
2. `session.db`: a fresh SQLite database built row by row from allow-listed
   tables and columns up to the cut, scrubbed before insert, finished with
   `PRAGMA secure_delete = ON` and `VACUUM`, and verified by a raw-byte
   self-scan. Never a copy of the live database file.
3. `spec.toml`: raw AgentSpec bytes for the session's pin. Specs are scanned
   for high-confidence secrets; export is refused if any is found.
4. `workspace.bundle` (optional, omitted when `--no-workspace` is set): a
   self-contained single-commit git bundle containing only the verified
   snapshot tree at the cut, gated by the spec `PathPolicy`, excluding
   internal directories (`.yoke`, `.claude`, `.yoke-opencode`) and
   `.gitignore`d files by default, and scanned blob by blob for secrets.
5. `scrub-report.json`: deterministic redaction audit log listing member,
   location, category, placeholder (`[REDACTED:<category>:<n>]`), masked
   context, per-category counts, and top risky carriers. Raw secret values are
   never written to the report.

Default size caps (enforced while streaming): 256 MiB total, 128 MiB for
`session.db`, and 128 MiB for `workspace.bundle`.

## Exporting a Session

```sh
# 1. Stage the bundle and inspect the scrub + workspace preview (writes nothing to -o):
yoke sessions export <session-id> -o handoff.yokesession

# Optional flags:
#   --at-turn N            Cut after settled turn N (requires turn N checkpoint for workspace)
#   --omit-tool-output     Replace all tool outputs with [omitted at export]
#   --no-workspace         Export transcript only (omit workspace.bundle)
#   --include-path <path>  Explicitly allow a .env-like file (repeatable)
#   --include-ignored      Include .gitignore'd workspace files (still secret-scanned)
#   --exporter-name <name> Free-text display name recorded in manifest.json

# 2. After reviewing the preview, confirm and write the bundle to disk:
yoke sessions export --confirm <staging-id> -o handoff.yokesession

# Or preview and confirm in one command:
yoke sessions export <session-id> --preview --yes -o handoff.yokesession
```

### Preview Gate and Staging Expiry

`POST /v1/sessions/{id}/export` stages the bundle and `scrub-report.json`
under `<data_dir>/exports-staging/` (`0700` directories, `0600` files created
with `O_EXCL`) and returns `{staging_id, report_summary}` without writing to
`-o`. Staged exports expire after 1 hour and are removed by a periodic
background sweeper. Confirming via
`POST /v1/sessions/exports/{staging_id}/confirm` streams the bundle once and
removes the staged directory.

### Scrubbing and Workspace Protections

Every text-bearing field in `session.db` (message parts, tool arguments and
outputs, trajectory payloads, compaction summaries, session title, and text
blobs) is scrubbed before insertion:

- Known-value exact scrub: daemon `auth_token`, provider API keys from config,
  environment, and the daemon env file (including shapeless secrets in the env
  file), active agent/ingest tokens, and active hold IDs. Values are matched
  in-process and never persisted.
- Pattern and JSON-key scrub: AWS/Anthropic/OpenAI/Google/GitHub/Slack tokens,
  PEM private keys, URL credentials, Bearer headers, sensitive env assignments,
  CLI secret flags, hold IDs, sensitive JSON keys, and host paths.
- Host-identity rewriting: daemon data dir -> `<yoke-data>`, `$HOME` -> `~`,
  hostname -> `<host>`, and `local:uid=<N>` -> `local:exporter`.
- Spill files referenced by `tool_executions.spill_path` are only inlined when
  they resolve inside `<data_dir>` up to 512 KiB; otherwise `spill_path` is
  dropped and `is_truncated` is set to `1`.
- Workspace ignore exclusion: untracked files matched by repository
  `.gitignore`, `.git/info/exclude`, or the user's global excludes file
  (`core.excludesfile` / `~/.config/git/ignore`, read-only without loading
  arbitrary global git config) are excluded by default and listed in the
  preview summary unless `--include-ignored` is explicitly passed. For
  `--at-turn N` exports, ignore rules are evaluated directly against the
  checkpoint tree's `.gitignore` files and fail closed on error.
- Workspace `.env` refusal: workspaces containing `.env`-like files are refused
  unless each path is explicitly passed via `--include-path`.
- Workspace blob secret scan: every blob in the exported tree is scanned via
  `git cat-file --batch` for known in-process secrets and high-confidence
  secret patterns. Export is refused on any hit and reports the matching paths
  and categories without ever mutating workspace files or logging raw secrets.

## Importing a Session

```sh
# Import into an existing git repository (creates an isolated worktree without
# modifying your current checkout):
yoke sessions import handoff.yokesession --repo /path/to/repo --spec worker

# Import into a fresh git repository:
yoke sessions import handoff.yokesession --new-repo /path/to/new-repo --spec worker

# Two-step bundled spec approval (first call prints the compiled policy diff and
# bundled_pin; re-run with the exact pin after review):
yoke sessions import handoff.yokesession --new-repo /path/to/new-repo
yoke sessions import handoff.yokesession --new-repo /path/to/new-repo --accept-bundled-spec=<bundled_pin>

# Optionally override the imported session title:
yoke sessions import handoff.yokesession --new-repo /path/to/new-repo --spec worker --name "Review copy"
```

After import, continue the session normally:

```sh
yoke sessions send <new-session-id> "Continue from the previous turn."
```

### Hostile-Input Defenses

Bundles are treated as untrusted input end to end:

- Archive validation: only the fixed allow-listed member names in fixed order
  are accepted. Path traversal (`..`), absolute paths, symlinks, hardlinks,
  devices, FIFOs, duplicate members, unexpected members, streaming size-cap
  breaches, format mismatches, and manifest SHA-256 or size mismatches are
  rejected.
- SQLite validation: `session.db` is opened read-only from a private temp copy
  with `PRAGMA trusted_schema = OFF`, `PRAGMA query_only = ON`, and
  `SQLITE_LIMIT_LENGTH`. Every `sqlite_master` entry is matched strictly
  against the canonical session bundle DDL (rejecting triggers, views, virtual
  tables, generated columns, and unknown or modified tables/indexes).
  `parts_json` is validated strictly against `MessagePart`, message roles and
  agent roles/statuses are allow-listed, and per-row, row-count, and cumulative
  history byte caps (including per-row memory overhead) are enforced.
- Config and event safety: `session_config` is never adopted wholesale; only
  `model` and allow-listed `effort` are preserved, path fields (`memory_file`,
  `compact_prompt_path`) are reset to importer defaults, `max_*` limits are
  clamped, and all imported trajectory/lifecycle events are marked untrusted
  (`trusted = 0`). Prompt and compaction path resolution also refuse absolute
  paths and any path or symlink escaping the workspace.
- Spec policy: a bundled spec is never adopted silently. If an exact local pin
  hash match exists, it is reused; otherwise the caller must pass `--spec` or
  review the `409` compiled policy diff (covering isolation, egress, tools,
  paths, MCP, spawning, fanout, budget, lifecycle, blocked routing, context
  policy, instructions, and skills) and re-run with
  `--accept-bundled-spec=<bundled_pin>`, which stores the blob with source
  `import:<bundle-sha256>`.
- Workspace quarantine and validation: `workspace.bundle` is first verified,
  unbundled, and validated inside a private `0700` quarantine bare repository
  under `<data_dir>/imports/.tmp/` (swept on startup) with `LC_ALL=C`,
  `core.hooksPath=/dev/null`, `protocol.file.allow=never`, and
  `transfer.fsckObjects=true`. The bundle commit must be a single parentless
  snapshot commit, and the tree is validated (no `.git` at any depth, no
  absolute or `..` paths, safe symlinks). If validation fails, the importer's
  `--repo` is never touched and zero objects or refs are written to it. Only
  after validation passes is a freshly rebuilt parentless commit of the
  validated tree transferred into `refs/yoke/imports/<import-id>` and
  materialized without running git checkout filters.
- Atomic cleanup: if any validation or import step fails, all temporary files,
  persisted bundled spec blobs, git refs, worktrees, and database rows are
  rolled back.
- Not imported: approvals, pending submissions, schedules, inbox items,
  exporter budgets or usage ledger entries, processes, and leases.

## Authorization and API Endpoints

| Method and Path | Access |
|---|---|
| `POST /v1/sessions/{id}/export` | Human principal AND session owner only (`403` for agents and non-owners including `shared_ro`; `401` over TCP without `Authorization: Bearer`) |
| `POST /v1/sessions/exports/{staging_id}/confirm` | Human principal AND staging owner only (`403` for agents/non-owners; `401` over TCP without Bearer; `410` after 1h TTL) |
| `POST /v1/sessions/import` | Human principal only (`403` for agents; `401` over TCP without Bearer); multipart upload; stamps importer as owner with `visibility = private` and `origin = import` |

Provenance for every imported session is persisted in `daemon.db`
(`session_imports`) and audited via a `session.imported` row in
`agent_events`.
