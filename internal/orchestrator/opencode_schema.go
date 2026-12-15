package orchestrator

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrOpencodeVersionUnsupported is returned fail-closed when a remote sandbox
// runs an opencode version whose opencode.db DDL schema is not pinned.
var ErrOpencodeVersionUnsupported = errors.New("opencode_version_unsupported")

const opencodeSchemaV226SHA256 = "b9d1d004a1b7aefad7a8a4efb392aef3b1f73bb91a1e753b0199e590f5d75c87"

var opencodePinnedSchemaSHA256ByVersion = map[string]string{
	"2.2.6": opencodeSchemaV226SHA256,
}

func lookupOpencodePinnedSchemaSHA256(version string) (string, error) {
	v := strings.TrimSpace(version)
	if sha, ok := opencodePinnedSchemaSHA256ByVersion[v]; ok {
		return sha, nil
	}
	supported := make([]string, 0, len(opencodePinnedSchemaSHA256ByVersion))
	for k := range opencodePinnedSchemaSHA256ByVersion {
		supported = append(supported, k)
	}
	sort.Strings(supported)
	return "", fmt.Errorf("remote opencode version %q has no pinned opencode.db DDL schema (supported: %s): %w",
		v, strings.Join(supported, ", "), ErrOpencodeVersionUnsupported)
}

// opencodePinnedSchemaV226DDL is the exact sqlite_master DDL emitted by real
// opencode v2.2.6 (24 tables + 21 indexes, 0 triggers, 0 views).
var opencodePinnedSchemaV226DDL = []string{
	"CREATE TABLE `account` (\n          `id` text PRIMARY KEY,\n          `email` text NOT NULL,\n          `url` text NOT NULL,\n          `access_token` text NOT NULL,\n          `refresh_token` text NOT NULL,\n          `token_expiry` integer,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL\n        )",
	"CREATE TABLE `account_state` (\n          `id` integer PRIMARY KEY,\n          `active_account_id` text,\n          `active_org_id` text,\n          CONSTRAINT `fk_account_state_active_account_id_account_id_fk` FOREIGN KEY (`active_account_id`) REFERENCES `account`(`id`) ON DELETE SET NULL\n        )",
	"CREATE TABLE `blob` (\n          `hash` text PRIMARY KEY,\n          `mime` text NOT NULL,\n          `bytes` integer NOT NULL,\n          `width` integer,\n          `height` integer,\n          `data` blob NOT NULL,\n          `time_created` integer NOT NULL\n        )",
	"CREATE TABLE `blob_ref` (\n          `session_id` text NOT NULL,\n          `message_id` text NOT NULL,\n          `hash` text NOT NULL,\n          `seq` integer NOT NULL,\n          CONSTRAINT `blob_ref_pk` PRIMARY KEY(`session_id`, `message_id`, `hash`),\n          CONSTRAINT `fk_blob_ref_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE,\n          CONSTRAINT `fk_blob_ref_hash_blob_hash_fk` FOREIGN KEY (`hash`) REFERENCES `blob`(`hash`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `control_account` (\n          `email` text NOT NULL,\n          `url` text NOT NULL,\n          `access_token` text NOT NULL,\n          `refresh_token` text NOT NULL,\n          `token_expiry` integer,\n          `active` integer NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          CONSTRAINT `control_account_pk` PRIMARY KEY(`email`, `url`)\n        )",
	"CREATE TABLE `credential` (\n          `id` text PRIMARY KEY,\n          `integration_id` text,\n          `label` text NOT NULL,\n          `value` text NOT NULL,\n          `connector_id` text,\n          `method_id` text,\n          `active` integer,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL\n        )",
	"CREATE TABLE `event` (\n          `id` text PRIMARY KEY,\n          `aggregate_id` text NOT NULL,\n          `seq` integer NOT NULL,\n          `created` integer DEFAULT 0 NOT NULL,\n          `type` text NOT NULL,\n          `data` text NOT NULL,\n          CONSTRAINT `fk_event_aggregate_id_event_sequence_aggregate_id_fk` FOREIGN KEY (`aggregate_id`) REFERENCES `event_sequence`(`aggregate_id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `event_sequence` (\n          `aggregate_id` text PRIMARY KEY,\n          `seq` integer NOT NULL,\n          `owner_id` text\n        )",
	"CREATE TABLE `instruction_blob` (\n          `hash` text PRIMARY KEY,\n          `value` text\n        )",
	"CREATE TABLE `instruction_entry` (\n          `session_id` text NOT NULL,\n          `key` text NOT NULL,\n          `value` text,\n          `removed` integer DEFAULT false NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          CONSTRAINT `instruction_entry_pk` PRIMARY KEY(`session_id`, `key`),\n          CONSTRAINT `fk_instruction_entry_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `instruction_state` (\n          `session_id` text PRIMARY KEY,\n          `epoch_start` integer NOT NULL,\n          `through_seq` integer NOT NULL,\n          `initial_values` text NOT NULL,\n          `current_values` text NOT NULL,\n          CONSTRAINT `fk_instruction_state_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `job` (\n          `notification_id` text PRIMARY KEY,\n          `id` text NOT NULL,\n          `session_id` text NOT NULL,\n          `child_session_id` text,\n          `kind` text NOT NULL,\n          `title` text,\n          `status` text NOT NULL,\n          `output` text,\n          `error` text,\n          `recovery` text NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL\n        )",
	"CREATE TABLE `kv` (\n          `key` text PRIMARY KEY,\n          `value` text NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL\n        )",
	"CREATE TABLE \"migration\" (id TEXT PRIMARY KEY, time_completed INTEGER NOT NULL)",
	"CREATE TABLE `permission` (\n          `id` text PRIMARY KEY,\n          `project_id` text NOT NULL,\n          `action` text NOT NULL,\n          `resource` text NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          CONSTRAINT `fk_permission_project_id_project_id_fk` FOREIGN KEY (`project_id`) REFERENCES `project`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `project` (\n          `id` text PRIMARY KEY,\n          `worktree` text NOT NULL,\n          `vcs` text,\n          `name` text,\n          `icon_url` text,\n          `icon_url_override` text,\n          `icon_color` text,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          `time_initialized` integer,\n          `time_active` integer DEFAULT 0 NOT NULL,\n          `time_archived` integer,\n          `sandboxes` text NOT NULL,\n          `commands` text\n        )",
	"CREATE TABLE `project_directory` (\n          `project_id` text NOT NULL,\n          `directory` text NOT NULL,\n          `type` text,\n          `strategy` text,\n          `time_created` integer NOT NULL,\n          CONSTRAINT `project_directory_pk` PRIMARY KEY(`project_id`, `directory`),\n          CONSTRAINT `fk_project_directory_project_id_project_id_fk` FOREIGN KEY (`project_id`) REFERENCES `project`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `schedule` (\n          `id` text PRIMARY KEY,\n          `session_id` text,\n          `name` text,\n          `action` text NOT NULL,\n          `check` text,\n          `when` text NOT NULL,\n          `tz` text NOT NULL,\n          `status` text DEFAULT 'active' NOT NULL,\n          `next_due_at` integer,\n          `ends_at` integer,\n          `remaining_runs` integer,\n          `run_count` integer DEFAULT 0 NOT NULL,\n          `checks` integer DEFAULT 0 NOT NULL,\n          `failures` integer DEFAULT 0 NOT NULL,\n          `last_fired_at` integer,\n          `last_message_id` text,\n          `last_outcome` text,\n          `retry_at` integer,\n          `state` text,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          CONSTRAINT `fk_schedule_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `session_inbox` (\n          `id` text PRIMARY KEY,\n          `session_id` text NOT NULL,\n          `type` text NOT NULL,\n          `payload` text NOT NULL,\n          `delivery` text NOT NULL,\n          `enqueued_seq` integer NOT NULL,\n          `time_created` integer NOT NULL,\n          CONSTRAINT `fk_session_inbox_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `session_message` (\n          `id` text PRIMARY KEY,\n          `session_id` text NOT NULL,\n          `type` text NOT NULL,\n          `seq` integer NOT NULL,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          `data` text NOT NULL,\n          CONSTRAINT `fk_session_message_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `session_part` (\n          `message_id` text NOT NULL,\n          `session_id` text NOT NULL,\n          `ordinal` integer NOT NULL,\n          `type` text NOT NULL,\n          `call_id` text,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          `data` text NOT NULL,\n          CONSTRAINT `session_part_pk` PRIMARY KEY(`message_id`, `ordinal`),\n          CONSTRAINT `fk_session_part_message_id_session_message_id_fk` FOREIGN KEY (`message_id`) REFERENCES `session_message`(`id`) ON DELETE CASCADE,\n          CONSTRAINT `fk_session_part_session_id_session_v2_id_fk` FOREIGN KEY (`session_id`) REFERENCES `session_v2`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `session_v2` (\n          `id` text PRIMARY KEY,\n          `project_id` text NOT NULL,\n          `workspace_id` text,\n          `parent_id` text,\n          `fork_session_id` text,\n          `fork_boundary` text,\n          `slug` text NOT NULL,\n          `directory` text NOT NULL,\n          `path` text,\n          `title` text,\n          `version` text NOT NULL,\n          `share_url` text,\n          `summary_additions` integer,\n          `summary_deletions` integer,\n          `summary_files` integer,\n          `summary_diffs` text,\n          `metadata` text,\n          `cost` real DEFAULT 0 NOT NULL,\n          `tokens_input` integer DEFAULT 0 NOT NULL,\n          `tokens_output` integer DEFAULT 0 NOT NULL,\n          `tokens_reasoning` integer DEFAULT 0 NOT NULL,\n          `tokens_cache_read` integer DEFAULT 0 NOT NULL,\n          `tokens_cache_write` integer DEFAULT 0 NOT NULL,\n          `revert` text,\n          `permission` text,\n          `agent` text,\n          `model` text,\n          `time_created` integer NOT NULL,\n          `time_updated` integer NOT NULL,\n          `time_busy` integer,\n          `time_idle` integer,\n          `time_viewed` integer,\n          `idle_outcome` text,\n          `time_compacting` integer,\n          `time_archived` integer,\n          `time_suspended` integer,\n          `resume_attempts` integer DEFAULT 0 NOT NULL,\n          CONSTRAINT `fk_session_v2_project_id_project_id_fk` FOREIGN KEY (`project_id`) REFERENCES `project`(`id`) ON DELETE CASCADE\n        )",
	"CREATE TABLE `workspace` (\n          `id` text PRIMARY KEY,\n          `provider` text NOT NULL,\n          `binding` text,\n          `created_at` integer NOT NULL,\n          `last_used_at` integer NOT NULL\n        )",
	"CREATE TABLE `worktree` (\n          `project_id` text NOT NULL,\n          `directory` text NOT NULL,\n          `strategy` text,\n          `time_created` integer NOT NULL,\n          CONSTRAINT `worktree_pk` PRIMARY KEY(`project_id`, `directory`),\n          CONSTRAINT `fk_worktree_project_id_project_id_fk` FOREIGN KEY (`project_id`) REFERENCES `project`(`id`) ON DELETE CASCADE\n        )",
	"CREATE INDEX `blob_ref_hash_idx` ON `blob_ref` (`hash`)",
	"CREATE INDEX `blob_ref_session_seq_idx` ON `blob_ref` (`session_id`,`seq`)",
	"CREATE UNIQUE INDEX `event_aggregate_seq_idx` ON `event` (`aggregate_id`,`seq`)",
	"CREATE INDEX `event_aggregate_type_seq_idx` ON `event` (`aggregate_id`,`type`,`seq`)",
	"CREATE INDEX `job_child_session_idx` ON `job` (`child_session_id`)",
	"CREATE INDEX `job_id_idx` ON `job` (`id`)",
	"CREATE INDEX `job_session_idx` ON `job` (`session_id`)",
	"CREATE UNIQUE INDEX `permission_project_action_resource_idx` ON `permission` (`project_id`,`action`,`resource`)",
	"CREATE INDEX `schedule_due_idx` ON `schedule` (`next_due_at`) WHERE \"schedule\".\"status\" = 'active' and \"schedule\".\"next_due_at\" is not null",
	"CREATE INDEX `schedule_session_idx` ON `schedule` (`session_id`)",
	"CREATE INDEX `session_inbox_session_delivery_seq_idx` ON `session_inbox` (`session_id`,`delivery`,`enqueued_seq`)",
	"CREATE UNIQUE INDEX `session_inbox_session_enqueued_seq_idx` ON `session_inbox` (`session_id`,`enqueued_seq`)",
	"CREATE UNIQUE INDEX `session_message_session_seq_idx` ON `session_message` (`session_id`,`seq`)",
	"CREATE INDEX `session_message_session_time_created_id_idx` ON `session_message` (`session_id`,`time_created`,`id`)",
	"CREATE INDEX `session_message_session_type_seq_idx` ON `session_message` (`session_id`,`type`,`seq`)",
	"CREATE INDEX `session_message_time_created_idx` ON `session_message` (`time_created`)",
	"CREATE INDEX `session_part_session_message_idx` ON `session_part` (`session_id`,`message_id`,`ordinal`)",
	"CREATE INDEX `session_v2_parent_idx` ON `session_v2` (`parent_id`)",
	"CREATE INDEX `session_v2_project_idx` ON `session_v2` (`project_id`)",
	"CREATE INDEX `session_v2_time_suspended_idx` ON `session_v2` (`time_suspended`) WHERE \"session_v2\".\"time_suspended\" is not null",
	"CREATE INDEX `session_v2_workspace_idx` ON `session_v2` (`workspace_id`)",
}
