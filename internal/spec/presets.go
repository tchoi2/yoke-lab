package spec

type builtinPresetDef struct {
	name string
	toml string
}

// builtinPresets ships the 6 canonical role presets defined in docs/architecture/agent-design.md section 6.
var builtinPresets = []builtinPresetDef{
	{
		name: "coordinator",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "coordinator"
description = "Standing multi-owner coordinator role"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "opus"
min_isolation = "I0"
may_spawn = true
max_depth = 4
egress = "control-plane"
capabilities = ["messaging", "artifacts", "skills"]

[execution.max_fanout]
active = 10
total = 30

[execution.budget]
usd_per_task = 25.0
carve_from_parent = false

[execution.lifecycle]
idle_warm_grace = "10m"
sleep_to_hibernate = "24h"
wake_mode = "auto"

[execution.blocked_routing]
input = "human_only"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = true
output_cap_shell_bytes = 32768
cache_ttl = "1h"

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "tags"
inherit_paths = true

[[context_recipe]]
source = "agent.charter"

[[context_recipe]]
source = "agent.memory"

[[context_recipe]]
source = "agent.inbox"

[payload]
instructions = "Coordinate owners and workers across domains, track milestones, and route escalations concisely."
permission_mode = "default"
trimmed = false

[payload.tools]
allow = ["read", "grep", "glob"]
`,
	},
	{
		name: "owner",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "owner"
description = "Durable feature or topic owner"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I2"
may_spawn = true
max_depth = 4
egress = "github-pr"
capabilities = ["messaging", "artifacts", "skills"]

[execution.max_fanout]
active = 10
total = 30

[execution.budget]
usd_per_task = 15.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "10m"
sleep_to_hibernate = "24h"
wake_mode = "auto"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = true
report_cap_bytes = 8192
output_cap_shell_bytes = 32768
cache_ttl = "by_idle_gap"

[execution.workspace_policy]
rw_paths = ["src/", "docs/"]
ro_paths = [".github/workflows/"]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "tags"
inherit_paths = true

[[context_recipe]]
source = "agent.charter"

[[context_recipe]]
source = "agent.memory"

[[context_recipe]]
source = "agent.inbox"

[payload]
instructions = "Own the assigned feature or topic end-to-end, decompose work for sub-owners or workers, and maintain high quality."
permission_mode = "default"
trimmed = false
skills = ["pr-description", "code-review"]

[payload.tools]
allow = ["read", "write", "edit", "bash", "view_image"]
`,
	},
	{
		name: "steward",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "steward"
description = "Standing area steward managing workers and scouts"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I2"
may_spawn = true
max_depth = 3
egress = "github-pr"
capabilities = ["messaging", "artifacts", "skills"]

[execution.max_fanout]
active = 8
total = 24

[execution.budget]
usd_per_task = 15.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "10m"
sleep_to_hibernate = "24h"
wake_mode = "auto"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = true
report_cap_bytes = 8192
output_cap_shell_bytes = 32768
cache_ttl = "by_idle_gap"

[execution.workspace_policy]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "tags"
inherit_paths = true

[[context_recipe]]
source = "agent.charter"

[[context_recipe]]
source = "agent.memory"

[[context_recipe]]
source = "agent.inbox"

[payload]
instructions = "Maintain ongoing health of your assigned area, triage incoming work, and delegate focused tasks to workers and scouts."
permission_mode = "default"
trimmed = false

[payload.tools]
allow = ["read", "write", "edit", "bash"]
`,
	},
	{
		name: "worker",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "worker"
description = "Focused leaf task execution worker"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I2"
may_spawn = false
max_depth = 0
egress = "github-pr"
capabilities = ["artifacts"]

[execution.budget]
usd_per_task = 5.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "2m"
sleep_to_hibernate = "24h"
wake_mode = "rollover:summary"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "900k"
keep_tail = "20k"
memory_flush = false
report_cap_bytes = 2048
output_cap_shell_bytes = 32768
cache_ttl = "5m"

[execution.workspace_policy]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "agent.charter"

[[context_recipe]]
source = "agent.inbox"

[payload]
instructions = "Execute the assigned task cleanly, verify with tests, and report a concise summary within the report cap."
permission_mode = "default"
trimmed = true

[payload.tools]
allow = ["read", "write", "edit", "bash"]
`,
	},
	{
		name: "scout",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "scout"
description = "Fast read-only research and query scout"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "haiku"
min_isolation = "I0"
may_spawn = false
max_depth = 0
capabilities = ["artifacts"]

[execution.budget]
usd_per_task = 2.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "1m"
sleep_to_hibernate = "24h"
wake_mode = "rollover:summary"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "10k"
memory_flush = false
report_cap_bytes = 4096
output_cap_shell_bytes = 16384
cache_ttl = "5m"

[execution.workspace_policy]
ro_paths = ["."]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "agent.charter"

[payload]
instructions = "Inspect the codebase read-only to answer the assigned query quickly and accurately."
permission_mode = "plan"
trimmed = true

[payload.tools]
allow = ["read", "grep", "glob"]
deny = ["write", "edit", "bash"]
`,
	},
	{
		name: "reviewer",
		toml: `api_version = "fabric.yoke/v1"
kind = "AgentSpec"

[metadata]
name = "reviewer"
description = "Read-only code and design reviewer"

[execution]
harnesses = ["agy", "claude-code", "opencode", "yoke-native"]
default_model = "sonnet"
min_isolation = "I0"
may_spawn = false
max_depth = 0
capabilities = ["artifacts"]

[execution.budget]
usd_per_task = 4.0
carve_from_parent = true

[execution.lifecycle]
idle_warm_grace = "2m"
sleep_to_hibernate = "24h"
wake_mode = "rollover:summary"

[execution.blocked_routing]
input = "parent_then_human"
approval = "human_only"
auth = "credential_broker"

[execution.context_policy]
compact_at = "400k"
keep_tail = "20k"
memory_flush = false
report_cap_bytes = 4096
output_cap_shell_bytes = 32768
cache_ttl = "5m"

[execution.workspace_policy]
ro_paths = ["."]
denied_paths = [".git/hooks/"]

[[context_recipe]]
source = "spec.instructions"

[[context_recipe]]
source = "agent.charter"

[payload]
instructions = "Review changes rigorously for correctness, concurrency hazards, security gaps, and test coverage without mutating files."
permission_mode = "plan"
trimmed = true

[payload.tools]
allow = ["read", "grep", "glob"]
deny = ["write", "edit"]
`,
	},
}
