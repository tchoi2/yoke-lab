# `yoke-lab` Quota, Vault Privacy & GPU Priority Guide

This guide explains how **Google AI Ultra quotas**, **TrueNAS Data Vault privacy rules**, and **local Dual-R9700 GPU priorities** work in `yoke-lab` — and what every badge in the UI means.

---

## 1. Per-User Google AI Ultra Quota & Background Reserve Floor (`15%` / `7.5%`)

Each AI Ultra user (**Tomas** and **Lingnan**) runs under their **own isolated Google OAuth account** (`agy-tomas` vs `agy-lingnan`). Your usage never consumes someone else's quota. (**Michael** uses local R9700 GPUs only and does not see AI Ultra quota controls.)

### Two Separate Quota Buckets
Google AI Ultra tracks **two completely independent model groups**, each with a rolling **5-hour limit** and a **weekly limit**:
1. **Gemini Models** (`Gemini Neon`, `Gemini Carbon`, `Gemini Hydrogen`, `Orchestrator`)
2. **Claude & GPT Models** (`Claude Sonnet 5.5`, `Claude Opus 5.5`)

> **Tip:** If your **Gemini 5-hour** bar runs low, your **Claude 5-hour** bucket is separate — you can switch to Claude or your **`$0` local R9700 models** (`qwen3-moe`, `qwen3.8-flash-next`, `qwen3.8-27b`, `qwen3-coder`) with zero wait.

### How the Background Quota Reserve Floor Works
To ensure autonomous Chief-of-Staff bots, scheduled heartbeats, and background sub-agents **never drain your account dry before you sit down to work**, `agy-runner` enforces a hard **Background Reserve Floor** (configurable via `--reserve-5h` / `--reserve-weekly`):

| Turn Type | When Quota ≥ `15%` (5h) AND ≥ `7.5%` (Weekly) | When Quota < `15%` (5h) OR < `7.5%` (Weekly) |
| :--- | :--- | :--- |
| **Your Interactive Chats** | Runs normally on `agy/*` | **Still runs normally!** (Last 15% / 7.5% is reserved for you) |
| **3-Gate Privacy Airlock Queries** | Runs normally on `agy/*` | **Still runs normally!** (Never blocked by background floor) |
| **Background / Cron / Sub-Agent `agy` Turns** | Runs normally on `agy/*` | **Automatically paused or fallen back to `$0` local R9700** (`HTTP 429 quota_reserve_floor`) until the bucket resets |

### What You Will See in the UI
- **Sidebar Quota HUD**: Shows live **Gemini (5h / Weekly)** and **Claude (5h / Weekly)** progress bars with a visible **`15%` / `7.5%` reserve tick mark** and exact reset countdown (e.g., `resets in 21m`).
- **Amber `BG PAUSED` Pill**: Appears automatically on any bucket below its reserve floor with a clear tooltip: *"Background `agy` bots paused to protect your last 15% 5h / 7.5% weekly quota — your interactive chats & Airlock still work, or switch to Claude / Local R9700."*
- **Inline Session Banner**: Whenever a scheduled bot or sub-agent hits the reserve floor, its timeline displays an explicit notice showing the exact remaining %, reset time, whether it fell back to Local R9700, and a 1-click **"Run Manually Anyway"** button.

---

## 2. TrueNAS Vaults & Session Privacy Modes

Every session binds its **Vaults** and **Engine Mode** immutably at creation so sensitive documents can never accidentally drift into cloud models:

| Session Badge | Allowed Models | Attached Vaults | Online Access |
| :--- | :--- | :--- | :--- |
| **`🔒 LOCAL + AIRLOCK`** | **Local Dual-R9700 ONLY** (cloud models locked out by server) | Sensitive vaults (`tax_vault`, `tomas_finance`) | **3-Gate Privacy Airlock ONLY** (Gate 2 PII/exact-dollar/blocklist scrub → Gate 3 human Approve/Reject banner + phone `ntfy` 1-tap push) |
| **`🏠 LOCAL DEFAULT`** | Local Dual-R9700 default | Shared household vaults (`household_finance`) | Scrubbed summary delegation only (requires explicit per-user scrub + human confirmation) |
| **`🌐 CLOUD AGY`** | Your AI Ultra `agy/*` models + Local R9700 | Cloud-allowed vaults only (`research_datasets`, coding workspaces) | Direct cloud reasoning, Google Search grounding, and hierarchical sub-workers |

### Accidental Upload Protection (`HTTP 422`)
If you drag-and-drop a PDF or image into a **`🌐 CLOUD AGY`** session, `lab-tools` scans **every page** before anything leaves the host. If it detects a tax form (`Form 1040`, `W-2`, `1099`, `EOB`), SSN/EIN/account number, your personal blocklist, or an unreadable scanned image page, the upload is **stopped locally** and the UI shows a clear banner explaining why — with a 1-click **"Open in 🔒 Local-Only Airlock Session"** button.

---

## 3. Local Dual-R9700 GPU Priority Tiers (`:8000`)

All users and background bots share your Dual AMD Radeon AI PRO R9700 (`64 GiB` VRAM) cleanly through `lab-scheduler`:

| Priority | Caller | Behavior |
| :--- | :--- | :--- |
| **`P0`** (Purple) | **Tomas (Interactive)** | Highest priority; preempts queued jobs and holds a 10-minute warm-model lease so nobody swaps your model while you work. |
| **`P1`** (Amber) | **Lingnan (Interactive)** | Preempts Michael and all background bots; yields cleanly to Tomas's `P0` interactive turns and active 10m lease. |
| **`P2`** (Cyan) | **Michael & All Background/Cron Bots** | Runs immediately on the already-warm model (up to 8 parallel streams on `qwen3-moe` / `qwen3-coder`), and yields cleanly to any eligible `P0` or `P1` model switch. |

*(Note: `qwen3.8-27b` and `qwen3.8-flash-next` serialize to 1 active stream at a time for RDNA4 stability, so an already-in-flight turn finishes before the next starts; `qwen3-moe` and `qwen3-coder` batch up to 8 streams in parallel with 0s wait.)*

---

## 4. Mode 1 (Airlock-Gated Headless `agy`) vs Mode 2 (Direct `agy/*`)

| Aspect | Mode 1: `🔒 LOCAL + AIRLOCK` | Mode 2: `🌐 CLOUD AGY` |
| :--- | :--- | :--- |
| **Primary Brain** | Local Dual-R9700 (`local/*`); cloud models blocked (`HTTP 403`) | Direct `agy/*` (`agy/gemini-4-neon`, `agy/claude-sonnet-5-5`, `agy/claude-opus-5-5`, etc.) via your personal `agy-runner` socket |
| **How Headless `agy` Runs** | Local model calls `ask_cloud_counsel` → Gate 1/2 deterministic PII scrub → **Gate 3 human Approve/Deny banner** → `lab-tools` calls `POST /run/yoke-agy/<user>.sock/airlock-turn` which spawns a **stateless, sandboxed `agy-1.6.1 --no-server --sandbox --disable-slash-commands`** in an empty `0700 /tmp` directory (deleted immediately after) | Direct `POST /run/yoke-agy/<user>.sock/turn` using your personal Google AI Ultra OAuth token (`15% 5h / 7.5% weekly` background guard + host `/agy/lease` concurrency cap) |
| **Vault / File Access** | Local R9700 reads authorized vaults via `lab-tools` (`/mcp/vault`); headless `agy` has **zero** vault/transcript/home access (Linux kernel `EACCES`) | Cloud-safe workspaces & `research_datasets` only; W-2/1099/SSN/scanned uploads blocked pre-stage (`HTTP 422`) |
| **Cross-Session Seal** | Two-way enclave seal blocks `cloud_agy ↔ local_only_airlock` inspection/messaging | Cannot inspect or message any `local_only_airlock` session |

---

## 5. Multi-User OS Isolation & Staging Operations (`:4000`)

### Process & Account Isolation
- **`webui-proxy` (`:4000`)**: Inherits WireGuard/10GbE-safe `mtu 1040`, `tso/gso/tx off`, and `fq` pacing; forwards to `yoke-gateway` (`:4001`, `iptables`-restricted to loopback + Docker bridge).
- **`yoke-gateway` (`uid=yoke-gateway`)**: Authenticates browsers against `/etc/yoke-lab/users.json` (accepts both Argon2id and imported Open WebUI `$2b$12$` bcrypt hashes; accepts username or email), enforces `Origin == Host` + `X-Yoke-CSRF`, and routes each user strictly to their own `0660` Unix socket (`/run/yoke-lab/<user>/api.sock`).
- **`yoke-lab@{tomas,lingnan,michael}`**: Dedicated unprivileged OS daemons (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `IPAddressDeny=any`, `IPAddressAllow=localhost`, `MemoryMax=2G`, zero TCP listeners, host shell/file tools disabled).
- **`agy-runner@{tomas,lingnan}`**: Separate OS daemons (`MemoryMax=6G`, `TasksMax=512`, `SO_PEERCRED` allowlist) holding each user's private Google AI Ultra OAuth credentials and lease-only key (never a vault key). Michael has no `agy-runner` and no vault keys (`local_only = true`).

### Day-to-Day Admin Commands (on `mrdelfin-lab`)
```bash
# 1. One-time OS user, key, systemd & config provisioning:
sudo ~/repos/ai-lab/bin/setup-yoke-lab-users.sh

# 2. Import existing Open WebUI passwords (zero password resets; or pass --interactive for fresh Argon2id):
sudo ~/repos/ai-lab/bin/create-yoke-users.sh

# 3. Rebuild & redeploy updated Go binaries + systemd units:
sudo ~/repos/ai-lab/bin/deploy-yoke-lab.sh

# 4. Link personal Google AI Ultra OAuth (CLI or via browser HUD '🔑 AI Ultra' modal):
sudo -u agy-tomas HOME=/var/lib/yoke-agy/tomas/home /opt/yoke-lab/bin/agy-1.6.1 login --no-browser

# 5. Verify all 10 live security & stability invariants:
~/repos/ai-lab/airlock_mcp/.venv/bin/python ~/repos/ai-lab/bin/verify-lab-invariants.py
```
