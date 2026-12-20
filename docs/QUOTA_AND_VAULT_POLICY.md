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
