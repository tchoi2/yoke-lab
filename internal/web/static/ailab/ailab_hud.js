(function () {
  "use strict";

  const state = {
    me: null,
    policy: null,
    usage: null,
    btop: null,
    activeSessionId: null,
    activeSessionInfo: null,
    csrfToken: "",
  };

  function readCookie(name) {
    const m = document.cookie.match(new RegExp("(?:^|; )" + name.replace(/[-.$?*|{}()[\]\\/+^]/g, "\\$&") + "=([^;]*)"));
    return m ? decodeURIComponent(m[1]) : "";
  }

  function getCSRF() {
    return state.csrfToken || readCookie("__yoke_gw_csrf") || "";
  }

  function getActiveSessionId() {
    const url = new URL(window.location.href);
    const q = url.searchParams.get("session") || url.searchParams.get("s") || url.searchParams.get("id");
    if (q) return q;
    const el = document.querySelector("[data-session-id]");
    if (el && el.getAttribute("data-session-id")) return el.getAttribute("data-session-id");
    const activeLink = document.querySelector(".session-item.active, .nav-item.active");
    if (activeLink) {
      const href = activeLink.getAttribute("href") || "";
      const hm = href.match(/[?&](?:session|s|id)=([^&]+)/);
      if (hm) return decodeURIComponent(hm[1]);
    }
    return state.activeSessionId || "";
  }

  function showToast(htmlContent, level) {
    let stack = document.getElementById("ailab-toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "ailab-toast-stack";
      document.body.appendChild(stack);
    }
    const el = document.createElement("div");
    el.className = "ailab-toast " + (level || "");
    el.innerHTML = htmlContent + '<div style="margin-top:6px;text-align:right"><button class="ailab-btn" data-dismiss="1">Dismiss</button></div>';
    el.querySelector('[data-dismiss="1"]').addEventListener("click", () => el.remove());
    stack.appendChild(el);
    setTimeout(() => { if (el.isConnected) el.remove(); }, 18000);
  }

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // Expose helper API for ailab_uploads.js
  window.AILabHUD = {
    state,
    getCSRF,
    getActiveSessionId,
    showToast,
    esc,
    openModal,
  };

  // 1. Automatic CSRF injection for HTMX and window.fetch + 429/403 inline callouts
  document.addEventListener("htmx:configRequest", (ev) => {
    const method = (ev.detail.verb || "get").toUpperCase();
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
      const tok = getCSRF();
      if (tok) ev.detail.headers["X-Yoke-CSRF"] = tok;
    }
  });

  document.addEventListener("htmx:responseError", (ev) => {
    const xhr = ev.detail && ev.detail.xhr;
    if (!xhr) return;
    handlePolicyOrQuotaError(xhr.status, xhr.responseText || "");
  });

  const origFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    const opts = Object.assign({}, init || {});
    const method = (opts.method || (input && input.method) || "GET").toUpperCase();
    const urlStr = typeof input === "string" ? input : (input && input.url) || "";
    const isSameOrigin = !urlStr || urlStr.startsWith("/") || urlStr.startsWith(window.location.origin);
    if (isSameOrigin && !["GET", "HEAD", "OPTIONS"].includes(method)) {
      const hdrs = new Headers(opts.headers || (input && input.headers) || {});
      const tok = getCSRF();
      if (tok && !hdrs.has("X-Yoke-CSRF")) hdrs.set("X-Yoke-CSRF", tok);
      opts.headers = hdrs;
    }
    const resp = await origFetch(input, opts);
    if (resp.status === 429 || resp.status === 403) {
      resp.clone().text().then((txt) => handlePolicyOrQuotaError(resp.status, txt)).catch(() => {});
    }
    return resp;
  };

  function handlePolicyOrQuotaError(status, bodyText) {
    if (status === 429 && bodyText.includes("quota_reserve_floor")) {
      showToast(
        '<strong>⏸ Background Quota Guard Active (15% 5h / 7.5% Weekly)</strong><br>' +
        'Autonomous background workers &amp; crons are paused to protect your personal Google AI Ultra quota. ' +
        'Your <strong>interactive chats</strong> stay unlocked, or switch this task to a local Dual-R9700 model.',
        "warn"
      );
      return;
    }
    if (status === 403 && (bodyText.includes("ailab policy violation") || bodyText.includes("cloud models are disabled") || bodyText.includes("local/*"))) {
      showToast(
        '<strong>🔒 Model Lock Enforced</strong><br>' + esc(bodyText.slice(0, 320)),
        "danger"
      );
    }
  }

  function openModal(title, bodyHTML) {
    const existing = document.getElementById("ailab-modal-bg");
    if (existing) existing.remove();
    const bg = document.createElement("div");
    bg.id = "ailab-modal-bg";
    bg.className = "ailab-modal-bg";
    bg.innerHTML =
      '<div class="ailab-modal">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">' +
      '<h3>' + esc(title) + '</h3>' +
      '<button class="ailab-btn" id="ailab-modal-close">✕</button>' +
      '</div>' +
      '<div id="ailab-modal-body">' + bodyHTML + '</div>' +
      '</div>';
    bg.addEventListener("click", (e) => { if (e.target === bg) bg.remove(); });
    bg.querySelector("#ailab-modal-close").addEventListener("click", () => bg.remove());
    document.body.appendChild(bg);
    return bg;
  }

  function ensureHUDMount() {
    if (document.getElementById("ailab-hud")) return;
    const hud = document.createElement("div");
    hud.id = "ailab-hud";
    hud.innerHTML =
      '<span class="ailab-pill" id="ailab-user-pill">⚡ yoke-lab</span>' +
      '<span class="ailab-pill" id="ailab-session-lock" title="Session engine and vault policy">Session: loading…</span>' +
      '<span class="ailab-pill" id="ailab-gpu-pill" title="Dual-R9700 Scheduler Telemetry">GPU: --</span>' +
      '<div id="ailab-quota-slot"></div>' +
      '<span class="ailab-spacer"></span>' +
      '<button class="ailab-btn emerald" id="ailab-new-vault-btn" title="Create a 🔒 LOCAL + AIRLOCK session bound to a TrueNAS vault">+ 🔒 Vault Session</button>' +
      '<button class="ailab-btn" id="ailab-policy-btn" title="Quota Guard (15%/7.5%) & Vault Policy">ℹ Policy</button>' +
      '<button class="ailab-btn" id="ailab-oauth-btn" style="display:none" title="Sign in or refresh your personal Google AI Ultra OAuth token">🔑 AI Ultra</button>' +
      '<button class="ailab-btn" id="ailab-logout-btn">Sign Out</button>';

    const banner = document.createElement("div");
    banner.id = "ailab-airlock-banner";

    // Mount horizontally inside main.chat-stage (right below .top-bar) so body's horizontal
    // flex layout ([aside.left-nav] [main.chat-stage]) stays intact!
    const stage = document.querySelector("main.chat-stage") || document.querySelector("main");
    if (stage) {
      const topBar = stage.querySelector(".top-bar");
      if (topBar && topBar.nextSibling) {
        stage.insertBefore(hud, topBar.nextSibling);
        stage.insertBefore(banner, hud.nextSibling);
      } else {
        stage.insertBefore(banner, stage.firstChild);
        stage.insertBefore(hud, banner);
      }
    } else {
      document.body.insertBefore(banner, document.body.firstChild);
      document.body.insertBefore(hud, banner);
    }

    document.getElementById("ailab-policy-btn").addEventListener("click", openPolicyModal);
    document.getElementById("ailab-oauth-btn").addEventListener("click", openOAuthModal);
    document.getElementById("ailab-new-vault-btn").addEventListener("click", openNewVaultSessionModal);
    document.getElementById("ailab-logout-btn").addEventListener("click", async () => {
      await fetch("/logout", { method: "POST" });
      window.location.href = "/login";
    });
  }

  function renderQuotaMeter(label, pct, reservePct) {
    const val = Math.max(0, Math.min(100, Math.round(pct)));
    const isLow = val <= reservePct;
    return (
      '<span class="ailab-meter-wrap" title="' + esc(label) + ': ' + val + '% remaining (background workers auto-pause at ≤' + reservePct + '%)">' +
      '<span style="color:var(--muted);font-size:11px">' + esc(label) + '</span>' +
      '<span class="ailab-bar">' +
      '<span class="ailab-bar-fill ' + (isLow ? "low" : "") + '" style="width:' + val + '%"></span>' +
      '<span class="ailab-bar-tick" style="left:' + reservePct + '%"></span>' +
      '</span>' +
      '<span style="font-size:11px;font-weight:600;color:' + (isLow ? "var(--red)" : "var(--text)") + '">' + val + '%</span>' +
      '</span>'
    );
  }

  function renderQuotaHUD() {
    const slot = document.getElementById("ailab-quota-slot");
    if (!slot) return;
    const u = state.usage;
    if (!u) return;
    if (u.disabled || u.local_only) {
      slot.innerHTML = '<span class="ailab-pill lock-default" title="This account uses strictly local Dual-R9700 models (zero cloud quota)">🏠 LOCAL R9700 ONLY</span>';
      return;
    }
    const r5 = Math.round(((u.reserve_5h || 0.15) * 100) * 10) / 10;
    const rwk = Math.round(((u.reserve_weekly || 0.075) * 100) * 10) / 10;
    const g = u.groups || [];
    let html = "";
    let anyBgPaused = !!u.background_paused;

    if (g.length === 0) {
      html = '<span class="ailab-pill" title="Click to sign in with Google AI Ultra">☁️ AI Ultra: ' + esc(u.status || "sign in") + '</span>';
    } else {
      for (const grp of g) {
        const grpTitle = grp.name || grp.label || "";
        const shortName = /claude|gpt/i.test(grpTitle) ? "Claude/GPT" : "Gemini";
        let b5 = grp.bucket_5h_remaining_pct;
        let bwk = grp.bucket_weekly_remaining_pct;
        if (Array.isArray(grp.buckets)) {
          for (const bk of grp.buckets) {
            const pct = bk.remaining_fraction != null ? Math.round(bk.remaining_fraction * 1000) / 10 : null;
            if (bk.window === "5h" && pct != null) b5 = pct;
            if (bk.window === "weekly" && pct != null) bwk = pct;
          }
        }
        if ((b5 != null && b5 <= r5) || (bwk != null && bwk <= rwk)) anyBgPaused = true;
        html += '<div class="ailab-quota-group" data-open-policy="1">';
        html += '<strong style="font-size:11px;color:var(--text)">' + esc(shortName) + '</strong>';
        if (b5 != null) html += renderQuotaMeter("5h", b5, r5);
        if (bwk != null) html += renderQuotaMeter("Wk", bwk, rwk);
        html += '</div> ';
      }
    }
    if (anyBgPaused) {
      html += '<span class="ailab-pill warn" data-open-policy="1" title="Autonomous background bots/crons paused to protect your interactive quota (≤' + r5 + '% 5h or ≤' + rwk + '% weekly)">⏸ BG PAUSED (≤' + r5 + '% / ≤' + rwk + '%)</span>';
    }
    slot.innerHTML = html;
    slot.querySelectorAll('[data-open-policy="1"]').forEach((el) => el.addEventListener("click", openPolicyModal));
  }

  function renderSessionLockPill() {
    const pill = document.getElementById("ailab-session-lock");
    if (!pill) return;
    const info = state.activeSessionInfo;
    if (!info) {
      pill.className = "ailab-pill";
      pill.textContent = "No active session";
      return;
    }
    const ec = info.engine_class || "";
    const vaults = (info.vault_ids || []).join(", ");
    if (ec === "local_only_airlock") {
      pill.className = "ailab-pill lock-local";
      pill.textContent = "🔒 LOCAL + AIRLOCK" + (vaults ? " · " + vaults : "");
      pill.title = "Hard-locked to Dual-R9700 local models. Cloud models disabled; use ask_cloud_counsel (3-Gate Airlock) for scrubbed online lookups.";
    } else if (ec === "cloud_agy") {
      pill.className = "ailab-pill lock-cloud";
      pill.textContent = "🌐 CLOUD AGY · Personal Quota";
      pill.title = "Uses your own Google AI Ultra quota. Sensitive tax/financial PDFs are blocked before upload (HTTP 422).";
    } else {
      pill.className = "ailab-pill lock-default";
      pill.textContent = "🏠 LOCAL DEFAULT" + (vaults ? " · " + vaults : "");
      pill.title = "Runs locally on Dual-R9700 by default.";
    }
  }

  function openPolicyModal() {
    const me = state.me || {};
    const r5 = Math.round(((me.reserve_5h || 0.15) * 100) * 10) / 10;
    const rwk = Math.round(((me.reserve_weekly || 0.075) * 100) * 10) / 10;
    const vaults = (me.allowed_vaults || []).join(", ") || "None (local chat only)";
    openModal("Quota Guard & Vault Isolation Policy",
      '<p><strong>1. Personal Google AI Ultra Quota Guard (' + r5 + '% 5h / ' + rwk + '% Weekly)</strong><br>' +
      'The amber tick marks on your Gemini and Claude/GPT quota bars mark the <strong>background reserve floor</strong>. ' +
      'When either bucket drops to <strong>≤' + r5 + '% (5-hour)</strong> or <strong>≤' + rwk + '% (weekly)</strong>, ' +
      'autonomous background workers &amp; cron jobs automatically pause (<code>⏸ BG PAUSED</code>) so your personal quota is never drained overnight. ' +
      'Your <strong>interactive chat messages</strong> always remain unlocked, and local Dual-R9700 models have unlimited quota.</p>' +
      '<p><strong>2. Dual-R9700 Local GPU Priority</strong><br>' +
      'Your account priority: <strong>' + esc(me.priority || "P1") + '</strong> (' + esc(me.role || "member") + '). ' +
      'Priority order on local Dual-R9700: <code>P0 (Tomas) &gt; P1 (Lingnan) &gt; P2 (Michael &amp; background workers)</code>.</p>' +
      '<p><strong>3. Immutable Vault &amp; Engine Locks</strong><br>' +
      'Authorized vaults for your account: <code>' + esc(vaults) + '</code>.<br>' +
      'Sessions bound to sensitive vaults (<code>🔒 LOCAL + AIRLOCK</code>) are permanently locked to local Dual-R9700 models; ' +
      'cloud models are rejected with <code>HTTP 403</code>, and online lookups go strictly through the 3-Gate Privacy Airlock (with your explicit approval banner above). ' +
      'Cloud sessions (<code>🌐 CLOUD AGY</code>) scan every dropped PDF/image before staging and block W-2/1099/SSN/scanned financial docs with <code>HTTP 422</code>.</p>'
    );
  }

  function openOAuthModal() {
    const bg = openModal("Personal Google AI Ultra Login (agy --no-browser)",
      '<p>Connect or refresh <strong>your own</strong> Google AI Ultra OAuth token inside your isolated <code>agy-runner</code> daemon. ' +
      'Your token is never shared with other users.</p>' +
      '<div style="display:flex;gap:8px;margin-bottom:12px">' +
      '<button class="ailab-btn primary" id="ailab-oauth-start">Step 1: Generate Google Sign-In URL</button>' +
      '</div>' +
      '<div id="ailab-oauth-url-box" style="margin-bottom:12px;font-size:12px;word-break:break-all"></div>' +
      '<label style="display:block;font-size:12px;color:#94a3b8;margin-bottom:4px">Step 2: After signing in, paste the full redirected <code>http://localhost:...</code> URL (or code) here:</label>' +
      '<input type="text" id="ailab-oauth-callback" placeholder="http://localhost:.../callback?code=...">' +
      '<button class="ailab-btn emerald" id="ailab-oauth-complete">Complete Sign-In</button>' +
      '<div id="ailab-oauth-status" style="margin-top:10px;font-size:12px"></div>'
    );
    let activeLoginNonce = "";
    bg.querySelector("#ailab-oauth-start").addEventListener("click", async () => {
      const box = bg.querySelector("#ailab-oauth-url-box");
      box.textContent = "Starting headless OAuth flow…";
      const r = await fetch("/api/agy/login/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const data = await r.json().catch(() => ({}));
      if (data.login_nonce) activeLoginNonce = data.login_nonce;
      if (data.auth_url) {
        box.innerHTML = 'Open in a new tab: <a href="' + esc(data.auth_url) + '" target="_blank" rel="noopener" style="color:var(--blue)">' + esc(data.auth_url) + '</a>';
      } else {
        box.textContent = data.output || data.error || "Check agy-runner status.";
      }
    });
    bg.querySelector("#ailab-oauth-complete").addEventListener("click", async () => {
      const st = bg.querySelector("#ailab-oauth-status");
      let raw = bg.querySelector("#ailab-oauth-callback").value.trim();
      if (!raw) { st.textContent = "Paste the redirected URL or authorization code first."; return; }
      let code = raw;
      if (/^https?:\/\//i.test(raw)) {
        try {
          const parsed = new URL(raw);
          code = parsed.searchParams.get("code") || raw;
        } catch (_) {}
      }
      st.textContent = "Completing OAuth sign-in…";
      const r = await fetch("/api/agy/login/complete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ login_nonce: activeLoginNonce, code }),
      });
      const data = await r.json().catch(() => ({}));
      st.textContent = r.ok ? "✅ Signed in! Refreshing quota…" : ("Error: " + (data.error || r.status));
      if (r.ok) pollUsage();
    });
  }

  function openNewVaultSessionModal() {
    const vaults = (state.policy && state.policy.allowed_vaults) || (state.me && state.me.allowed_vaults) || [];
    const checkboxes = vaults.length
      ? vaults.map((v) => '<label style="display:flex;align-items:center;gap:8px;margin:6px 0"><input type="checkbox" class="ailab-vcb" value="' + esc(v) + '" checked> <code>' + esc(v) + '</code></label>').join("")
      : '<p style="color:#fcd34d">No vaults are assigned to your account. You can still create a local Dual-R9700 session.</p>';

    const bg = openModal("New 🔒 Local + Airlock Session",
      '<p>Vault-bound sessions are <strong>immutably locked</strong> to local Dual-R9700 models and use the 3-Gate Privacy Airlock for any online consultation.</p>' +
      '<label style="display:block;font-size:12px;color:#94a3b8;margin-bottom:4px">Session Title</label>' +
      '<input type="text" id="ailab-ns-title" value="Vault Workspace">' +
      '<div style="margin:8px 0 12px">' + checkboxes + '</div>' +
      '<button class="ailab-btn emerald" id="ailab-ns-create">Create 🔒 Local-Only Session</button>'
    );
    bg.querySelector("#ailab-ns-create").addEventListener("click", async () => {
      const title = bg.querySelector("#ailab-ns-title").value.trim() || "Vault Workspace";
      const chosen = Array.from(bg.querySelectorAll(".ailab-vcb:checked")).map((cb) => cb.value);
      const ec = chosen.length > 0 ? "local_only_airlock" : "local_default";
      const r = await fetch("/v1/sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, vault_ids: chosen, engine_class: ec, model: "local/qwen3-moe" }),
      });
      const data = await r.json().catch(() => ({}));
      if (r.ok && data.id) {
        bg.remove();
        window.location.href = "/?session=" + encodeURIComponent(data.id);
      } else {
        showToast("Could not create vault session: " + esc(data.error || r.status), "danger");
      }
    });
  }

  async function pollMeAndPolicy() {
    try {
      const r = await fetch("/api/me");
      if (r.ok) {
        state.me = await r.json();
        state.csrfToken = state.me.csrf_token || "";
        const pill = document.getElementById("ailab-user-pill");
        if (pill) {
          pill.textContent = "⚡ " + state.me.username + " · " + (state.me.priority || "P1") + " " + (state.me.role || "");
        }
        const oauthBtn = document.getElementById("ailab-oauth-btn");
        if (oauthBtn && state.me.agy_enabled && !state.me.local_only) {
          oauthBtn.style.display = "";
        }
      }
    } catch (_) {}
    try {
      const r = await fetch("/v1/ailab/policy");
      if (r.ok) state.policy = await r.json();
    } catch (_) {}
  }

  async function pollUsage() {
    try {
      const r = await fetch("/api/agy/usage");
      if (r.ok || r.status === 503) {
        state.usage = await r.json();
        renderQuotaHUD();
      }
    } catch (_) {}
  }

  async function pollBtop() {
    try {
      const r = await fetch("/btop-api/status");
      if (!r.ok) return;
      const d = await r.json();
      state.btop = d;
      const pill = document.getElementById("ailab-gpu-pill");
      if (!pill) return;
      const model = d.active_model || d.loaded_model || "idle";
      const qlen = (d.queued != null ? d.queued : (d.queue_depth != null ? d.queue_depth : 0));
      pill.textContent = "R9700: " + model + (qlen > 0 ? " · Q:" + qlen : "");
    } catch (_) {}
  }

  async function pollActiveSessionTree() {
    try {
      const r = await fetch("/v1/ailab/tree");
      if (!r.ok) return;
      const data = await r.json();
      const targetId = getActiveSessionId();
      let found = null;
      const walk = (nodes) => {
        for (const n of nodes || []) {
          if (targetId && n.id === targetId) found = n;
          if (!found) walk(n.children);
        }
      };
      walk(data.roots || []);
      if (!found && data.roots && data.roots.length > 0) found = data.roots[0];
      if (found) {
        state.activeSessionId = found.id;
        state.activeSessionInfo = found;
        renderSessionLockPill();
      }
    } catch (_) {}
  }

  async function pollAirlockPending() {
    try {
      const r = await fetch("/airlock-ui/pending");
      if (!r.ok) return;
      const data = await r.json();
      const pending = data.pending || [];
      const banner = document.getElementById("ailab-airlock-banner");
      if (!banner) return;
      if (pending.length === 0) {
        banner.classList.remove("open");
        banner.innerHTML = "";
        return;
      }
      const ap = pending[0];
      banner.classList.add("open");
      banner.innerHTML =
        '<div class="ailab-airlock-card">' +
        '<div><strong>🛡️ Gate-3 Airlock Approval Required</strong> · Model: <code>' + esc(ap.selected_model || "cloud") + '</code> · ' +
        esc(ap.routing_reason || "Outbound scrubbed consultation") +
        (pending.length > 1 ? ' <span class="ailab-pill warn">+' + (pending.length - 1) + ' more</span>' : '') +
        '</div>' +
        '<div style="display:flex;gap:8px">' +
        '<button class="ailab-btn emerald" data-ap-decide="approve" data-ap-id="' + esc(ap.approval_id) + '">✓ Approve Outbound</button>' +
        '<button class="ailab-btn red" data-ap-decide="deny" data-ap-id="' + esc(ap.approval_id) + '">✕ Deny</button>' +
        '</div>' +
        '</div>' +
        '<div class="ailab-airlock-preview">' + esc(ap.sanitized_prompt || "") + '</div>';

      banner.querySelectorAll("[data-ap-decide]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const aid = btn.getAttribute("data-ap-id");
          const approved = btn.getAttribute("data-ap-decide") === "approve";
          await fetch("/airlock-ui/pending/" + encodeURIComponent(aid) + "/resolve", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ approved, decided_by: "yoke_lab_ui" }),
          });
          pollAirlockPending();
        });
      });
    } catch (_) {}
  }

  async function boot() {
    ensureHUDMount();
    await pollMeAndPolicy();
    pollUsage();
    pollBtop();
    pollActiveSessionTree();
    pollAirlockPending();
    setInterval(pollUsage, 60000);
    setInterval(pollBtop, 5000);
    setInterval(pollActiveSessionTree, 8000);
    setInterval(pollAirlockPending, 3000);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
