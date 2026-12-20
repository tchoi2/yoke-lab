(function () {
  "use strict";

  function mountUploader() {
    if (document.getElementById("ailab-drop-overlay")) return;

    const overlay = document.createElement("div");
    overlay.id = "ailab-drop-overlay";
    overlay.textContent = "📎 Drop PDF or Image to Attach to Active Session";
    document.body.appendChild(overlay);

    const fileInput = document.createElement("input");
    fileInput.type = "file";
    fileInput.id = "ailab-file-input";
    fileInput.style.display = "none";
    fileInput.accept = ".pdf,image/*,.csv,.txt,.md,.json,.xlsx";
    document.body.appendChild(fileInput);

    const fab = document.createElement("button");
    fab.id = "ailab-upload-fab";
    fab.type = "button";
    fab.textContent = "📎 Attach PDF / Image";
    fab.title = "Drag-and-drop anywhere or click to upload PDF/image (128 MiB max; cloud sessions scan sensitive docs before staging)";
    fab.addEventListener("click", () => fileInput.click());
    document.body.appendChild(fab);

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        uploadFile(fileInput.files[0], false);
        fileInput.value = "";
      }
    });

    let dragDepth = 0;
    window.addEventListener("dragenter", (e) => {
      if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) {
        dragDepth++;
        overlay.classList.add("active");
      }
    });
    window.addEventListener("dragover", (e) => {
      if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) {
        e.preventDefault();
      }
    });
    window.addEventListener("dragleave", () => {
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) overlay.classList.remove("active");
    });
    window.addEventListener("drop", (e) => {
      dragDepth = 0;
      overlay.classList.remove("active");
      if (!e.dataTransfer || !e.dataTransfer.files || e.dataTransfer.files.length === 0) return;
      e.preventDefault();
      uploadFile(e.dataTransfer.files[0], false);
    });
  }

  async function uploadFile(file, allowOverride) {
    const hud = window.AILabHUD;
    if (!hud) return;
    const sid = hud.getActiveSessionId();
    if (!sid) {
      hud.showToast("Open or create a session first before uploading attachments.", "warn");
      return;
    }

    const fd = new FormData();
    if (allowOverride) fd.append("allow_scanned_override", "true");
    fd.append("file", file, file.name);

    const resp = await fetch("/v1/sessions/" + encodeURIComponent(sid) + "/attachments", {
      method: "POST",
      body: fd,
    });
    const data = await resp.json().catch(() => ({}));

    if (resp.status === 422) {
      showBlocked422Modal(file, data);
      return;
    }
    if (!resp.ok) {
      hud.showToast("Upload failed (" + resp.status + "): " + hud.esc(data.error || "unknown error"), "danger");
      return;
    }

    const vaults = (hud.state.policy && hud.state.policy.allowed_vaults) || (hud.state.me && hud.state.me.allowed_vaults) || [];
    let ingestHTML = "";
    if (vaults.length > 0) {
      const opts = vaults.map((v) => '<option value="' + hud.esc(v) + '">' + hud.esc(v) + '</option>').join("");
      ingestHTML =
        '<div style="margin-top:8px;display:flex;gap:6px;align-items:center">' +
        '<select class="ailab-ingest-sel" style="background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:6px;padding:3px 6px;font-size:11.5px">' + opts + '</select>' +
        '<button class="ailab-btn emerald ailab-ingest-btn">🗄️ Archive to Vault Inbox</button>' +
        '</div>';
    }
    const toastHTML =
      '<strong>✅ Attached: ' + hud.esc(data.filename) + '</strong> (' + Math.round((data.size_bytes || 0) / 1024) + ' KiB)<br>' +
      'SHA-256: <code>' + hud.esc((data.sha256 || "").slice(0, 16)) + '…</code>' +
      (data.blob_sha256 ? ' · Vision blob indexed' : '') +
      ingestHTML;
    hud.showToast(toastHTML, "ok");

    // Wire archive button on the latest toast if present
    const toasts = document.querySelectorAll("#ailab-toast-stack .ailab-toast");
    const last = toasts[toasts.length - 1];
    if (last) {
      const btn = last.querySelector(".ailab-ingest-btn");
      if (btn) {
        btn.addEventListener("click", async () => {
          const sel = last.querySelector(".ailab-ingest-sel");
          const vid = sel ? sel.value : "";
          btn.disabled = true;
          btn.textContent = "Archiving…";
          const ir = await fetch(
            "/v1/sessions/" + encodeURIComponent(sid) + "/attachments/" + encodeURIComponent(data.sha256) + "/ingest",
            {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ vault_id: vid }),
            }
          );
          const idata = await ir.json().catch(() => ({}));
          if (ir.ok) {
            btn.textContent = "✅ Archived to " + vid;
          } else {
            btn.disabled = false;
            btn.textContent = "🗄️ Retry Archive";
            hud.showToast("Vault archive failed: " + hud.esc(idata.error || ir.status), "danger");
          }
        });
      }
    }
  }

  function showBlocked422Modal(file, data) {
    const hud = window.AILabHUD;
    const reason = data.reason || data.error || "Document contains sensitive tax/financial patterns or unscanned image pages.";
    const canOverride = data.code === "scanned_pdf_requires_local_or_override";
    const bg = hud.openModal("🛑 Sensitive Document Blocked from Cloud Session (HTTP 422)",
      '<p><strong>' + hud.esc(file.name) + '</strong> was <strong>blocked and deleted</strong> before entering this <code>🌐 CLOUD AGY</code> session so it cannot leak to external cloud APIs.</p>' +
      '<p style="color:var(--red)"><strong>Reason:</strong> ' + hud.esc(reason) + '</p>' +
      '<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:14px">' +
      '<button class="ailab-btn emerald" id="ailab-422-local">🔒 Open in Local-Only Airlock Session</button>' +
      (canOverride ? '<button class="ailab-btn" id="ailab-422-override">Confirm Non-Sensitive &amp; Upload Anyway</button>' : '') +
      '</div>'
    );
    bg.querySelector("#ailab-422-local").addEventListener("click", async () => {
      const vaults = (hud.state.policy && hud.state.policy.allowed_vaults) || [];
      const r = await fetch("/v1/sessions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: "Local Airlock: " + file.name,
          vault_ids: vaults.slice(0, 1),
          engine_class: "local_only_airlock",
          model: "local/qwen3-moe",
        }),
      });
      const created = await r.json().catch(() => ({}));
      if (!r.ok || !created.id) {
        hud.showToast("Could not create local-only session: " + hud.esc(created.error || r.status), "danger");
        return;
      }
      const fd = new FormData();
      fd.append("file", file, file.name);
      await fetch("/v1/sessions/" + encodeURIComponent(created.id) + "/attachments", { method: "POST", body: fd });
      bg.remove();
      window.location.href = "/?session=" + encodeURIComponent(created.id);
    });
    const ov = bg.querySelector("#ailab-422-override");
    if (ov) {
      ov.addEventListener("click", () => {
        bg.remove();
        uploadFile(file, true);
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountUploader);
  } else {
    mountUploader();
  }
})();
