/* SmartLB Connect popup controller (MV3 CSP compliant, zero inline scripts) */
const ext = globalThis.browser ?? globalThis.chrome;

function sendMsg(payload) {
  return new Promise((resolve) => {
    ext.runtime.sendMessage(payload, (resp) => {
      if (ext.runtime.lastError) {
        resolve({ ok: false, error: ext.runtime.lastError.message });
      } else {
        resolve(resp || { ok: false, error: "Empty response" });
      }
    });
  });
}

function fmtBytes(n) {
  const num = Number(n) || 0;
  if (num < 1024) return `${num} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let val = num / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

function setBanner(text, isError) {
  const el = document.getElementById("banner");
  if (!text) {
    el.textContent = "";
    el.className = "banner hidden";
    return;
  }
  el.textContent = text;
  el.className = isError ? "banner error" : "banner";
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function renderState(state) {
  const pill = document.getElementById("daemon-pill");
  const ver = document.getElementById("daemon-version");
  const sub = document.getElementById("daemon-subtitle");
  const s = state?.status;

  if (!s) {
    pill.textContent = "Offline";
    pill.className = "pill pill-warn";
    ver.textContent = "v5";
    sub.textContent = state?.statusError || "Start SmartLB daemon or check port 8473";
  } else {
    const ifaces = Array.isArray(s.ifaces) ? s.ifaces : [];
    const usable = ifaces.filter((i) => i.eligible && !i.quarantined).length;
    pill.textContent = usable > 0 ? `${usable} links` : "Idle";
    pill.className = usable > 0 ? "pill pill-ok" : "pill pill-muted";
    ver.textContent = s.version ? `v${s.version}` : "v5";
    const totalDown = ifaces.reduce((acc, i) => acc + (Number(i.down_mbps) || 0), 0);
    sub.textContent = `HTTP ${s.http_proxy || "off"} · ${totalDown.toFixed(1)} Mbps down`;
  }

  const cs = s?.call_shield;
  const csMode = cs?.mode || "auto";
  for (const btn of document.querySelectorAll(".seg-btn[data-cs-mode]")) {
    btn.classList.toggle("active", btn.dataset.csMode === csMode);
  }
  const csDetail = document.getElementById("cs-detail");
  if (cs?.active) {
    const apps = Array.isArray(cs.detected_apps) && cs.detected_apps.length
      ? cs.detected_apps.join(", ")
      : cs.mic_active ? "Mic active" : "Manual lock";
    csDetail.textContent = `Protected (${apps})`;
  } else {
    csDetail.textContent = cs?.preferred_iface
      ? `Idle (prefers ${cs.preferred_iface} on calls)`
      : "Monitors call apps and mic";
  }

  document.getElementById("stat-recovered").textContent = String(s?.recovered_today || 0);
  document.getElementById("stat-hedged").textContent = String(s?.hedge_wins_today || 0);

  const stBtn = document.getElementById("btn-speedtest");
  const stBar = document.getElementById("speedtest-bar");
  const st = state?.speedtest;
  if (st && st.state === "running") {
    stBtn.textContent = "Cancel";
    stBtn.dataset.running = "1";
    stBar.className = "speedtest-summary";
    const pct = st.progress_pct ? ` ${st.progress_pct}%` : "";
    stBar.textContent = `Running: ${st.stage || "probing"}${st.current_iface ? ` (${st.current_iface})` : ""}${pct}...`;
  } else {
    stBtn.textContent = st && st.state === "failed" ? "Retry" : "Speedtest";
    stBtn.dataset.running = "0";
    if (st && st.state === "failed") {
      stBar.className = "speedtest-summary";
      const detail = (st.links || []).find((l) => l.error)?.error || st.error || "failed";
      stBar.textContent = `Speedtest failed: ${detail}`;
    } else if (st && st.aggregate_mbps > 0) {
      stBar.className = "speedtest-summary";
      const multi = (st.links || []).length >= 2;
      const factor = multi && st.speedup_factor ? ` (${st.speedup_factor.toFixed(2)}x)` : "";
      const up = st.aggregate_upload_mbps > 0 ? ` · ↑ ${st.aggregate_upload_mbps.toFixed(1)} Mbps` : "";
      stBar.textContent = `↓ ${st.aggregate_mbps.toFixed(1)} Mbps${factor}${up}`;
    } else {
      stBar.className = "speedtest-summary hidden";
      stBar.textContent = "";
    }
  }

  const profileChip = document.getElementById("profile-chip");
  profileChip.textContent = s?.active_profile_preset
    ? `Profile: ${s.active_profile_preset}`
    : (s?.ssid ? `Wi-Fi: ${s.ssid}` : "");

  const linksRoot = document.getElementById("links-list");
  linksRoot.replaceChildren();
  const ifaces = Array.isArray(s?.ifaces) ? s.ifaces : [];
  if (!ifaces.length) {
    linksRoot.appendChild(el("div", "muted", "No active network interfaces detected."));
  } else {
    for (const iface of ifaces) {
      const card = el("div", "link-item");
      const top = el("div", "link-top");
      const title = `${iface.name} (${iface.hardware_port || (iface.cellular ? "Cellular" : "Link")})`;
      top.appendChild(el("span", "link-name", title));
      const badge = iface.quarantined
        ? "Quarantined"
        : iface.standby
          ? "Standby"
          : `${iface.bufferbloat_grade ? `${iface.bufferbloat_grade} · ` : ""}${iface.rpm || 0} RPM`;
      top.appendChild(el("span", "muted mono", badge));
      card.appendChild(top);

      const subRow = el("div", "link-top");
      const down = (Number(iface.down_mbps) || 0).toFixed(1);
      const up = (Number(iface.up_mbps) || 0).toFixed(1);
      const rtt = iface.idle_rtt_ms > 0
        ? `${Math.round(iface.idle_rtt_ms)}->${Math.round(iface.loaded_rtt_ms || iface.idle_rtt_ms)}ms`
        : `${Math.round(iface.rtt_ms || 0)}ms`;
      subRow.appendChild(el("span", "muted mono", `Down ${down} · Up ${up} Mbps · RTT ${rtt}`));
      const pct = iface.bytes_share_pct ?? iface.share_pct;
      subRow.appendChild(el("span", "muted mono", pct != null ? `${Math.round(pct)}%` : ""));
      card.appendChild(subRow);

      const budget = s?.budgets?.interfaces?.[iface.name];
      if (budget && (budget.daily_pct != null || budget.monthly_pct != null)) {
        const pctVal = Math.min(100, Math.round(budget.daily_pct ?? budget.monthly_pct ?? 0));
        const track = el("div", "progress-track");
        const fill = el("div", "progress-fill");
        fill.style.width = `${pctVal}%`;
        track.appendChild(fill);
        card.appendChild(track);
      }
      linksRoot.appendChild(card);
    }
  }

  const jobsRoot = document.getElementById("jobs-list");
  jobsRoot.replaceChildren();
  const jobs = Array.isArray(state?.downloads) ? state.downloads.slice(0, 5) : [];
  if (!state?.downloadsAuthOk) {
    jobsRoot.appendChild(el("div", "muted", "Pair token below to trigger & control downloads."));
  } else if (!jobs.length) {
    jobsRoot.appendChild(el("div", "muted", "No active SmartLB downloads."));
  } else {
    for (const job of jobs) {
      const box = el("div", "job-item");
      const top = el("div", "job-top");
      const name = String(job.output || job.url_host || job.id).split("/").pop();
      top.appendChild(el("span", "link-name", name));
      top.appendChild(el("span", "muted mono", `${job.state} · ${(Number(job.speed_mbps) || 0).toFixed(1)} Mbps`));
      box.appendChild(top);

      if (job.total_bytes > 0) {
        const track = el("div", "progress-track");
        const fill = el("div", "progress-fill");
        const ratio = Math.min(100, Math.round((job.completed_bytes / job.total_bytes) * 100));
        fill.style.width = `${ratio}%`;
        track.appendChild(fill);
        box.appendChild(track);
      }

      const meta = el("div", "link-top");
      meta.appendChild(el(
        "span",
        "muted mono",
        `${fmtBytes(job.completed_bytes)}${job.total_bytes ? ` / ${fmtBytes(job.total_bytes)}` : ""}`
      ));
      const actions = el("div", "job-actions");
      if (job.state === "running" || job.state === "queued") {
        const pauseBtn = el("button", "btn-secondary", "Pause");
        pauseBtn.type = "button";
        pauseBtn.addEventListener("click", () => handleJobAction(job.id, "pause"));
        actions.appendChild(pauseBtn);
      } else if (job.state === "paused" || job.state === "pausing") {
        const resumeBtn = el("button", "btn-secondary", "Resume");
        resumeBtn.type = "button";
        resumeBtn.addEventListener("click", () => handleJobAction(job.id, "resume"));
        actions.appendChild(resumeBtn);
      }
      if (!["completed", "failed", "cancelled"].includes(job.state)) {
        const cancelBtn = el("button", "btn-secondary", "Cancel");
        cancelBtn.type = "button";
        cancelBtn.addEventListener("click", () => handleJobAction(job.id, "cancel"));
        actions.appendChild(cancelBtn);
      }
      meta.appendChild(actions);
      box.appendChild(meta);
      jobsRoot.appendChild(box);
    }
  }

  const originInput = document.getElementById("ext-origin");
  if (state?.origin && !originInput.value) {
    originInput.value = state.origin;
  }
  if (state?.settings) {
    const tokenEl = document.getElementById("set-token");
    if (!tokenEl.dataset.dirty) tokenEl.value = state.settings.apiToken || "";
    const baseEl = document.getElementById("set-api-base");
    if (!baseEl.dataset.dirty) baseEl.value = state.settings.apiBase || "http://127.0.0.1:8473";
    const dirEl = document.getElementById("set-dl-dir");
    if (!dirEl.dataset.dirty) dirEl.value = state.settings.downloadDir || "";
    document.getElementById("set-auto-intercept").checked = Boolean(state.settings.autoIntercept);
    document.getElementById("set-min-mb").value = String(state.settings.minInterceptMb || 25);
    const dlDirInput = document.getElementById("dl-dir");
    if (!dlDirInput.value && state.settings.downloadDir) {
      dlDirInput.value = state.settings.downloadDir;
    }
  }
}

async function refresh() {
  const state = await sendMsg({ type: "getState" });
  renderState(state);
}

async function handleJobAction(id, action) {
  const res = await sendMsg({ type: "jobAction", id, action });
  if (!res.ok) {
    setBanner(res.error || "Job action failed", true);
  } else {
    setBanner("", false);
  }
  if (res.state) renderState(res.state);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const id of ["set-token", "set-api-base", "set-dl-dir"]) {
    document.getElementById(id).addEventListener("input", (e) => {
      e.target.dataset.dirty = "1";
    });
  }

  document.getElementById("btn-refresh").addEventListener("click", refresh);

  for (const btn of document.querySelectorAll(".seg-btn[data-cs-mode]")) {
    btn.addEventListener("click", async () => {
      const res = await sendMsg({ type: "setCallShield", mode: btn.dataset.csMode });
      if (!res.ok) setBanner(res.error || "Failed to update Call Shield", true);
      else setBanner("", false);
      if (res.state) renderState(res.state);
    });
  }

  document.getElementById("btn-speedtest").addEventListener("click", async (e) => {
    const running = e.currentTarget.dataset.running === "1";
    const res = await sendMsg({ type: running ? "cancelSpeedtest" : "startSpeedtest" });
    if (!res.ok) setBanner(res.error || "Speedtest request failed", true);
    else setBanner("", false);
    if (res.state) renderState(res.state);
  });

  document.getElementById("btn-toggle-dl-opts").addEventListener("click", () => {
    document.getElementById("dl-extra").classList.toggle("hidden");
  });

  document.getElementById("dl-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const url = document.getElementById("dl-url").value.trim();
    const outputDir = document.getElementById("dl-dir").value.trim();
    const sha256 = document.getElementById("dl-sha").value.trim();
    const res = await sendMsg({ type: "sendDownload", url, outputDir, sha256, resumable: true });
    if (!res.ok) {
      setBanner(res.error || "Download rejected", true);
    } else {
      setBanner(`Started: ${res.output}`, false);
      document.getElementById("dl-url").value = "";
      document.getElementById("dl-sha").value = "";
    }
    if (res.state) renderState(res.state);
  });

  document.getElementById("btn-toggle-settings").addEventListener("click", () => {
    const panel = document.getElementById("settings-panel");
    const open = panel.classList.toggle("hidden");
    document.getElementById("settings-chevron").textContent = open ? "+" : "-";
  });

  document.getElementById("btn-pair-code").addEventListener("click", async () => {
    const input = document.getElementById("pair-code");
    const code = input.value.trim();
    if (!code) {
      document.getElementById("settings-status").textContent = "Enter pairing code";
      return;
    }
    const res = await sendMsg({ type: "pairWithCode", code });
    if (!res.ok) {
      setBanner(res.error || "Pairing failed", true);
      document.getElementById("settings-status").textContent = res.error || "Pairing failed";
    } else {
      setBanner("Paired with SmartLB", false);
      input.value = "";
      delete document.getElementById("set-token").dataset.dirty;
      document.getElementById("settings-status").textContent = "Paired";
    }
    if (res.state) renderState(res.state);
  });

  document.getElementById("btn-copy-allow").addEventListener("click", async () => {
    const origin = document.getElementById("ext-origin").value.trim();
    if (!origin) return;
    const cmd = `smartlbctl extension allow ${origin}`;
    try {
      await navigator.clipboard.writeText(cmd);
      document.getElementById("settings-status").textContent = "Copied CLI command";
    } catch {
      document.getElementById("settings-status").textContent = cmd;
    }
  });

  document.getElementById("btn-save-settings").addEventListener("click", async () => {
    const settings = {
      apiToken: document.getElementById("set-token").value.trim(),
      apiBase: document.getElementById("set-api-base").value.trim(),
      downloadDir: document.getElementById("set-dl-dir").value.trim(),
      autoIntercept: document.getElementById("set-auto-intercept").checked,
      minInterceptMb: Number(document.getElementById("set-min-mb").value) || 25
    };
    const res = await sendMsg({ type: "saveSettings", settings });
    if (!res.ok) {
      setBanner(res.error || "Could not save settings", true);
      return;
    }
    setBanner("", false);
    for (const id of ["set-token", "set-api-base", "set-dl-dir"]) {
      delete document.getElementById(id).dataset.dirty;
    }
    document.getElementById("settings-status").textContent = "Saved";
    if (res.state) renderState(res.state);
  });

  refresh();
});
