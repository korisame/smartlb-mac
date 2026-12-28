/* SmartLB Connect MV3 service worker / background script */
const ext = globalThis.browser ?? globalThis.chrome;

const DEFAULT_SETTINGS = Object.freeze({
  apiBase: "http://127.0.0.1:8473",
  apiToken: "",
  downloadDir: "",
  autoIntercept: false,
  minInterceptMb: 25
});

const MENU_ID_DOWNLOAD = "smartlb-download-link";
const ALARM_REFRESH = "smartlb-refresh-badge";
const handledDownloadIds = new Set();

function storageGet(keys) {
  return new Promise((resolve) => {
    ext.storage.local.get(keys, (items) => {
      resolve(items || {});
    });
  });
}

function storageSet(obj) {
  return new Promise((resolve) => {
    ext.storage.local.set(obj, () => resolve());
  });
}

function validateLoopbackBase(raw) {
  const input = (raw || DEFAULT_SETTINGS.apiBase).trim();
  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error("API Base must be a valid HTTP loopback URL");
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  if (parsed.protocol !== "http:" || !isLoopback) {
    throw new Error("API Base must use http://127.0.0.1, http://localhost, or http://[::1]");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("API Base must not contain credentials, query strings, or fragments");
  }
  return parsed.origin;
}

async function getSettings() {
  const saved = await storageGet(Object.keys(DEFAULT_SETTINGS));
  const merged = { ...DEFAULT_SETTINGS, ...saved };
  try {
    merged.apiBase = validateLoopbackBase(merged.apiBase);
  } catch {
    merged.apiBase = DEFAULT_SETTINGS.apiBase;
  }
  merged.apiToken = typeof merged.apiToken === "string" ? merged.apiToken.trim() : "";
  merged.downloadDir = typeof merged.downloadDir === "string" ? merged.downloadDir.trim() : "";
  merged.autoIntercept = Boolean(merged.autoIntercept);
  merged.minInterceptMb = Math.max(1, Math.min(4096, Number(merged.minInterceptMb) || 25));
  return merged;
}

function getExtensionOrigin() {
  try {
    return ext.runtime.getURL("").replace(/\/$/, "");
  } catch {
    return "";
  }
}

async function smartlbRequest(path, options = {}) {
  const settings = await getSettings();
  const base = validateLoopbackBase(settings.apiBase);
  const headers = new Headers(options.headers || {});
  if (options.requireAuth !== false) {
    if (!settings.apiToken) {
      return {
        ok: false,
        status: 401,
        error: "API token missing in SmartLB Connect settings",
        data: null
      };
    }
    headers.set("Authorization", `Bearer ${settings.apiToken}`);
  }
  if (options.json !== undefined) {
    headers.set("Content-Type", "application/json");
  }

  let resp;
  try {
    resp = await fetch(`${base}${path}`, {
      method: options.method || (options.json !== undefined ? "POST" : "GET"),
      headers,
      body: options.json !== undefined ? JSON.stringify(options.json) : undefined,
      cache: "no-store"
    });
  } catch (err) {
    return {
      ok: false,
      status: 0,
      error: `Cannot reach SmartLB daemon (${err?.message || "offline"})`,
      data: null
    };
  }

  let data = null;
  const text = await resp.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
  }
  const error = !resp.ok
    ? (data && typeof data.error === "string"
        ? data.error
        : resp.status === 401
          ? "Unauthorized: pair extension origin and bearer token"
          : `HTTP ${resp.status}`)
    : null;
  return {
    ok: resp.ok,
    status: resp.status,
    error,
    data
  };
}

function filenameFromUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split("/").filter(Boolean);
    const raw = parts.length ? decodeURIComponent(parts[parts.length - 1]) : "download.bin";
    return sanitizeBasename(raw);
  } catch {
    return "download.bin";
  }
}

function sanitizeBasename(raw) {
  const base = String(raw || "").split(/[\\/]/).pop() || "";
  const cleaned = base
    .trim()
    .replace(/[\x00-\x1f\x7f\\/]/g, "");
  if (!cleaned || /^\.+$/.test(cleaned)) {
    return "download.bin";
  }
  return cleaned;
}

function splitAbsPath(absPath) {
  const s = String(absPath || "").trim();
  if (!s.startsWith("/")) return null;
  const idx = s.lastIndexOf("/");
  if (idx <= 0) return { dir: "/", name: sanitizeBasename(s) };
  return { dir: s.slice(0, idx), name: sanitizeBasename(s.slice(idx + 1)) };
}

function validateArtifactUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    return { error: "Invalid download URL" };
  }
  if (u.protocol === "https:") {
    return { url: u.toString() };
  }
  const host = u.hostname.toLowerCase();
  if (u.protocol === "http:" && (host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1")) {
    return { url: u.toString() };
  }
  return { error: "SmartLB accelerates HTTPS download URLs" };
}

async function resolveOutputPath(urlStr, suggestedFilename, explicitDir) {
  const settings = await getSettings();
  const abs = splitAbsPath(suggestedFilename);
  if (abs) {
    if (!settings.downloadDir) {
      await storageSet({ downloadDir: abs.dir });
    }
    return suggestedFilename;
  }
  const dir = (explicitDir || settings.downloadDir || "").trim().replace(/\/+$/, "");
  if (!dir.startsWith("/")) {
    return null;
  }
  const name = suggestedFilename ? sanitizeBasename(suggestedFilename) : filenameFromUrl(urlStr);
  return `${dir}/${name}`;
}

function notify(title, message) {
  if (!ext.notifications?.create) return;
  try {
    ext.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title,
      message: String(message || "")
    });
  } catch {
    // Notifications are optional.
  }
}

async function handOffDownload({ url, suggestedFilename, outputDir, sha256, streams, resumable }) {
  const checked = validateArtifactUrl(url);
  if (checked.error) {
    return { ok: false, status: 400, error: checked.error };
  }
  const output = await resolveOutputPath(checked.url, suggestedFilename, outputDir);
  if (!output) {
    return {
      ok: false,
      status: 400,
      error: "Set a default macOS download folder (e.g. /Users/you/Downloads) in SmartLB Connect settings"
    };
  }
  const payload = {
    url: checked.url,
    output,
    streams: Number(streams) || 8,
    resumable: resumable !== false
  };
  if (sha256 && /^[0-9a-fA-F]{64}$/.test(sha256.trim())) {
    payload.sha256 = sha256.trim().toLowerCase();
  }
  const res = await smartlbRequest("/downloads", {
    method: "POST",
    json: payload,
    requireAuth: true
  });
  return {
    ok: res.status === 202,
    status: res.status,
    error: res.error,
    job: res.data,
    output
  };
}

async function refreshBadge() {
  const action = ext.action ?? ext.browserAction;
  if (!action?.setBadgeText) return null;
  const st = await smartlbRequest("/status", { requireAuth: false });
  if (!st.ok || !st.data) {
    action.setBadgeText({ text: "!" });
    action.setBadgeBackgroundColor?.({ color: "#b45309" });
    return null;
  }
  const ifaces = Array.isArray(st.data.ifaces) ? st.data.ifaces : [];
  const activeCount = ifaces.filter((i) => i.eligible && !i.quarantined && !i.standby).length;
  const callActive = Boolean(st.data.call_shield?.active);
  action.setBadgeText({ text: callActive ? "CS" : String(activeCount) });
  action.setBadgeBackgroundColor?.({
    color: callActive ? "#0f766e" : activeCount >= 2 ? "#0284c7" : "#64748b"
  });
  return st.data;
}

function setupMenusAndAlarms() {
  try {
    ext.contextMenus?.removeAll?.(() => {
      ext.contextMenus.create({
        id: MENU_ID_DOWNLOAD,
        title: "Download with SmartLB",
        contexts: ["link"]
      });
    });
  } catch {
    // Context menus may not be available in all contexts.
  }
  try {
    ext.alarms?.create?.(ALARM_REFRESH, { periodInMinutes: 1 });
  } catch {
    // Alarms optional.
  }
}

ext.runtime.onInstalled?.addListener(() => {
  setupMenusAndAlarms();
  refreshBadge();
});

ext.runtime.onStartup?.addListener(() => {
  setupMenusAndAlarms();
  refreshBadge();
});

ext.alarms?.onAlarm?.addListener((alarm) => {
  if (alarm?.name === ALARM_REFRESH) {
    refreshBadge();
  }
});

ext.contextMenus?.onClicked?.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID_DOWNLOAD || !info.linkUrl) return;
  const res = await handOffDownload({
    url: info.linkUrl,
    resumable: true
  });
  if (res.ok) {
    notify("SmartLB Download Started", res.output);
  } else {
    notify("SmartLB Download Not Started", res.error || "Check SmartLB Connect settings");
  }
});

async function tryInterceptDownloadItem(item) {
  if (!item || handledDownloadIds.has(item.id)) return;
  if (item.state !== "in_progress") return;
  const settings = await getSettings();
  if (!settings.autoIntercept || !settings.apiToken) return;
  if (!item.filename) return;

  const abs = splitAbsPath(item.filename);
  if (abs && !settings.downloadDir) {
    await storageSet({ downloadDir: abs.dir });
  }

  const thresholdBytes = settings.minInterceptMb * 1024 * 1024;
  if (!(typeof item.totalBytes === "number" && item.totalBytes >= thresholdBytes)) {
    return;
  }
  const sourceUrl = item.finalUrl || item.url;
  const checked = validateArtifactUrl(sourceUrl);
  if (checked.error) return;

  handledDownloadIds.add(item.id);
  const res = await handOffDownload({
    url: checked.url,
    suggestedFilename: item.filename,
    resumable: true
  });
  if (res.ok) {
    // Only cancel browser download AFTER POST /downloads returned HTTP 202.
    try {
      ext.downloads.cancel(item.id, () => {
        ext.downloads.erase?.({ id: item.id });
      });
    } catch {
      // Ignore if browser already completed or cancelled.
    }
    notify("Handed off to SmartLB", `${sanitizeBasename(res.output)} (multi-link)`);
  } else if (res.status === 0) {
    handledDownloadIds.delete(item.id);
  }
}

ext.downloads?.onCreated?.addListener((item) => {
  tryInterceptDownloadItem(item);
});

ext.downloads?.onChanged?.addListener((delta) => {
  if (!delta) return;
  const st = delta.state?.current;
  if (st === "complete" || st === "interrupted") {
    handledDownloadIds.delete(delta.id);
    return;
  }
  if (handledDownloadIds.has(delta.id)) return;
  if (!delta.filename && !delta.totalBytes && !st) return;
  ext.downloads.search({ id: delta.id }, (items) => {
    if (Array.isArray(items) && items[0]) {
      tryInterceptDownloadItem(items[0]);
    }
  });
});

async function fetchFullState() {
  const settings = await getSettings();
  const origin = getExtensionOrigin();
  const [statusRes, downloadsRes, speedtestRes] = await Promise.all([
    smartlbRequest("/status", { requireAuth: Boolean(settings.apiToken) }),
    settings.apiToken
      ? smartlbRequest("/downloads", { requireAuth: true })
      : Promise.resolve({ ok: false, status: 401, error: "API token missing", data: null }),
    smartlbRequest("/speedtest", { requireAuth: false })
  ]);
  await refreshBadge();
  return {
    settings,
    origin,
    status: statusRes.ok ? statusRes.data : null,
    statusError: statusRes.error,
    downloads: downloadsRes.ok && Array.isArray(downloadsRes.data) ? downloadsRes.data : [],
    downloadsError: downloadsRes.error,
    downloadsAuthOk: downloadsRes.status !== 401,
    speedtest: speedtestRes.ok ? speedtestRes.data : null
  };
}

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender?.id && ext.runtime?.id && sender.id !== ext.runtime.id) {
    return false;
  }
  (async () => {
    switch (msg?.type) {
      case "getState":
        return await fetchFullState();
      case "saveSettings": {
        const next = {
          apiBase: validateLoopbackBase(msg.settings?.apiBase),
          apiToken: String(msg.settings?.apiToken || "").trim(),
          downloadDir: String(msg.settings?.downloadDir || "").trim(),
          autoIntercept: Boolean(msg.settings?.autoIntercept),
          minInterceptMb: Math.max(1, Math.min(4096, Number(msg.settings?.minInterceptMb) || 25))
        };
        await storageSet(next);
        return { ok: true, state: await fetchFullState() };
      }
      case "setCallShield": {
        const res = await smartlbRequest("/call-shield", {
          method: "POST",
          json: { mode: msg.mode },
          requireAuth: true
        });
        return { ...res, state: await fetchFullState() };
      }
      case "sendDownload": {
        const res = await handOffDownload({
          url: msg.url,
          outputDir: msg.outputDir,
          sha256: msg.sha256,
          resumable: msg.resumable !== false
        });
        return { ...res, state: await fetchFullState() };
      }
      case "jobAction": {
        const id = encodeURIComponent(String(msg.id || ""));
        const action = msg.action;
        if (!["pause", "resume", "cancel"].includes(action)) {
          return { ok: false, error: "Unsupported job action" };
        }
        const res = await smartlbRequest(`/downloads/${id}/${action}`, {
          method: "POST",
          requireAuth: true
        });
        return { ...res, state: await fetchFullState() };
      }
      case "startSpeedtest": {
        const res = await smartlbRequest("/speedtest", {
          method: "POST",
          json: {},
          requireAuth: true
        });
        return { ...res, state: await fetchFullState() };
      }
      case "cancelSpeedtest": {
        const res = await smartlbRequest("/speedtest/cancel", {
          method: "POST",
          json: {},
          requireAuth: true
        });
        return { ...res, state: await fetchFullState() };
      }
      case "pairWithCode": {
        const code = String(msg.code || "").trim();
        if (!code) {
          return { ok: false, error: "Enter the pairing code from SmartLB" };
        }
        const res = await smartlbRequest("/extension/pair/complete", {
          method: "POST",
          json: { code },
          requireAuth: false
        });
        if (!res.ok || !res.data?.token) {
          return { ok: false, error: res.error || "Pairing failed", state: await fetchFullState() };
        }
        await storageSet({ apiToken: String(res.data.token).trim() });
        return { ok: true, origin: res.data.origin, state: await fetchFullState() };
      }
      default:
        return { ok: false, error: "Unknown message type" };
    }
  })()
    .then((result) => sendResponse(result))
    .catch((err) => sendResponse({ ok: false, error: err?.message || String(err) }));
  return true;
});
