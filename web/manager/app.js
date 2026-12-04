/* finesse · register=product · shell=canonical-sidebar · graphite+amber */
(() => {
  "use strict";

  const TOKEN_KEY = "yunqiao.manager.admin-token";
  const THEME_KEY = "yunqiao-theme";
  const main = document.querySelector("#main-content");
  const authScreen = document.querySelector("#auth-screen");
  const appShell = document.querySelector("#app-shell");
  const dialog = document.querySelector("#task-dialog");
  const dialogContent = document.querySelector("#dialog-content");
  const sidebar = document.querySelector("#sidebar");
  const workspace = document.querySelector("#workspace");
  const mobileMenu = document.querySelector("#mobile-menu");
  const mobileMedia = window.matchMedia("(max-width: 800px)");
  const routeNames = { dashboard: "概览", devices: "设备管理", apps: "应用中心", tunnels: "访问通道", settings: "设置" };
  const allowedRoutes = Object.keys(routeNames);

  const state = {
    token: null,
    baseURL: window.location.origin,
    health: null,
    healthError: null,
    healthLoading: false,
    authLoading: false,
    setupRequired: null,
    route: allowedRoutes.includes(location.hash.slice(1)) ? location.hash.slice(1) : "dashboard",
    devices: [],
    apps: [],
    tunnels: [],
    audit: [],
    resources: {
      devices: { loaded: false, loading: false, error: null },
      apps: { loaded: false, loading: false, error: null },
      tunnels: { loaded: false, loading: false, error: null },
      audit: { loaded: false, loading: false, error: null },
    },
    tunnelQuery: "",
    appQuery: "",
    appDevice: "",
    showTunnelForm: false,
    editingTunnelId: null,
    tunnelSubmitting: false,
    tunnelDraft: newTunnelDraft(),
    tunnelFieldErrors: {},
    tunnelFormError: null,
    notice: null,
    monitor: null,
    monitorLoading: false,
    monitorPromise: null,
    monitorError: null,
    monitorPollingStarted: false,
    selectedTunnelId: null,
    expandedStages: new Set([1]),
    dialog: null,
    dialogReturnFocus: null,
    dialogAbort: null,
    navOpen: false,
  };

  class ApiError extends Error {
    constructor(message, { status = 0, code = "network_error", cause = null } = {}) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.code = code;
      this.cause = cause;
    }
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[character]));
  }

  function icon(name) {
    return `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`;
  }

  function get(object, ...keys) {
    if (!object || typeof object !== "object") return undefined;
    for (const key of keys) {
      if (object[key] !== undefined && object[key] !== null) return object[key];
    }
    return undefined;
  }

  function asList(value, keys) {
    if (Array.isArray(value)) return value;
    for (const key of keys) if (Array.isArray(value?.[key])) return value[key];
    return [];
  }

  function deviceId(device) { return String(get(device, "device_id", "deviceId", "id") || ""); }
  function tunnelId(tunnel) { return String(get(tunnel, "channel_id", "channelId", "tunnel_id", "tunnelId", "id") || ""); }
  function relayFor(device) { return get(device, "relay_instance", "relayInstance", "instance") || {}; }
  function deviceFor(tunnel) {
    const id = String(get(tunnel, "device_id", "deviceId") || "");
    return state.devices.find((device) => deviceId(device) === id) || null;
  }
  function currentTunnel() {
    return state.tunnels.find((tunnel) => tunnelId(tunnel) === state.selectedTunnelId) || state.tunnels[0] || null;
  }
  function valueOrMissing(value) { return value === undefined || value === null || value === "" ? "未提供" : String(value); }
  function boolValue(value) { return value === true || value === "true" || value === 1; }

  function newOperationID() {
    const random = globalThis.crypto?.randomUUID?.() || `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
    return `op_${random}`;
  }

  function newTunnelDraft() {
    return { device_id: "", name: "", type: "http", local_ip: "127.0.0.1", local_port: "", custom_domain: "", remote_port: "", note: "", template_id: "", template_version: "", username_hint: "", display_mode: "", operation_id: newOperationID() };
  }

  function tunnelType(tunnel) { return String(get(tunnel, "type", "channel_type") || "http").toLowerCase(); }
  function formatHostPort(host, port) {
    const text = valueOrMissing(host);
    return `${text.includes(":") && !text.startsWith("[") ? `[${text}]` : text}:${valueOrMissing(port)}`;
  }

  function formatDate(value) {
    if (!value) return "未提供";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "medium" }).format(date);
  }

  function sameOriginBase(value) {
    const parsed = Reflect.construct(URL, [value || window.location.origin, window.location.href]);
    if (parsed.origin !== window.location.origin) throw new ApiError("API 地址必须与当前页面同源。未发送任何凭据。", { code: "cross_origin_blocked" });
    if (parsed.username || parsed.password || parsed.search || parsed.hash) throw new ApiError("API 地址不能包含凭据、查询参数或片段。", { code: "invalid_base_url" });
    return parsed.href.replace(/\/$/, "");
  }

  async function apiRequest(path, { method = "GET", body, token, auth = true, signal, timeout = 20000, headers: extraHeaders = {} } = {}) {
    const headers = { Accept: "application/json", ...extraHeaders };
    const presentedToken = token !== undefined ? token : state.token;
    if (auth && presentedToken) headers.Authorization = `Bearer ${presentedToken}`;
    const options = { method, headers, credentials: "same-origin", cache: "no-store" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(new DOMException("请求超时", "TimeoutError")), timeout);
    const abort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) abort();
      else signal.addEventListener("abort", abort, { once: true });
    }
    options.signal = controller.signal;
    let response;
    try {
      response = await fetch(`${state.baseURL}${path}`, options);
    } catch (error) {
      if (signal?.aborted) throw new ApiError("操作已取消。", { code: "aborted", cause: error });
      if (controller.signal.aborted) throw new ApiError("API 请求超时。请确认服务仍在运行后重试。", { code: "timeout", cause: error });
      throw new ApiError("无法连接 API。请确认服务地址、监听状态和同源部署后重试。", { code: "network_error", cause: error });
    } finally {
      window.clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
    const text = await response.text();
    let data = null;
    if (text.trim()) {
      try { data = JSON.parse(text); }
      catch (error) {
        throw new ApiError(`API 返回了非 JSON 响应（HTTP ${response.status}）。请检查是否命中了正确的后端接口。`, { status: response.status, code: "invalid_json_response", cause: error });
      }
    }
    if (!response.ok) {
      const structured = data?.error;
      const message = structured && typeof structured.message === "string" ? structured.message : `HTTP ${response.status} ${response.statusText || "请求失败"}`;
      const code = structured && typeof structured.code === "string" ? structured.code : "http_error";
      throw new ApiError(message, { status: response.status, code });
    }
    return data;
  }

  function errorDetails(error) {
    if (error instanceof ApiError) return { title: `请求失败${error.status ? ` · HTTP ${error.status}` : ""}`, code: error.code, message: error.message };
    return { title: "操作未完成", code: "client_error", message: "浏览器未能完成请求，请重试。" };
  }

  function errorBanner(error, retryAction = "refresh") {
    const detail = errorDetails(error);
    return `<div class="alert-banner alert-error" role="alert">${icon("error")}<div class="alert-body"><strong>${escapeHtml(detail.title)}</strong><p><span class="error-code">${escapeHtml(detail.code)}</span> · ${escapeHtml(detail.message)}</p></div>${retryAction ? `<button class="button button-small" data-action="${retryAction}">${icon("refresh")}重试</button>` : ""}</div>`;
  }

  function formError(error) {
    const detail = errorDetails(error);
    return `<strong>${escapeHtml(detail.title)}</strong><p><span class="error-code">${escapeHtml(detail.code)}</span> · ${escapeHtml(detail.message)}</p>`;
  }

  function showToast(title, message = "", tone = "success") {
    const toast = document.createElement("div");
    toast.className = `toast ${tone}`;
    toast.innerHTML = `${icon(tone === "error" ? "error" : "check")}<div><strong>${escapeHtml(title)}</strong>${message ? `<p>${escapeHtml(message)}</p>` : ""}</div>`;
    let region = document.querySelector("#toast-region");
    const activeDialog = document.querySelector("dialog[open]");
    if (activeDialog) {
      region = activeDialog.querySelector(".dialog-toast-region");
      if (!region) {
        region = document.createElement("div");
        region.className = "toast-region dialog-toast-region";
        (activeDialog.querySelector(".dialog-shell") || activeDialog).append(region);
      }
    }
    region.replaceChildren();
    region.append(toast);
    window.setTimeout(() => toast.remove(), 4200);
  }

  function legacyCopy(value) {
    const previous = document.activeElement;
    const textarea = document.createElement("textarea");
    textarea.value = value;
    textarea.readOnly = true;
    textarea.style.cssText = "position:fixed;top:0;left:0;width:1px;height:1px;opacity:.01";
    try {
      const host = document.querySelector("dialog[open]") || document.body;
      host.append(textarea);
      textarea.focus();
      textarea.select();
      textarea.setSelectionRange(0, value.length);
      return document.execCommand("copy");
    } catch (_) {
      return false;
    } finally {
      textarea.remove();
      if (previous?.isConnected) previous.focus();
    }
  }

  async function copyText(value, label) {
    if (!value) return;
    let copied = false;
    let legacyAttempted = false;
    if (!window.isSecureContext) {
      copied = legacyCopy(value);
      legacyAttempted = true;
    }
    if (!copied && navigator.clipboard?.writeText) {
      try { await navigator.clipboard.writeText(value); copied = true; } catch (_) { /* HTTP/WebView 可能拒绝 */ }
    }
    if (!copied && !legacyAttempted) copied = legacyCopy(value);
    if (copied) showToast(`已复制${label || "内容"}`, "未在提示中复述秘密内容。" );
    else showToast("复制失败", "请选中文本后使用系统复制命令。", "error");
  }

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const toggle = document.querySelector("#theme-toggle");
    toggle.setAttribute("aria-label", theme === "dark" ? "切换浅色模式" : "切换深色模式");
    toggle.querySelector("use").setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
    document.querySelector('meta[name="theme-color"]').content = theme === "dark" ? "#08090f" : "#f4f0e9";
  }

  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (_) { /* 偏好不可持久化时仍可使用 */ }
    setTheme(saved === "dark" || saved === "light" ? saved : "dark");
  }

  function toggleTheme() {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    setTheme(theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* 只影响主题偏好 */ }
  }

  function setEnvironmentLabels() {
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(window.location.hostname) || window.location.hostname === "::1";
    const text = local ? "本地开发 · 未验证" : "运行环境 · 未外部验证";
    document.querySelector("#environment-label").textContent = text;
    document.querySelector("#sidebar-environment").textContent = text;
  }

  function healthSummary() {
    if (state.healthLoading) return { tone: "", text: "正在读取 health" };
    if (state.healthError) return { tone: "error", text: "health 读取失败 · 未验证" };
    if (!state.health) return { tone: "warning", text: "health 未读取 · 未验证" };
    const engine = statusText(get(state.health, "engineState", "engine_state") || "引擎未上报");
    return { tone: "warning", text: `API 已响应 · ${engine} · 未外部验证` };
  }

  function renderHealth() {
    const summary = healthSummary();
    document.querySelector("#health-label").innerHTML = `<span class="status-dot ${summary.tone}"></span>${escapeHtml(summary.text)}`;
    const target = document.querySelector("#auth-health");
    if (state.healthLoading) target.innerHTML = '<span class="skeleton-line skeleton"></span><span class="skeleton-line short skeleton"></span>';
    else if (state.healthError) target.innerHTML = `<strong>健康接口暂不可达</strong><p>${escapeHtml(errorDetails(state.healthError).message)}</p>`;
    else if (state.health) {
      const role = valueOrMissing(get(state.health, "role"));
      const engine = statusText(get(state.health, "engineState", "engine_state"));
      target.innerHTML = `<strong>GET /api/health 已响应</strong><p>角色 ${escapeHtml(role)} · 引擎 ${escapeHtml(engine)}。此响应不证明任何公网通道可用。</p>`;
    } else target.innerHTML = "<strong>尚未读取健康状态</strong><p>登录后仍会分别校验管理员权限。</p>";
  }

  async function loadHealth() {
    if (state.healthLoading) return;
    state.healthLoading = true;
    state.healthError = null;
    renderHealth();
    try { state.health = await apiRequest("/api/health", { auth: false }); }
    catch (error) { state.healthError = error; state.health = null; }
    finally { state.healthLoading = false; renderHealth(); }
  }

  function setAuthLoading(loading) {
    state.authLoading = loading;
    const button = document.querySelector("#login-submit");
    if (!button) return;
    button.disabled = loading;
    button.classList.toggle("button-loading", loading);
    button.querySelector("span").textContent = loading ? "正在处理" : (state.setupRequired ? "完成安装并登录" : "登录");
  }

  function showLogin(error = null) {
    appShell.hidden = true;
    authScreen.hidden = false;
    closeMobileNav(false);
    const setup = state.setupRequired === true;
    let form = "";
    if (state.setupRequired === null) {
      form = `<p class="auth-description">正在检查安装状态…</p>`;
    } else if (setup) {
      form = `<h2>首次安装</h2><p class="auth-description">设置管理员密码，完成云桥初始化。</p><form id="login-form" novalidate><div class="field"><label for="setup-password">管理员密码</label><input id="setup-password" type="password" autocomplete="new-password" required></div><div class="field"><label for="setup-password-confirm">确认密码</label><input id="setup-password-confirm" type="password" autocomplete="new-password" required></div><div class="field"><label for="setup-public-url">管理中心访问地址</label><input id="setup-public-url" type="url" required value="${escapeHtml(location.origin)}" spellcheck="false"><p class="field-help">用于生成设备接入材料，例如 http://203.0.113.10:37000</p></div><div id="login-error" class="form-message" role="alert" ${error ? "" : "hidden"}>${error ? formError(error) : ""}</div><button class="button button-primary button-large auth-submit" id="login-submit" type="submit">${icon("key")}<span>完成安装并登录</span></button></form>`;
    } else {
      form = `<h2>登录管理中心</h2><form id="login-form" novalidate><div class="field"><label for="admin-password">管理员密码</label><input id="admin-password" type="password" autocomplete="current-password" required></div><div id="login-error" class="form-message" role="alert" ${error ? "" : "hidden"}>${error ? formError(error) : ""}</div><button class="button button-primary button-large auth-submit" id="login-submit" type="submit">${icon("key")}<span>登录</span></button></form>`;
    }
    authScreen.innerHTML = `<div class="auth-layout"><div class="auth-intro"><div class="auth-brand"><span class="brand-mark">${icon("route")}</span><span><strong>云桥</strong><small>管理中心</small></span></div><h1 id="auth-title">远程访问，简单管理。</h1></div><div class="auth-panel"><div class="environment-line"><span class="status-dot warning"></span><span id="environment-label">运行环境 · 未外部验证</span></div>${form}<div class="auth-health" id="auth-health" role="status"></div></div></div>`;
    setEnvironmentLabels();
    setAuthLoading(false);
    renderHealth();
    document.querySelector(setup ? "#setup-password" : "#admin-password")?.focus();
  }

  function clearToken() {
    state.token = null;
    try { sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* 存储不可用 */ }
  }

  async function establishSession(token, restored = false) {
    if (!token) {
      const error = new ApiError("请输入管理员密码。", { code: "password_required" });
      showLogin(error);
      return;
    }
    setAuthLoading(true);
    document.querySelector("#login-error").hidden = true;
    try {
      const devicesResponse = await apiRequest("/api/v1/devices", { token, auth: true });
      state.token = token;
      try { sessionStorage.setItem(TOKEN_KEY, token); } catch (_) { /* 当前内存会话仍可使用 */ }
      state.devices = asList(devicesResponse, ["devices", "items"]);
      state.resources.devices = { loaded: true, loading: false, error: null };
      authScreen.hidden = true;
      appShell.hidden = false;
      state.setupRequired = false;
      document.querySelector("#admin-password")?.remove();
      document.querySelector("#setup-password")?.remove();
      document.querySelector("#setup-password-confirm")?.remove();
      syncMobileNav();
      render();
      if (!state.monitorPollingStarted) {
        state.monitorPollingStarted = true;
        window.setInterval(() => { if (state.token && state.route === "dashboard") loadMonitor(); }, 10000);
      }
      loadMonitor();
      await Promise.all([loadHealth(), loadResource("tunnels"), loadResource("apps"), loadResource("audit")]);
    } catch (error) {
      clearToken();
      showLogin(error);
      if (restored) document.querySelector("#admin-password")?.remove();
    } finally {
      setAuthLoading(false);
    }
  }

  async function loadResource(name) {
    const paths = { devices: "/api/v1/devices", tunnels: "/api/v1/tunnels", apps: "/api/v1/apps", audit: "/api/v1/audit" };
    const keys = { devices: ["devices", "items"], tunnels: ["tunnels", "items"], apps: ["apps", "items"], audit: ["audit", "events", "items"] };
    const resource = state.resources[name];
    if (!resource || resource.loading || !state.token) return;
    resource.loading = true;
    resource.error = null;
    render();
    try {
      const response = await apiRequest(paths[name]);
      state[name] = asList(response, keys[name]);
      resource.loaded = true;
      if (name === "tunnels" && state.selectedTunnelId && !state.tunnels.some((tunnel) => tunnelId(tunnel) === state.selectedTunnelId)) state.selectedTunnelId = null;
    } catch (error) {
      resource.error = error;
      resource.loaded = false;
    } finally {
      resource.loading = false;
      render();
    }
  }

  async function loadMonitor() {
    if (!state.token) return;
    if (state.monitorLoading) return state.monitorPromise;
    state.monitorLoading = true;
    state.monitorPromise = (async () => {
      try {
        state.monitor = await apiRequest("/api/v1/monitor");
        state.monitorError = null;
      } catch (error) {
        state.monitorError = error;
      } finally {
        state.monitorLoading = false;
        state.monitorPromise = null;
        if (state.route === "dashboard") render();
      }
    })();
    return state.monitorPromise;
  }

  function refreshAll() {
    if (!state.token) return;
    loadHealth();
    Promise.all(["devices", "tunnels", "apps", "audit"].map(loadResource));
  }

  function pageHeading(title, description, actions = "") {
    return `<div class="page-heading"><div><h1>${escapeHtml(title)}</h1>${description ? `<p>${escapeHtml(description)}</p>` : ""}</div>${actions ? `<div class="heading-actions">${actions}</div>` : ""}</div>`;
  }

  function loadingBlock(label = "正在读取 API 数据") {
    return `<div class="loading-block" role="status"><span>${escapeHtml(label)}</span><span class="skeleton skeleton-line"></span><span class="skeleton skeleton-line"></span><span class="skeleton skeleton-line short"></span></div>`;
  }

  function emptyState(iconName, title, copy, action = "") {
    return `<div class="empty-state"><span class="empty-icon">${icon(iconName)}</span><h3>${escapeHtml(title)}</h3><p>${escapeHtml(copy)}</p>${action}</div>`;
  }

  function statusPill(tone, label, iconName = "clock") {
    return `<span class="status-pill ${tone}">${icon(iconName)}${escapeHtml(label)}</span>`;
  }

  function statusText(value) {
    const labels = {
      running: "运行中", not_started: "未启动", starting: "启动中", stopped: "已停止",
      failed: "失败", degraded: "异常", online: "在线", offline: "离线",
      active: "正常", revoked: "已撤销", removed: "已删除", desired: "待下发",
      observed_healthy: "已生效且健康", apply_failed: "应用失败", idle: "空闲",
      unverified: "未外部验证", not_run: "未执行", pass: "已通过", fail: "失败",
      pending: "等待中", unknown: "未知",
    };
    return labels[String(value || "").toLowerCase()] || valueOrMissing(value);
  }

  function activeDevices() {
    return state.devices.filter((device) => {
      const status = String(get(device, "status") || "").toLowerCase();
      const revoked = boolValue(get(device, "revoked", "control_revoked", "controlRevoked")) || ["revoked", "removed"].includes(status);
      const disabled = boolValue(get(device, "start_disabled", "startDisabled"));
      return !revoked && !disabled && (!status || status === "active" || status === "online");
    });
  }

  function managementState(device) {
    return String(get(device, "management_state", "managementState", "management_status", "managementStatus") || "unknown").toLowerCase();
  }

  function managementStatus(device) {
    if (["revoked", "removed"].includes(String(get(device, "status") || "").toLowerCase()) || boolValue(get(device, "revoked"))) return statusPill("neutral", "已撤销", "stop");
    const raw = managementState(device);
    if (["online", "connected", "active"].includes(raw)) return statusPill("success", "管理在线", "check");
    if (["offline", "disconnected", "error", "failed"].includes(raw)) return statusPill("error", "管理离线", "error");
    return statusPill("neutral", "状态未上报", "clock");
  }

  function publicEntryParts(value) {
    const raw = String(value || "").trim();
    if (raw.startsWith("[")) {
      const end = raw.indexOf("]");
      if (end > 0) {
        const suffix = raw.slice(end + 1);
        const portText = suffix.startsWith(":") ? suffix.slice(1) : "";
        return { host: raw.slice(1, end), port: Number(portText) || 0, portText, explicitColon: suffix === ":" || portText !== "" };
      }
    }
    const parts = raw.split(":");
    if (parts.length === 2) return { host: parts[0], port: Number(parts[1]) || 0, portText: parts[1], explicitColon: true };
    return { host: raw, port: 0, portText: "", explicitColon: false };
  }

  function publicUrlFor(tunnel) {
    if (tunnelType(tunnel) !== "http") return "";
    const device = deviceFor(tunnel);
    const relay = relayFor(device);
    const relayPort = get(relay, "vhost_http_port", "vhostHTTPPort", "vhostHttpPort");
    const domain = get(tunnel, "custom_domain", "customDomain", "domain");
    let candidate = "";
    if (domain) {
      const entry = publicEntryParts(domain);
      const port = entry.port || relayPort;
      if (entry.host && port) {
        const host = entry.host.includes(":") ? `[${entry.host}]` : entry.host;
        candidate = `http://${host}:${port}`;
      }
    } else candidate = String(get(tunnel, "public_url", "publicUrl") || "");
    if (!candidate) return "";
    try {
      const parsed = Reflect.construct(URL, [candidate]);
      return ["http:", "https:"].includes(parsed.protocol) ? parsed.href : "";
    } catch (_) { return ""; }
  }

  function publicEndpointFor(tunnel) {
    if (tunnelType(tunnel) === "http") return publicUrlFor(tunnel);
    const supplied = String(get(tunnel, "public_endpoint", "publicEndpoint") || "");
    if (supplied) return supplied;
    const port = Number(get(tunnel, "remote_port", "remotePort") || 0);
    if (!port) return "";
    let host = "";
    try { host = new URL(state.baseURL).hostname; } catch (_) { return ""; }
    return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
  }

  function tunnelStatus(tunnel) {
    const probe = get(tunnel, "external_probe", "externalProbe");
    const verified = get(tunnel, "external_verified", "externalVerified", "reachable");
    const stateValue = String(get(tunnel, "state") || "").toLowerCase();
    if (boolValue(get(tunnel, "revoked")) || get(tunnel, "enabled") === false || stateValue === "disabled") return statusPill("neutral", "已停用", "stop");
    if (verified === false || get(probe, "reachable") === false || ["failed", "error", "unreachable"].includes(String(get(probe, "status") || "").toLowerCase()) || stateValue === "failed") return statusPill("error", "外部不可达或配置失败", "error");
    if (stateValue === "conflict") return statusPill("error", "端口冲突", "error");
    if (boolValue(verified) || get(probe, "reachable") === true) return statusPill("success", "外部已验证", "check");
    if (["applying", "allocating"].includes(stateValue)) return statusPill("warning", "正在下发", "clock");
    return statusPill("neutral", "未外部验证", "clock");
  }

  function renderPublicAddress(tunnel) {
    if (tunnelType(tunnel) === "tcp") {
      const endpoint = publicEndpointFor(tunnel);
      if (!endpoint) return `<span class="cell-stack"><strong>TCP 公网端口待分配</strong><small>保存后由设备端口池分配</small></span>`;
      return `<div class="cell-stack"><span class="code-value">${escapeHtml(endpoint)}</span><small>原生 TCP 客户端入口 · 不是 HTTP 链接</small></div>`;
    }
    const url = publicUrlFor(tunnel);
    if (!url) return `<span class="cell-stack"><strong>公网 URL 待配置数据</strong><small>需要规范化域名和实例 vhost_http_port</small></span>`;
    return `<div class="cell-stack"><a class="public-address" href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(url)}">${escapeHtml(url)}</a><small>${publicEntryParts(get(tunnel, "custom_domain", "customDomain")).port ? "自定义公网入口 · 请确认已映射到实例端口" : "实例 HTTP 入口"} · 未执行外部探测时不可视为可用</small></div>`;
  }

  function journeyFor(tunnel) {
    const device = deviceFor(tunnel);
    const relay = relayFor(device);
    const management = managementState(device);
    const engine = String(get(relay, "engine_state", "engineState") || "").toLowerCase();
    const registration = String(get(tunnel, "registration_status", "registrationStatus") || "").toLowerCase();
    const localStatus = String(get(tunnel, "local_service_status", "localServiceStatus") || "").toLowerCase();
    const probe = get(tunnel, "external_probe", "externalProbe");
    const externalStatus = String(get(probe, "status") || "").toLowerCase();
    const tone = (value, successValues = ["ok", "pass", "passed", "running", "online", "connected", "verified", "reachable"]) => {
      if (successValues.includes(value)) return "complete";
      if (["error", "failed", "failure", "unreachable", "timeout", "offline"].includes(value)) return "error";
      if (["warning", "degraded", "pending", "syncing"].includes(value)) return "warning";
      return "pending";
    };
    const externalVerified = boolValue(get(tunnel, "external_verified", "externalVerified")) || get(probe, "reachable") === true;
    return [
      { name: "本地服务", detail: formatHostPort(get(tunnel, "local_ip", "localIP"), get(tunnel, "local_port", "localPort")), icon: "device", tone: tone(localStatus), label: localStatus || "未验证" },
      { name: "本地连接器", detail: valueOrMissing(get(device, "name")), icon: "route", tone: tone(management), label: management || "状态未上报" },
      { name: "专属实例", detail: valueOrMissing(get(relay, "relay_instance_id", "relayInstanceId", "id")), icon: "server", tone: tone(engine), label: statusText(engine) },
      { name: "通道注册", detail: tunnelType(tunnel).toUpperCase(), icon: "tunnels", tone: tone(registration), label: registration || "注册未上报" },
      { name: "公网入口", detail: publicEndpointFor(tunnel) || "地址未完整", icon: "external", tone: externalVerified ? "complete" : (get(probe, "reachable") === false || ["failed", "error", "unreachable", "timeout"].includes(externalStatus) ? "error" : "pending"), label: externalVerified ? "外部已验证" : (externalStatus || "未外部验证") },
    ];
  }

  function renderJourney(tunnel) {
    const nodes = journeyFor(tunnel);
    return `<div class="journey-track" aria-label="访问通道五段行程">${nodes.map((node) => `<div class="journey-node ${node.tone}"><span class="node-icon">${icon(node.tone === "error" ? "error" : (node.tone === "pending" ? "clock" : node.icon))}</span><span class="node-name">${escapeHtml(node.name)}</span><span class="node-detail" title="${escapeHtml(node.detail)} · ${escapeHtml(node.label)}">${escapeHtml(node.detail)}</span></div>`).join("")}</div>`;
  }

  function renderJourneyPanel(tunnel) {
    const device = deviceFor(tunnel);
    return `<section class="panel journey-panel"><div class="panel-header"><div class="journey-title"><div><h2>${escapeHtml(valueOrMissing(get(tunnel, "name")))}</h2><p>${escapeHtml(valueOrMissing(get(device, "name")))} · ${escapeHtml(tunnelType(tunnel).toUpperCase())} 访问通道</p></div>${tunnelStatus(tunnel)}</div><button class="text-button" data-action="go-diagnostics" data-id="${escapeHtml(tunnelId(tunnel))}">状态监测${icon("arrow")}</button></div>${renderJourney(tunnel)}<div class="journey-evidence"><p><strong>状态边界：</strong>节点仅在 API 提供对应证据时显示通过；公网入口必须由外部探测单独验证。</p>${publicEndpointFor(tunnel) ? `<button class="text-button" data-action="copy" data-value="${escapeHtml(publicEndpointFor(tunnel))}" data-label="公网地址">${icon("copy")}复制公网地址</button>` : ""}</div></section>`;
  }

  function renderAudit(limit = 6) {
    const resource = state.resources.audit;
    if (resource.loading) return loadingBlock("正在读取操作审计");
    if (resource.error) return errorBanner(resource.error, "refresh-audit");
    if (!state.audit.length) return emptyState("clock", "暂无审计记录", "后端当前没有返回操作事件。这里不会填入演示事件。" );
    return `<ul class="event-list">${state.audit.slice(0, limit).map((event) => {
      const action = valueOrMissing(get(event, "action", "event", "type"));
      const actor = valueOrMissing(get(event, "actor", "actor_id", "subject"));
      const detail = valueOrMissing(get(event, "message", "detail", "target"));
      const time = get(event, "created_at", "createdAt", "timestamp", "time");
      const failed = ["failed", "error"].includes(String(get(event, "status", "result") || "").toLowerCase());
      return `<li class="event-item"><span class="status-dot ${failed ? "error" : ""}"></span><div><strong>${escapeHtml(action)}</strong><p>${escapeHtml(actor)} · ${escapeHtml(detail)}</p><time>${escapeHtml(formatDate(time))}</time></div></li>`;
    }).join("")}</ul>`;
  }

  function renderHealthStrip() {
    const engine = String(get(state.health, "engineState", "engine_state") || "").toLowerCase();
    const managerText = state.healthError ? "管理中心状态读取失败" : state.health ? (engine === "running" ? "管理中心运行中" : "管理中心已响应") : "正在读取管理中心状态";
    const online = state.devices.filter((device) => ["online", "connected"].includes(managementState(device))).length;
    const attention = state.tunnels.filter((tunnel) => journeyFor(tunnel).some((node) => node.tone === "error")).length;
    return `<section class="health-strip"><div class="health-main"><span class="status-dot ${state.healthError ? "error" : state.health ? "success" : "warning"}"></span><strong>${escapeHtml(managerText)}</strong><span class="health-address">${escapeHtml(window.location.host)}</span></div><div class="health-facts"><span><strong>${online}</strong> 台设备在线</span><span><strong>${state.tunnels.length}</strong> 条访问通道</span><span><strong>${attention}</strong> 项待处理</span></div></section>`;
  }

  function renderAttention(tunnel) {
    if (!tunnel) return "";
    const failed = journeyFor(tunnel).find((node) => node.tone === "error");
    const publicURL = publicEndpointFor(tunnel);
    return `<section class="panel"><div class="panel-header"><div><h2>需要处理</h2><p>1 项异常</p></div></div><div class="issue"><span class="issue-icon">${icon("warning")}</span><div class="issue-content"><strong>${escapeHtml(valueOrMissing(get(tunnel, "name")))} · ${escapeHtml(failed?.name || "状态异常")}</strong><p>${escapeHtml(publicURL || "公网地址未完整")} · ${escapeHtml(statusText(failed?.label || "需要处理"))}</p></div><div class="issue-actions"><button class="button button-small" data-action="go-diagnostics" data-id="${escapeHtml(tunnelId(tunnel))}">${icon("pulse")}状态监测</button></div></div></section>`;
  }

  function renderDeviceSummary() {
    return `<section class="panel"><div class="panel-header"><div><h2>设备状态</h2><p>${state.devices.length} 台连接设备</p></div><button class="text-button" data-route="devices">管理${icon("arrow")}</button></div><div class="device-list">${state.devices.slice(0, 4).map((device) => {
      const relay = relayFor(device);
      const management = managementState(device);
      const revoked = boolValue(get(device, "revoked", "control_revoked", "controlRevoked")) || ["revoked", "removed"].includes(String(get(device, "status") || "").toLowerCase());
      const online = !revoked && ["online", "connected"].includes(management);
      return `<div class="device-row"><div class="device-meta"><strong>${escapeHtml(valueOrMissing(get(device, "name")))}</strong><small>${escapeHtml(valueOrMissing(get(device, "platform")))} ${escapeHtml(valueOrMissing(get(device, "arch")))}</small><div class="device-status"><span class="status-dot ${online ? "success" : "error"}"></span>${revoked ? "已撤销" : online ? "管理在线" : escapeHtml(statusText(management))} · ${escapeHtml(statusText(get(relay, "engine_state", "engineState")))} · bind ${escapeHtml(valueOrMissing(get(relay, "bind_port", "bindPort")))}</div></div><button class="icon-button" data-action="device-status" data-id="${escapeHtml(deviceId(device))}" aria-label="状态监测" title="状态监测">${icon("pulse")}</button></div>`;
    }).join("") || `<div class="empty-state"><p>尚未绑定设备</p></div>`}</div></section>`;
  }

  function monitorChannels() {
    return asList(state.monitor, ["channels"]);
  }

  function formatBytes(value) {
    if (value === undefined || value === null || value === "") return "未提供";
    const number = Number(value);
    if (!Number.isFinite(number)) return "未提供";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let size = Math.abs(number);
    let index = 0;
    while (size >= 1024 && index < units.length - 1) { size /= 1024; index += 1; }
    return `${size >= 100 || index === 0 ? Math.round(size) : size.toFixed(1)} ${units[index]}`;
  }

  function monitorProbe(channel) {
    return get(channel, "external_probe", "externalProbe") || null;
  }

  function monitorStatus(channel) {
    if (get(channel, "enabled") === false) return statusPill("neutral", "已停用", "stop");
    const probe = monitorProbe(channel);
    if (!probe) return statusPill("neutral", "等待探测", "clock");
    if (boolValue(get(probe, "reachable"))) return statusPill("success", "外部已验证", "check");
    return statusPill("error", "外部不可达", "error");
  }

  function renderMonitorStats(channels) {
    const totals = get(state.monitor, "totals") || {};
    const verified = Number(get(totals, "verified_count", "verifiedCount") || 0);
    const cards = [
      ["今日输入", formatBytes(get(totals, "today_in", "todayIn")), "所有实例真实计数"],
      ["今日输出", formatBytes(get(totals, "today_out", "todayOut")), "所有实例真实计数"],
      ["外部验证通过", `${verified} / ${channels.length}`, "由 VPS 执行 HTTP/TCP 探测"],
      ["自动复检", "60 秒", "失败也会显示原因"],
    ];
    return `<section class="monitor-stats">${cards.map(([label, value, note]) => `<div class="stat-card"><span>${escapeHtml(label)}</span><strong>${escapeHtml(value)}</strong><small>${escapeHtml(note)}</small></div>`).join("")}</section>`;
  }

  function renderTrafficChart(channels) {
    if (!channels.length) return `<section class="panel">${emptyState("route", "暂无通道流量", "创建通道后，首页会从真实 frps Admin 读取输入和输出。")}</section>`;
    const maximum = Math.max(1, ...channels.flatMap((channel) => [Number(get(channel, "traffic_in", "trafficIn") || 0), Number(get(channel, "traffic_out", "trafficOut") || 0)]));
    return `<section class="panel"><div class="panel-header"><div><h2>通道流量对比</h2><p>今日实际输入与输出，不把未提供统计写成 0</p></div><span class="code-value">frps Admin</span></div><div class="traffic-list">${channels.map((channel) => {
      const id = String(get(channel, "channel_id", "channelId") || "");
      const available = get(channel, "stats_available", "statsAvailable") !== false;
      const input = Number(get(channel, "traffic_in", "trafficIn") || 0);
      const output = Number(get(channel, "traffic_out", "trafficOut") || 0);
      const inputWidth = available ? Math.max(input > 0 ? 2 : 0, Math.round(input / maximum * 100)) : 0;
      const outputWidth = available ? Math.max(output > 0 ? 2 : 0, Math.round(output / maximum * 100)) : 0;
      return `<div class="traffic-row"><div class="traffic-name"><strong>${escapeHtml(valueOrMissing(get(channel, "name")))}</strong><small>${escapeHtml(id)}</small></div><div class="traffic-bars">${available ? `<div class="traffic-line"><span>输入</span><div class="traffic-track"><div class="traffic-fill in" style="width:${inputWidth}%"></div></div><strong>${escapeHtml(formatBytes(input))}</strong></div><div class="traffic-line"><span>输出</span><div class="traffic-track"><div class="traffic-fill out" style="width:${outputWidth}%"></div></div><strong>${escapeHtml(formatBytes(output))}</strong></div>` : `<p class="stats-error">${escapeHtml(valueOrMissing(get(channel, "stats_error", "statsError")))}</p>`}</div><div class="traffic-status">${monitorStatus(channel)}</div></div>`;
    }).join("")}</div></section>`;
  }

  function renderVerificationPanel(channels) {
    return `<section class="panel"><div class="panel-header"><div><h2>自动验证</h2><p>VPS 每 60 秒执行真实 HTTP 请求或 TCP 连接</p></div></div><div class="verification-list">${channels.map((channel) => {
      const id = String(get(channel, "channel_id", "channelId") || "");
      const probe = monitorProbe(channel);
      const statusCode = get(probe, "status_code", "statusCode");
      const latency = get(probe, "latency_ms", "latencyMs");
      const checkedAt = get(probe, "checked_at", "checkedAt");
      const error = get(probe, "error");
      return `<div class="verification-item"><div class="verification-top"><strong>${escapeHtml(valueOrMissing(get(channel, "name")))}</strong>${monitorStatus(channel)}</div><div class="verification-meta">${probe ? `<span>${statusCode ? `HTTP ${escapeHtml(statusCode)}` : "未获得响应"}${latency !== undefined ? ` · ${escapeHtml(latency)} ms` : ""}</span><time>${escapeHtml(formatDate(checkedAt))}</time>` : "等待首次自动探测"}</div>${error ? `<p class="verification-error">${escapeHtml(error)}</p>` : ""}<button class="text-button" data-action="verify-tunnel" data-id="${escapeHtml(id)}" ${get(channel, "enabled") === false ? "disabled" : ""}>${icon("pulse")}立即验证</button></div>`;
    }).join("") || `<div class="empty-state"><p>暂无通道</p></div>`}</div></section>`;
  }

  function renderDashboard() {
    const channels = monitorChannels();
    if (!state.monitor && state.monitorLoading) return `<section>${pageHeading("访问监控", "VPS 自动验证与真实流量统计", "")}<section class="panel">${loadingBlock("正在读取真实监控数据")}</section>`;
    return `<section>${pageHeading("访问监控", "VPS 自动验证与真实 frps 流量统计", `<button class="button" data-action="refresh-monitor">${icon("refresh")}刷新</button><button class="button button-primary" data-action="new-tunnel">${icon("plus")}新建访问通道</button>`)}
      ${state.notice ? `<div class="alert-banner alert-${state.notice.tone}" role="status">${icon(state.notice.tone === "success" ? "check" : "info")}<div class="alert-body"><strong>${escapeHtml(state.notice.title)}</strong><p>${escapeHtml(state.notice.message)}</p></div></div>` : ""}
      ${state.monitorError ? errorBanner(state.monitorError, "refresh-monitor") : ""}
      ${renderMonitorStats(channels)}
      <div class="content-grid"><div class="stack">${renderTrafficChart(channels)}</div><aside class="side-stack stack">${renderVerificationPanel(channels)}</aside></div></section>`;
  }

  function tunnelAddressMarkup(tunnel) {
    const endpoint = publicEndpointFor(tunnel);
    if (!endpoint) return `<span class="code-value">${tunnelType(tunnel) === "tcp" ? "保存后自动分配端口" : "公网地址未完整"}</span>`;
    if (tunnelType(tunnel) === "http") return `<a class="public-address" href="${escapeHtml(endpoint)}" target="_blank" rel="noopener noreferrer">${escapeHtml(endpoint)}</a>`;
    return `<span class="code-value" title="原生 TCP 客户端入口">${escapeHtml(endpoint)}</span>`;
  }

  function tunnelActionButtons(tunnel) {
    const id = tunnelId(tunnel);
    const endpoint = publicEndpointFor(tunnel);
    const launchCommand = String(get(tunnel, "launch_command", "launchCommand") || "");
    const rdpAppID = tunnelType(tunnel) === "tcp" && get(tunnel, "template_id") === "rdp" ? String(get(tunnel, "app_id") || "") : "";
    const enabled = get(tunnel, "enabled") !== false;
    return `<button class="button button-small" data-action="copy" data-value="${escapeHtml(endpoint)}" data-label="公网地址" ${endpoint ? "" : "disabled"}>${icon("copy")}复制</button>${launchCommand ? `<button class="button button-small" data-action="copy" data-value="${escapeHtml(launchCommand)}" data-label="SSH 命令">${icon("copy")}SSH 命令</button>` : ""}${rdpAppID ? `<button class="button button-small" data-action="download-rdp" data-id="${escapeHtml(rdpAppID)}">${icon("external")}RDP 文件</button>` : ""}<button class="button button-small" data-action="edit-tunnel" data-id="${escapeHtml(id)}">编辑</button><button class="button button-small" data-action="toggle-tunnel" data-id="${escapeHtml(id)}">${enabled ? "停用" : "启用"}</button><button class="button button-small" data-action="go-diagnostics" data-id="${escapeHtml(id)}">${icon("pulse")}状态监测</button><button class="button button-small button-danger" data-action="delete-tunnel" data-id="${escapeHtml(id)}">删除</button>`;
  }

  function renderTunnelCollection(tunnels, includeEmptyAction = true) {
    const resource = state.resources.tunnels;
    if (resource.loading) return loadingBlock("正在读取访问通道");
    if (resource.error) return errorBanner(resource.error, "refresh-tunnels");
    if (!tunnels.length) return emptyState("tunnels", state.tunnelQuery ? "没有匹配的访问通道" : "暂无访问通道", state.tunnelQuery ? "请更换搜索关键词。" : "可创建 HTTP 网站入口或通用 TCP 原生客户端入口。", includeEmptyAction && !state.tunnelQuery ? `<button class="button button-secondary" data-action="new-tunnel">${icon("plus")}创建访问通道</button>` : "");
    const rows = tunnels.map((tunnel) => {
      const device = deviceFor(tunnel);
      const id = tunnelId(tunnel);
      const desired = get(tunnel, "desired_revision", "desiredRevision");
      const observed = get(tunnel, "observed_revision", "observedRevision");
      return `<tr data-tunnel-id="${escapeHtml(id)}"><td><div class="cell-stack"><strong>${escapeHtml(valueOrMissing(get(tunnel, "name")))}</strong><small>${escapeHtml(tunnelType(tunnel).toUpperCase())}</small>${tunnelAddressMarkup(tunnel)}</div></td><td><div class="cell-stack"><strong>${escapeHtml(valueOrMissing(get(device, "name")))}</strong><small>${escapeHtml(formatHostPort(get(tunnel, "local_ip", "localIP"), get(tunnel, "local_port", "localPort")))}</small><small>要求 ${escapeHtml(valueOrMissing(desired))} / 实际 ${escapeHtml(valueOrMissing(observed))}</small></div></td><td>${tunnelStatus(tunnel)}</td><td><div class="row-actions">${tunnelActionButtons(tunnel)}</div></td></tr>`;
    }).join("");
    const cards = tunnels.map((tunnel) => {
      const device = deviceFor(tunnel);
      const id = tunnelId(tunnel);
      return `<article class="data-card" data-tunnel-id="${escapeHtml(id)}"><div class="data-card-top"><div class="cell-stack"><strong>${escapeHtml(valueOrMissing(get(tunnel, "name")))}</strong>${tunnelAddressMarkup(tunnel)}</div>${tunnelStatus(tunnel)}</div><div class="data-card-meta"><div><span>所属设备</span><strong>${escapeHtml(valueOrMissing(get(device, "name")))}</strong></div><div><span>协议 / 本地服务</span><strong>${escapeHtml(tunnelType(tunnel).toUpperCase())} · ${escapeHtml(formatHostPort(get(tunnel, "local_ip", "localIP"), get(tunnel, "local_port", "localPort")))}</strong></div><div><span>配置版本</span><strong>要求 ${escapeHtml(valueOrMissing(get(tunnel, "desired_revision")))} / 实际 ${escapeHtml(valueOrMissing(get(tunnel, "observed_revision")))}</strong></div></div><div class="data-card-actions">${tunnelActionButtons(tunnel)}</div></article>`;
    }).join("");
    return `<div class="table-wrap desktop-data-table"><table class="data-table tunnel-table"><thead><tr><th>通道与公网入口</th><th>远程归属 / 本地服务</th><th>状态</th><th style="text-align:right">操作</th></tr></thead><tbody>${rows}</tbody></table></div><div class="mobile-data-list">${cards}</div>`;
  }

  function normalizeDomain(value) {
    const raw = String(value || "").trim().toLowerCase();
    if (!raw) throw new Error("请输入公网域名或 IP。");
    if (raw.includes("://") || /[\s/?#@]/.test(raw)) throw new Error("公网地址不能包含协议、凭据、路径、查询参数或片段。");
    const entry = publicEntryParts(raw);
    const host = entry.host.replace(/\.$/, "");
    if (!host || host.length > 253) throw new Error("公网主机名格式无效。");
    if (entry.explicitColon && (!/^\d+$/.test(entry.portText) || !Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535)) throw new Error("公网端口必须是 1–65535 的整数。");
    if (!validIP(host)) {
      const labels = host.split(".");
      if (labels.some((label) => !label || label.length > 63 || label.startsWith("-") || label.endsWith("-") || !/^[a-z0-9-]+$/.test(label))) throw new Error("公网域名格式无效，请输入域名、IP 或 IP:端口。");
    }
    if (host.includes(":")) return entry.port ? `[${host}]:${entry.port}` : `[${host}]`;
    return entry.port ? `${host}:${entry.port}` : host;
  }

  function validIP(value) {
    const ip = String(value || "").trim();
    const parts = ip.split(".");
    if (parts.length === 4 && parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)) return ip;
    if (ip.includes(":") && /^[0-9a-fA-F:]+$/.test(ip)) {
      try { Reflect.construct(URL, [`http://[${ip}]`]); return ip.toLowerCase(); } catch (_) { /* 后续统一报错 */ }
    }
    return null;
  }

  function validateTunnelDraft(draft) {
    const errors = {};
    if (!draft.device_id) errors.device_id = "请选择归属设备。";
    if (!draft.name.trim()) errors.name = "请输入通道名称。";
    else if ([...draft.name.trim()].length > 64) errors.name = "通道名称不能超过 64 个字符。";
    if (!validIP(draft.local_ip)) errors.local_ip = "请输入有效的 IPv4 或 IPv6 地址。";
    const port = Number(draft.local_port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) errors.local_port = "本地端口必须是 1–65535 的整数。";
    if (draft.type === "tcp") {
      draft.custom_domain = "";
      if (String(draft.remote_port || "").trim()) {
        const remotePort = Number(draft.remote_port);
        if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) errors.remote_port = "公网端口必须是 1–65535 的整数。";
        const device = state.devices.find((item) => deviceId(item) === draft.device_id);
        const range = get(relayFor(device), "remote_port_range") || {};
        if (!errors.remote_port && range.start && (remotePort < range.start || remotePort > range.end)) errors.remote_port = `指定端口必须位于设备池 ${range.start}–${range.end}。`;
      }
      if (draft.template_id === "ssh") {
        draft.template_version = "1";
        if (draft.username_hint && (!/^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(draft.username_hint) || [...draft.username_hint].length > 64)) errors.username_hint = "用户名仅支持字母、数字、点、下划线和连字符，不能以点或连字符开头。";
      }
      if (draft.template_id === "rdp") {
        draft.template_version = "1";
        if (!draft.display_mode) draft.display_mode = "windowed";
        if (!["windowed", "fullscreen"].includes(draft.display_mode)) errors.display_mode = "请选择窗口或全屏模式。";
        if (draft.username_hint && (/[\x00-\x1F\x7F]/.test(draft.username_hint) || draft.username_hint.trim() !== draft.username_hint || [...draft.username_hint].length > 64)) errors.username_hint = "RDP 用户名不能包含控制字符、换行或首尾空白。";
      }
    } else {
      try { draft.custom_domain = normalizeDomain(draft.custom_domain); }
      catch (error) { errors.custom_domain = error.message; }
    }
    return errors;
  }

  function fieldError(key) {
    return state.tunnelFieldErrors[key] ? `<p class="field-error" id="error-${key}">${escapeHtml(state.tunnelFieldErrors[key])}</p>` : "";
  }

  function tunnelPreview() {
    const draft = state.tunnelDraft;
    const device = state.devices.find((item) => deviceId(item) === draft.device_id) || state.devices[0];
    const relay = relayFor(device);
    if (draft.type === "tcp") {
      const remotePort = String(draft.remote_port || "").trim() || "自动分配";
      let host = "中转主机";
      try { host = new URL(state.baseURL).hostname; } catch (_) { /* 配置未完成 */ }
      return `${host.includes(":") ? `[${host}]` : host}:${remotePort} · 原生 TCP 客户端`;
    }
    const port = get(relay, "vhost_http_port", "vhostHTTPPort", "vhostHttpPort");
    let normalized = "";
    try { normalized = normalizeDomain(draft.custom_domain); } catch (_) { /* 输入尚未完整 */ }
    const entry = publicEntryParts(normalized);
    const previewPort = entry.port || port;
    const previewHost = entry.host.includes(":") ? `[${entry.host}]` : entry.host;
    return normalized && previewPort ? `http://${previewHost}:${previewPort}` : "填写域名或 IP 后生成公网入口";
  }

  function renderTemplateFields(draft, editing) {
    if (draft.type !== "tcp") return "";
    let specific = "";
    if (["ssh", "rdp"].includes(draft.template_id)) {
      const label = draft.template_id === "rdp" ? "RDP 域用户名或 UPN 提示" : "SSH 用户名提示";
      const placeholder = draft.template_id === "rdp" ? "例如 HOME\\alice 或 alice@example.com" : "例如 root 或 nas-admin";
      specific += `<div class="field full"><label for="username-hint">${label}</label><input id="username-hint" name="username_hint" data-draft="username_hint" maxlength="64" value="${escapeHtml(draft.username_hint)}" placeholder="${placeholder}" aria-invalid="${!!state.tunnelFieldErrors.username_hint}"><p class="field-help">只保存连接提示，不保存目标密码或私钥。</p>${fieldError("username_hint")}</div>`;
    }
    if (draft.template_id === "rdp") {
      specific += `<div class="field full"><label for="display-mode">显示模式</label><select id="display-mode" name="display_mode" data-draft="display_mode"><option value="windowed" ${draft.display_mode !== "fullscreen" ? "selected" : ""}>窗口模式 · 1920×1080</option><option value="fullscreen" ${draft.display_mode === "fullscreen" ? "selected" : ""}>全屏模式</option></select></div>`;
    }
    return `<div class="field full"><label for="tunnel-template">访问模板</label><select id="tunnel-template" name="template_id" data-draft="template_id" ${editing ? "disabled" : ""}><option value="" ${!draft.template_id ? "selected" : ""}>通用 TCP</option><option value="ssh" ${draft.template_id === "ssh" ? "selected" : ""}>SSH · 原生 OpenSSH</option><option value="rdp" ${draft.template_id === "rdp" ? "selected" : ""}>RDP · Windows 远程桌面</option></select>${editing ? `<input type="hidden" name="template_id" value="${escapeHtml(draft.template_id)}">` : ""}</div>${specific}`;
  }

  function renderTunnelForm() {
    if (!state.showTunnelForm) return "";
    const draft = state.tunnelDraft;
    const editing = Boolean(state.editingTunnelId);
    const selectableDevices = editing ? state.devices : activeDevices();
    if (!draft.device_id && selectableDevices.length) draft.device_id = deviceId(selectableDevices[0]);
    const device = state.devices.find((item) => deviceId(item) === draft.device_id) || selectableDevices[0];
    const range = get(relayFor(device), "remote_port_range") || {};
    const preview = tunnelPreview();
    const protocolFields = draft.type === "tcp"
      ? `<div class="field full"><label for="remote-port">公网 TCP 端口</label><input id="remote-port" name="remote_port" data-draft="remote_port" inputmode="numeric" type="number" min="1" max="65535" value="${escapeHtml(draft.remote_port)}" placeholder="留空自动分配" aria-invalid="${!!state.tunnelFieldErrors.remote_port}"><p class="field-help">设备可用池：${escapeHtml(valueOrMissing(range.start))}–${escapeHtml(valueOrMissing(range.end))}。留空自动选择，指定端口发生竞争时最多一条成功。</p>${fieldError("remote_port")}</div><div class="alert-banner alert-info">${icon("info")}<div class="alert-body"><strong>原生 TCP 公开入口</strong><p>目标服务自行负责身份认证。需要云桥成员级鉴权时，应使用后续私有访问客户端，而不是裸公网 TCP。</p></div></div>`
      : `<div class="field full"><label for="custom-domain">公网地址（域名或 IP，可选端口）</label><input id="custom-domain" name="custom_domain" data-draft="custom_domain" value="${escapeHtml(draft.custom_domain)}" placeholder="app.example.com 或 203.0.113.10:37001" autocomplete="off" spellcheck="false" aria-invalid="${!!state.tunnelFieldErrors.custom_domain}" required><p class="field-help">显式端口使用该设备的 HTTP 监听。未填端口时使用分配的 vhost_http_port。</p>${fieldError("custom_domain")}</div>`;
    const templateFields = renderTemplateFields(draft, editing);
    return `<div class="dialog-header"><div><h2 id="dialog-title">${editing ? "编辑访问通道" : "新建访问通道"}</h2><p>${editing ? "协议保持不变，保存后生成新配置版本" : "选择 HTTP 网站入口或通用 TCP 入口"}</p></div></div><form id="tunnel-form" novalidate><div class="dialog-body"><input type="hidden" name="operation_id" value="${escapeHtml(draft.operation_id)}">
      <div class="tunnel-form-split"><section class="tunnel-public-zone" aria-label="公网设置"><div class="tunnel-zone-heading"><span class="zone-label">公网设置</span></div><div class="field full"><label for="tunnel-type">通道类型</label><select id="tunnel-type" name="type" data-draft="type" ${editing ? "disabled" : ""}><option value="http" ${draft.type === "http" ? "selected" : ""}>HTTP 网站 / Web 服务</option><option value="tcp" ${draft.type === "tcp" ? "selected" : ""}>通用 TCP / SSH / RDP</option></select>${editing ? `<input type="hidden" name="type" value="${escapeHtml(draft.type)}">` : ""}</div><div class="field full"><label for="tunnel-name">通道名称</label><input id="tunnel-name" name="name" data-draft="name" maxlength="64" value="${escapeHtml(draft.name)}" aria-invalid="${!!state.tunnelFieldErrors.name}" required>${fieldError("name")}</div>${templateFields}${protocolFields}<div class="field full"><span class="zone-label">入口预览</span><span class="code-value" id="public-preview">${escapeHtml(preview)}</span></div></section><aside class="tunnel-local-zone" aria-label="设备与本地配置"><div class="tunnel-zone-heading"><span class="zone-label">远程归属与本地配置</span>${icon("device")}</div><div class="field full"><label for="tunnel-device">归属设备</label><select id="tunnel-device" name="device_id" data-draft="device_id" aria-invalid="${!!state.tunnelFieldErrors.device_id}" ${editing || !selectableDevices.length ? "disabled" : ""}><option value="">请选择设备</option>${selectableDevices.map((item) => `<option value="${escapeHtml(deviceId(item))}" ${draft.device_id === deviceId(item) ? "selected" : ""}>${escapeHtml(valueOrMissing(get(item, "name")))} · ${escapeHtml(deviceId(item))}</option>`).join("")}</select>${editing ? `<input type="hidden" name="device_id" value="${escapeHtml(draft.device_id)}">` : ""}${!editing && !selectableDevices.length ? '<p class="field-help">当前没有可绑定设备，请先添加并绑定一台未撤销设备。</p>' : ''}${fieldError("device_id")}</div><div class="field full"><label for="local-ip">本地 IP</label><input id="local-ip" name="local_ip" data-draft="local_ip" value="${escapeHtml(draft.local_ip)}" placeholder="127.0.0.1 或 ::1" aria-invalid="${!!state.tunnelFieldErrors.local_ip}" required>${fieldError("local_ip")}</div><div class="field full"><label for="local-port">本地端口</label><input id="local-port" name="local_port" data-draft="local_port" type="number" min="1" max="65535" value="${escapeHtml(draft.local_port)}" placeholder="8080" aria-invalid="${!!state.tunnelFieldErrors.local_port}" required>${fieldError("local_port")}</div><div class="field full"><label for="tunnel-note">备注</label><textarea id="tunnel-note" name="note" data-draft="note" rows="3" placeholder="用途或目标客户端提示">${escapeHtml(draft.note)}</textarea></div></aside></div>
      ${state.tunnelFormError ? `<div class="form-message" id="tunnel-form-error" role="alert">${formError(state.tunnelFormError)}</div>` : ""}</div><div class="dialog-footer"><button class="button" type="button" data-action="cancel-tunnel">取消</button><button class="button button-primary ${state.tunnelSubmitting ? "button-loading" : ""}" id="create-tunnel-submit" type="submit" ${state.tunnelSubmitting || !state.devices.length ? "disabled" : ""}>${icon(state.tunnelSubmitting ? "refresh" : "plus")}${state.tunnelSubmitting ? "正在保存" : (editing ? "保存修改" : "创建访问通道")}</button></div></form>`;
  }

  function renderApps() {
    const resource = state.resources.apps;
    const query = state.appQuery.trim().toLowerCase();
    const apps = state.apps.filter((app) => {
      const channel = app.channel || {};
      const device = deviceFor(channel);
      const matchesDevice = !state.appDevice || get(channel, "device_id") === state.appDevice;
      return matchesDevice && (!query || `${get(app, "name")} ${get(app, "template_id")} ${get(app, "launch_kind")} ${get(device, "name")}`.toLowerCase().includes(query));
    });
    let content;
    if (resource.loading) content = loadingBlock("正在读取应用中心");
    else if (resource.error) content = errorBanner(resource.error, "refresh-apps");
    else if (!apps.length) content = emptyState("route", state.apps.length ? "没有匹配的应用" : "暂无应用", state.apps.length ? "请调整搜索或设备筛选。" : "从 Web、TCP、SSH 或 RDP 模板创建第一个应用。", `<button class="button button-primary" data-action="new-tunnel">${icon("plus")}新建应用</button>`);
    else content = `<div class="mobile-data-list app-library">${apps.map((app) => {
      const channel = app.channel || {};
      const device = deviceFor(channel);
      const kind = String(get(app, "launch_kind") || "endpoint");
      const launchLabel = ({ browser: "浏览器打开", endpoint: "复制地址", command: "复制 SSH 命令", file: "下载 RDP 文件" })[kind] || "查看入口";
      const favorite = boolValue(get(app, "favorite"));
      const verifiedAt = get(channel, "verified_at", "verifiedAt");
      return `<article class="data-card app-card" data-app-id="${escapeHtml(app.id)}"><div class="data-card-top"><div class="cell-primary"><span class="service-icon">${icon("route")}</span><div><strong>${escapeHtml(valueOrMissing(get(app, "name")))}</strong><small>${escapeHtml(String(get(app, "template_id") || "tcp").toUpperCase())} · ${escapeHtml(valueOrMissing(get(device, "name")))}</small></div></div><button class="icon-button" data-action="favorite-app" data-id="${escapeHtml(app.id)}" aria-label="${favorite ? "取消收藏" : "收藏"}">${favorite ? "★" : "☆"}</button></div><div class="data-card-meta"><div><span>访问方式</span><strong>${escapeHtml(launchLabel)}</strong></div><div><span>配置版本</span><strong>要求 ${escapeHtml(valueOrMissing(get(channel, "desired_revision")))} / 实际 ${escapeHtml(valueOrMissing(get(channel, "observed_revision")))}</strong></div><div><span>最近验证</span><strong>${escapeHtml(verifiedAt ? formatDate(verifiedAt) : "未外部验证")}</strong></div></div><div class="data-card-actions"><button class="button button-primary button-small" data-action="launch-app" data-id="${escapeHtml(app.id)}">${icon("external")}${escapeHtml(launchLabel)}</button><button class="button button-small" data-action="edit-app" data-id="${escapeHtml(app.id)}">编辑</button><button class="button button-small" data-action="go-diagnostics" data-id="${escapeHtml(tunnelId(channel))}">${icon("pulse")}诊断</button></div><p class="field-help">启动只执行当前授权的入口动作，不把缺少外部证据描述为可用。</p></article>`;
    }).join("")}</div>`;
    return `<section>${pageHeading("应用中心", "统一查找、收藏和启动远程资源", `<button class="button" data-action="refresh-apps">${icon("refresh")}刷新</button><button class="button button-primary" data-action="new-tunnel">${icon("plus")}新建应用</button>`)}<div class="filter-bar"><div class="search-field">${icon("search")}<input id="app-search" type="search" placeholder="搜索名称、类型或设备" value="${escapeHtml(state.appQuery)}" aria-label="搜索应用"></div><select id="app-device-filter" aria-label="按设备筛选"><option value="">全部设备</option>${state.devices.map((device) => `<option value="${escapeHtml(deviceId(device))}" ${state.appDevice === deviceId(device) ? "selected" : ""}>${escapeHtml(valueOrMissing(get(device, "name")))}</option>`).join("")}</select></div>${content}</section>`;
  }

  function renderTunnels() {
    const query = state.tunnelQuery.trim().toLowerCase();
    const tunnels = state.tunnels.filter((tunnel) => !query || `${get(tunnel, "name") || ""} ${get(tunnel, "custom_domain", "customDomain") || ""} ${get(tunnel, "local_ip", "localIP") || ""} ${get(tunnel, "local_port", "localPort") || ""}`.toLowerCase().includes(query));
    return `<section>${pageHeading("访问通道", "", `<button class="button" data-action="refresh-tunnels">${icon("refresh")}刷新</button><button class="button button-primary" data-action="new-tunnel">${icon("plus")}新建访问通道</button>`)}
      ${state.notice ? `<div class="alert-banner alert-${state.notice.tone}" role="status">${icon(state.notice.tone === "success" ? "check" : "info")}<div class="alert-body"><strong>${escapeHtml(state.notice.title)}</strong><p>${escapeHtml(state.notice.message)}</p></div></div>` : ""}
      <div class="filter-bar"><div class="search-field">${icon("search")}<input id="tunnel-search" type="search" placeholder="搜索名称、域名、IP 或端口" value="${escapeHtml(state.tunnelQuery)}" aria-label="搜索访问通道"></div></div><section class="panel">${renderTunnelCollection(tunnels)}</section></section>`;
  }

  function renderDeviceCollection() {
    const resource = state.resources.devices;
    if (resource.loading) return loadingBlock("正在读取设备");
    if (resource.error) return errorBanner(resource.error, "refresh-devices");
    if (!state.devices.length) return emptyState("device", "尚未绑定设备", "生成一次性绑定材料，再在连接端提交 manager_url、enrollment_id 和 secret。", `<button class="button button-primary" data-action="add-device">${icon("plus")}生成绑定材料</button>`);
    const rows = state.devices.map((device) => {
      const id = deviceId(device);
      const relay = relayFor(device);
      const desired = get(device, "desired_revision", "desiredRevision");
      const observed = get(device, "observed_revision", "observedRevision");
      const stale = desired !== undefined && observed !== undefined && Number(desired) !== Number(observed);
      const revoked = boolValue(get(device, "revoked")) || ["revoked", "removed"].includes(String(get(device, "status") || "").toLowerCase());
      return `<tr><td><div class="cell-primary"><span class="service-icon">${icon("device")}</span><div><strong>${escapeHtml(valueOrMissing(get(device, "name")))}</strong><small>${escapeHtml(id || "设备 ID 未提供")} · ${escapeHtml(valueOrMissing(get(device, "platform")))} ${escapeHtml(valueOrMissing(get(device, "arch")))}</small></div></div></td><td>${managementStatus(device)}</td><td><div class="cell-stack"><strong>${escapeHtml(valueOrMissing(get(relay, "relay_instance_id", "relayInstanceId", "id")))}</strong><small class="numeric">bind ${escapeHtml(valueOrMissing(get(relay, "bind_port", "bindPort")))} · HTTP ${escapeHtml(valueOrMissing(get(relay, "vhost_http_port", "vhostHTTPPort", "vhostHttpPort")))}</small></div></td><td><div class="cell-stack"><strong class="numeric">要求 ${escapeHtml(valueOrMissing(desired))} / 实际 ${escapeHtml(valueOrMissing(observed))}</strong><small>${desired === undefined || observed === undefined ? "版本信息不完整" : (stale ? "等待实际生效" : "版本一致")}</small></div></td><td><div class="row-actions"><button class="button button-small" data-action="device-status" data-id="${escapeHtml(id)}">${icon("pulse")}状态监测</button><button class="button button-small button-danger" data-action="revoke-device" data-id="${escapeHtml(id)}" ${revoked ? "disabled" : ""}>${icon("stop")}撤销</button>${revoked ? `<button class="button button-small button-danger" data-action="delete-device" data-id="${escapeHtml(id)}">${icon("close")}删除</button>` : ""}</div></td></tr>`;
    }).join("");
    const cards = state.devices.map((device) => {
      const id = deviceId(device);
      const relay = relayFor(device);
      const desired = get(device, "desired_revision", "desiredRevision");
      const observed = get(device, "observed_revision", "observedRevision");
      const revoked = boolValue(get(device, "revoked")) || ["revoked", "removed"].includes(String(get(device, "status") || "").toLowerCase());
      return `<article class="data-card"><div class="data-card-top"><div class="cell-primary"><span class="service-icon">${icon("device")}</span><div><strong>${escapeHtml(valueOrMissing(get(device, "name")))}</strong><small>${escapeHtml(valueOrMissing(get(device, "platform")))} ${escapeHtml(valueOrMissing(get(device, "arch")))}</small></div></div>${managementStatus(device)}</div><div class="data-card-meta"><div><span>设备 ID</span><strong class="code-value">${escapeHtml(id || "未提供")}</strong></div><div><span>专属实例</span><strong>${escapeHtml(valueOrMissing(get(relay, "relay_instance_id", "relayInstanceId", "id")))}</strong></div><div><span>专属端口</span><strong>bind ${escapeHtml(valueOrMissing(get(relay, "bind_port", "bindPort")))} · HTTP ${escapeHtml(valueOrMissing(get(relay, "vhost_http_port", "vhostHTTPPort", "vhostHttpPort")))}</strong></div><div><span>配置版本</span><strong>要求 ${escapeHtml(valueOrMissing(desired))} / 实际 ${escapeHtml(valueOrMissing(observed))}</strong></div></div><div class="data-card-actions"><button class="button button-small" data-action="device-status" data-id="${escapeHtml(id)}">${icon("pulse")}状态监测</button><button class="button button-small button-danger" data-action="revoke-device" data-id="${escapeHtml(id)}" ${revoked ? "disabled" : ""}>${icon("stop")}撤销设备</button>${revoked ? `<button class="button button-small button-danger" data-action="delete-device" data-id="${escapeHtml(id)}">${icon("close")}删除</button>` : ""}</div></article>`;
    }).join("");
    return `<div class="table-wrap desktop-data-table"><table class="device-table"><thead><tr><th>设备</th><th>管理状态</th><th>专属实例与端口</th><th>配置版本</th><th style="text-align:right">操作</th></tr></thead><tbody>${rows}</tbody></table></div><div class="mobile-data-list">${cards}</div>`;
  }

  function renderDevices() {
    return `<section>${pageHeading("设备管理", "", `<button class="button" data-action="refresh-devices">${icon("refresh")}刷新</button><button class="button button-primary" data-action="add-device">${icon("plus")}添加设备</button>`)}${state.notice ? `<div class="alert-banner alert-${state.notice.tone}" role="status">${icon(state.notice.tone === "success" ? "check" : "info")}<div class="alert-body"><strong>${escapeHtml(state.notice.title)}</strong><p>${escapeHtml(state.notice.message)}</p></div></div>` : ""}<section class="panel">${renderDeviceCollection()}</section></section>`;
  }

  const diagnosticDefinitions = [
    { key: "local_service", title: "本地服务", subtitle: "确认应用本身可以响应", source: "连接端 Agent · 本机服务探测" },
    { key: "connector", title: "本地连接器", subtitle: "检查连接端与 frpc 管理状态", source: "连接端 Agent · loopback Admin / 状态上报" },
    { key: "relay_instance", title: "设备专属 frps 实例", subtitle: "检查实例进程、TLS 与数据面连接", source: "管理中心 · 专属实例进程 / Server Plugin" },
    { key: "registration", title: "通道注册", subtitle: "确认 HTTP 代理已注册到对应实例", source: "连接端状态 + 专属实例对账" },
    { key: "public_access", title: "公网入口", subtitle: "从独立外部视角验证实际访问", source: "独立外部探测点 · 未提供时保持未验证" },
  ];

  function diagnosticItems() {
    const result = state.dialog?.type === "channelStatus" ? state.dialog.result : null;
    const items = asList(result, ["stages", "results", "diagnostics", "items"]);
    return diagnosticDefinitions.map((definition, index) => {
      const item = items.find((entry, itemIndex) => Number(get(entry, "stage", "index")) === index + 1 || get(entry, "key", "id") === definition.key || (!get(entry, "stage", "index", "key", "id") && itemIndex === index));
      return { definition, item: item || null };
    });
  }

  function diagnosticChecks(item) {
    return asList(item, ["results"]).map((result) => get(result, "check")).filter((check) => check && typeof check === "object");
  }

  function diagnosticSource(item) {
    const direct = get(item, "source", "collector");
    const nested = diagnosticChecks(item).flatMap((check) => [get(check, "source"), get(check, "observer")]).filter(Boolean);
    return [...new Set([direct, ...nested].filter(Boolean))].join(" · ");
  }

  function diagnosticEvidence(item) {
    const direct = get(item, "evidence", "proof", "observation");
    const nested = diagnosticChecks(item).map((check) => {
      const evidence = get(check, "evidence");
      if (!evidence || typeof evidence !== "object") return "";
      return Object.entries(evidence).map(([key, value]) => `${key}: ${value}`).join("\n");
    }).filter(Boolean).join("\n");
    return [direct, nested].filter(Boolean).join("\n") || "未提供证据";
  }

  function diagnosticAction(item) {
    return get(item, "action", "remediation", "recommendation") || diagnosticChecks(item).map((check) => get(check, "next_action", "nextAction")).filter(Boolean)[0] || "";
  }

  function diagnosticDetail(item) {
    const direct = get(item, "message", "detail", "summary");
    if (direct) return direct;
    const checks = diagnosticChecks(item);
    const code = checks.map((check) => get(check, "error_code", "errorCode")).filter(Boolean)[0];
    if (code) return `错误码：${code}`;
    return item ? `后端状态：${statusText(get(item, "status", "state", "result"))}` : "尚未执行或后端未返回该段结果";
  }

  function diagnosticTone(item, index) {
    if (!item) return { tone: "pending", label: "未验证", icon: "clock" };
    const status = String(get(item, "status", "state", "result") || "").toLowerCase();
    let tone = "pending";
    let label = status || "未验证";
    if (["pass", "passed", "ok", "success", "healthy", "running", "reachable", "verified"].includes(status)) { tone = "complete"; label = "已通过"; }
    else if (["error", "fail", "failed", "failure", "unreachable", "timeout", "unhealthy"].includes(status)) { tone = "error"; label = "需要处理"; }
    else if (["warning", "degraded", "partial", "stale"].includes(status)) { tone = "warning"; label = "需要注意"; }
    else if (["pending", "skipped", "not_run", "unverified", "unknown"].includes(status)) label = "未验证";
    if (index === 4 && tone === "complete") {
      const source = diagnosticSource(item);
      const externalEvidence = boolValue(get(item, "external_probe", "externalProbe", "verified")) || /外部|external/i.test(source) || diagnosticChecks(item).some((check) => boolValue(get(check, "external_probe", "externalProbe", "verified")));
      if (!externalEvidence) return { tone: "pending", label: "未验证 · 无外部探测证据", icon: "clock" };
    }
    return { tone, label, icon: tone === "complete" ? "check" : (tone === "error" ? "error" : (tone === "warning" ? "warning" : "clock")) };
  }

  function renderDiagnosticStages() {
    return diagnosticItems().map(({ definition, item }, index) => {
      const stageNumber = index + 1;
      const status = diagnosticTone(item, stageNumber - 1);
      const expanded = state.expandedStages.has(stageNumber) || status.tone === "error";
      const detail = diagnosticDetail(item);
      const evidence = diagnosticEvidence(item);
      const source = diagnosticSource(item) || definition.source;
      const action = diagnosticAction(item);
      return `<li class="stage ${status.tone} ${expanded ? "expanded" : ""}"><span class="stage-marker">${icon(status.icon)}</span><div class="stage-card"><button class="stage-toggle" data-action="toggle-stage" data-stage="${stageNumber}" aria-expanded="${expanded}" aria-controls="stage-evidence-${stageNumber}"><div class="stage-heading"><strong>${escapeHtml(definition.title)}</strong><small>${escapeHtml(definition.subtitle)}</small></div>${statusPill(status.tone === "complete" ? "success" : (status.tone === "pending" ? "neutral" : status.tone), status.label, status.icon)}${icon("chevron")}</button>${expanded ? `<div class="stage-evidence" id="stage-evidence-${stageNumber}"><dl class="evidence-box"><dt>检测结果</dt><dd>${escapeHtml(detail)}</dd><dt>证据</dt><dd>${escapeHtml(evidence)}</dd><dt>采集来源</dt><dd>${escapeHtml(source)}</dd>${action ? `<dt>建议动作</dt><dd>${escapeHtml(action)}</dd>` : ""}</dl></div>` : ""}</div></li>`;
    }).join("");
  }

  function renderSettings() {
    return `<section>${pageHeading("设置", "工作区操作", "")}${state.healthError ? errorBanner(state.healthError, "refresh-health") : ""}<section class="panel settings-actions-panel"><div class="settings-actions"><button class="button" data-action="refresh-health">${icon("refresh")}刷新状态</button><button class="button" data-action="toggle-theme">${icon(document.documentElement.dataset.theme === "dark" ? "sun" : "moon")}切换主题</button><button class="button button-danger" data-action="logout">${icon("logout")}退出登录</button></div></section></section>`;
  }

  function render() {
    if (!state.token || appShell.hidden) { renderHealth(); return; }
    document.querySelectorAll(".nav-item").forEach((button) => {
      const active = button.dataset.route === state.route;
      button.classList.toggle("active", active);
      if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
    });
    const count = document.querySelector("#tunnel-nav-count");
    count.hidden = !state.resources.tunnels.loaded;
    count.textContent = String(state.tunnels.length);
    document.querySelector("#current-route-name").textContent = routeNames[state.route];
    document.title = `${routeNames[state.route]} · 云桥管理中心`;
    const views = { dashboard: renderDashboard, apps: renderApps, tunnels: renderTunnels, devices: renderDevices, settings: renderSettings };
    main.innerHTML = views[state.route]();
    renderHealth();
  }

  function goRoute(route, focus = true) {
    if (!allowedRoutes.includes(route)) return;
    state.route = route;
    state.notice = null;
    history.replaceState(null, "", `#${route}`);
    closeMobileNav(false);
    render();
    if (focus) main.focus({ preventScroll: true });
  }

  function openTunnelForm(tunnel = null) {
    if (!state.devices.length && !state.resources.devices.loading) loadResource("devices");
    state.editingTunnelId = tunnel ? tunnelId(tunnel) : null;
    state.tunnelDraft = tunnel ? {
      ...newTunnelDraft(),
      device_id: String(get(tunnel, "device_id", "deviceId") || ""),
      name: String(get(tunnel, "name") || ""),
      type: tunnelType(tunnel),
      local_ip: String(get(tunnel, "local_ip", "localIP") || "127.0.0.1"),
      local_port: String(get(tunnel, "local_port", "localPort") || ""),
      custom_domain: String(get(tunnel, "custom_domain", "customDomain") || ""),
      remote_port: String(get(tunnel, "remote_port", "remotePort") || ""),
      note: String(get(tunnel, "note") || ""),
      template_id: String(get(tunnel, "template_id") || ""),
      template_version: String(get(tunnel, "template_version") || ""),
      username_hint: String(get(tunnel, "username_hint") || ""),
      display_mode: String(get(tunnel, "display_mode") || ""),
      expected_revision: Number(get(tunnel, "desired_revision", "desiredRevision") || 0),
    } : newTunnelDraft();
    state.showTunnelForm = true;
    state.tunnelFormError = null;
    state.tunnelFieldErrors = {};
    openTaskDialog({ type: "tunnelForm" }, "#tunnel-name");
  }

  async function submitTunnel(form) {
    const data = new FormData(form);
    const previous = state.tunnelDraft;
    const draft = {
      ...previous,
      device_id: String(data.get("device_id") || ""),
      name: String(data.get("name") || "").trim(),
      type: String(data.get("type") || "http"),
      local_ip: String(data.get("local_ip") || "").trim(),
      local_port: String(data.get("local_port") || ""),
      custom_domain: String(data.get("custom_domain") || ""),
      remote_port: String(data.get("remote_port") || ""),
      note: String(data.get("note") || ""),
      template_id: String(data.get("template_id") || ""),
      template_version: String(previous.template_version || ""),
      username_hint: String(data.get("username_hint") || ""),
      display_mode: String(data.get("display_mode") || previous.display_mode || ""),
      operation_id: String(data.get("operation_id") || previous.operation_id || newOperationID()),
    };
    state.tunnelDraft = draft;
    state.tunnelFieldErrors = validateTunnelDraft(draft);
    state.tunnelFormError = null;
    if (Object.keys(state.tunnelFieldErrors).length) {
      renderDialog();
      const first = Object.keys(state.tunnelFieldErrors)[0];
      document.querySelector(`[data-draft="${first}"]`)?.focus();
      return;
    }
    const editing = Boolean(state.editingTunnelId);
    const device = state.devices.find((item) => deviceId(item) === draft.device_id);
    const expectedRevision = editing ? Number(previous.expected_revision || 0) : Number(get(device, "desired_revision", "desiredRevision") || 0);
    const body = {
      device_id: draft.device_id, name: draft.name, type: draft.type,
      local_ip: draft.local_ip, local_port: Number(draft.local_port),
      custom_domain: draft.custom_domain, note: draft.note,
      operation_id: draft.operation_id, expected_revision: expectedRevision,
    };
    if (draft.type === "tcp" && String(draft.remote_port || "").trim()) body.remote_port = Number(draft.remote_port);
    if (draft.template_id) {
      body.template_id = draft.template_id;
      body.template_version = draft.template_version || "1";
      body.username_hint = draft.username_hint;
      if (draft.template_id === "rdp") body.display_mode = draft.display_mode || "windowed";
    }
    state.tunnelSubmitting = true;
    renderDialog();
    try {
      const response = await apiRequest(editing ? `/api/v1/tunnels/${encodeURIComponent(state.editingTunnelId)}` : "/api/v1/tunnels", {
        method: editing ? "PUT" : "POST", body,
        headers: { "Idempotency-Key": draft.operation_id, "If-Match": String(expectedRevision) },
      });
      const saved = response?.channel || response?.channels?.find((item) => tunnelId(item) === state.editingTunnelId);
      if (editing && saved) {
        state.tunnels = state.tunnels.map((item) => tunnelId(item) === state.editingTunnelId ? { ...item, ...saved } : item);
      } else if (saved) {
        state.tunnels = [...state.tunnels, saved];
      }
      state.showTunnelForm = false;
      state.editingTunnelId = null;
      state.tunnelDraft = newTunnelDraft();
      state.notice = { tone: "success", title: editing ? "访问通道修改已保存" : "访问通道创建请求已成功", message: `后端已接受配置 revision ${Number(response?.revision || 0)}。配置生效与公网可达仍需分别验证。` };
      closeTaskDialog();
      state.route = "tunnels";
      history.replaceState(null, "", "#tunnels");
      render();
      showToast(editing ? "访问通道已更新" : "访问通道已创建", "配置成功与公网可达是两件事。" );
      await Promise.all([loadResource("tunnels"), loadResource("apps"), loadResource("audit"), loadResource("devices")]);
      render();
      document.querySelector("#tunnel-search")?.focus();
    } catch (error) {
      state.tunnelSubmitting = false;
      state.tunnelFormError = error;
      renderDialog();
      document.querySelector("#tunnel-form-error")?.setAttribute("tabindex", "-1");
      document.querySelector("#tunnel-form-error")?.focus();
    } finally {
      state.tunnelSubmitting = false;
      const button = document.querySelector("#create-tunnel-submit");
      if (button) {
        button.disabled = !state.devices.length;
        button.classList.remove("button-loading");
        button.innerHTML = `${icon("plus")}${editing ? "保存修改" : "创建访问通道"}`;
      }
    }
  }

  async function toggleAppFavorite(id) {
    const app = state.apps.find((item) => get(item, "id") === id);
    if (!app) return;
    const operation = newOperationID();
    try {
      const response = await apiRequest(`/api/v1/apps/${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: { "Idempotency-Key": operation },
        body: { favorite: !boolValue(app.favorite), operation_id: operation, expected_revision: Number(get(app.channel, "desired_revision") || 0) },
      });
      if (response?.app) state.apps = state.apps.map((item) => get(item, "id") === id ? response.app : item);
      await loadResource("apps");
      render();
    } catch (error) {
      showToast("收藏设置失败", errorDetails(error).message, "error");
    }
  }

  async function launchApplication(id) {
    const app = state.apps.find((item) => get(item, "id") === id);
    if (!app) return;
    try {
      const launch = await apiRequest(`/api/v1/apps/${encodeURIComponent(id)}/launch`, { method: "POST", body: {} });
      const kind = String(get(launch, "kind") || "");
      if (kind === "browser") {
        const opened = window.open(get(launch, "endpoint"), "_blank", "noopener,noreferrer");
        if (opened) opened.opener = null;
        else showToast("浏览器阻止了新窗口", "请允许当前管理中心打开新窗口。", "error");
      } else if (kind === "command") {
        await copyText(get(launch, "command"), "SSH 命令");
      } else if (kind === "file") {
        await downloadRDPLaunch(id, String(get(launch, "launch_token") || ""), String(get(launch, "file_url") || ""));
      } else {
        await copyText(get(launch, "endpoint"), "公网地址");
      }
    } catch (error) {
      showToast("应用启动失败", errorDetails(error).message, "error");
    }
  }

  async function toggleTunnel(id) {
    const tunnel = state.tunnels.find((item) => tunnelId(item) === id);
    if (!tunnel) return;
    const enabled = get(tunnel, "enabled") !== false;
    const action = enabled ? "disable" : "enable";
    const operation = newOperationID();
    const revision = Number(get(tunnel, "desired_revision", "desiredRevision") || 0);
    try {
      await apiRequest(`/api/v1/tunnels/${encodeURIComponent(id)}/${action}`, {
        method: "POST", headers: { "Idempotency-Key": operation, "If-Match": String(revision) },
      });
      showToast(enabled ? "停用配置已提交" : "启用配置已提交", "页面将重新读取实际生效和外部验证状态。");
      await Promise.all([loadResource("tunnels"), loadResource("apps"), loadResource("devices"), loadMonitor()]);
    } catch (error) {
      showToast("状态变更失败", errorDetails(error).message, "error");
    }
  }

  async function deleteTunnel(id) {
    const tunnel = state.tunnels.find((item) => tunnelId(item) === id);
    if (!tunnel || !id) return;
    const name = valueOrMissing(get(tunnel, "name"));
    if (!window.confirm(`确定删除通道“${name}”吗？删除后将停止下发该代理配置。`)) return;
    try {
      await apiRequest(`/api/v1/tunnels/${encodeURIComponent(id)}`, { method: "DELETE", headers: { "Idempotency-Key": newOperationID(), "If-Match": String(Number(get(tunnel, "desired_revision", "desiredRevision") || 0)) } });
      if (state.editingTunnelId === id) {
        state.showTunnelForm = false;
        state.editingTunnelId = null;
        if (state.dialog?.type === "tunnelForm") closeTaskDialog();
      }
      showToast("访问通道已删除", "配置已从管理中心删除，是否已同步以设备实际生效状态为准。" );
      state.tunnels = state.tunnels.filter((item) => tunnelId(item) !== id);
      render();
      await Promise.all([loadResource("tunnels"), loadResource("apps"), loadResource("audit"), loadResource("devices")]);
      render();
    } catch (error) {
      showToast("删除失败", errorDetails(error).message, "error");
    }
  }

  function openTaskDialog(model, focusSelector) {
    state.dialog = model;
    if (!dialog.open) state.dialogReturnFocus = document.activeElement;
    state.dialogAbort = new AbortController();
    renderDialog();
    if (!dialog.open) dialog.showModal();
    window.setTimeout(() => dialogContent.querySelector(focusSelector)?.focus(), 0);
  }

  function closeTaskDialog() {
    if (state.dialog?.type === "tunnelForm") state.showTunnelForm = false;
    state.dialogAbort?.abort();
    state.dialogAbort = null;
    state.dialog = null;
    if (dialog.open) dialog.close();
    dialogContent.replaceChildren();
    dialog.querySelectorAll(".dialog-toast-region").forEach((region) => region.remove());
    if (state.dialogReturnFocus?.isConnected) state.dialogReturnFocus.focus();
    state.dialogReturnFocus = null;
  }

  function renderDialog() {
    const model = state.dialog;
    if (!model) return;
    if (model.type === "tunnelForm") {
      dialogContent.innerHTML = renderTunnelForm();
    } else if (model.type === "enrollment") {
      let body;
      if (model.enrollment) {
        const material = model.enrollment;
        const rows = [
          ["manager_url", "管理中心 HTTPS URL", get(material, "manager_url", "managerUrl")],
          ["enrollment_id", "enrollment_id", get(material, "enrollment_id", "enrollmentId")],
          ["secret", "一次性 secret", get(material, "secret")],
          ["expires_at", "expires_at", get(material, "expires_at", "expiresAt")],
        ];
        const missing = rows.filter((row) => !row[2]).length;
        const importBlob = [get(material, "manager_url", "managerUrl"), get(material, "enrollment_id", "enrollmentId"), get(material, "secret")].filter(Boolean).join("\n");
        body = `${missing ? `<div class="alert-banner">${icon("warning")}<div class="alert-body"><strong>API 响应缺少 ${missing} 个绑定字段</strong><p>缺失字段显示为“未提供”，不会用当前地址或随机值补齐。请修复后端契约后再绑定。</p></div></div>` : `<div class="alert-banner alert-success">${icon("check")}<div class="alert-body"><strong>一次性绑定材料已生成</strong><p>点击“一键复制接入材料”，再到连接端点击“一键导入”粘贴即可完成填写。秘密不会保存到 localStorage，也不会写入前端日志。</p></div></div>`}<div class="material-actions"><button class="button button-primary" data-action="copy" data-value="${escapeHtml(importBlob)}" data-label="接入材料（管理中心地址 + enrollment_id + secret）">${icon("copy")}一键复制接入材料</button></div><div class="material-list">${rows.map(([key, label, value]) => `<div class="material-value"><div class="field"><label for="material-${key}">${escapeHtml(label)}</label><input id="material-${key}" class="${key === "secret" ? "code-value" : ""}" readonly value="${escapeHtml(key === "expires_at" && value ? formatDate(value) : valueOrMissing(value))}"></div><button class="icon-button" data-action="copy" data-value="${escapeHtml(value || "")}" data-label="${escapeHtml(label)}" aria-label="复制 ${escapeHtml(label)}" ${value ? "" : "disabled"}>${icon("copy")}</button></div>`).join("")}</div>`;
      } else {
        body = `<div class="alert-banner alert-info">${icon("info")}<div class="alert-body"><strong>只通过真实 API 生成</strong><p>点击生成将发送 POST /api/v1/enrollments，请求体为 {}。不会在浏览器中伪造设备、端口或接入秘密。</p></div></div>${model.error ? `<div class="form-message" role="alert">${formError(model.error)}</div>` : ""}`;
      }
      dialogContent.innerHTML = `<div class="dialog-header"><h2 id="dialog-title">生成设备绑定材料</h2><p>将完整材料交给待绑定设备的连接端。</p></div><div class="dialog-body">${body}</div><div class="dialog-footer"><button class="button" data-action="close-dialog">${model.enrollment ? "关闭并清除内存材料" : "取消"}</button>${model.enrollment ? "" : `<button class="button button-primary ${model.loading ? "button-loading" : ""}" data-action="generate-enrollment" ${model.loading ? "disabled" : ""}>${icon(model.loading ? "refresh" : "key")}${model.loading ? "正在生成" : "生成一次性材料"}</button>`}</div>`;
    } else if (model.type === "deviceStatus") {
      const device = model.device;
      const relay = relayFor(device);
      const desired = get(device, "desired_revision", "desiredRevision");
      const observed = get(device, "observed_revision", "observedRevision");
      const facts = [
        ["设备", valueOrMissing(get(device, "name"))],
        ["管理状态", valueOrMissing(get(device, "management_state", "managementState", "management_status", "managementStatus"))],
        ["专属实例", valueOrMissing(get(relay, "relay_instance_id", "relayInstanceId", "id"))],
        ["实例状态", statusText(get(relay, "engine_state", "engineState"))],
        ["配置要求 / 实际", `${valueOrMissing(desired)} / ${valueOrMissing(observed)}`],
        ["数据通道（bind）", valueOrMissing(get(relay, "bind_port", "bindPort"))],
        ["公网入口（HTTP）", valueOrMissing(get(relay, "vhost_http_port", "vhostHTTPPort", "vhostHttpPort"))],
        ["最近管理连接", formatDate(get(device, "last_management_at", "lastManagementAt"))],
      ];
      const bindPort = get(relay, "bind_port", "bindPort");
      const bindNote = bindPort ? `<div class="alert-banner" style="margin-top:14px">${icon("info")}<div class="alert-body"><strong>bind 端口 ${escapeHtml(String(bindPort))} 必须在云服务器放行</strong><p>frpc 通过此端口连接专属 frps 实例。如果安全组或防火墙未放行此端口，通道无法注册。</p></div></div>` : "";
      const body = `<div class="alert-banner alert-info">${icon("pulse")}<div class="alert-body"><strong>设备状态监测</strong><p>仅展示设备 API 返回的真实状态；管理在线、实例运行与公网通道可用是不同概念。</p></div></div>${bindNote}<dl class="review-list">${facts.map(([label, value]) => `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`).join("")}</dl>`;
      dialogContent.innerHTML = '<div class="dialog-header"><h2 id="dialog-title">设备状态监测</h2><p>设备、管理连接与专属实例</p></div><div class="dialog-body">' + body + '</div><div class="dialog-footer"><button class="button" data-action="close-dialog">关闭</button></div>';
    } else if (model.type === "channelStatus") {
      const tunnel = model.tunnel;
      const publicURL = publicEndpointFor(tunnel);
      let detail = `<div class="alert-banner alert-info">${icon("pulse")}<div class="alert-body"><strong>通道状态监测</strong><p>${escapeHtml(publicURL || "公网地址未完整")} · 列表只显示状态，五段证据在弹窗内查看。</p></div></div>`;
      if (model.result) detail += `<ol class="timeline">${renderDiagnosticStages()}</ol>`;
      if (model.loading) detail += loadingBlock(model.result ? "正在等待设备返回剩余检测" : "正在采集通道状态与五段证据");
      else if (model.error) detail += errorBanner(model.error, null);
      else if (model.warning) detail += `<div class="alert-banner alert-warning">${icon("warning")}<div class="alert-body"><strong>检测尚未完整返回</strong><p>${escapeHtml(model.warning)}</p></div></div>`;
      else if (!model.result) detail += `<div class="note"><strong>尚未执行本次检测</strong><p>点击“开始状态检测”后，才会调用真实诊断 API。没有外部探测时，公网入口仍保持未验证。</p></div>`;
      dialogContent.innerHTML = `<div class="dialog-header"><h2 id="dialog-title">${escapeHtml(valueOrMissing(get(tunnel, "name")))} · 状态监测</h2><p>${escapeHtml(valueOrMissing(get(deviceFor(tunnel), "name")))} · HTTP 通道</p></div><div class="dialog-body">${detail}</div><div class="dialog-footer"><button class="button" data-action="close-dialog">关闭</button><button class="button button-primary ${model.loading ? "button-loading" : ""}" data-action="run-diagnostic" ${model.loading ? "disabled" : ""}>${icon("pulse")}${model.result ? "重新检测" : "开始状态检测"}</button></div>`;
    } else if (model.type === "revoke") {
      const device = model.device;
      const relay = relayFor(device);
      dialogContent.innerHTML = `<div class="dialog-header"><h2 id="dialog-title">确认撤销设备</h2><p>这是第二次确认；只有后端接受请求后才会刷新状态。</p></div><form id="revoke-form"><div class="dialog-body"><div class="alert-banner alert-error">${icon("warning")}<div class="alert-body"><strong>${escapeHtml(valueOrMissing(get(device, "name")))} 将失去管理权限</strong><p>目标接口 POST /api/v1/devices/${escapeHtml(deviceId(device))}/revoke。后端应停止并禁止拉起专属实例 ${escapeHtml(valueOrMissing(get(relay, "relay_instance_id", "relayInstanceId", "id")))}，同时处理数据面凭据。</p></div></div><div class="check-row"><input id="revoke-confirm" type="checkbox" required><label for="revoke-confirm">我确认撤销此设备，并了解其访问通道可能中断。此操作不会在连接端提供“解除绑定”入口。</label></div>${model.error ? `<div class="form-message" role="alert">${formError(model.error)}</div>` : ""}</div><div class="dialog-footer"><button class="button" type="button" data-action="close-dialog">取消</button><button class="button button-danger ${model.loading ? "button-loading" : ""}" id="confirm-revoke" type="submit" disabled>${icon("stop")}${model.loading ? "正在撤销" : "确认撤销设备"}</button></div></form>`;
    }
  }

  async function generateEnrollment() {
    if (!state.dialog || state.dialog.type !== "enrollment" || state.dialog.loading) return;
    state.dialog.loading = true;
    state.dialog.error = null;
    renderDialog();
    try {
      const enrollment = await apiRequest("/api/v1/enrollments", { method: "POST", body: {}, signal: state.dialogAbort.signal });
      if (!state.dialog || state.dialog.type !== "enrollment") return;
      state.dialog.enrollment = enrollment || {};
      renderDialog();
      dialogContent.querySelector('[data-action="copy"]')?.focus();
    } catch (error) {
      if (!state.dialog || state.dialog.type !== "enrollment" || error.code === "aborted") return;
      state.dialog.error = error;
      state.dialog.loading = false;
      renderDialog();
      dialogContent.querySelector('[data-action="generate-enrollment"]')?.focus();
    } finally {
      if (state.dialog?.type === "enrollment") state.dialog.loading = false;
    }
  }

  async function revokeDevice() {
    const model = state.dialog;
    if (!model || model.type !== "revoke" || model.loading) return;
    if (!document.querySelector("#revoke-confirm").checked) return;
    model.loading = true;
    model.error = null;
    document.querySelector("#confirm-revoke").disabled = true;
    document.querySelector("#confirm-revoke").classList.add("button-loading");
    try {
      await apiRequest(`/api/v1/devices/${encodeURIComponent(deviceId(model.device))}/revoke`, { method: "POST", body: {}, signal: state.dialogAbort.signal });
      closeTaskDialog();
      state.notice = { tone: "success", title: "设备撤销请求已被后端接受", message: "设备与实例状态正在从 API 重新读取；页面没有自行推断数据面已停止。" };
      showToast("撤销请求已接受", "正在重新读取设备与审计状态。" );
      state.devices = state.devices.map((item) => deviceId(item) === deviceId(model.device)
        ? { ...item, status: "revoked", management_status: "revoked", revoked: true,
          relay_instance: { ...relayFor(item), engine_state: "stopped" } }
        : item);
      render();
      await Promise.all([loadResource("devices"), loadResource("tunnels"), loadResource("apps"), loadResource("audit")]);
    } catch (error) {
      if (error.code === "aborted" || !state.dialog) return;
      model.error = error;
      model.loading = false;
      renderDialog();
      const checkbox = document.querySelector("#revoke-confirm");
      if (checkbox) { checkbox.checked = true; document.querySelector("#confirm-revoke").disabled = false; }
      checkbox?.focus();
    }
  }

  async function verifyTunnel(id) {
    try {
      const result = await apiRequest(`/api/v1/tunnels/${encodeURIComponent(id)}/verify`, { method: "POST", body: {} });
      const probe = get(result, "external_probe", "externalProbe") || result;
      const reachable = boolValue(get(probe, "reachable"));
      showToast(reachable ? "外部验证通过" : "外部验证未通过", reachable ? "VPS 已获得真实 HTTP 响应或 TCP 连接。" : (get(probe, "error") || "请查看错误证据。"), reachable ? "success" : "error");
      await loadMonitor();
    } catch (error) {
      showToast("验证失败", errorDetails(error).message, "error");
    }
  }

  async function downloadRDPLaunch(appID, launchToken = "", fileURL = "") {
    try {
      const path = fileURL.startsWith("/api/v1/") ? fileURL : `/api/v1/apps/${encodeURIComponent(appID)}/launch-file?format=rdp`;
      const headers = { Accept: "application/rdp", Authorization: `Bearer ${state.token}` };
      if (launchToken) headers["X-Yunqiao-Launch"] = launchToken;
      const response = await fetch(`${state.baseURL}${path}`, {
        headers, credentials: "same-origin", cache: "no-store",
      });
      if (!response.ok) {
        const payload = await response.json().catch(() => null);
        throw new ApiError(payload?.error?.message || `HTTP ${response.status}`, { status: response.status, code: payload?.error?.code || "http_error" });
      }
      const blob = await response.blob();
      const disposition = response.headers.get("Content-Disposition") || "";
      const filename = disposition.match(/filename="([A-Za-z0-9._-]+)"/)?.[1] || "yunqiao.rdp";
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("RDP 连接文件已生成", "目标密码和主机身份仍由原生客户端处理。" );
    } catch (error) {
      showToast("RDP 文件生成失败", errorDetails(error).message, "error");
    }
  }

  async function deleteDevice(id) {
    try {
      await apiRequest(`/api/v1/devices/${encodeURIComponent(id)}/delete`, { method: "DELETE" });
      state.devices = state.devices.filter((item) => deviceId(item) !== id);
      state.notice = { tone: "success", title: "设备已从记录中删除", message: "刷新后可确认后端状态。" };
      showToast("设备已删除", "" );
      render();
      await Promise.all([loadResource("devices"), loadResource("audit")]);
      render();
    } catch (error) {
      showToast("删除失败", errorDetails(error).message, "error");
    }
  }

  function diagnosticSettled(result) {
    const taskStatus = String(result?.status || result?.task?.status || "").toLowerCase();
    if (["succeeded", "failed", "timeout", "cancelled"].includes(taskStatus)) return true;
    const stages = asList(result, ["stages", "results", "diagnostics", "items"]);
    return [1, 2, 3, 4].every((stageNumber) => {
      const item = stages.find((entry, index) => Number(get(entry, "stage", "index")) === stageNumber || index === stageNumber - 1);
      if (!item) return false;
      if (Array.isArray(item.results)) return item.results.length > 0;
      return String(get(item, "status", "state") || "").toLowerCase() !== "not_run";
    });
  }

  async function runDiagnostic() {
    const model = state.dialog;
    if (!model || model.type !== "channelStatus" || model.loading) return;
    model.loading = true;
    model.error = null;
    model.warning = null;
    model.result = null;
    renderDialog();
    try {
      let result = await apiRequest("/api/v1/diagnostics", { method: "POST", body: { tunnel_id: tunnelId(model.tunnel) }, signal: state.dialogAbort.signal, timeout: 45000 }) || {};
      model.result = result;
      for (let attempt = 0; attempt < 25 && !diagnosticSettled(result); attempt++) {
        const taskID = get(result?.task, "task_id", "taskId") || get(result, "task_id", "taskId");
        if (!taskID) break;
        renderDialog();
        await new Promise((resolve) => setTimeout(resolve, 800));
        if (state.dialog !== model) return;
        result = await apiRequest(`/api/v1/diagnostics?task_id=${encodeURIComponent(taskID)}`, { signal: state.dialogAbort.signal, timeout: 10000 });
        model.result = result;
      }
      if (!diagnosticSettled(model.result)) model.warning = "部分检测尚未返回。请确认设备在线、frpc 正常后重新检测；未返回的项目仍保持未验证。";
    } catch (error) {
      if (error.code === "aborted" || state.dialog !== model) return;
      model.error = error;
    } finally {
      if (state.dialog === model) {
        model.loading = false;
        renderDialog();
      }
    }
  }

  function syncMobileNav() {
    if (!mobileMedia.matches) {
      state.navOpen = false;
      sidebar.classList.remove("open");
      sidebar.inert = false;
      workspace.inert = false;
      document.querySelector("#sidebar-scrim").hidden = true;
      mobileMenu.setAttribute("aria-expanded", "false");
      return;
    }
    sidebar.inert = !state.navOpen;
    workspace.inert = state.navOpen;
    sidebar.classList.toggle("open", state.navOpen);
    document.querySelector("#sidebar-scrim").hidden = !state.navOpen;
    mobileMenu.setAttribute("aria-expanded", String(state.navOpen));
  }

  function openMobileNav() {
    if (!mobileMedia.matches) return;
    state.navOpen = true;
    syncMobileNav();
    document.querySelector("#sidebar-close").focus();
  }

  function closeMobileNav(returnFocus = false) {
    const wasOpen = state.navOpen;
    state.navOpen = false;
    syncMobileNav();
    if (returnFocus && wasOpen && mobileMedia.matches) mobileMenu.focus();
  }

  document.addEventListener("click", (event) => {
    const routeButton = event.target.closest("[data-route]");
    if (routeButton) { goRoute(routeButton.dataset.route); return; }
    const button = event.target.closest("[data-action]");
    if (!button || button.disabled) return;
    const action = button.dataset.action;
    if (action === "new-tunnel") openTunnelForm();
    else if (action === "cancel-tunnel") { state.showTunnelForm = false; state.editingTunnelId = null; state.tunnelFormError = null; closeTaskDialog(); render(); }
    else if (action === "refresh") refreshAll();
    else if (action === "refresh-monitor") loadMonitor();
    else if (action === "verify-tunnel") verifyTunnel(button.dataset.id);
    else if (action === "refresh-tunnels") loadResource("tunnels");
    else if (action === "refresh-apps") loadResource("apps");
    else if (action === "refresh-devices") loadResource("devices");
    else if (action === "refresh-audit") loadResource("audit");
    else if (action === "refresh-health") loadHealth();
    else if (action === "add-device") openTaskDialog({ type: "enrollment", loading: false, error: null, enrollment: null }, '[data-action="generate-enrollment"]');
    else if (action === "generate-enrollment") generateEnrollment();
    else if (action === "close-dialog") closeTaskDialog();
    else if (action === "copy") copyText(button.dataset.value, button.dataset.label);
    else if (action === "revoke-device") {
      const device = state.devices.find((item) => deviceId(item) === button.dataset.id);
      if (device) openTaskDialog({ type: "revoke", device, loading: false, error: null }, "#revoke-confirm");
    }
    else if (action === "delete-device") {
      const device = state.devices.find((item) => deviceId(item) === button.dataset.id);
      if (!device) return;
      const name = valueOrMissing(get(device, "name"));
      if (!window.confirm(`确定删除设备"${name}"吗？该操作不可撤销。`)) return;
      deleteDevice(button.dataset.id);
    }
    else if (action === "go-diagnostics") {
      const tunnel = state.tunnels.find((item) => tunnelId(item) === button.dataset.id) || currentTunnel();
      if (tunnel) {
        state.selectedTunnelId = tunnelId(tunnel);
        openTaskDialog({ type: "channelStatus", tunnel, loading: false, error: null, result: null }, '[data-action="run-diagnostic"]');
      }
    }
    else if (action === "device-status") {
      const device = state.devices.find((item) => deviceId(item) === button.dataset.id);
      if (device) openTaskDialog({ type: "deviceStatus", device }, '[data-action="close-dialog"]');
    }
    else if (action === "edit-tunnel") {
      const tunnel = state.tunnels.find((item) => tunnelId(item) === button.dataset.id);
      if (tunnel) openTunnelForm(tunnel);
    }
    else if (action === "edit-app") {
      const app = state.apps.find((item) => get(item, "id") === button.dataset.id);
      if (app?.channel) openTunnelForm(app.channel);
    }
    else if (action === "delete-tunnel") deleteTunnel(button.dataset.id);
    else if (action === "toggle-tunnel") toggleTunnel(button.dataset.id);
    else if (action === "download-rdp") downloadRDPLaunch(button.dataset.id);
    else if (action === "launch-app") launchApplication(button.dataset.id);
    else if (action === "favorite-app") toggleAppFavorite(button.dataset.id);
    else if (action === "run-diagnostic") runDiagnostic();
    else if (action === "toggle-stage") {
      const stage = Number(button.dataset.stage);
      if (state.expandedStages.has(stage)) state.expandedStages.delete(stage); else state.expandedStages.add(stage);
      if (state.dialog?.type === "channelStatus") renderDialog(); else render();
      document.querySelector(`[data-action="toggle-stage"][data-stage="${stage}"]`)?.focus();
    }
    else if (action === "toggle-theme") toggleTheme();
    else if (action === "logout") { clearToken(); state.devices = []; state.tunnels = []; state.audit = []; showLogin(); }
  });

  document.addEventListener("submit", (event) => {
    if (event.target.id === "tunnel-form") { event.preventDefault(); submitTunnel(event.target); }
    else if (event.target.id === "revoke-form") { event.preventDefault(); revokeDevice(); }
  });

  document.addEventListener("input", (event) => {
    if (event.target.dataset.draft) {
      const key = event.target.dataset.draft;
      state.tunnelDraft[key] = event.target.value;
      // Do not replace the input being edited. In particular, number inputs do
      // not expose selectionStart, and mobile browsers may otherwise prepend the
      // next digit after a full render.
      if (["custom_domain", "remote_port"].includes(key)) {
        const preview = document.querySelector("#public-preview");
        if (preview) preview.textContent = tunnelPreview();
      }
      return;
    }
    if (event.target.id === "app-search") {
      const position = event.target.selectionStart;
      state.appQuery = event.target.value;
      render();
      const input = document.querySelector("#app-search");
      input.focus();
      input.setSelectionRange(position, position);
      return;
    }
    if (event.target.id === "tunnel-search") {
      const position = event.target.selectionStart;
      state.tunnelQuery = event.target.value;
      render();
      const input = document.querySelector("#tunnel-search");
      input.focus();
      input.setSelectionRange(position, position);
    }
  });

  document.addEventListener("change", (event) => {
    if (event.target.id === "revoke-confirm") document.querySelector("#confirm-revoke").disabled = !event.target.checked;
    else if (event.target.id === "app-device-filter") { state.appDevice = event.target.value; render(); document.querySelector("#app-device-filter").focus(); }
    else if (event.target.dataset.draft === "device_id") { state.tunnelDraft.device_id = event.target.value; renderDialog(); document.querySelector("#tunnel-device").focus(); }
    else if (event.target.dataset.draft === "type") {
      state.tunnelDraft.type = event.target.value;
      if (event.target.value !== "tcp") {
        state.tunnelDraft.template_id = "";
        state.tunnelDraft.template_version = "";
        state.tunnelDraft.username_hint = "";
        state.tunnelDraft.display_mode = "";
      }
      renderDialog();
      document.querySelector("#tunnel-type").focus();
    }
    else if (event.target.dataset.draft === "template_id") {
      state.tunnelDraft.template_id = event.target.value;
      state.tunnelDraft.template_version = ["ssh", "rdp"].includes(event.target.value) ? "1" : "";
      state.tunnelDraft.display_mode = event.target.value === "rdp" ? (state.tunnelDraft.display_mode || "windowed") : "";
      if (event.target.value === "ssh" && (!state.tunnelDraft.local_port || state.tunnelDraft.local_port === "3389")) state.tunnelDraft.local_port = "22";
      if (event.target.value === "rdp" && (!state.tunnelDraft.local_port || state.tunnelDraft.local_port === "22")) state.tunnelDraft.local_port = "3389";
      renderDialog();
      document.querySelector("#tunnel-template")?.focus();
    }
  });

  document.querySelector("#auth-screen").addEventListener("submit", async (event) => {
    if (event.target.id !== "login-form") return;
    event.preventDefault();
    if (state.authLoading) return;
    const setup = state.setupRequired === true;
    const password = document.querySelector(setup ? "#setup-password" : "#admin-password")?.value || "";
    if (setup) {
      const confirm = document.querySelector("#setup-password-confirm")?.value || "";
      if (password !== confirm) { showLogin(new ApiError("两次输入的密码不一致。", { code: "password_mismatch" })); return; }
    }
    if (!password) { showLogin(new ApiError("请输入管理员密码。", { code: "password_required" })); return; }
    setAuthLoading(true);
    try {
      let response;
      if (setup) {
        response = await apiRequest("/api/auth/setup", { method: "POST", auth: false, body: { password, password_confirm: password, public_url: document.querySelector("#setup-public-url")?.value || "" } });
        history.replaceState(null, "", "/");
      } else {
        response = await apiRequest("/api/auth/login", { method: "POST", auth: false, body: { password } });
      }
      state.setupRequired = false;
      await establishSession(response.token);
    } catch (error) {
      showLogin(error);
    } finally {
      setAuthLoading(false);
    }
  });
  document.querySelector("#theme-toggle").addEventListener("click", toggleTheme);
  mobileMenu.addEventListener("click", openMobileNav);
  document.querySelector("#sidebar-close").addEventListener("click", () => closeMobileNav(true));
  document.querySelector("#sidebar-scrim").addEventListener("click", () => closeMobileNav(true));
  mobileMedia.addEventListener("change", syncMobileNav);
  window.addEventListener("hashchange", () => { if (state.token && allowedRoutes.includes(location.hash.slice(1))) goRoute(location.hash.slice(1)); });
  dialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    // 通道表单包含用户正在编辑的内容：意外关闭(Esc/backdrop)不丢弃草稿。
    if (state.dialog?.type === "tunnelForm") return;
    closeTaskDialog();
  });
  dialog.addEventListener("click", (event) => {
    // 点击遮罩不关闭通道表单，避免误触丢失已填内容；仅显式按钮可关闭。
    if (event.target === dialog && state.dialog?.type !== "tunnelForm") closeTaskDialog();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && state.navOpen) { event.preventDefault(); closeMobileNav(true); }
    if (event.key === "Tab" && state.navOpen && mobileMedia.matches) {
      const focusable = [...sidebar.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex="-1"])')].filter((element) => !element.hidden);
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    }
  });

  async function bootstrap() {
    initTheme();
    setEnvironmentLabels();
    let configured = window.__YUNQIAO_API_BASE__ || window.location.origin;
    try { configured = sameOriginBase(configured); state.baseURL = configured; } catch (_) { state.baseURL = window.location.origin; }
    syncMobileNav();
    let token = null;
    try { token = sessionStorage.getItem(TOKEN_KEY); } catch (_) { /* 无持久会话 */ }
    try {
      const status = await apiRequest("/api/auth/status", { auth: false });
      state.setupRequired = get(status, "setup_required", "setupRequired") === true;
    } catch (_) {
      state.setupRequired = false;
    }
    loadHealth();
    if (token && !state.setupRequired) await establishSession(token, true);
    else showLogin();
  }

  bootstrap();
})();
