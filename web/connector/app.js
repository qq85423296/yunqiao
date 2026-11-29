(() => {
  "use strict";

  const THEME_KEY = "yunqiao-theme";
  const main = document.querySelector("#main-content");
  const dialog = document.querySelector("#rebind-dialog");
  const dialogContent = document.querySelector("#rebind-content");
  const state = {
    baseURL: window.location.origin,
    status: null,
    statusError: null,
    statusLoading: false,
    pairDraft: { manager_url: "", enrollment_id: "", secret: "" },
    pairErrors: {},
    pairError: null,
    pairLoading: false,
    notice: null,
    rebind: null,
    rebindReturnFocus: null,
    rebindAbort: null,
    help: false,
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
  function icon(name) { return `<svg aria-hidden="true"><use href="#i-${name}"/></svg>`; }
  function get(object, ...keys) {
    if (!object || typeof object !== "object") return undefined;
    for (const key of keys) if (object[key] !== undefined && object[key] !== null) return object[key];
    return undefined;
  }
  function missing(value) { return value === undefined || value === null || value === "" ? "未提供" : String(value); }
  function boolValue(value) { return value === true || value === "true" || value === 1; }
  function formatDate(value) {
    if (!value) return "未提供";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "medium" }).format(date);
  }

  function sameOriginBase(value) {
    const parsed = new URL(value || window.location.origin, window.location.href);
    if (parsed.origin !== window.location.origin || parsed.username || parsed.password || parsed.search || parsed.hash) return window.location.origin;
    return parsed.href.replace(/\/$/, "");
  }

  async function apiRequest(path, { method = "GET", body, signal, timeout = 20000 } = {}) {
    const headers = { Accept: "application/json" };
    const options = { method, headers, credentials: "same-origin", cache: "no-store" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(new DOMException("请求超时", "TimeoutError")), timeout);
    const abort = () => controller.abort(signal?.reason);
    if (signal) {
      if (signal.aborted) abort(); else signal.addEventListener("abort", abort, { once: true });
    }
    options.signal = controller.signal;
    let response;
    try { response = await fetch(`${state.baseURL}${path}`, options); }
    catch (error) {
      if (signal?.aborted) throw new ApiError("操作已取消。", { code: "aborted", cause: error });
      if (controller.signal.aborted) throw new ApiError("本地 API 请求超时。请确认连接端服务正在运行后重试。", { code: "timeout", cause: error });
      throw new ApiError("无法连接连接端本地 API。请确认服务地址与监听状态后重试。", { code: "network_error", cause: error });
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
    }
    const text = await response.text();
    let data = null;
    if (text.trim()) {
      try { data = JSON.parse(text); }
      catch (error) { throw new ApiError(`本地 API 返回了非 JSON 响应（HTTP ${response.status}）。请检查静态页面与后端是否属于同一服务。`, { status: response.status, code: "invalid_json_response", cause: error }); }
    }
    if (!response.ok) {
      const structured = data?.error;
      throw new ApiError(structured && typeof structured.message === "string" ? structured.message : `HTTP ${response.status} ${response.statusText || "请求失败"}`, { status: response.status, code: structured && typeof structured.code === "string" ? structured.code : "http_error" });
    }
    return data;
  }

  function errorDetails(error) {
    if (error instanceof ApiError) return { title: `请求失败${error.status ? ` · HTTP ${error.status}` : ""}`, code: error.code, message: error.message };
    return { title: "操作未完成", code: "client_error", message: "浏览器未能完成请求，请重试。" };
  }
  function errorMessage(error) {
    const detail = errorDetails(error);
    return `<strong>${escapeHtml(detail.title)}</strong><p><span class="error-code">${escapeHtml(detail.code)}</span> · ${escapeHtml(detail.message)}</p>`;
  }
  function errorBanner(error) {
    return `<div class="alert-banner alert-error" role="alert">${icon("error")}<div class="alert-body">${errorMessage(error)}<p>请恢复本地 API 后点击“刷新状态”。不会用缓存或模拟绑定状态替代本次结果。</p></div></div>`;
  }
  function statusPill(tone, label, iconName = "clock") {
    return `<span class="status-pill ${tone}">${icon(iconName)}${escapeHtml(label)}</span>`;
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
    region.append(toast);
    setTimeout(() => toast.remove(), 4200);
  }

  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    const toggle = document.querySelector("#theme-toggle");
    toggle.setAttribute("aria-label", theme === "dark" ? "切换浅色模式" : "切换深色模式");
    toggle.querySelector("use").setAttribute("href", theme === "dark" ? "#i-sun" : "#i-moon");
    document.querySelector('meta[name="theme-color"]').content = theme === "dark" ? "#111a18" : "#18354a";
  }
  function initTheme() {
    let saved = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch (_) { /* 仅主题偏好 */ }
    setTheme(saved === "dark" || saved === "light" ? saved : (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
    const local = ["localhost", "127.0.0.1", "[::1]", "::1"].includes(location.hostname);
    document.querySelector("#environment-label").textContent = local ? "本地开发 · 未验证" : "运行环境 · 未外部验证";
  }
  function toggleTheme() {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    setTheme(theme);
    try { localStorage.setItem(THEME_KEY, theme); } catch (_) { /* 仅主题偏好 */ }
  }

  function normalizeManagerURL(value) {
    const raw = String(value || "").trim();
    if (!raw) throw new Error("请输入管理中心地址。");
    let parsed;
    try { parsed = new URL(raw); } catch (_) { throw new Error("管理地址必须是完整的绝对 URL，例如 http://192.168.1.10:37000。"); }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("管理地址必须使用 http:// 或 https://。");
    if (parsed.username || parsed.password || parsed.search || parsed.hash) throw new Error("管理地址不能包含凭据、查询参数或片段。");
    return parsed.href.replace(/\/$/, "");
  }

  function validatePair(draft) {
    const errors = {};
    try { draft.manager_url = normalizeManagerURL(draft.manager_url); } catch (error) { errors.manager_url = error.message; }
    if (!draft.enrollment_id.trim()) errors.enrollment_id = "请输入 enrollment_id，而不是单独的 6 位短码。";
    else if ([...draft.enrollment_id.trim()].length > 128) errors.enrollment_id = "enrollment_id 不能超过 128 个字符。";
    if (!draft.secret) errors.secret = "请输入一次性接入秘密。";
    else if (draft.secret.length < 32 || /\s/.test(draft.secret)) errors.secret = "接入秘密应至少包含 128 bit 高熵材料，且不能包含空白。";
    return errors;
  }

  function pairFields(draft, errors, prefix) {
    return `<div class="import-area"><div class="field"><label for="${prefix}-import">一键导入接入材料</label><textarea id="${prefix}-import" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="粘贴管理中心“一键复制接入材料”的全部内容，自动填写下方三项"></textarea>${errors.import ? `<p class="field-help" style="color:var(--red-700)">${escapeHtml(errors.import)}</p>` : '<p class="field-help">支持管理中心一键复制的三行文本，也支持 JSON 格式。</p>'}</div><button type="button" class="button" data-action="import-material" data-prefix="${prefix}">${icon("arrow")}导入并填写</button></div><div class="form-grid"><div class="field"><label for="${prefix}-manager-url">管理中心地址</label><input id="${prefix}-manager-url" name="manager_url" type="url" inputmode="url" autocomplete="off" spellcheck="false" placeholder="http://192.168.1.10:37000" value="${escapeHtml(draft.manager_url)}" aria-invalid="${!!errors.manager_url}" required>${errors.manager_url ? `<p class="field-help" style="color:var(--red-700)">${escapeHtml(errors.manager_url)}</p>` : '<p class="field-help">http:// 与 https:// 均可使用；公网长期部署建议使用 HTTPS。</p>'}</div>
      <div class="field"><label for="${prefix}-enrollment-id">enrollment_id</label><input id="${prefix}-enrollment-id" name="enrollment_id" autocomplete="off" spellcheck="false" maxlength="128" value="${escapeHtml(draft.enrollment_id)}" aria-invalid="${!!errors.enrollment_id}" required>${errors.enrollment_id ? `<p class="field-help" style="color:var(--red-700)">${escapeHtml(errors.enrollment_id)}</p>` : ""}</div>
      <div class="field"><label for="${prefix}-secret">一次性 secret</label><input id="${prefix}-secret" name="secret" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" value="${escapeHtml(draft.secret)}" aria-invalid="${!!errors.secret}" required>${errors.secret ? `<p class="field-help" style="color:var(--red-700)">${escapeHtml(errors.secret)}</p>` : '<p class="field-help">秘密只随本次请求提交，不写入 localStorage，不写前端日志。</p>'}</div></div>`;
  }

  function parseImportBlob(text) {
    const raw = String(text || "").trim();
    if (!raw) return { error: "请先粘贴接入材料，再点击导入。" };
    let managerURL = "", enrollmentID = "", secret = "";
    if (raw.startsWith("{")) {
      try {
        const data = JSON.parse(raw);
        managerURL = String(get(data, "manager_url", "managerUrl", "url") || "");
        enrollmentID = String(get(data, "enrollment_id", "enrollmentId") || "");
        secret = String(get(data, "secret", "enrollment_secret", "enrollmentSecret") || "");
      } catch (_) { return { error: "JSON 解析失败：请粘贴管理中心“一键复制”的完整文本。" }; }
    } else {
      const tokens = raw.split(/\s+/).map((item) => item.trim()).filter(Boolean);
      if (tokens.length < 3) return { error: "材料不完整：需要管理中心地址、enrollment_id 和 secret 三项。" };
      managerURL = tokens[0];
      enrollmentID = tokens[1];
      secret = tokens[2];
    }
    if (!managerURL || !enrollmentID || !secret) return { error: "材料缺少必需字段，无法自动填写。" };
    return { manager_url: managerURL, enrollment_id: enrollmentID, secret };
  }

  function applyImport(prefix) {
    const blob = document.querySelector(`#${prefix}-import`)?.value || "";
    const parsed = parseImportBlob(blob);
    if (prefix === "pair") {
      if (parsed.error) { state.pairErrors = { import: parsed.error }; render(); document.querySelector("#pair-import")?.focus(); return; }
      state.pairDraft = { manager_url: parsed.manager_url, enrollment_id: parsed.enrollment_id, secret: parsed.secret };
      state.pairErrors = {};
      render();
      document.querySelector("#pair-manager-url")?.focus();
    } else {
      const model = state.rebind;
      if (!model) return;
      if (parsed.error) { model.errors = { import: parsed.error }; renderRebind(); dialogContent.querySelector("#rebind-import")?.focus(); return; }
      model.draft = { manager_url: parsed.manager_url, enrollment_id: parsed.enrollment_id, secret: parsed.secret };
      model.errors = {};
      renderRebind();
      dialogContent.querySelector("#rebind-manager-url")?.focus();
    }
    showToast("已导入接入材料", "三项已自动填写，请确认后提交。");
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

  function renderPair() {
    const uncertain = !!state.statusError;
    return `<section class="pair-layout"><div class="pair-intro"><span class="brand-mark">${icon("device")}</span><h1>${uncertain ? "绑定状态待确认，仍可提交新材料。" : "把这台设备，接入你的管理中心。"}</h1><p>连接端只负责执行配置并回报实际状态。请在管理中心生成完整的一次性材料，不要只输入短数字码，也不要手工编辑 frpc。</p><div class="pair-facts"><span>${icon("shield")}管理地址、enrollment ID 和高熵秘密缺一不可</span><span>${icon("route")}绑定后由管理中心统一创建与修改访问通道</span><span>${icon("info")}管理连接在线不等于任何公网通道已验证</span></div></div>
      <div class="panel pair-card"><h2>绑定到管理中心</h2><p>POST /api/pair · 成功后重新读取 GET /api/status</p>${uncertain ? errorBanner(state.statusError) : ""}${state.notice ? `<div class="alert-banner alert-${state.notice.tone}">${icon(state.notice.tone === "success" ? "check" : "warning")}<div class="alert-body"><strong>${escapeHtml(state.notice.title)}</strong><p>${escapeHtml(state.notice.message)}</p></div></div>` : ""}<form id="pair-form" novalidate>${pairFields(state.pairDraft, state.pairErrors, "pair")}${state.pairError ? `<div class="form-message" id="pair-error" role="alert">${errorMessage(state.pairError)}</div>` : ""}<button class="button button-primary button-large pair-submit ${state.pairLoading ? "button-loading" : ""}" id="pair-submit" type="submit" ${state.pairLoading ? "disabled" : ""}>${icon(state.pairLoading ? "refresh" : "route")}${state.pairLoading ? "正在绑定" : "绑定设备"}</button></form></div></section>`;
  }

  function managementStatus(status) {
    const online = get(status, "manager_online", "managerOnline", "management_online", "managementOnline", "managementConnected");
    const raw = String(get(status, "management_status", "managementStatus", "manager_status", "managerStatus", "managementState") || "").toLowerCase();
    if (boolValue(online) || ["online", "connected", "active"].includes(raw)) return statusPill("success", "管理在线", "check");
    if (online === false || ["offline", "disconnected", "failed", "error"].includes(raw)) return statusPill("error", "管理离线", "error");
    return statusPill("neutral", "管理状态未上报", "clock");
  }

  function tunnelStatus(tunnel) {
    if (get(tunnel, "enabled") === false) return statusPill("neutral", "已停用", "clock");
    if (boolValue(get(tunnel, "external_verified", "externalVerified")) || get(get(tunnel, "external_probe", "externalProbe"), "reachable") === true) return statusPill("success", "外部已验证", "check");
    if (get(get(tunnel, "external_probe", "externalProbe"), "reachable") === false) return statusPill("error", "外部不可达", "error");
    return statusPill("neutral", "未外部验证", "clock");
  }

  function tunnelData(status) {
    for (const key of ["tunnels", "channels", "access_tunnels", "accessTunnels"]) {
      if (Object.prototype.hasOwnProperty.call(status, key) && Array.isArray(status[key])) return { provided: true, items: status[key] };
    }
    return { provided: false, items: [] };
  }

  function renderTunnels(status) {
    const data = tunnelData(status);
    if (!data.provided) return `<div class="empty-state"><span class="empty-icon">${icon("tunnels")}</span><h3>状态接口尚未提供通道数据</h3><p>只有 GET /api/status 返回 channels 或 tunnels 数组时才展示公网映射。</p></div>`;
    if (!data.items.length) return `<div class="empty-state"><span class="empty-icon">${icon("tunnels")}</span><h3>当前没有公网通道</h3><p>请在管理中心添加本地服务与公网入口；连接端仅展示，不提供通道编辑。</p></div>`;
    return `<div class="tunnel-list">${data.items.map((tunnel) => {
      const name = missing(get(tunnel, "name"));
      const localIP = get(tunnel, "local_ip", "localIP");
      const localPort = get(tunnel, "local_port", "localPort");
      const rawPublic = get(tunnel, "public_url", "publicUrl", "custom_domain", "customDomain");
      const publicURL = rawPublic && !String(rawPublic).includes("://") ? `http://${rawPublic}` : String(rawPublic || "");
      return `<article class="tunnel-row"><div class="tunnel-identity"><span class="service-icon">${icon("tunnels")}</span><div><strong>${escapeHtml(name)}</strong><p class="tunnel-route"><span>本地 ${escapeHtml(missing(localIP))}:${escapeHtml(missing(localPort))}</span><span>公网 ${publicURL ? `<a href="${escapeHtml(publicURL)}" target="_blank" rel="noopener noreferrer">${escapeHtml(publicURL)}</a>` : "未提供"}</span></p></div></div>${tunnelStatus(tunnel)}</article>`;
    }).join("")}</div>`;
  }

  function renderBound() {
    const status = state.status;
    const managerURL = get(status, "manager_url", "managerUrl");
    const connected = get(status, "frpConnected", "frp_connected");
    const engine = get(status, "engineState", "engine_state");
    return `<section class="stack">${state.notice ? `<div class="alert-banner alert-${state.notice.tone}" role="status">${icon(state.notice.tone === "success" ? "check" : "warning")}<div class="alert-body"><strong>${escapeHtml(state.notice.title)}</strong><p>${escapeHtml(state.notice.message)}</p></div></div>` : ""}<section class="panel manager-panel"><div class="panel-header"><div><h1>管理中心</h1><p>连接状态与地址</p></div>${managementStatus(status)}</div><div class="panel-body"><div class="manager-address"><div><span class="field-help">管理地址</span><strong class="code-value">${escapeHtml(missing(managerURL))}</strong></div><div class="row-actions manager-actions"><button class="button button-small" data-action="copy" data-value="${escapeHtml(managerURL || "")}" data-label="管理中心地址" ${managerURL ? "" : "disabled"}>复制</button><button class="button button-small" data-action="open-rebind">编辑连接</button><button class="button button-small button-danger" data-action="unbind">删除绑定</button></div></div><div class="status-grid"><div class="status-item"><dt>管理连接</dt><dd>${managementStatus(status)}</dd></div><div class="status-item"><dt>frp 连接</dt><dd>${connected === undefined ? "未提供" : (boolValue(connected) ? "已连接" : "未连接")}</dd></div><div class="status-item"><dt>引擎状态</dt><dd>${escapeHtml(missing(engine))}</dd></div></div></div></section><section class="panel"><div class="panel-header"><div><h2>公网通道</h2><p>管理中心添加的本地目标、映射后的公网地址和状态，仅读展示。</p></div></div>${renderTunnels(status)}</section></section>`;
  }

  function render() {
    if (state.statusLoading && !state.status && !state.statusError) {
      main.innerHTML = '<section class="loading-view" aria-label="正在读取连接端状态"><div class="skeleton skeleton-title"></div><div class="skeleton skeleton-panel"></div></section>';
      return;
    }
    if (state.status && boolValue(get(state.status, "bound", "paired"))) main.innerHTML = renderBound();
    else main.innerHTML = renderPair();
  }

  async function loadStatus({ announce = false } = {}) {
    if (state.statusLoading) return;
    state.statusLoading = true;
    state.statusError = null;
    render();
    try {
      const status = await apiRequest("/api/status");
      state.status = status || {};
      if (announce) showToast("状态已刷新", "结果来自 GET /api/status。" );
    } catch (error) {
      state.statusError = error;
      if (announce) showToast("状态刷新失败", errorDetails(error).message, "error");
    } finally {
      state.statusLoading = false;
      render();
    }
  }

  async function submitPair(form) {
    const data = new FormData(form);
    const draft = { manager_url: String(data.get("manager_url") || ""), enrollment_id: String(data.get("enrollment_id") || ""), secret: String(data.get("secret") || "") };
    state.pairDraft = draft;
    state.pairErrors = validatePair(draft);
    state.pairError = null;
    state.notice = null;
    if (Object.keys(state.pairErrors).length) {
      render();
      const fieldIDs = { manager_url: "pair-manager-url", enrollment_id: "pair-enrollment-id", secret: "pair-secret" };
      document.querySelector(`#${fieldIDs[Object.keys(state.pairErrors)[0]]}`)?.focus();
      return;
    }
    state.pairLoading = true;
    render();
    try {
      await apiRequest("/api/pair", { method: "POST", body: { manager_url: draft.manager_url, enrollment_id: draft.enrollment_id.trim(), secret: draft.secret } });
      state.pairDraft = { manager_url: "", enrollment_id: "", secret: "" };
      state.pairErrors = {};
      state.notice = { tone: "success", title: "绑定请求已被本地 API 接受", message: "正在通过 GET /api/status 核对设备、实例与引擎状态。" };
      state.status = null;
      state.statusError = null;
      await loadStatus();
      if (state.status && boolValue(get(state.status, "bound", "paired"))) showToast("设备已绑定", "绑定状态已由 /api/status 确认。" );
      else if (!state.statusError) {
        state.notice = { tone: "warning", title: "pair 已返回，但 status 尚未确认绑定", message: "请刷新状态或检查后端 pair 与 status 的状态转换，页面不会自行将设备标记为已绑定。" };
        render();
      }
    } catch (error) {
      state.pairError = error;
      render();
      const errorBox = document.querySelector("#pair-error");
      errorBox?.setAttribute("tabindex", "-1");
      errorBox?.focus();
    } finally {
      state.pairLoading = false;
      const button = document.querySelector("#pair-submit");
      if (button) { button.disabled = false; button.classList.remove("button-loading"); button.innerHTML = `${icon("route")}绑定设备`; }
    }
  }

  function openHelp() {
    state.help = true;
    state.rebind = null;
    state.rebindReturnFocus = document.activeElement;
    dialogContent.innerHTML = `<div class="dialog-header"><h2 id="rebind-title">部署与使用帮助</h2><p>管理中心、连接端和公网通道的关系</p></div><div class="dialog-body"><div class="note"><strong>管理中心部署</strong><p>在 VPS 执行下面的一行命令，自动安装最新版并校验；以后再次运行同一命令即可自动检测更新：</p><pre class="deploy-command"><code id="deploy-command">curl -fsSL -H 'Accept: application/vnd.github.raw+json' -H 'User-Agent: yunqiao-installer' https://api.github.com/repos/qq85423296/yunqiao/contents/scripts/install-manager.sh | sudo bash</code></pre><button class="button button-small" data-action="copy" data-value="curl -fsSL -H 'Accept: application/vnd.github.raw+json' -H 'User-Agent: yunqiao-installer' https://api.github.com/repos/qq85423296/yunqiao/contents/scripts/install-manager.sh | sudo bash" data-label="部署命令">${icon("copy")}复制部署命令</button></div><div class="note"><strong>连接端使用</strong><p>管理中心生成接入材料后，一键复制到本页面的一键导入即可。通道的创建、编辑和删除都在管理中心完成。</p></div></div><div class="dialog-footer"><button class="button" data-action="close-rebind">关闭</button></div>`;
    if (!dialog.open) dialog.showModal();
    setTimeout(() => dialogContent.querySelector('[data-action="copy"]')?.focus(), 0);
  }

  function openRebind() {
    const managerURL = get(state.status, "manager_url", "managerUrl") || "";
    state.rebind = { draft: { manager_url: managerURL, enrollment_id: "", secret: "" }, errors: {}, error: null, loading: false };
    state.rebindReturnFocus = document.activeElement;
    state.rebindAbort = new AbortController();
    renderRebind();
    if (!dialog.open) dialog.showModal();
    setTimeout(() => dialogContent.querySelector("#rebind-manager-url")?.focus(), 0);
  }

  function closeRebind() {
    state.rebindAbort?.abort();
    state.rebindAbort = null;
    state.rebind = null;
    state.help = false;
    if (dialog.open) dialog.close();
    dialogContent.replaceChildren();
    if (state.rebindReturnFocus?.isConnected) state.rebindReturnFocus.focus();
    state.rebindReturnFocus = null;
  }

  function renderRebind() {
    const model = state.rebind;
    if (!model) return;
    dialogContent.innerHTML = `<div class="dialog-header"><h2 id="rebind-title">编辑管理中心连接</h2><p>可修改管理地址或修复绑定；需要完整的一次性材料。</p></div><form id="rebind-form" novalidate><div class="dialog-body"><div class="alert-banner">${icon("warning")}<div class="alert-body"><strong>使用新的接入材料保存连接</strong><p>POST /api/rebind 成功后仍会重新读取 /api/status。旧绑定是否撤销、何时生效由管理中心决定。</p></div></div>${pairFields(model.draft, model.errors, "rebind")}${model.error ? `<div class="form-message" id="rebind-error" role="alert">${errorMessage(model.error)}</div>` : ""}</div><div class="dialog-footer"><button class="button" type="button" data-action="close-rebind">取消</button><button class="button button-primary ${model.loading ? "button-loading" : ""}" id="rebind-submit" type="submit" ${model.loading ? "disabled" : ""}>${icon(model.loading ? "refresh" : "route")}${model.loading ? "正在保存" : "保存管理中心连接"}</button></div></form>`;
  }

  async function submitRebind(form) {
    const model = state.rebind;
    if (!model || model.loading) return;
    const data = new FormData(form);
    model.draft = { manager_url: String(data.get("manager_url") || ""), enrollment_id: String(data.get("enrollment_id") || ""), secret: String(data.get("secret") || "") };
    model.errors = validatePair(model.draft);
    model.error = null;
    if (Object.keys(model.errors).length) { renderRebind(); dialogContent.querySelector("#rebind-manager-url")?.focus(); return; }
    model.loading = true;
    renderRebind();
    try {
      await apiRequest("/api/rebind", { method: "POST", body: { manager_url: model.draft.manager_url, enrollment_id: model.draft.enrollment_id.trim(), secret: model.draft.secret }, signal: state.rebindAbort.signal });
      model.draft.secret = "";
      closeRebind();
      state.notice = { tone: "success", title: "重新绑定请求已被接受", message: "正在从 /api/status 核对新的设备与实例状态。" };
      await loadStatus();
      showToast("重新绑定请求已接受", "请以最新 /api/status 为准。" );
    } catch (error) {
      if (!state.rebind || error.code === "aborted") return;
      model.error = error;
      model.loading = false;
      renderRebind();
      const errorBox = dialogContent.querySelector("#rebind-error");
      errorBox?.setAttribute("tabindex", "-1");
      errorBox?.focus();
    } finally {
      if (state.rebind) state.rebind.loading = false;
    }
  }

  async function unbind() {
    if (!boolValue(get(state.status, "bound"))) return;
    if (!window.confirm("确定删除本机绑定吗？会停止同步和 frpc，并保留本地备份；管理中心设备不会被自动撤销。")) return;
    try {
      await apiRequest("/api/unbind", { method: "POST" });
      state.notice = { tone: "success", title: "本地绑定已删除", message: "同步和 frpc 已停止，备份已保留。管理中心设备仍需在管理中心另行撤销。" };
      await loadStatus();
      showToast("本地绑定已删除", "管理中心设备未被自动撤销。" );
    } catch (error) {
      showToast("删除绑定失败", errorMessage(error), "error");
    }
  }

  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-action]");
    if (!button || button.disabled) return;
    const action = button.dataset.action;
    if (action === "refresh") loadStatus({ announce: true });
    else if (action === "open-rebind") openRebind();
    else if (action === "close-rebind") closeRebind();
    else if (action === "import-material") applyImport(button.dataset.prefix || "pair");
    else if (action === "copy") copyText(button.dataset.value, button.dataset.label);
    else if (action === "unbind") unbind();
  });
  document.addEventListener("submit", (event) => {
    if (event.target.id === "pair-form") { event.preventDefault(); submitPair(event.target); }
    else if (event.target.id === "rebind-form") { event.preventDefault(); submitRebind(event.target); }
  });
  document.querySelector("#theme-toggle").addEventListener("click", toggleTheme);
  document.querySelector("#help-open").addEventListener("click", openHelp);
  document.querySelector("#footer-refresh").addEventListener("click", () => loadStatus({ announce: true }));
  dialog.addEventListener("cancel", (event) => { event.preventDefault(); closeRebind(); });
  dialog.addEventListener("click", (event) => { if (event.target === dialog) closeRebind(); });

  const GATEWAY_PREFIX = "/app/yunqiao-connector";
  function defaultAPIBase() {
    if (window.__YUNQIAO_API_BASE__) return window.__YUNQIAO_API_BASE__;
    const behindGateway = location.pathname === GATEWAY_PREFIX || location.pathname.startsWith(GATEWAY_PREFIX + "/");
    return behindGateway ? location.origin + GATEWAY_PREFIX : location.origin;
  }
  state.baseURL = sameOriginBase(defaultAPIBase());
  initTheme();
  loadStatus();
})();
