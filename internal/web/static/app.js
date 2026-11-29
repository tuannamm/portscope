const TOKEN_STORAGE_KEY = "portscope_api_token";
const DEFAULT_REFRESH_MS = 3000;
const KILL_TERM_TIMEOUT_MS = 3000;
const REPORTED_ONLY_TOOLTIP = "Reported owner; holder list may be incomplete";
const DOCKER_BACKEND_BASENAMES = new Set([
  "com.docker.backend",
  "vpnkit-bridge",
  "OrbStack",
  "OrbStack Helper",
  "rancher-desktop",
  "lima-hostagent",
  "limactl",
  "colima",
]);

const state = {
  token: "",
  authState: "init", // "init" | "ok" | "no_token" | "unauthorized"
  serverDown: false,
  serverErrorMessage: "",
  meta: null,
  sockets: [],
  warnings: [],
  dismissedWarningsKey: "",
  scannedAt: null,
  durationMs: null,
  rows: [],
  rowByKey: new Map(),
  selectedKey: null,
  selectedSnapshot: null,
  search: "",
  filterTcp: false,
  filterUdp: false,
  filterMine: false,
  showHidden: false,
  autoRefresh: true,
  refreshIntervalMs: DEFAULT_REFRESH_MS,
  refreshTimerId: null,
  scanInFlight: false,
  scanSeq: 0,
  killDialog: {
    open: false,
    stage: "term", // "term" | "force"
    row: null,
    warnings: [],
    busy: false,
    returnFocusEl: null,
  },
  freePort: {
    open: false,
    proto: "tcp",
    busy: false,
    copyText: "",
  },
};

const rowDomCache = new Map();

const els = {
  metaVersion: document.getElementById("meta-version"),
  metaUser: document.getElementById("meta-user"),
  metaDocker: document.getElementById("meta-docker"),
  scanStatus: document.getElementById("scan-status"),
  autoRefreshBtn: document.getElementById("auto-refresh-btn"),
  autoRefreshLabel: document.getElementById("auto-refresh-label"),
  manualRefreshBtn: document.getElementById("manual-refresh-btn"),
  searchInput: document.getElementById("search-input"),
  searchClearBtn: document.getElementById("search-clear-btn"),
  filterTcp: document.getElementById("filter-tcp"),
  filterUdp: document.getElementById("filter-udp"),
  filterMine: document.getElementById("filter-mine"),
  filterShowHidden: document.getElementById("filter-show-hidden"),
  rowCount: document.getElementById("row-count"),

  freePortBtn: document.getElementById("free-port-btn"),
  freePortPopover: document.getElementById("free-port-popover"),
  freeCloseBtn: document.getElementById("free-close-btn"),
  freePortForm: document.getElementById("free-port-form"),
  freeStartInput: document.getElementById("free-start-input"),
  freeCountInput: document.getElementById("free-count-input"),
  freeProtoTcp: document.getElementById("free-proto-tcp"),
  freeProtoUdp: document.getElementById("free-proto-udp"),
  freeSubmitBtn: document.getElementById("free-submit-btn"),
  freeErrorMsg: document.getElementById("free-error-msg"),
  freeResultBox: document.getElementById("free-result-box"),
  freeResultLabel: document.getElementById("free-result-label"),
  freeCopyBtn: document.getElementById("free-copy-btn"),
  freePortsList: document.getElementById("free-ports-list"),
  freeCheckedMeta: document.getElementById("free-checked-meta"),
  freeNoteText: document.getElementById("free-note-text"),

  warningsBanner: document.getElementById("warnings-banner"),
  warningsList: document.getElementById("warnings-list"),
  warningsDismissBtn: document.getElementById("warnings-dismiss-btn"),

  connectionBanner: document.getElementById("connection-banner"),
  connectionBannerTitle: document.getElementById("connection-banner-title"),
  connectionBannerMessage: document.getElementById("connection-banner-message"),
  connectionRetryBtn: document.getElementById("connection-retry-btn"),

  refusalBanner: document.getElementById("refusal-banner"),
  refusalTitle: document.getElementById("refusal-title"),
  refusalMessage: document.getElementById("refusal-message"),
  refusalHints: document.getElementById("refusal-hints"),
  refusalCliWrap: document.getElementById("refusal-cli-wrap"),
  refusalCliCmd: document.getElementById("refusal-cli-cmd"),
  refusalCopyBtn: document.getElementById("refusal-copy-btn"),
  refusalDismissBtn: document.getElementById("refusal-dismiss-btn"),

  stateScreen: document.getElementById("state-screen"),
  stateTitle: document.getElementById("state-title"),
  stateMessage: document.getElementById("state-message"),
  stateCode: document.getElementById("state-code"),
  stateActions: document.getElementById("state-actions"),

  tablePanel: document.getElementById("table-panel"),
  tableScroll: document.getElementById("table-scroll"),
  portsTbody: document.getElementById("ports-tbody"),
  emptyState: document.getElementById("empty-state"),
  emptyStateTitle: document.getElementById("empty-state-title"),
  emptyStateMessage: document.getElementById("empty-state-message"),
  emptyShowHiddenBtn: document.getElementById("empty-show-hidden-btn"),
  emptyClearFiltersBtn: document.getElementById("empty-clear-filters-btn"),
  reportedOnlyNote: document.getElementById("reported-only-note"),

  detailDrawer: document.getElementById("detail-drawer"),
  drawerProcessName: document.getElementById("drawer-process-name"),
  drawerReportedBadge: document.getElementById("drawer-reported-badge"),
  drawerHintBadge: document.getElementById("drawer-hint-badge"),
  drawerSocketSummary: document.getElementById("drawer-socket-summary"),
  drawerKillBtn: document.getElementById("drawer-kill-btn"),
  drawerCloseBtn: document.getElementById("drawer-close-btn"),
  drawerStaleBanner: document.getElementById("drawer-stale-banner"),
  drawerReportedBanner: document.getElementById("drawer-reported-banner"),
  drawerHintsSection: document.getElementById("drawer-hints-section"),
  drawerContainersSection: document.getElementById("drawer-containers-section"),
  drawerContainersList: document.getElementById("drawer-containers-list"),
  drawerFields: document.getElementById("drawer-fields"),
  drawerArgvNote: document.getElementById("drawer-argv-note"),
  drawerArgvCode: document.getElementById("drawer-argv-code"),
  drawerArgvReason: document.getElementById("drawer-argv-reason"),

  modalBackdrop: document.getElementById("modal-backdrop"),
  killDialog: document.getElementById("kill-dialog"),
  killDialogTitle: document.getElementById("kill-dialog-title"),
  killDialogClose: document.getElementById("kill-dialog-close"),
  killDialogDesc: document.getElementById("kill-dialog-desc"),
  killDialogWarnings: document.getElementById("kill-dialog-warnings"),
  killDialogWarningsList: document.getElementById("kill-dialog-warnings-list"),
  killDialogDockerStop: document.getElementById("kill-dialog-docker-stop"),
  killDialogDockerCmd: document.getElementById("kill-dialog-docker-cmd"),
  killDialogDockerCopy: document.getElementById("kill-dialog-docker-copy"),
  killDialogDetails: document.getElementById("kill-dialog-details"),
  killDialogArgvWrap: document.getElementById("kill-dialog-argv-wrap"),
  killDialogArgv: document.getElementById("kill-dialog-argv"),
  killDialogError: document.getElementById("kill-dialog-error"),
  killCancelBtn: document.getElementById("kill-cancel-btn"),
  killConfirmBtn: document.getElementById("kill-confirm-btn"),

  toastRegion: document.getElementById("toast-region"),
};

/* ---------- Token & API ---------- */

function bootstrapToken() {
  const hash = window.location.hash;
  if (hash && hash.length > 1) {
    const params = new URLSearchParams(hash.slice(1));
    const fromHash = params.get("token");
    if (fromHash) {
      try {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, fromHash);
      } catch {
        // Keep in memory if sessionStorage is unavailable.
      }
      params.delete("token");
      const rest = params.toString();
      const cleaned =
        window.location.pathname +
        window.location.search +
        (rest ? `#${rest}` : "");
      window.history.replaceState(null, "", cleaned);
      return fromHash;
    }
  }
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

function clearStoredToken() {
  state.token = "";
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // Ignore storage errors.
  }
}

class ApiError extends Error {
  constructor(status, code, message, isNetwork = false, payload = null) {
    super(message || code || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.code = code || "unknown";
    this.isNetwork = isNetwork;
    this.payload = payload;
  }
}

async function apiRequest(path, options = {}) {
  const method = options.method || "GET";
  const headers = {
    Accept: "application/json",
    Authorization: `Bearer ${state.token}`,
  };
  const fetchOpts = {
    method,
    headers,
    cache: "no-store",
    credentials: "same-origin",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    fetchOpts.body = JSON.stringify(options.body);
  }

  let response;
  try {
    response = await window.fetch(path, fetchOpts);
  } catch {
    throw new ApiError(
      0,
      "network_error",
      "Could not reach the local PortScope server. It may have stopped.",
      true
    );
  }

  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }

  if (!response.ok) {
    const errObj = payload && typeof payload.error === "object" ? payload.error : null;
    const code = errObj && typeof errObj.code === "string" ? errObj.code : `http_${response.status}`;
    const msg =
      errObj && typeof errObj.message === "string"
        ? errObj.message
        : `Request failed with HTTP ${response.status}`;
    throw new ApiError(response.status, code, msg, false, payload);
  }

  return payload;
}

/* ---------- Value Helpers (§6.1) ---------- */

function isKnown(val) {
  return Boolean(val && typeof val === "object" && !val.reason);
}

function fieldReason(val) {
  if (val && typeof val === "object" && typeof val.reason === "string" && val.reason.length > 0) {
    return val.reason;
  }
  return "";
}

function fieldNote(val) {
  if (isKnown(val) && typeof val.note === "string" && val.note.length > 0) {
    return val.note;
  }
  return "";
}

function formatStringCell(val) {
  const reason = fieldReason(val);
  if (reason) {
    return { text: "—", tooltip: reason, unknown: true, note: "" };
  }
  if (!val || typeof val !== "object" || val.value === null || val.value === undefined || val.value === "") {
    return { text: "—", tooltip: "", unknown: false, note: "" };
  }
  const str = String(val.value);
  const note = fieldNote(val);
  return {
    text: note ? `${str} (${note})` : str,
    tooltip: note ? `${str} (${note})` : str,
    unknown: false,
    note,
  };
}

function shortenHome(pathStr, home) {
  if (!pathStr || !home) {
    return pathStr;
  }
  const cleanHome = home.length > 1 && home.endsWith("/") ? home.slice(0, -1) : home;
  if (!cleanHome || cleanHome === "/") {
    return pathStr;
  }
  if (pathStr === cleanHome) {
    return "~";
  }
  if (pathStr.startsWith(`${cleanHome}/`)) {
    return `~${pathStr.slice(cleanHome.length)}`;
  }
  return pathStr;
}

function compactPathMiddle(pathStr, maxLen = 38) {
  if (!pathStr || pathStr.length <= maxLen) {
    return pathStr;
  }
  const parts = pathStr.split("/").filter((p, idx) => p.length > 0 || idx === 0);
  if (parts.length >= 4) {
    const head = parts[0] === "" ? `/${parts[1]}` : `${parts[0]}/${parts[1]}`;
    const tail2 = `${parts[parts.length - 2]}/${parts[parts.length - 1]}`;
    const candidate2 = `${head}/…/${tail2}`;
    if (candidate2.length <= maxLen + 6) {
      return candidate2;
    }
    const tail1 = parts[parts.length - 1];
    const candidate1 = `${head}/…/${tail1}`;
    if (candidate1.length <= maxLen + 6) {
      return candidate1;
    }
  }
  const keepHead = Math.max(10, Math.floor((maxLen - 1) * 0.45));
  const keepTail = Math.max(12, maxLen - 1 - keepHead);
  return `${pathStr.slice(0, keepHead)}…${pathStr.slice(-keepTail)}`;
}

function formatProjectCell(holder, home, { compact = true } = {}) {
  const cwdReason = fieldReason(holder.cwd);
  const branchReason = fieldReason(holder.branch);

  if (cwdReason) {
    return { text: "—", tooltip: cwdReason, unknown: true };
  }
  const rawCwd = holder.cwd && typeof holder.cwd.value === "string" ? holder.cwd.value : "";
  if (!rawCwd || (rawCwd === "/" && branchReason)) {
    const tooltip = rawCwd === "/" && branchReason ? branchReason : "";
    return { text: "—", tooltip, unknown: Boolean(tooltip) };
  }

  const shortCwd = shortenHome(rawCwd, home);
  const displayCwd = compact ? compactPathMiddle(shortCwd, 38) : shortCwd;
  const rawBranch = isKnown(holder.branch) && typeof holder.branch.value === "string" ? holder.branch.value : "";
  const text = rawBranch ? `${displayCwd} · ${rawBranch}` : displayCwd;
  const tooltip = rawBranch ? `${rawCwd} · ${rawBranch}` : rawCwd;
  return { text, tooltip, unknown: false };
}

function formatTimestamp(isoString) {
  if (!isoString) {
    return "";
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatClock(isoString) {
  if (!isoString) {
    return "";
  }
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) {
    return isoString;
  }
  return date.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatArgvText(argvVal) {
  if (!isKnown(argvVal)) {
    return "";
  }
  if (!Array.isArray(argvVal.value) || argvVal.value.length === 0) {
    return "";
  }
  return argvVal.value.map((part) => String(part)).join(" ");
}

function pathBasename(p) {
  if (!p || typeof p !== "string") {
    return "";
  }
  const clean = p.length > 1 && p.endsWith("/") ? p.slice(0, -1) : p;
  const idx = clean.lastIndexOf("/");
  return idx >= 0 ? clean.slice(idx + 1) : clean;
}

function isHolderDockerBackend(holder) {
  if (!holder || typeof holder !== "object") {
    return false;
  }
  if (isKnown(holder.executable) && typeof holder.executable.value === "string") {
    if (DOCKER_BACKEND_BASENAMES.has(pathBasename(holder.executable.value))) {
      return true;
    }
  }
  if (isKnown(holder.name) && typeof holder.name.value === "string") {
    if (DOCKER_BACKEND_BASENAMES.has(pathBasename(holder.name.value))) {
      return true;
    }
  }
  return false;
}

function getRowContainers(row) {
  if (!row || !row.socket || !Array.isArray(row.socket.containers) || row.socket.containers.length === 0) {
    return [];
  }
  if (!isHolderDockerBackend(row.holder)) {
    return [];
  }
  return row.socket.containers.filter((c) => c && typeof c === "object");
}

function formatContainerDisplayName(c) {
  if (!c || typeof c !== "object") {
    return "container";
  }
  if (typeof c.name === "string" && c.name.length > 0) {
    return c.name;
  }
  if (typeof c.id === "string" && c.id.length > 0) {
    return c.id.slice(0, 12);
  }
  return "container";
}

function formatContainerTooltip(c) {
  if (!c || typeof c !== "object") {
    return "";
  }
  const name = formatContainerDisplayName(c);
  const inferred = c.exact === false;
  const parts = [`Container: ${name}${inferred ? " (inferred)" : ""}`];
  if (typeof c.image === "string" && c.image) {
    parts.push(`Image: ${c.image}`);
  }
  const compose = [c.compose_project, c.compose_service].filter(Boolean).join(" / ");
  if (compose) {
    parts.push(`Compose: ${compose}`);
  }
  if (typeof c.container_port === "number" && c.container_port > 0) {
    parts.push(`Container port: ${c.container_port}`);
  }
  if (typeof c.id === "string" && c.id) {
    parts.push(`ID: ${c.id.slice(0, 12)}`);
  }
  return parts.join(" · ");
}

const DOCKER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
const DOCKER_HEX_ID_RE = /^[a-fA-F0-9]{12,64}$/;

function shellSingleQuote(str) {
  return `'${String(str).replace(/'/g, "'\\''")}'`;
}

function selectDockerStopTarget(c) {
  if (!c || typeof c !== "object") {
    return "";
  }
  const rawName = typeof c.name === "string" ? c.name.trim() : "";
  const rawId = typeof c.id === "string" ? c.id.trim() : "";
  const hexId = DOCKER_HEX_ID_RE.test(rawId) ? rawId.slice(0, 12) : "";

  if (rawName && DOCKER_NAME_RE.test(rawName)) {
    return rawName;
  }
  if (hexId) {
    return hexId;
  }
  if (rawName) {
    return rawName;
  }
  return rawId ? rawId.slice(0, 12) : "";
}

function buildDockerStopCommand(containers) {
  if (!Array.isArray(containers) || containers.length === 0) {
    return "";
  }
  const seen = new Set();
  const quotedTargets = [];
  for (const c of containers) {
    const target = selectDockerStopTarget(c);
    if (target && !seen.has(target)) {
      seen.add(target);
      quotedTargets.push(shellSingleQuote(target));
    }
  }
  if (quotedTargets.length === 0) {
    return "";
  }
  return `docker stop ${quotedTargets.join(" ")}`;
}

function getRowHints(row) {
  if (!row || !row.holder || !Array.isArray(row.holder.hints)) {
    return [];
  }
  return row.holder.hints.filter((h) => h && typeof h === "object" && (h.message || h.action));
}

function isSafeHintUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    return false;
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || /[\s\u0000-\u001f]/.test(trimmed)) {
    return false;
  }
  return trimmed.startsWith("x-apple.systempreferences:");
}

function formatHintsTooltip(hints) {
  if (!Array.isArray(hints) || hints.length === 0) {
    return "";
  }
  return hints
    .map((h) => [h.message, h.action].filter(Boolean).join(" — "))
    .filter(Boolean)
    .join("\n");
}

function buildHintCardNodes(hints) {
  const frag = document.createDocumentFragment();
  if (!Array.isArray(hints)) {
    return frag;
  }
  for (const h of hints) {
    const card = document.createElement("div");
    card.className = "hint-card";

    if (h.message) {
      const title = document.createElement("p");
      title.className = "hint-card-title";
      title.textContent = `ⓘ ${h.message}`;
      card.appendChild(title);
    }

    if (h.action) {
      const action = document.createElement("p");
      action.className = "hint-card-action";
      action.textContent = String(h.action);
      card.appendChild(action);
    }

    if (isSafeHintUrl(h.url)) {
      const links = document.createElement("div");
      links.className = "hint-card-links";
      const link = document.createElement("a");
      link.className = "btn btn-secondary btn-sm hint-settings-link";
      link.setAttribute("href", h.url.trim());
      link.textContent = "Open System Settings";
      links.appendChild(link);
      card.appendChild(links);
    }

    frag.appendChild(card);
  }
  return frag;
}

function makeRowKey(socket, holder) {
  return `${socket.proto}|${socket.family}|${socket.address}|${socket.port}|${holder.pid}`;
}

function flattenSockets(sockets) {
  const rows = [];
  const byKey = new Map();
  if (!Array.isArray(sockets)) {
    return { rows, byKey };
  }
  for (const socket of sockets) {
    const holders = Array.isArray(socket.holders) ? socket.holders : [];
    for (const holder of holders) {
      const key = makeRowKey(socket, holder);
      const row = { key, socket, holder };
      rows.push(row);
      byKey.set(key, row);
    }
  }
  return { rows, byKey };
}

/* ---------- Filtering ---------- */

function rowMatchesSearch(row, tokens) {
  if (tokens.length === 0) {
    return true;
  }
  const { socket, holder } = row;
  const parts = [
    String(socket.port),
    `${socket.proto}${socket.family}`,
    socket.address || "",
    String(holder.pid),
  ];
  if (isKnown(holder.name) && holder.name.value) parts.push(String(holder.name.value));
  if (isKnown(holder.app) && holder.app.value) parts.push(String(holder.app.value));
  if (isKnown(holder.cwd) && holder.cwd.value) parts.push(String(holder.cwd.value));
  if (isKnown(holder.branch) && holder.branch.value) parts.push(String(holder.branch.value));
  if (isKnown(holder.user) && holder.user.value) parts.push(String(holder.user.value));
  if (isKnown(holder.executable) && holder.executable.value) parts.push(String(holder.executable.value));
  const argvStr = formatArgvText(holder.argv);
  if (argvStr) parts.push(argvStr);

  const containers = getRowContainers(row);
  for (const c of containers) {
    if (c.name) parts.push(String(c.name));
    if (c.image) parts.push(String(c.image));
    if (c.compose_project) parts.push(String(c.compose_project));
    if (c.compose_service) parts.push(String(c.compose_service));
    if (c.id) parts.push(String(c.id));
    if (c.container_port) parts.push(String(c.container_port));
  }

  const hints = getRowHints(row);
  for (const h of hints) {
    if (h.code) parts.push(String(h.code));
    if (h.message) parts.push(String(h.message));
  }

  const haystack = parts.join(" ").toLowerCase();
  for (const tok of tokens) {
    if (!haystack.includes(tok)) {
      return false;
    }
  }
  return true;
}

function getRowHiddenReason(row) {
  if (!row) {
    return "";
  }
  if (row.holder && row.holder.category === "system") {
    return "system";
  }
  if (row.socket && row.socket.hidden_by_default) {
    return row.socket.hidden_reason === "ephemeral_udp" ? "ephemeral_udp" : "system";
  }
  return "";
}

function isRowHiddenByDefault(row) {
  return Boolean(getRowHiddenReason(row));
}

function formatHiddenReasonBadge(row) {
  const rawReason = getRowHiddenReason(row);
  if (!rawReason) {
    return { text: "", tooltip: "", kind: "" };
  }
  if (rawReason === "ephemeral_udp") {
    const ep =
      state.meta &&
      state.meta.ephemeral_ports &&
      typeof state.meta.ephemeral_ports === "object"
        ? state.meta.ephemeral_ports
        : null;
    const range =
      ep && typeof ep.first === "number" && typeof ep.last === "number"
        ? ` (${ep.first}–${ep.last})`
        : "";
    return {
      text: "ephemeral UDP",
      tooltip: `Hidden by default: ephemeral UDP port${range}`,
      kind: "ephemeral",
    };
  }
  const catReason =
    row.holder &&
    typeof row.holder.category_reason === "string" &&
    row.holder.category_reason
      ? ` (${row.holder.category_reason})`
      : "";
  return {
    text: "system",
    tooltip: `Hidden by default: system${catReason}`,
    kind: "system",
  };
}

function getMatchingRows() {
  const trimmed = state.search.trim().toLowerCase();
  const tokens = trimmed ? trimmed.split(/\s+/) : [];
  const tcpOnly = state.filterTcp && !state.filterUdp;
  const udpOnly = state.filterUdp && !state.filterTcp;
  const mineUid = state.meta && typeof state.meta.uid === "number" ? state.meta.uid : null;

  return state.rows.filter((row) => {
    const proto = String(row.socket.proto || "").toLowerCase();
    if (tcpOnly && proto !== "tcp") return false;
    if (udpOnly && proto !== "udp") return false;
    if (state.filterMine) {
      if (mineUid === null) return false;
      if (!isKnown(row.holder.uid) || row.holder.uid.value !== mineUid) return false;
    }
    return rowMatchesSearch(row, tokens);
  });
}

function hasActiveFilters() {
  return Boolean(state.search.trim() || state.filterTcp || state.filterUdp || state.filterMine);
}

/* ---------- Rendering: Topbar, Banners & States ---------- */

function isAutoRefreshPaused() {
  return (
    state.autoRefresh &&
    (state.killDialog.open || document.hidden || state.authState !== "ok" || state.serverDown)
  );
}

function updateAutoRefreshUI() {
  const secs = Math.round(state.refreshIntervalMs / 1000);
  els.autoRefreshBtn.setAttribute("aria-pressed", state.autoRefresh ? "true" : "false");

  const paused = isAutoRefreshPaused();
  els.autoRefreshBtn.classList.toggle("is-paused", paused);

  if (!state.autoRefresh) {
    els.autoRefreshLabel.textContent = "Auto off";
    els.autoRefreshBtn.title = "Automatic refresh is off";
  } else if (state.killDialog.open) {
    els.autoRefreshLabel.textContent = "Paused (dialog)";
    els.autoRefreshBtn.title = "Automatic refresh paused while dialog is open";
  } else if (document.hidden) {
    els.autoRefreshLabel.textContent = "Paused (hidden)";
    els.autoRefreshBtn.title = "Automatic refresh paused while tab is hidden";
  } else if (state.serverDown) {
    els.autoRefreshLabel.textContent = "Paused (offline)";
    els.autoRefreshBtn.title = "Automatic refresh paused while server is unreachable";
  } else if (state.authState !== "ok") {
    els.autoRefreshLabel.textContent = "Paused";
    els.autoRefreshBtn.title = "Automatic refresh paused";
  } else {
    els.autoRefreshLabel.textContent = `Auto ${secs}s`;
    els.autoRefreshBtn.title = `Refreshing every ${secs}s (click to pause)`;
  }
}

function updateScanStatusUI() {
  if (state.authState === "no_token") {
    els.scanStatus.textContent = "Missing token";
    return;
  }
  if (state.authState === "unauthorized") {
    els.scanStatus.textContent = "Unauthorized";
    return;
  }
  if (state.serverDown) {
    els.scanStatus.textContent = "Server offline";
    return;
  }
  if (state.scanInFlight && !state.scannedAt) {
    els.scanStatus.textContent = "Scanning…";
    return;
  }
  if (state.scannedAt) {
    const clock = formatClock(state.scannedAt);
    const dur = typeof state.durationMs === "number" ? ` · ${state.durationMs} ms` : "";
    els.scanStatus.textContent = `Last scan ${clock}${dur}`;
  } else {
    els.scanStatus.textContent = "Ready";
  }
}

function renderMeta() {
  if (!state.meta) {
    els.metaVersion.hidden = true;
    els.metaUser.hidden = true;
    els.metaDocker.hidden = true;
    return;
  }
  if (state.meta.version) {
    const ver = String(state.meta.version);
    els.metaVersion.textContent = /^\d/.test(ver) ? `v${ver}` : ver;
    els.metaVersion.hidden = false;
  }
  if (state.meta.user) {
    els.metaUser.textContent = state.meta.user;
    els.metaUser.title = `Signed-in OS user (UID ${state.meta.uid})`;
    els.metaUser.hidden = false;
  }
  if (state.meta.docker && typeof state.meta.docker === "object") {
    const d = state.meta.docker;
    els.metaDocker.classList.toggle("meta-pill-ok", Boolean(d.available));
    els.metaDocker.classList.toggle("meta-pill-warn", !d.available);
    if (d.available) {
      els.metaDocker.textContent = "Docker";
      els.metaDocker.title = d.socket ? `Docker connected (${d.socket})` : "Docker connected";
    } else {
      els.metaDocker.textContent = "Docker off";
      els.metaDocker.title = d.error ? `Docker unavailable: ${d.error}` : "Docker unavailable";
    }
    els.metaDocker.hidden = false;
  } else {
    els.metaDocker.hidden = true;
  }
}

function renderWarnings() {
  const warnings = Array.isArray(state.warnings) ? state.warnings.filter(Boolean) : [];
  const key = JSON.stringify(warnings);
  if (warnings.length === 0 || key === state.dismissedWarningsKey) {
    els.warningsBanner.hidden = true;
    return;
  }
  els.warningsList.replaceChildren();
  for (const text of warnings) {
    const li = document.createElement("li");
    li.textContent = String(text);
    els.warningsList.appendChild(li);
  }
  els.warningsBanner.hidden = false;
}

function showRefusalBanner({ title, message, cliCommand = "", hints = [] }) {
  els.refusalTitle.textContent = title;
  els.refusalMessage.textContent = message;
  if (Array.isArray(hints) && hints.length > 0) {
    els.refusalHints.replaceChildren(buildHintCardNodes(hints));
    els.refusalHints.hidden = false;
  } else {
    els.refusalHints.replaceChildren();
    els.refusalHints.hidden = true;
  }
  if (cliCommand) {
    els.refusalCliCmd.textContent = cliCommand;
    els.refusalCliWrap.hidden = false;
  } else {
    els.refusalCliCmd.textContent = "";
    els.refusalCliWrap.hidden = true;
  }
  els.refusalBanner.hidden = false;
}

function hideRefusalBanner() {
  els.refusalBanner.hidden = true;
}

function showStateScreen({ title, message, code = "", actionLabel = "", onAction = null }) {
  els.stateTitle.textContent = title;
  els.stateMessage.textContent = message;
  if (code) {
    els.stateCode.textContent = code;
    els.stateCode.hidden = false;
  } else {
    els.stateCode.textContent = "";
    els.stateCode.hidden = true;
  }
  els.stateActions.replaceChildren();
  if (actionLabel && typeof onAction === "function") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-secondary";
    btn.textContent = actionLabel;
    btn.addEventListener("click", onAction);
    els.stateActions.appendChild(btn);
  }
  els.stateScreen.hidden = false;
  els.tablePanel.hidden = true;
  els.detailDrawer.hidden = true;
}

function hideStateScreen() {
  els.stateScreen.hidden = true;
  els.tablePanel.hidden = false;
}

function updateConnectionBanner() {
  if (!state.serverDown || !els.stateScreen.hidden) {
    els.connectionBanner.hidden = true;
    return;
  }
  els.connectionBannerTitle.textContent = "Server unreachable";
  els.connectionBannerMessage.textContent =
    state.serverErrorMessage || "Could not reach the local PortScope server. It may have stopped.";
  els.connectionBanner.hidden = false;
}

/* ---------- Keyed Table Rendering ---------- */

function createTableRow(key) {
  const tr = document.createElement("tr");
  tr.dataset.key = key;
  tr.tabIndex = 0;
  tr.setAttribute("aria-selected", "false");

  const tdPort = document.createElement("td");
  tdPort.className = "col-port cell-mono cell-port";

  const tdProto = document.createElement("td");
  tdProto.className = "col-proto";
  const protoStack = document.createElement("div");
  protoStack.className = "proto-cell-stack";
  const protoBadge = document.createElement("span");
  protoBadge.className = "proto-badge";
  const protoSubAddr = document.createElement("span");
  protoSubAddr.className = "proto-sub-addr cell-mono";
  protoStack.append(protoBadge, protoSubAddr);
  tdProto.appendChild(protoStack);

  const tdAddr = document.createElement("td");
  tdAddr.className = "col-addr cell-mono";

  const tdPid = document.createElement("td");
  tdPid.className = "col-pid cell-mono";

  const tdProcess = document.createElement("td");
  tdProcess.className = "col-process";
  const procStack = document.createElement("div");
  procStack.className = "process-cell-stack";
  const procInner = document.createElement("span");
  procInner.className = "process-cell-inner";
  const procName = document.createElement("span");
  procName.className = "process-name-text";
  const procReported = document.createElement("span");
  procReported.className = "reported-badge";
  procReported.title = REPORTED_ONLY_TOOLTIP;
  procReported.hidden = true;
  const procHint = document.createElement("span");
  procHint.className = "hint-badge";
  procHint.hidden = true;
  const procHiddenBadge = document.createElement("span");
  procHiddenBadge.className = "hidden-reason-badge";
  procHiddenBadge.hidden = true;
  procInner.append(procName, procReported, procHint, procHiddenBadge);
  const procSubApp = document.createElement("span");
  procSubApp.className = "process-sub-app";
  procStack.append(procInner, procSubApp);
  tdProcess.appendChild(procStack);

  const tdApp = document.createElement("td");
  tdApp.className = "col-app";

  const tdProject = document.createElement("td");
  tdProject.className = "col-project";

  const tdUser = document.createElement("td");
  tdUser.className = "col-user";

  const tdAction = document.createElement("td");
  tdAction.className = "col-action cell-action";
  const killBtn = document.createElement("button");
  killBtn.type = "button";
  killBtn.className = "btn btn-kill-row";
  killBtn.dataset.action = "kill";
  killBtn.textContent = "Kill";
  tdAction.appendChild(killBtn);

  tr.append(tdPort, tdProto, tdAddr, tdPid, tdProcess, tdApp, tdProject, tdUser, tdAction);

  return {
    tr,
    refs: {
      tdPort,
      protoBadge,
      protoSubAddr,
      tdAddr,
      tdPid,
      procName,
      procReported,
      procHint,
      procHiddenBadge,
      procSubApp,
      tdApp,
      tdProject,
      tdUser,
      killBtn,
    },
    prev: {},
    row: null,
  };
}

function updateCell(el, nextText, nextTooltip, nextUnknown, cache, fieldPrefix) {
  if (cache[`${fieldPrefix}Text`] !== nextText) {
    el.textContent = nextText;
    cache[`${fieldPrefix}Text`] = nextText;
  }
  if (cache[`${fieldPrefix}Title`] !== nextTooltip) {
    if (nextTooltip) {
      el.title = nextTooltip;
    } else {
      el.removeAttribute("title");
    }
    cache[`${fieldPrefix}Title`] = nextTooltip;
  }
  if (cache[`${fieldPrefix}Unknown`] !== nextUnknown) {
    el.classList.toggle("is-unknown", nextUnknown);
    cache[`${fieldPrefix}Unknown`] = nextUnknown;
  }
}

function patchTableRow(entry, row, home, isSelected) {
  entry.row = row;
  const { socket, holder } = row;
  const { refs, prev } = entry;

  const portText = String(socket.port);
  if (prev.port !== portText) {
    refs.tdPort.textContent = portText;
    prev.port = portText;
  }

  const protoLabel = `${socket.proto || ""}${socket.family || ""}`;
  const isUdp = String(socket.proto || "").toLowerCase() === "udp";
  if (prev.protoLabel !== protoLabel) {
    refs.protoBadge.textContent = protoLabel;
    refs.protoBadge.classList.toggle("proto-udp", isUdp);
    refs.protoBadge.classList.toggle("proto-tcp", !isUdp);
    prev.protoLabel = protoLabel;
  }

  const addrText = socket.address || "—";
  if (prev.addr !== addrText) {
    refs.tdAddr.textContent = addrText;
    refs.tdAddr.title = addrText;
    refs.protoSubAddr.textContent = addrText;
    refs.protoSubAddr.title = addrText;
    prev.addr = addrText;
  }

  const pidText = String(holder.pid);
  if (prev.pid !== pidText) {
    refs.tdPid.textContent = pidText;
    prev.pid = pidText;
  }

  const nameInfo = formatStringCell(holder.name);
  updateCell(refs.procName, nameInfo.text, nameInfo.tooltip, nameInfo.unknown, prev, "name");

  const reportedOnly = Boolean(holder.reported_only);
  if (prev.reportedOnly !== reportedOnly) {
    refs.procReported.hidden = !reportedOnly;
    refs.procReported.textContent = reportedOnly ? "*" : "";
    if (reportedOnly) {
      refs.procReported.setAttribute("aria-label", REPORTED_ONLY_TOOLTIP);
    } else {
      refs.procReported.removeAttribute("aria-label");
    }
    prev.reportedOnly = reportedOnly;
  }

  const hints = getRowHints(row);
  const hintTooltip = formatHintsTooltip(hints);
  if (prev.hintTooltip !== hintTooltip) {
    const hasHints = hints.length > 0;
    refs.procHint.hidden = !hasHints;
    refs.procHint.textContent = hasHints ? "ⓘ" : "";
    if (hasHints) {
      refs.procHint.title = hintTooltip;
      refs.procHint.setAttribute("aria-label", hintTooltip);
    } else {
      refs.procHint.removeAttribute("title");
      refs.procHint.removeAttribute("aria-label");
    }
    prev.hintTooltip = hintTooltip;
  }

  const hiddenInfo = formatHiddenReasonBadge(row);
  const hiddenSig = `${hiddenInfo.kind}|${hiddenInfo.text}|${hiddenInfo.tooltip}`;
  if (prev.hiddenSig !== hiddenSig) {
    const isHiddenDefault = Boolean(hiddenInfo.text);
    entry.tr.classList.toggle("is-hidden-default", isHiddenDefault);
    refs.procHiddenBadge.hidden = !isHiddenDefault;
    refs.procHiddenBadge.textContent = hiddenInfo.text;
    refs.procHiddenBadge.classList.toggle(
      "hidden-reason-ephemeral",
      hiddenInfo.kind === "ephemeral"
    );
    if (isHiddenDefault && hiddenInfo.tooltip) {
      refs.procHiddenBadge.title = hiddenInfo.tooltip;
    } else {
      refs.procHiddenBadge.removeAttribute("title");
    }
    prev.hiddenSig = hiddenSig;
  }

  const containers = getRowContainers(row);
  const containersSig = containers.length > 0 ? JSON.stringify(containers) : "";
  if (containersSig) {
    if (prev.containersSig !== containersSig) {
      refs.tdApp.classList.remove("is-unknown");
      refs.procSubApp.classList.remove("is-unknown");
      refs.procSubApp.classList.remove("has-app");
      prev.appText = undefined;
      prev.subAppText = undefined;
      prev.hasApp = false;

      const buildBadges = () => {
        const wrap = document.createElement("span");
        wrap.className = "container-badges-wrap";
        for (const c of containers) {
          const badge = document.createElement("span");
          badge.className = "container-badge";
          badge.title = formatContainerTooltip(c);

          const nameSpan = document.createElement("span");
          nameSpan.className = "container-badge-name";
          nameSpan.textContent = formatContainerDisplayName(c);
          badge.appendChild(nameSpan);

          if (c.exact === false) {
            const infSpan = document.createElement("span");
            infSpan.className = "container-badge-inferred";
            infSpan.textContent = " (inferred)";
            badge.appendChild(infSpan);
          }
          wrap.appendChild(badge);
        }
        return wrap;
      };

      const combinedTooltip = containers.map(formatContainerTooltip).filter(Boolean).join("\n");
      refs.tdApp.replaceChildren(buildBadges());
      refs.tdApp.title = combinedTooltip;
      refs.procSubApp.replaceChildren(buildBadges());
      refs.procSubApp.title = combinedTooltip;
      prev.containersSig = containersSig;
    }
  } else {
    if (prev.containersSig) {
      refs.tdApp.replaceChildren();
      refs.procSubApp.replaceChildren();
      prev.containersSig = "";
    }
    const appInfo = formatStringCell(holder.app);
    updateCell(refs.tdApp, appInfo.text, appInfo.tooltip, appInfo.unknown, prev, "app");
    updateCell(refs.procSubApp, appInfo.text, appInfo.tooltip, appInfo.unknown, prev, "subApp");
    const hasApp = !appInfo.unknown && appInfo.text !== "—";
    if (prev.hasApp !== hasApp) {
      refs.procSubApp.classList.toggle("has-app", hasApp);
      prev.hasApp = hasApp;
    }
  }

  const projInfo = formatProjectCell(holder, home);
  updateCell(refs.tdProject, projInfo.text, projInfo.tooltip, projInfo.unknown, prev, "proj");

  const userInfo = formatStringCell(holder.user);
  updateCell(refs.tdUser, userInfo.text, userInfo.tooltip, userInfo.unknown, prev, "user");

  const killAria = `Kill PID ${holder.pid} (${nameInfo.text}) on port ${socket.port}`;
  if (prev.killAria !== killAria) {
    refs.killBtn.setAttribute("aria-label", killAria);
    prev.killAria = killAria;
  }

  if (prev.selected !== isSelected) {
    entry.tr.classList.toggle("is-selected", isSelected);
    entry.tr.setAttribute("aria-selected", isSelected ? "true" : "false");
    prev.selected = isSelected;
  }
}

function updateShowHiddenButtonUI(hiddenMatching) {
  const hiddenCount = hiddenMatching.length;
  els.filterShowHidden.textContent = `Show hidden (${hiddenCount})`;
  els.filterShowHidden.setAttribute("aria-pressed", state.showHidden ? "true" : "false");

  let sysCount = 0;
  let ephCount = 0;
  for (const r of hiddenMatching) {
    if (getRowHiddenReason(r) === "ephemeral_udp") {
      ephCount += 1;
    } else {
      sysCount += 1;
    }
  }
  const ep =
    state.meta &&
    state.meta.ephemeral_ports &&
    typeof state.meta.ephemeral_ports === "object"
      ? state.meta.ephemeral_ports
      : null;
  const rangePart =
    ep && typeof ep.first === "number" && typeof ep.last === "number"
      ? ` ${ep.first}–${ep.last}`
      : "";
  els.filterShowHidden.title =
    hiddenCount > 0
      ? `${hiddenCount} hidden by default (system: ${sysCount}, ephemeral UDP${rangePart}: ${ephCount})`
      : `Show system and ephemeral UDP${rangePart} sockets`;
}

function renderTable() {
  const matching = getMatchingRows();
  const hiddenMatching = [];
  const visibleByDefaultMatching = [];
  for (const row of matching) {
    if (isRowHiddenByDefault(row)) {
      hiddenMatching.push(row);
    } else {
      visibleByDefaultMatching.push(row);
    }
  }
  const hiddenCount = hiddenMatching.length;
  updateShowHiddenButtonUI(hiddenMatching);

  const visible = state.showHidden ? matching : visibleByDefaultMatching;
  const home = state.meta && typeof state.meta.home === "string" ? state.meta.home : "";
  const scrollTop = els.tableScroll.scrollTop;

  const visibleKeys = new Set();
  for (const row of visible) {
    visibleKeys.add(row.key);
  }

  // Remove rows no longer visible.
  for (const [key, entry] of rowDomCache.entries()) {
    if (!visibleKeys.has(key)) {
      if (entry.tr.parentNode === els.portsTbody) {
        els.portsTbody.removeChild(entry.tr);
      }
      rowDomCache.delete(key);
    }
  }

  // Patch existing or create new rows and reconcile DOM order in place.
  let anyReportedOnly = false;
  for (let i = 0; i < visible.length; i += 1) {
    const row = visible[i];
    if (row.holder.reported_only) {
      anyReportedOnly = true;
    }
    let entry = rowDomCache.get(row.key);
    if (!entry) {
      entry = createTableRow(row.key);
      rowDomCache.set(row.key, entry);
    }
    patchTableRow(entry, row, home, row.key === state.selectedKey);

    const currentAtIndex = els.portsTbody.children[i];
    if (currentAtIndex !== entry.tr) {
      els.portsTbody.insertBefore(entry.tr, currentAtIndex || null);
    }
  }

  if (els.tableScroll.scrollTop !== scrollTop) {
    els.tableScroll.scrollTop = scrollTop;
  }

  els.reportedOnlyNote.hidden = !anyReportedOnly;

  // Row count display
  const total = state.rows.length;
  if (total === 0 && !state.scannedAt) {
    els.rowCount.textContent = "";
  } else if (!state.showHidden && hiddenCount > 0) {
    els.rowCount.textContent = `${visible.length} ${visible.length === 1 ? "holder" : "holders"} (${hiddenCount} hidden)`;
  } else if (visible.length === total) {
    els.rowCount.textContent = `${total} ${total === 1 ? "holder" : "holders"}`;
  } else {
    els.rowCount.textContent = `${visible.length} of ${total} holders`;
  }

  // Empty state
  if (visible.length === 0) {
    if (total === 0) {
      els.emptyStateTitle.textContent = "No listening sockets found";
      els.emptyStateMessage.textContent =
        "No active TCP or UDP listening processes were reported in the last scan.";
      els.emptyShowHiddenBtn.hidden = true;
      els.emptyClearFiltersBtn.hidden = true;
    } else if (!state.showHidden && hiddenCount > 0) {
      els.emptyStateTitle.textContent = `No visible matches — ${hiddenCount} hidden ${
        hiddenCount === 1 ? "match" : "matches"
      }.`;
      els.emptyStateMessage.textContent =
        "System and ephemeral UDP sockets are hidden by default.";
      els.emptyShowHiddenBtn.textContent = "Show hidden";
      els.emptyShowHiddenBtn.hidden = false;
      els.emptyClearFiltersBtn.hidden = !hasActiveFilters();
    } else {
      els.emptyStateTitle.textContent = "No matching ports";
      els.emptyStateMessage.textContent =
        "Adjust your search query or active protocol/owner filters to see more results.";
      els.emptyShowHiddenBtn.hidden = true;
      els.emptyClearFiltersBtn.hidden = !hasActiveFilters();
    }
    els.emptyState.hidden = false;
  } else {
    els.emptyState.hidden = true;
  }
}

/* ---------- Detail Drawer ---------- */

function appendDetailField(dl, label, { text, tooltip = "", reason = "", note = "", mono = false, unknown = false }) {
  const dt = document.createElement("dt");
  dt.textContent = label;

  const dd = document.createElement("dd");
  const line = document.createElement("div");
  line.className = "detail-value-line";

  const span = document.createElement("span");
  span.textContent = text;
  if (mono && !unknown) {
    span.classList.add("detail-value-mono");
  }
  if (unknown) {
    span.classList.add("is-unknown");
  }
  if (tooltip) {
    span.title = tooltip;
  }
  line.appendChild(span);

  if (note) {
    const noteEl = document.createElement("span");
    noteEl.className = "field-note";
    noteEl.textContent = note;
    line.appendChild(noteEl);
  }

  dd.appendChild(line);

  if (reason) {
    const reasonEl = document.createElement("p");
    reasonEl.className = "field-reason";
    reasonEl.textContent = reason;
    dd.appendChild(reasonEl);
  }

  dl.append(dt, dd);
}

function buildValueDetail(val, { mono = false, formatter = null } = {}) {
  const reason = fieldReason(val);
  if (reason) {
    return { text: "—", tooltip: reason, reason, note: "", mono, unknown: true };
  }
  if (!val || typeof val !== "object" || val.value === null || val.value === undefined || val.value === "") {
    return { text: "—", tooltip: "", reason: "", note: "", mono, unknown: false };
  }
  const raw = String(val.value);
  const formatted = formatter ? formatter(val.value) : raw;
  return {
    text: formatted,
    tooltip: formatted !== raw ? raw : "",
    reason: "",
    note: fieldNote(val),
    mono,
    unknown: false,
  };
}

function renderDetailDrawer() {
  if (!state.selectedKey) {
    els.detailDrawer.hidden = true;
    return;
  }

  const liveRow = state.rowByKey.get(state.selectedKey);
  const row = liveRow || state.selectedSnapshot;
  if (!row) {
    els.detailDrawer.hidden = true;
    return;
  }
  if (liveRow) {
    state.selectedSnapshot = liveRow;
  }

  const { socket, holder } = row;
  const home = state.meta && typeof state.meta.home === "string" ? state.meta.home : "";

  const nameInfo = formatStringCell(holder.name);
  els.drawerProcessName.textContent = nameInfo.text === "—" ? `PID ${holder.pid}` : nameInfo.text;
  els.drawerReportedBadge.hidden = !holder.reported_only;

  const hints = getRowHints(row);
  if (hints.length > 0) {
    const hintTooltip = formatHintsTooltip(hints);
    els.drawerHintBadge.title = hintTooltip;
    els.drawerHintBadge.setAttribute("aria-label", hintTooltip);
    els.drawerHintBadge.hidden = false;
    els.drawerHintsSection.replaceChildren(buildHintCardNodes(hints));
    els.drawerHintsSection.hidden = false;
  } else {
    els.drawerHintBadge.removeAttribute("title");
    els.drawerHintBadge.removeAttribute("aria-label");
    els.drawerHintBadge.hidden = true;
    els.drawerHintsSection.replaceChildren();
    els.drawerHintsSection.hidden = true;
  }

  const containers = getRowContainers(row);
  if (containers.length > 0) {
    els.drawerContainersList.replaceChildren();
    for (const c of containers) {
      const card = document.createElement("div");
      card.className = "container-card";

      const header = document.createElement("div");
      header.className = "container-card-header";
      const cName = document.createElement("span");
      cName.className = "container-card-name";
      cName.textContent =
        c.exact === false
          ? `${formatContainerDisplayName(c)} (inferred)`
          : formatContainerDisplayName(c);
      header.appendChild(cName);

      const stopCmd = buildDockerStopCommand([c]);
      if (stopCmd) {
        const copyStopBtn = document.createElement("button");
        copyStopBtn.type = "button";
        copyStopBtn.className = "btn btn-secondary btn-sm";
        copyStopBtn.textContent = "Copy docker stop";
        copyStopBtn.title = stopCmd;
        copyStopBtn.addEventListener("click", () => {
          copyTextWithFeedback(stopCmd, `Copied: ${stopCmd}`);
        });
        header.appendChild(copyStopBtn);
      }
      card.appendChild(header);

      const grid = document.createElement("dl");
      grid.className = "container-card-grid";

      const addRow = (label, value) => {
        const dt = document.createElement("dt");
        dt.textContent = label;
        const dd = document.createElement("dd");
        dd.textContent = value || "—";
        grid.append(dt, dd);
      };

      addRow("ID", c.id ? String(c.id).slice(0, 12) : "—");
      addRow("Image", c.image ? String(c.image) : "—");
      const compose = [c.compose_project, c.compose_service].filter(Boolean).join(" / ");
      addRow("Compose", compose || "—");
      addRow(
        "Port",
        typeof c.container_port === "number" && c.container_port > 0
          ? `${c.container_port}/${socket.proto}${c.exact === false ? " (inferred)" : ""}`
          : "—"
      );
      if (stopCmd) {
        addRow("Stop", stopCmd);
      }

      card.appendChild(grid);
      els.drawerContainersList.appendChild(card);
    }
    els.drawerContainersSection.hidden = false;
  } else {
    els.drawerContainersList.replaceChildren();
    els.drawerContainersSection.hidden = true;
  }

  els.drawerSocketSummary.textContent = `${socket.port} · ${socket.proto}${socket.family} · ${socket.address}`;

  els.drawerStaleBanner.hidden = Boolean(liveRow);
  els.drawerReportedBanner.hidden = !holder.reported_only;
  els.drawerKillBtn.disabled = !liveRow;

  els.drawerFields.replaceChildren();
  appendDetailField(els.drawerFields, "PID", { text: String(holder.pid), mono: true });
  appendDetailField(els.drawerFields, "PPID", buildValueDetail(holder.ppid, { mono: true }));
  appendDetailField(els.drawerFields, "Name", buildValueDetail(holder.name));
  if (typeof holder.category === "string" && holder.category) {
    const catReason =
      typeof holder.category_reason === "string" && holder.category_reason
        ? holder.category_reason
        : "";
    const catText = catReason ? `${holder.category} (${catReason})` : holder.category;
    appendDetailField(els.drawerFields, "Category", {
      text: catText,
      tooltip: catText,
    });
  }
  appendDetailField(els.drawerFields, "User", buildValueDetail(holder.user));
  appendDetailField(els.drawerFields, "UID", buildValueDetail(holder.uid, { mono: true }));
  appendDetailField(
    els.drawerFields,
    "Started",
    buildValueDetail(holder.start, {
      mono: true,
      formatter: (iso) => formatTimestamp(String(iso)),
    })
  );
  appendDetailField(els.drawerFields, "Executable", buildValueDetail(holder.executable, { mono: true }));
  appendDetailField(
    els.drawerFields,
    "CWD",
    buildValueDetail(holder.cwd, {
      mono: true,
      formatter: (p) => shortenHome(String(p), home),
    })
  );
  appendDetailField(els.drawerFields, "App", buildValueDetail(holder.app));
  appendDetailField(els.drawerFields, "Git Branch", buildValueDetail(holder.branch, { mono: true }));

  const argvReason = fieldReason(holder.argv);
  const argvNote = fieldNote(holder.argv);
  if (argvNote) {
    els.drawerArgvNote.textContent = argvNote;
    els.drawerArgvNote.hidden = false;
  } else {
    els.drawerArgvNote.textContent = "";
    els.drawerArgvNote.hidden = true;
  }

  if (argvReason) {
    els.drawerArgvCode.textContent = "—";
    els.drawerArgvCode.title = argvReason;
    els.drawerArgvCode.classList.add("is-unknown");
    els.drawerArgvReason.textContent = argvReason;
    els.drawerArgvReason.hidden = false;
  } else {
    const argvText = formatArgvText(holder.argv);
    els.drawerArgvCode.textContent = argvText || "—";
    els.drawerArgvCode.removeAttribute("title");
    els.drawerArgvCode.classList.toggle("is-unknown", !argvText);
    els.drawerArgvReason.textContent = "";
    els.drawerArgvReason.hidden = true;
  }

  els.detailDrawer.hidden = false;
}

function selectRow(key) {
  if (!key) {
    state.selectedKey = null;
    state.selectedSnapshot = null;
  } else {
    state.selectedKey = key;
    const found = state.rowByKey.get(key);
    if (found) {
      state.selectedSnapshot = found;
    }
  }
  renderTable();
  renderDetailDrawer();
}

/* ---------- Toasts ---------- */

function showToast(message, variant = "info", durationMs = 5000) {
  const toast = document.createElement("div");
  toast.className = `toast toast-${variant}`;
  toast.setAttribute("role", variant === "error" ? "alert" : "status");

  const text = document.createElement("p");
  text.className = "toast-text";
  text.textContent = message;

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn btn-ghost btn-icon";
  closeBtn.setAttribute("aria-label", "Dismiss notification");
  closeBtn.textContent = "×";

  const remove = () => {
    if (toast.parentNode) {
      toast.parentNode.removeChild(toast);
    }
  };
  closeBtn.addEventListener("click", remove);

  toast.append(text, closeBtn);
  els.toastRegion.appendChild(toast);

  if (durationMs > 0) {
    window.setTimeout(remove, durationMs);
  }
}

/* ---------- Kill Flow (§3.4 & §5) ---------- */

function buildAllowSystemCliCommand(row) {
  const port = row && row.socket && row.socket.port ? row.socket.port : null;
  const pid = row && row.holder ? row.holder.pid : null;
  if (port && pid) {
    return `portscope kill ${port} --pid ${pid} --allow-system`;
  }
  if (pid) {
    return `portscope kill --pid ${pid} --allow-system`;
  }
  return "portscope kill --allow-system";
}

function buildKillRequest(row, { signal, dryRun, includeTimeout = true }) {
  const body = {
    pid: row.holder.pid,
    start: String(row.holder.start.value),
    signal,
    dry_run: dryRun,
  };
  if (row.socket && typeof row.socket.port === "number" && row.socket.port > 0) {
    body.port = row.socket.port;
  }
  if (includeTimeout && signal === "TERM") {
    body.timeout_ms = KILL_TERM_TIMEOUT_MS;
  }
  return body;
}

function getFocusableElements(container) {
  const selector = [
    "button:not([disabled])",
    "a[href]",
    "input:not([disabled])",
    "select:not([disabled])",
    "textarea:not([disabled])",
    '[tabindex]:not([tabindex="-1"])',
  ].join(",");
  return Array.from(container.querySelectorAll(selector)).filter((el) => !el.hidden);
}

function renderKillDialog() {
  const dlg = state.killDialog;
  if (!dlg.open || !dlg.row) {
    els.modalBackdrop.hidden = true;
    return;
  }

  const { socket, holder } = dlg.row;
  const isForce = dlg.stage === "force";

  els.killDialogTitle.textContent = isForce ? "Force kill (SIGKILL)?" : "Terminate process?";
  els.killDialogDesc.textContent = isForce
    ? `PID ${holder.pid} is still running after SIGTERM. Sending SIGKILL terminates it immediately without allowing cleanup.`
    : `Send SIGTERM to PID ${holder.pid} on port ${socket.port}? The process will be given 3 seconds to exit cleanly.`;

  const warnings = Array.isArray(dlg.warnings) ? dlg.warnings.filter(Boolean) : [];
  if (warnings.length > 0) {
    els.killDialogWarningsList.replaceChildren();
    for (const w of warnings) {
      const li = document.createElement("li");
      li.textContent = String(w);
      els.killDialogWarningsList.appendChild(li);
    }
    els.killDialogWarnings.hidden = false;
  } else {
    els.killDialogWarnings.hidden = true;
  }

  const home = state.meta && typeof state.meta.home === "string" ? state.meta.home : "";
  const projInfo = formatProjectCell(holder, home, { compact: false });
  const projReason =
    fieldReason(holder.cwd) || (projInfo.text === "—" ? fieldReason(holder.branch) : "");
  const containers = getRowContainers(dlg.row);
  const dockerStopCmd = buildDockerStopCommand(containers);

  if (dockerStopCmd) {
    els.killDialogDockerCmd.textContent = dockerStopCmd;
    els.killDialogDockerStop.hidden = false;
  } else {
    els.killDialogDockerCmd.textContent = "";
    els.killDialogDockerStop.hidden = true;
  }

  els.killDialogDetails.replaceChildren();
  appendDetailField(els.killDialogDetails, "PID", { text: String(holder.pid), mono: true });
  appendDetailField(els.killDialogDetails, "Process", buildValueDetail(holder.name));
  if (containers.length > 0) {
    const containerText = containers
      .map((c) =>
        c.exact === false
          ? `${formatContainerDisplayName(c)} (inferred)`
          : formatContainerDisplayName(c)
      )
      .join(", ");
    appendDetailField(els.killDialogDetails, "App", {
      text: `docker: ${containerText}`,
      tooltip: containers.map(formatContainerTooltip).filter(Boolean).join("\n"),
      mono: true,
    });
  } else {
    appendDetailField(els.killDialogDetails, "App", buildValueDetail(holder.app));
  }
  appendDetailField(els.killDialogDetails, "Project", {
    text: projInfo.text,
    tooltip: projInfo.tooltip,
    reason: projReason,
    mono: !projInfo.unknown && projInfo.text !== "—",
    unknown: projInfo.unknown,
  });
  appendDetailField(els.killDialogDetails, "User", buildValueDetail(holder.user));
  appendDetailField(els.killDialogDetails, "Port", {
    text: `${socket.port} (${socket.proto}${socket.family} ${socket.address})`,
    mono: true,
  });
  appendDetailField(
    els.killDialogDetails,
    "Started",
    buildValueDetail(holder.start, {
      mono: true,
      formatter: (iso) => formatTimestamp(String(iso)),
    })
  );
  appendDetailField(els.killDialogDetails, "Executable", buildValueDetail(holder.executable, { mono: true }));

  const argvReason = fieldReason(holder.argv);
  if (argvReason) {
    els.killDialogArgv.textContent = `— (${argvReason})`;
    els.killDialogArgv.classList.add("is-unknown");
  } else {
    const argvText = formatArgvText(holder.argv);
    els.killDialogArgv.textContent = argvText || "—";
    els.killDialogArgv.classList.toggle("is-unknown", !argvText);
  }

  els.killCancelBtn.disabled = dlg.busy;
  els.killDialogClose.disabled = dlg.busy;
  els.killConfirmBtn.disabled = dlg.busy;
  if (dlg.busy) {
    els.killConfirmBtn.textContent = isForce ? "Sending SIGKILL…" : "Sending SIGTERM…";
  } else {
    els.killConfirmBtn.textContent = isForce ? "Force Kill (SIGKILL)" : "Send SIGTERM";
  }

  els.modalBackdrop.hidden = false;
}

function openKillDialog(row, warnings, returnFocusEl) {
  state.killDialog = {
    open: true,
    stage: "term",
    row,
    warnings: Array.isArray(warnings) ? warnings : [],
    busy: false,
    returnFocusEl: returnFocusEl || document.activeElement,
  };
  els.killDialogError.textContent = "";
  els.killDialogError.hidden = true;

  cancelScheduledRefresh();
  updateAutoRefreshUI();
  renderKillDialog();

  // Default focus on Cancel button (§5).
  els.killCancelBtn.focus();
}

function closeKillDialog() {
  const returnEl = state.killDialog.returnFocusEl;
  state.killDialog = {
    open: false,
    stage: "term",
    row: null,
    warnings: [],
    busy: false,
    returnFocusEl: null,
  };
  els.modalBackdrop.hidden = true;
  els.killDialogError.textContent = "";
  els.killDialogError.hidden = true;

  updateAutoRefreshUI();
  scheduleNextRefresh();

  if (returnEl && typeof returnEl.focus === "function" && document.contains(returnEl)) {
    returnEl.focus();
  }
}

function handleKillApiError(err, row) {
  if (err instanceof ApiError && err.status === 401) {
    handleUnauthorized();
    return;
  }
  if (err instanceof ApiError && err.isNetwork) {
    markServerDown(err.message);
    showToast(err.message, "error", 6000);
    return;
  }
  if (err instanceof ApiError && err.code === "protected") {
    showRefusalBanner({
      title: `Protected process (PID ${row.holder.pid})`,
      message: err.message,
      cliCommand: buildAllowSystemCliCommand(row),
      hints: getRowHints(row),
    });
    return;
  }
  const msg = err instanceof Error ? err.message : "Kill request failed.";
  showToast(msg, "error", 6000);
  if (err instanceof ApiError && (err.status === 404 || err.status === 409)) {
    refreshSockets();
  }
}

async function initiateKillFlow(row, triggerEl) {
  if (!row || !row.holder) {
    return;
  }
  hideRefusalBanner();

  if (!isKnown(row.holder.start) || !row.holder.start.value) {
    const reason = fieldReason(row.holder.start) || "process start time unavailable";
    showRefusalBanner({
      title: `Cannot verify process identity (PID ${row.holder.pid})`,
      message: `Start time is unknown (${reason}), so safe web termination cannot proceed.`,
    });
    return;
  }

  if (triggerEl && triggerEl instanceof HTMLButtonElement) {
    triggerEl.disabled = true;
  }

  try {
    const res = await apiRequest("/api/v1/kill", {
      method: "POST",
      body: buildKillRequest(row, { signal: "TERM", dryRun: true }),
    });
    openKillDialog(row, res && res.warnings ? res.warnings : [], triggerEl);
  } catch (err) {
    handleKillApiError(err, row);
  } finally {
    if (triggerEl && triggerEl instanceof HTMLButtonElement && document.contains(triggerEl)) {
      triggerEl.disabled = false;
    }
  }
}

async function confirmKillStep() {
  const dlg = state.killDialog;
  if (!dlg.open || dlg.busy || !dlg.row) {
    return;
  }

  const row = dlg.row;
  const isForce = dlg.stage === "force";
  const signal = isForce ? "KILL" : "TERM";

  dlg.busy = true;
  els.killDialogError.textContent = "";
  els.killDialogError.hidden = true;
  renderKillDialog();

  try {
    const res = await apiRequest("/api/v1/kill", {
      method: "POST",
      body: buildKillRequest(row, { signal, dryRun: false, includeTimeout: !isForce }),
    });

    if (res && res.outcome === "exited") {
      const msg = res.message || `PID ${row.holder.pid} exited after SIG${signal}.`;
      closeKillDialog();
      showToast(msg, "success");
      refreshSockets();
      return;
    }

    if (!isForce && res && res.outcome === "still_running") {
      dlg.busy = false;
      dlg.stage = "force";
      if (Array.isArray(res.warnings) && res.warnings.length > 0) {
        dlg.warnings = res.warnings;
      }
      renderKillDialog();
      // Default focus back to Cancel on the second confirmation step as well.
      els.killCancelBtn.focus();
      return;
    }

    const fallbackMsg =
      (res && res.message) || `PID ${row.holder.pid} did not exit after SIG${signal}.`;
    closeKillDialog();
    showToast(fallbackMsg, "warning", 6000);
    refreshSockets();
  } catch (err) {
    dlg.busy = false;
    if (err instanceof ApiError && err.status === 401) {
      closeKillDialog();
      handleUnauthorized();
      return;
    }
    if (err instanceof ApiError && err.code === "protected") {
      closeKillDialog();
      handleKillApiError(err, row);
      return;
    }
    if (err instanceof ApiError && (err.status === 404 || err.status === 409)) {
      closeKillDialog();
      handleKillApiError(err, row);
      return;
    }
    els.killDialogError.textContent =
      err instanceof Error ? err.message : "Failed to signal process.";
    els.killDialogError.hidden = false;
    renderKillDialog();
    els.killCancelBtn.focus();
  }
}

/* ---------- Polling & Data Loading ---------- */

function cancelScheduledRefresh() {
  if (state.refreshTimerId !== null) {
    window.clearTimeout(state.refreshTimerId);
    state.refreshTimerId = null;
  }
}

function scheduleNextRefresh() {
  cancelScheduledRefresh();
  if (!state.autoRefresh || isAutoRefreshPaused()) {
    updateAutoRefreshUI();
    return;
  }
  state.refreshTimerId = window.setTimeout(() => {
    state.refreshTimerId = null;
    refreshSockets();
  }, state.refreshIntervalMs);
  updateAutoRefreshUI();
}

function handleUnauthorized() {
  clearStoredToken();
  state.authState = "unauthorized";
  state.serverDown = false;
  cancelScheduledRefresh();
  updateAutoRefreshUI();
  updateScanStatusUI();
  els.connectionBanner.hidden = true;
  els.warningsBanner.hidden = true;
  hideRefusalBanner();

  showStateScreen({
    title: "Session token expired or rejected",
    message:
      "The PortScope server rejected this session token (HTTP 401). If the server was restarted, open the new URL printed by the CLI.",
    code: "portscope ui",
  });
}

function markServerDown(message) {
  state.serverDown = true;
  state.serverErrorMessage = message;
  cancelScheduledRefresh();
  updateAutoRefreshUI();
  updateScanStatusUI();

  if (!state.scannedAt) {
    showStateScreen({
      title: "Cannot connect to PortScope server",
      message: message || "The local PortScope server appears to be offline.",
      actionLabel: "Retry connection",
      onAction: () => {
        retryConnection();
      },
    });
  } else {
    updateConnectionBanner();
  }
}

async function loadMeta() {
  const meta = await apiRequest("/api/v1/meta");
  state.meta = meta;
  const minMs = typeof meta.refresh_min_ms === "number" && meta.refresh_min_ms > 0
    ? meta.refresh_min_ms
    : 1000;
  state.refreshIntervalMs = Math.max(DEFAULT_REFRESH_MS, minMs);
  renderMeta();
  updateAutoRefreshUI();
}

async function refreshSockets({ manual = false } = {}) {
  if (state.authState !== "ok") {
    return;
  }
  if (state.scanInFlight && !manual) {
    return;
  }

  cancelScheduledRefresh();
  const seq = ++state.scanSeq;
  state.scanInFlight = true;
  els.manualRefreshBtn.disabled = true;
  updateScanStatusUI();

  try {
    const data = await apiRequest("/api/v1/sockets");
    if (seq !== state.scanSeq) {
      return;
    }

    state.serverDown = false;
    state.serverErrorMessage = "";
    state.scannedAt = data.scanned_at || null;
    state.durationMs = typeof data.duration_ms === "number" ? data.duration_ms : null;
    state.warnings = Array.isArray(data.warnings) ? data.warnings : [];
    state.sockets = Array.isArray(data.sockets) ? data.sockets : [];

    const flattened = flattenSockets(state.sockets);
    state.rows = flattened.rows;
    state.rowByKey = flattened.byKey;

    hideStateScreen();
    updateConnectionBanner();
    renderWarnings();
    renderTable();
    renderDetailDrawer();
  } catch (err) {
    if (seq !== state.scanSeq) {
      return;
    }
    if (err instanceof ApiError && err.status === 401) {
      handleUnauthorized();
      return;
    }
    if (err instanceof ApiError && err.isNetwork) {
      markServerDown(err.message);
      return;
    }
    const msg = err instanceof Error ? err.message : "Failed to load listening sockets.";
    state.serverErrorMessage = msg;
    if (!state.scannedAt) {
      showStateScreen({
        title: "Failed to scan ports",
        message: msg,
        actionLabel: "Retry",
        onAction: () => {
          retryConnection();
        },
      });
    } else {
      showToast(msg, "error");
    }
  } finally {
    if (seq === state.scanSeq) {
      state.scanInFlight = false;
      els.manualRefreshBtn.disabled = false;
      updateScanStatusUI();
      scheduleNextRefresh();
    }
  }
}

async function retryConnection() {
  if (!state.token) {
    return;
  }
  state.serverDown = false;
  els.connectionBanner.hidden = true;
  try {
    if (!state.meta) {
      await loadMeta();
    }
    state.authState = "ok";
    await refreshSockets({ manual: true });
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      handleUnauthorized();
    } else if (err instanceof ApiError && err.isNetwork) {
      markServerDown(err.message);
    } else {
      markServerDown(err instanceof Error ? err.message : "Could not connect.");
    }
  }
}

async function copyTextWithFeedback(text, successMsg = "Copied to clipboard.") {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg, "success", 2500);
  } catch {
    showToast("Select and copy the text manually.", "info", 3000);
  }
}

/* ---------- Free-Port Finder (§4.3 & §5) ---------- */

function setFreePopoverOpen(open, { returnFocus = false } = {}) {
  state.freePort.open = Boolean(open);
  els.freePortPopover.hidden = !state.freePort.open;
  els.freePortBtn.setAttribute("aria-expanded", state.freePort.open ? "true" : "false");
  if (state.freePort.open) {
    els.freeStartInput.focus();
    els.freeStartInput.select();
  } else if (returnFocus) {
    els.freePortBtn.focus();
  }
}

function setFreeProto(proto) {
  state.freePort.proto = proto === "udp" ? "udp" : "tcp";
  els.freeProtoTcp.setAttribute("aria-pressed", state.freePort.proto === "tcp" ? "true" : "false");
  els.freeProtoUdp.setAttribute("aria-pressed", state.freePort.proto === "udp" ? "true" : "false");
}

function renderFreePortsResult({ label, ports, checked = null, proto = "tcp", start = null, note = "" }) {
  const validPorts = Array.isArray(ports) ? ports.filter((p) => typeof p === "number" && p > 0) : [];
  if (validPorts.length === 0) {
    els.freeResultBox.hidden = true;
    state.freePort.copyText = "";
    return;
  }

  els.freeResultLabel.textContent = label || (validPorts.length === 1 ? "Free port" : "Free ports");
  els.freePortsList.replaceChildren();
  for (const p of validPorts) {
    const chip = document.createElement("code");
    chip.className = "free-port-chip";
    chip.textContent = String(p);
    els.freePortsList.appendChild(chip);
  }

  state.freePort.copyText = validPorts.join(" ");
  els.freeCopyBtn.hidden = false;

  if (typeof checked === "number") {
    const protoUpper = String(proto || "tcp").toUpperCase();
    const startPart = typeof start === "number" ? ` from ${start}` : "";
    els.freeCheckedMeta.textContent = `Checked ${checked} ${checked === 1 ? "port" : "ports"} (${protoUpper}${startPart})`;
    els.freeCheckedMeta.hidden = false;
  } else {
    els.freeCheckedMeta.textContent = "";
    els.freeCheckedMeta.hidden = true;
  }

  const noteStr =
    typeof note === "string" && note
      ? note
      : "Ports were free at check time; another process may take them at any moment.";
  els.freeNoteText.textContent = noteStr;
  els.freeResultBox.hidden = false;
}

async function submitFreePortSearch(event) {
  if (event) {
    event.preventDefault();
  }
  if (state.freePort.busy) {
    return;
  }

  const startRaw = els.freeStartInput.value.trim();
  const countRaw = els.freeCountInput.value.trim() || "1";
  const proto = state.freePort.proto;

  els.freeErrorMsg.textContent = "";
  els.freeErrorMsg.hidden = true;
  state.freePort.busy = true;
  els.freeSubmitBtn.disabled = true;
  els.freeSubmitBtn.textContent = "Finding…";

  try {
    const qs = new URLSearchParams({
      start: startRaw,
      count: countRaw,
      proto,
    });
    const res = await apiRequest(`/api/v1/free?${qs.toString()}`);
    const ports = res && Array.isArray(res.ports) ? res.ports : [];
    renderFreePortsResult({
      label: ports.length === 1 ? "Free port" : `Free ports (${ports.length})`,
      ports,
      checked: res && typeof res.checked === "number" ? res.checked : null,
      proto: (res && res.proto) || proto,
      start: res && typeof res.start === "number" ? res.start : null,
      note: (res && res.note) || "",
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      setFreePopoverOpen(false);
      handleUnauthorized();
      return;
    }
    const msg = err instanceof Error ? err.message : "Failed to check free ports.";
    els.freeErrorMsg.textContent = msg;
    els.freeErrorMsg.hidden = false;

    const payload = err instanceof ApiError && err.payload && typeof err.payload === "object" ? err.payload : null;
    const partialPorts =
      payload && Array.isArray(payload.ports)
        ? payload.ports
        : payload && payload.error && Array.isArray(payload.error.ports)
        ? payload.error.ports
        : [];
    if (err instanceof ApiError && err.code === "none_free" && partialPorts.length > 0) {
      renderFreePortsResult({
        label: `Partial free ports (${partialPorts.length})`,
        ports: partialPorts,
        checked: payload && typeof payload.checked === "number" ? payload.checked : null,
        proto: (payload && payload.proto) || proto,
        start: payload && typeof payload.start === "number" ? payload.start : null,
        note: (payload && payload.note) || "",
      });
    } else {
      els.freeResultBox.hidden = true;
      state.freePort.copyText = "";
    }
  } finally {
    state.freePort.busy = false;
    els.freeSubmitBtn.disabled = false;
    els.freeSubmitBtn.textContent = "Find";
  }
}

/* ---------- Event Wiring ---------- */

function setFilterButtonState(button, active) {
  button.setAttribute("aria-pressed", active ? "true" : "false");
}

function clearAllFilters() {
  state.search = "";
  state.filterTcp = false;
  state.filterUdp = false;
  state.filterMine = false;
  els.searchInput.value = "";
  els.searchClearBtn.hidden = true;
  setFilterButtonState(els.filterTcp, false);
  setFilterButtonState(els.filterUdp, false);
  setFilterButtonState(els.filterMine, false);
  renderTable();
}

function bindEvents() {
  els.searchInput.addEventListener("input", () => {
    state.search = els.searchInput.value;
    els.searchClearBtn.hidden = state.search.length === 0;
    renderTable();
  });

  els.searchClearBtn.addEventListener("click", () => {
    state.search = "";
    els.searchInput.value = "";
    els.searchClearBtn.hidden = true;
    renderTable();
    els.searchInput.focus();
  });

  els.filterTcp.addEventListener("click", () => {
    state.filterTcp = !state.filterTcp;
    setFilterButtonState(els.filterTcp, state.filterTcp);
    renderTable();
  });

  els.filterUdp.addEventListener("click", () => {
    state.filterUdp = !state.filterUdp;
    setFilterButtonState(els.filterUdp, state.filterUdp);
    renderTable();
  });

  els.filterMine.addEventListener("click", () => {
    state.filterMine = !state.filterMine;
    setFilterButtonState(els.filterMine, state.filterMine);
    renderTable();
  });

  els.filterShowHidden.addEventListener("click", () => {
    state.showHidden = !state.showHidden;
    setFilterButtonState(els.filterShowHidden, state.showHidden);
    renderTable();
  });

  els.emptyShowHiddenBtn.addEventListener("click", () => {
    state.showHidden = true;
    setFilterButtonState(els.filterShowHidden, true);
    renderTable();
  });

  els.emptyClearFiltersBtn.addEventListener("click", () => {
    clearAllFilters();
    els.searchInput.focus();
  });

  els.autoRefreshBtn.addEventListener("click", () => {
    state.autoRefresh = !state.autoRefresh;
    if (state.autoRefresh) {
      scheduleNextRefresh();
    } else {
      cancelScheduledRefresh();
      updateAutoRefreshUI();
    }
  });

  els.manualRefreshBtn.addEventListener("click", () => {
    if (state.serverDown) {
      retryConnection();
    } else {
      refreshSockets({ manual: true });
    }
  });

  els.warningsDismissBtn.addEventListener("click", () => {
    state.dismissedWarningsKey = JSON.stringify(state.warnings.filter(Boolean));
    els.warningsBanner.hidden = true;
  });

  els.connectionRetryBtn.addEventListener("click", () => {
    retryConnection();
  });

  els.refusalDismissBtn.addEventListener("click", () => {
    hideRefusalBanner();
  });

  els.refusalCopyBtn.addEventListener("click", () => {
    const cmd = els.refusalCliCmd.textContent;
    if (cmd) {
      copyTextWithFeedback(cmd, "CLI command copied to clipboard.");
    }
  });

  els.killDialogDockerCopy.addEventListener("click", () => {
    const cmd = els.killDialogDockerCmd.textContent;
    if (cmd) {
      copyTextWithFeedback(cmd, `Copied: ${cmd}`);
    }
  });

  // Free-port popover events
  els.freePortBtn.addEventListener("click", () => {
    setFreePopoverOpen(!state.freePort.open);
  });

  els.freeCloseBtn.addEventListener("click", () => {
    setFreePopoverOpen(false, { returnFocus: true });
  });

  els.freeProtoTcp.addEventListener("click", () => {
    setFreeProto("tcp");
  });

  els.freeProtoUdp.addEventListener("click", () => {
    setFreeProto("udp");
  });

  els.freePortForm.addEventListener("submit", (event) => {
    submitFreePortSearch(event);
  });

  els.freeCopyBtn.addEventListener("click", () => {
    if (state.freePort.copyText) {
      copyTextWithFeedback(
        state.freePort.copyText,
        `Copied port${state.freePort.copyText.includes(" ") ? "s" : ""}: ${state.freePort.copyText}`
      );
    }
  });

  document.addEventListener("mousedown", (event) => {
    if (!state.freePort.open) return;
    const target = event.target instanceof Node ? event.target : null;
    if (!target) return;
    if (!els.freePortPopover.contains(target) && !els.freePortBtn.contains(target)) {
      setFreePopoverOpen(false);
    }
  });

  // Delegated table events
  els.portsTbody.addEventListener("click", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target) return;

    const killBtn = target.closest('button[data-action="kill"]');
    const tr = target.closest("tr[data-key]");
    if (!tr) return;

    const key = tr.dataset.key;
    const row = state.rowByKey.get(key);
    if (!row) return;

    if (killBtn) {
      event.stopPropagation();
      initiateKillFlow(row, killBtn);
      return;
    }

    selectRow(key);
  });

  els.portsTbody.addEventListener("keydown", (event) => {
    const target = event.target instanceof Element ? event.target : null;
    if (!target || target.closest("button")) return;

    const tr = target.closest("tr[data-key]");
    if (!tr) return;

    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      selectRow(tr.dataset.key);
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      const next = tr.nextElementSibling;
      if (next instanceof HTMLElement) {
        next.focus();
      }
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      const prev = tr.previousElementSibling;
      if (prev instanceof HTMLElement) {
        prev.focus();
      }
    }
  });

  // Detail drawer actions
  els.drawerCloseBtn.addEventListener("click", () => {
    selectRow(null);
  });

  els.drawerKillBtn.addEventListener("click", () => {
    if (!state.selectedKey) return;
    const row = state.rowByKey.get(state.selectedKey);
    if (row) {
      initiateKillFlow(row, els.drawerKillBtn);
    }
  });

  // Kill dialog actions & focus trap
  els.killCancelBtn.addEventListener("click", () => {
    if (!state.killDialog.busy) {
      closeKillDialog();
    }
  });

  els.killDialogClose.addEventListener("click", () => {
    if (!state.killDialog.busy) {
      closeKillDialog();
    }
  });

  els.modalBackdrop.addEventListener("click", (event) => {
    if (event.target === els.modalBackdrop && !state.killDialog.busy) {
      closeKillDialog();
    }
  });

  els.killConfirmBtn.addEventListener("click", () => {
    confirmKillStep();
  });

  document.addEventListener("keydown", (event) => {
    // Modal keyboard handling (Esc + focus trap)
    if (state.killDialog.open) {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!state.killDialog.busy) {
          closeKillDialog();
        }
        return;
      }
      if (event.key === "Tab") {
        const focusables = getFocusableElements(els.killDialog);
        if (focusables.length === 0) {
          event.preventDefault();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (event.shiftKey) {
          if (document.activeElement === first || !els.killDialog.contains(document.activeElement)) {
            event.preventDefault();
            last.focus();
          }
        } else if (document.activeElement === last || !els.killDialog.contains(document.activeElement)) {
          event.preventDefault();
          first.focus();
        }
      }
      return;
    }

    // Global shortcuts when not in a modal
    const activeTag = document.activeElement ? document.activeElement.tagName : "";
    const inInput = activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT";

    if (event.key === "Escape") {
      if (state.freePort.open) {
        event.preventDefault();
        setFreePopoverOpen(false, { returnFocus: true });
      } else if (inInput && document.activeElement === els.searchInput && state.search) {
        state.search = "";
        els.searchInput.value = "";
        els.searchClearBtn.hidden = true;
        renderTable();
      } else if (state.selectedKey) {
        selectRow(null);
      } else if (!els.refusalBanner.hidden) {
        hideRefusalBanner();
      }
      return;
    }

    if (!inInput && !event.metaKey && !event.ctrlKey && !event.altKey) {
      if (event.key === "/") {
        event.preventDefault();
        els.searchInput.focus();
        els.searchInput.select();
      } else if (event.key === "r" || event.key === "R") {
        if (state.authState === "ok") {
          event.preventDefault();
          if (state.serverDown) {
            retryConnection();
          } else {
            refreshSockets({ manual: true });
          }
        }
      }
    }
  });

  // Pause auto-refresh when tab is hidden; resume & refresh when visible again
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      cancelScheduledRefresh();
      updateAutoRefreshUI();
    } else if (state.authState === "ok" && !state.serverDown && !state.killDialog.open) {
      updateAutoRefreshUI();
      if (state.autoRefresh) {
        refreshSockets();
      }
    }
  });

  // Handle a fresh #token=... pasted into an already-open tab (e.g. after server restart)
  window.addEventListener("hashchange", () => {
    const hash = window.location.hash;
    if (!hash || hash.length <= 1) return;
    const params = new URLSearchParams(hash.slice(1));
    if (!params.has("token")) return;
    const nextToken = bootstrapToken();
    if (!nextToken) return;
    state.token = nextToken;
    state.meta = null;
    state.authState = "ok";
    state.serverDown = false;
    hideRefusalBanner();
    els.connectionBanner.hidden = true;
    updateAutoRefreshUI();
    updateScanStatusUI();
    retryConnection();
  });
}

/* ---------- Boot ---------- */

async function boot() {
  bindEvents();
  state.token = bootstrapToken();

  if (!state.token) {
    state.authState = "no_token";
    updateAutoRefreshUI();
    updateScanStatusUI();
    showStateScreen({
      title: "Authentication token required",
      message:
        "Open this dashboard using the authenticated URL printed when starting PortScope.",
      code: "portscope ui",
    });
    return;
  }

  state.authState = "ok";
  updateAutoRefreshUI();
  updateScanStatusUI();

  try {
    await loadMeta();
    await refreshSockets({ manual: true });
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      handleUnauthorized();
    } else if (err instanceof ApiError && err.isNetwork) {
      markServerDown(err.message);
    } else {
      markServerDown(err instanceof Error ? err.message : "Failed to initialize dashboard.");
    }
  }
}

boot();
