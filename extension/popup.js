// Clearwing MV3 popup controller.

const DEFAULT_SETTINGS = {
  endpoint: "http://127.0.0.1:8000",
  authMode: "bearer",
  authToken: "",
};

const endpointInput = document.getElementById("endpoint");
const authModeSelect = document.getElementById("authMode");
const authTokenInput = document.getElementById("authToken");
const saveBtn = document.getElementById("saveBtn");
const toggleBtn = document.getElementById("toggleBtn");
const statsEl = document.getElementById("stats");
const errorEl = document.getElementById("error");

let activeTabId = null;
let isAttached = false;

async function getActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  return tabs && tabs.length > 0 ? tabs[0] : null;
}

async function loadSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  endpointInput.value = stored.endpoint || DEFAULT_SETTINGS.endpoint;
  authModeSelect.value = stored.authMode === "api-key" ? "api-key" : "bearer";
  authTokenInput.value = stored.authToken || "";
}

async function saveSettings() {
  await chrome.storage.local.set({
    endpoint: (endpointInput.value || DEFAULT_SETTINGS.endpoint).trim().replace(/\/+$/, ""),
    authMode: authModeSelect.value === "api-key" ? "api-key" : "bearer",
    authToken: authTokenInput.value || "",
  });
}

async function refreshStatus() {
  const tab = await getActiveTab();
  activeTabId = tab && typeof tab.id === "number" ? tab.id : null;

  const status = await chrome.runtime.sendMessage({ action: "status" });
  const attachedTabs = Array.isArray(status.attachedTabs) ? status.attachedTabs : [];
  isAttached = activeTabId !== null && attachedTabs.includes(activeTabId);

  toggleBtn.textContent = isAttached ? "Detach Tab" : "Attach Tab";
  toggleBtn.classList.toggle("attached", isAttached);
  toggleBtn.disabled = activeTabId === null;

  statsEl.textContent =
    `State: ${isAttached ? "Attached" : "Detached"} | ` +
    `In-flight: ${status.inFlightCount} | ` +
    `Queued: ${status.pendingCount} | ` +
    `Retry: ${status.retryCount} | ` +
    `Sent: ${status.sentCount}`;
  errorEl.textContent = status.lastError || "";
}

saveBtn.addEventListener("click", async () => {
  errorEl.textContent = "";
  await saveSettings();
  await refreshStatus();
});

toggleBtn.addEventListener("click", async () => {
  if (activeTabId === null) {
    return;
  }
  errorEl.textContent = "";
  await saveSettings();
  const action = isAttached ? "detach" : "attach";
  const result = await chrome.runtime.sendMessage({ action, tabId: activeTabId });
  if (!result || !result.ok) {
    errorEl.textContent = (result && result.error) || `Failed to ${action} tab`;
  }
  await refreshStatus();
});

document.addEventListener("DOMContentLoaded", async () => {
  await loadSettings();
  await refreshStatus();
});
