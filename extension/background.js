// Clearwing Chrome MV3 service worker: captures text HTTP exchanges via chrome.debugger.

const DEBUGGER_PROTOCOL_VERSION = "1.3";
const MAX_BATCH_SIZE = 10;
const MAX_BODY_BYTES = 256 * 1024; // 256 KiB
const MAX_IN_FLIGHT = 500;
const MAX_RETRY_QUEUE = 200;
const FLUSH_INTERVAL_MS = 2000;

const BINARY_MIME_PREFIXES = [
  "image/",
  "font/",
  "audio/",
  "video/",
  "application/octet-stream",
];

const DEFAULT_SETTINGS = {
  endpoint: "http://127.0.0.1:8000",
  authMode: "bearer", // "bearer" | "api-key"
  authToken: "",
};

const attachedTabs = new Set();
const inFlight = new Map(); // key: `${tabId}:${requestId}` -> record
const pendingBatch = [];
const retryQueue = [];

let flushTimer = null;
let flushing = false;
let sentCount = 0;
let droppedCount = 0;
let lastError = "";

function isBinaryMime(mimeType) {
  if (!mimeType || typeof mimeType !== "string") {
    return false;
  }
  const lower = mimeType.trim().toLowerCase();
  return BINARY_MIME_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

function truncateUtf8Bytes(text, maxBytes) {
  if (!text || typeof text !== "string") {
    return { text: "", truncated: false };
  }
  const encoder = new TextEncoder();
  const encoded = encoder.encode(text);
  if (encoded.byteLength <= maxBytes) {
    return { text, truncated: false };
  }
  const decoder = new TextDecoder("utf-8", { fatal: false });
  return {
    text: decoder.decode(encoded.subarray(0, maxBytes)),
    truncated: true,
  };
}

function setBoundedInFlight(key, value) {
  if (inFlight.has(key)) {
    inFlight.delete(key);
  }
  while (inFlight.size >= MAX_IN_FLIGHT) {
    const oldestKey = inFlight.keys().next().value;
    if (oldestKey === undefined) {
      break;
    }
    inFlight.delete(oldestKey);
    droppedCount += 1;
  }
  inFlight.set(key, value);
}

function enqueueRetry(items) {
  for (const item of items) {
    if (retryQueue.length >= MAX_RETRY_QUEUE) {
      retryQueue.shift();
      droppedCount += 1;
    }
    retryQueue.push(item);
  }
}

async function getSettings() {
  const stored = await chrome.storage.local.get(DEFAULT_SETTINGS);
  return {
    endpoint: (stored.endpoint || DEFAULT_SETTINGS.endpoint).replace(/\/+$/, ""),
    authMode: stored.authMode === "api-key" ? "api-key" : "bearer",
    authToken: stored.authToken || "",
  };
}

function scheduleFlush() {
  if (flushTimer !== null) {
    return;
  }
  flushTimer = setTimeout(() => {
    flushTimer = null;
    void flushQueues();
  }, FLUSH_INTERVAL_MS);
}

function enqueueExchange(exchange) {
  pendingBatch.push(exchange);
  if (pendingBatch.length >= MAX_BATCH_SIZE) {
    void flushQueues();
  } else {
    scheduleFlush();
  }
}

async function sendBatch(batch, settings) {
  const headers = {
    "Content-Type": "application/json",
  };
  if (settings.authToken) {
    if (settings.authMode === "api-key") {
      headers["X-API-Key"] = settings.authToken;
    } else {
      headers["Authorization"] = `Bearer ${settings.authToken}`;
    }
  }

  const response = await fetch(`${settings.endpoint}/api/traffic/ingest`, {
    method: "POST",
    headers,
    body: JSON.stringify({ exchanges: batch }),
  });

  if (!response.ok) {
    throw new Error(`Ingest failed with HTTP ${response.status}`);
  }
}

async function flushQueues() {
  if (flushing) {
    return;
  }
  flushing = true;
  try {
    const settings = await getSettings();
    while (retryQueue.length > 0 || pendingBatch.length > 0) {
      const batch = [];
      while (batch.length < MAX_BATCH_SIZE && retryQueue.length > 0) {
        batch.push(retryQueue.shift());
      }
      while (batch.length < MAX_BATCH_SIZE && pendingBatch.length > 0) {
        batch.push(pendingBatch.shift());
      }
      if (batch.length === 0) {
        break;
      }
      try {
        await sendBatch(batch, settings);
        sentCount += batch.length;
        lastError = "";
      } catch (err) {
        lastError = err instanceof Error ? err.message : String(err);
        enqueueRetry(batch);
        break;
      }
    }
  } finally {
    flushing = false;
  }
}

function cleanupTabState(tabId) {
  attachedTabs.delete(tabId);
  const prefix = `${tabId}:`;
  for (const key of Array.from(inFlight.keys())) {
    if (key.startsWith(prefix)) {
      inFlight.delete(key);
    }
  }
}

async function attachTab(tabId) {
  if (attachedTabs.has(tabId)) {
    return { attached: true, tabId };
  }
  const target = { tabId };
  await chrome.debugger.attach(target, DEBUGGER_PROTOCOL_VERSION);
  await chrome.debugger.sendCommand(target, "Network.enable", {
    maxResourceBufferSize: MAX_BODY_BYTES,
    maxTotalBufferSize: MAX_BODY_BYTES * 8,
  });
  attachedTabs.add(tabId);
  return { attached: true, tabId };
}

async function detachTab(tabId) {
  cleanupTabState(tabId);
  try {
    await chrome.debugger.detach({ tabId });
  } catch {
    // Tab may already be detached or closed.
  }
  return { attached: false, tabId };
}

function handleRequestWillBeSent(tabId, params) {
  const { requestId, request, timestamp, wallTime, type } = params;
  if (!requestId || !request || !request.url) {
    return;
  }
  if (!request.url.startsWith("http://") && !request.url.startsWith("https://")) {
    return;
  }
  const reqBody = truncateUtf8Bytes(request.postData || "", MAX_BODY_BYTES);
  setBoundedInFlight(`${tabId}:${requestId}`, {
    tabId,
    requestId,
    url: request.url,
    method: (request.method || "GET").toUpperCase(),
    requestHeaders: request.headers || {},
    requestBody: reqBody.text,
    requestBodyTruncated: reqBody.truncated,
    resourceType: type || "",
    startedAt: wallTime ? new Date(wallTime * 1000).toISOString() : new Date().toISOString(),
    timestamp: timestamp || 0,
    response: null,
  });
}

function handleResponseReceived(tabId, params) {
  const key = `${tabId}:${params.requestId}`;
  const entry = inFlight.get(key);
  if (!entry || !params.response) {
    return;
  }
  const mimeType = params.response.mimeType || "";
  if (isBinaryMime(mimeType)) {
    inFlight.delete(key);
    return;
  }
  entry.response = {
    status: params.response.status || 0,
    statusText: params.response.statusText || "",
    mimeType,
    headers: params.response.headers || {},
    protocol: params.response.protocol || "http/1.1",
  };
}

async function handleLoadingFinished(tabId, params) {
  const key = `${tabId}:${params.requestId}`;
  const entry = inFlight.get(key);
  inFlight.delete(key);
  if (!entry || !entry.response) {
    return;
  }
  if (isBinaryMime(entry.response.mimeType)) {
    return;
  }

  let responseBody = "";
  let responseBodyTruncated = false;
  let base64Encoded = false;
  if (attachedTabs.has(tabId)) {
    try {
      const bodyResult = await chrome.debugger.sendCommand(
        { tabId },
        "Network.getResponseBody",
        { requestId: params.requestId },
      );
      base64Encoded = Boolean(bodyResult && bodyResult.base64Encoded);
      if (!base64Encoded && bodyResult && typeof bodyResult.body === "string") {
        const capped = truncateUtf8Bytes(bodyResult.body, MAX_BODY_BYTES);
        responseBody = capped.text;
        responseBodyTruncated = capped.truncated;
      }
    } catch {
      // Response body may be unavailable (e.g., 204/304 or evicted from DevTools buffer).
    }
  }

  enqueueExchange({
    source: "chrome-mv3",
    tab_id: tabId,
    captured_at: entry.startedAt,
    method: entry.method,
    url: entry.url,
    request_headers: entry.requestHeaders,
    request_body: entry.requestBody,
    request_body_truncated: entry.requestBodyTruncated,
    status_code: entry.response.status,
    reason_phrase: entry.response.statusText,
    mime_type: entry.response.mimeType,
    response_headers: entry.response.headers,
    response_body: responseBody,
    response_body_truncated: responseBodyTruncated,
    response_base64_skipped: base64Encoded,
  });
}

chrome.debugger.onEvent.addListener((source, method, params) => {
  const tabId = source.tabId;
  if (typeof tabId !== "number" || !attachedTabs.has(tabId)) {
    return;
  }
  if (method === "Network.requestWillBeSent") {
    handleRequestWillBeSent(tabId, params);
  } else if (method === "Network.responseReceived") {
    handleResponseReceived(tabId, params);
  } else if (method === "Network.loadingFinished") {
    void handleLoadingFinished(tabId, params);
  } else if (method === "Network.loadingFailed") {
    inFlight.delete(`${tabId}:${params.requestId}`);
  }
});

chrome.debugger.onDetach.addListener((source, _reason) => {
  if (typeof source.tabId === "number") {
    cleanupTabState(source.tabId);
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  if (attachedTabs.has(tabId)) {
    cleanupTabState(tabId);
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  const action = message && message.action;
  if (action === "status") {
    sendResponse({
      attachedTabs: Array.from(attachedTabs),
      inFlightCount: inFlight.size,
      pendingCount: pendingBatch.length,
      retryCount: retryQueue.length,
      sentCount,
      droppedCount,
      lastError,
    });
    return false;
  }
  if (action === "attach" && typeof message.tabId === "number") {
    attachTab(message.tabId)
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (action === "detach" && typeof message.tabId === "number") {
    detachTab(message.tabId)
      .then((res) => sendResponse({ ok: true, ...res }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (action === "flush") {
    flushQueues()
      .then(() => sendResponse({ ok: true, sentCount, retryCount: retryQueue.length }))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  return false;
});
