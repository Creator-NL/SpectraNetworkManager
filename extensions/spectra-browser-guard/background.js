/**
 * ============================================================================
 * FILE: background.js
 * ============================================================================
 * WHAT THIS FILE DOES:
 *   1. Blocks YouTube & ad-network HTTP requests (`doubleclick.net`,
 *      `googlesyndication.com`, `googleadservices.com`, `/pagead/`,
 *      `/get_midroll_*`) at the browser network layer via `declarativeNetRequest`.
 *   2. Connects to the `SpectraNetworkManager.BrowserHost.exe` desktop bridge
 *      via Native Messaging (`com.spectranetworkmanager.browser_host`) to sync
 *      your custom blocked URLs, `@Creator` rules, and AI element investigations.
 *   3. Manages the live **Diagnostic Session Flight Recorder** across multiple
 *      YouTube videos & navigations, and saves finished sessions directly to
 *      SpectraNetworkManager (`save_diagnostic_session`) for Spectra AI review!
 *   4. Registers right-click context menu shortcuts and manages the toolbar
 *      status badge (`REC` when recording, `!` if website access is needed).
 * ============================================================================
 */

const HOST_NAME = "com.spectranetworkmanager.browser_host";
const api = typeof browser !== "undefined" ? browser : chrome;

let nativePort = null;
let syncedWithNativeHost = false;
let lastAiInvestigateTabId = null;
let nativeDisconnectStreak = 0;
let nextNativeRetryAtMs = 0;

// Diagnostic Session Flight Recorder state (survives SPA navigations across videos)
let activeDiagSession = null;
let pendingSessionSaveResolvers = new Map();

/**
 * Built-in network-level ad & telemetry rules active even when SpectraNetworkManager
 * desktop app is closed (Standalone Mode).
 */
const DEFAULT_STANDALONE_RULES = [
  {
    id: 1,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||youtube.com/api/stats/ads*",
      resourceTypes: ["xmlhttprequest", "ping", "other"]
    }
  },
  {
    id: 2,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||youtube.com/pagead/*",
      resourceTypes: ["xmlhttprequest", "script", "image", "sub_frame", "other"]
    }
  },
  {
    id: 3,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||youtube.com/get_midroll_*",
      resourceTypes: ["xmlhttprequest", "other"]
    }
  },
  {
    id: 4,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||youtube.com/ptracking*",
      resourceTypes: ["xmlhttprequest", "image", "ping", "other"]
    }
  },
  {
    id: 5,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||doubleclick.net/*",
      initiatorDomains: ["youtube.com", "www.youtube.com", "m.youtube.com", "youtube-nocookie.com"],
      resourceTypes: ["xmlhttprequest", "script", "image", "sub_frame", "media", "other"]
    }
  },
  {
    id: 6,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||googlesyndication.com/*",
      initiatorDomains: ["youtube.com", "www.youtube.com", "m.youtube.com", "youtube-nocookie.com"],
      resourceTypes: ["xmlhttprequest", "script", "image", "sub_frame", "other"]
    }
  },
  {
    id: 7,
    priority: 1,
    action: { type: "block" },
    condition: {
      urlFilter: "||googleadservices.com/*",
      initiatorDomains: ["youtube.com", "www.youtube.com", "m.youtube.com", "youtube-nocookie.com"],
      resourceTypes: ["xmlhttprequest", "script", "image", "sub_frame", "other"]
    }
  }
];

/**
 * Broadcasts a message safely to all open browser tabs.
 *
 * @param {object} payload - Message object to deliver to content scripts.
 * @returns {Promise<void>}
 */
async function broadcastToAllTabs(payload) {
  try {
    if (!api.tabs || !api.tabs.query) return;
    const tabs = await api.tabs.query({});
    for (const tab of tabs) {
      if (tab && tab.id) {
        api.tabs.sendMessage(tab.id, payload).catch(() => {});
      }
    }
  } catch {}
}

/**
 * Computes summary counts (duration, unique videos watched, ads detected, anomalies, bookmarks)
 * on a recorded diagnostic session before storing it in SpectraNetworkManager.
 *
 * @param {object} session - Diagnostic session object with `events[]`.
 * @returns {object} Finalized session object ready for JSON serialization.
 */
function finalizeDiagnosticSession(session) {
  const now = Date.now();
  const events = Array.isArray(session.events) ? session.events : [];
  const videoSet = new Set();
  let adsDetected = 0;
  let anomaliesDetected = 0;
  let userBookmarks = 0;

  for (const ev of events) {
    if (ev && ev.videoId) videoSet.add(ev.videoId);
    if (ev && ev.eventType === "AD_DETECTED") adsDetected++;
    if (ev && ev.eventType === "ANOMALY_AUTO_DETECTED") anomaliesDetected++;
    if (ev && ev.eventType === "USER_BOOKMARK") userBookmarks++;
  }

  return {
    sessionId: session.sessionId,
    extensionVersion: session.extensionVersion || "2.6.5",
    browserUserAgent: session.browserUserAgent || "",
    startedAtUtc: session.startedAtUtc,
    endedAtUtc: new Date(now).toISOString(),
    durationSeconds: Math.max(1, Math.round((now - session.startedAtMs) / 1000)),
    videosWatched: Array.from(videoSet),
    adsDetected,
    anomaliesDetected,
    userBookmarks,
    eventCount: events.length,
    events
  };
}

/**
 * Starts a new multi-video Diagnostic Flight Recorder session, sets the red `REC` badge,
 * and shows the floating recording pill on open tabs.
 *
 * @returns {Promise<object>} Current recording status payload.
 */
async function startDiagnosticSession() {
  const now = Date.now();
  const idSuffix = Math.random().toString(36).slice(2, 8);
  const manifestVer = (api.runtime && api.runtime.getManifest && api.runtime.getManifest().version) || "2.6.5";
  activeDiagSession = {
    sessionId: `${new Date(now).toISOString().replace(/[-:T.Z]/g, "").slice(0, 14)}-${idSuffix}`,
    extensionVersion: manifestVer,
    browserUserAgent: typeof navigator !== "undefined" ? navigator.userAgent || "" : "",
    startedAtMs: now,
    startedAtUtc: new Date(now).toISOString(),
    events: [
      {
        tsUtc: new Date(now).toISOString(),
        elapsedMs: 0,
        videoId: "",
        phase: "IDLE",
        eventType: "SESSION_START",
        action: "recording_started",
        details: { extensionVersion: manifestVer }
      }
    ]
  };

  await syncHostPermissionBadge();
  await broadcastToAllTabs({
    type: "diag_session_state",
    active: true,
    startedAtMs: activeDiagSession.startedAtMs,
    sessionId: activeDiagSession.sessionId
  });

  return {
    active: true,
    sessionId: activeDiagSession.sessionId,
    startedAtMs: activeDiagSession.startedAtMs,
    eventCount: activeDiagSession.events.length
  };
}

/**
 * Stops the active Diagnostic Flight Recorder session, sends the JSON log to
 * `SpectraNetworkManager.BrowserHost.exe` via Native Messaging, and clears the `REC` UI.
 *
 * @param {number|null} [triggerTabId=null] - Tab ID to display a confirmation toast on (if stopped from popup).
 * @returns {Promise<object>} Save outcome including `savedToDesktop`, `eventCount`, `anomalies`, and fallback `session`.
 */
async function stopDiagnosticSession(triggerTabId = null) {
  if (!activeDiagSession) {
    return { ok: false, active: false, savedToDesktop: false, eventCount: 0, anomalies: 0 };
  }

  const rawSession = activeDiagSession;
  activeDiagSession = null;

  await syncHostPermissionBadge();
  await broadcastToAllTabs({ type: "diag_session_state", active: false, startedAtMs: 0 });

  const finalized = finalizeDiagnosticSession(rawSession);
  let savedToDesktop = false;
  let savedFileName = "";

  if (!nativePort) {
    connectNativeHost();
  }

  if (nativePort) {
    savedToDesktop = await new Promise((resolve) => {
      const sid = finalized.sessionId;
      const timer = setTimeout(() => {
        pendingSessionSaveResolvers.delete(sid);
        resolve(false);
      }, 2800);

      pendingSessionSaveResolvers.set(sid, (ack) => {
        clearTimeout(timer);
        pendingSessionSaveResolvers.delete(sid);
        savedFileName = (ack && ack.fileName) || "";
        resolve(Boolean(ack && ack.ok));
      });

      try {
        nativePort.postMessage({
          type: "save_diagnostic_session",
          session: finalized
        });
      } catch {
        clearTimeout(timer);
        pendingSessionSaveResolvers.delete(sid);
        resolve(false);
      }
    });
  }

  const outcome = {
    ok: true,
    active: false,
    savedToDesktop,
    fileName: savedFileName,
    sessionId: finalized.sessionId,
    eventCount: finalized.eventCount,
    adsDetected: finalized.adsDetected,
    anomalies: finalized.anomaliesDetected,
    session: savedToDesktop ? null : finalized
  };

  if (triggerTabId !== null && api.tabs && api.tabs.sendMessage) {
    api.tabs
      .sendMessage(triggerTabId, {
        type: "diag_session_saved_toast",
        savedToDesktop,
        eventCount: finalized.eventCount,
        anomalies: finalized.anomaliesDetected,
        session: savedToDesktop ? null : finalized
      })
      .catch(() => {});
  }

  return outcome;
}

/**
 * Initializes default extension toggle settings in `storage.local` on first install
 * and loads `DEFAULT_STANDALONE_RULES` if the desktop Native Host hasn't synced yet.
 *
 * @returns {Promise<void>}
 */
async function ensureDefaultSettingsAndRules() {
  try {
    const stored = await api.storage.local.get([
      "spectraInitialized",
      "blockYouTubeAds",
      "blockYouTubeAnnotations",
      "blockYouTubeShorts",
      "blockYouTubeStreams",
      "autoSkipBlockedOnAutoplay",
      "showPlaceholder",
      "customRules"
    ]);

    if (!stored.spectraInitialized) {
      await api.storage.local.set({
        spectraInitialized: true,
        blockYouTubeAds: stored.blockYouTubeAds !== undefined ? stored.blockYouTubeAds : true,
        blockYouTubeAnnotations: stored.blockYouTubeAnnotations !== undefined ? stored.blockYouTubeAnnotations : true,
        blockYouTubeShorts: stored.blockYouTubeShorts !== undefined ? stored.blockYouTubeShorts : false,
        blockYouTubeStreams: stored.blockYouTubeStreams !== undefined ? stored.blockYouTubeStreams : false,
        autoSkipBlockedOnAutoplay: stored.autoSkipBlockedOnAutoplay !== undefined ? stored.autoSkipBlockedOnAutoplay : true,
        showPlaceholder: stored.showPlaceholder !== undefined ? stored.showPlaceholder : true,
        customRules: stored.customRules || []
      });
    }

    if (!syncedWithNativeHost && api.declarativeNetRequest) {
      try {
        const existing = await api.declarativeNetRequest.getDynamicRules();
        if (existing.length === 0) {
          await api.declarativeNetRequest.updateDynamicRules({
            removeRuleIds: [],
            addRules: DEFAULT_STANDALONE_RULES
          });
        }
      } catch (dnrErr) {
        console.warn("[Spectra Browser Guard] Standalone DNR init note:", dnrErr);
      }
    }
  } catch (err) {
    console.warn("[Spectra Browser Guard] Initialization fallback notice:", err);
  }
}

/**
 * Opens a Native Messaging connection to `SpectraNetworkManager.BrowserHost.exe`
 * with exponential backoff on disconnect so standalone mode stays quiet.
 *
 * @returns {void}
 */
function connectNativeHost() {
  try {
    if (!api.runtime || !api.runtime.connectNative) {
      console.warn("[Spectra Browser Guard] Native messaging API unavailable in this context.");
      return;
    }

    nativePort = api.runtime.connectNative(HOST_NAME);

    nativePort.onMessage.addListener((msg) => {
      nativeDisconnectStreak = 0;
      nextNativeRetryAtMs = 0;
      if (msg && msg.type === "rules_update") {
        syncedWithNativeHost = true;
        applyDynamicRules(msg);
      } else if (msg && msg.type === "element_picked_ack" && msg.autoApproved) {
        nativePort.postMessage({ type: "get_rules" });
      } else if (msg && msg.type === "save_diagnostic_session_ack") {
        const sid = msg.sessionId || "";
        const resolver = pendingSessionSaveResolvers.get(sid);
        if (resolver) {
          resolver(msg);
        } else if (pendingSessionSaveResolvers.size > 0) {
          const firstKey = pendingSessionSaveResolvers.keys().next().value;
          const fn = pendingSessionSaveResolvers.get(firstKey);
          if (fn) fn(msg);
        }
      } else if (msg && msg.type === "ai_investigate_ad_result") {
        syncedWithNativeHost = true;
        if (msg.rulesUpdate) {
          applyDynamicRules(msg.rulesUpdate);
        }
        api.storage.local.set({ lastAiInvestigation: msg }).catch(() => {});
        if (lastAiInvestigateTabId !== null && api.tabs && api.tabs.sendMessage) {
          api.tabs
            .sendMessage(lastAiInvestigateTabId, {
              type: "ai_investigate_applied",
              result: msg
            })
            .catch(() => {});
          lastAiInvestigateTabId = null;
        }
      }
    });

    nativePort.onDisconnect.addListener(() => {
      nativePort = null;
      nativeDisconnectStreak = Math.min(nativeDisconnectStreak + 1, 6);
      const backoffMs = Math.min(60000, 2500 * Math.pow(2, nativeDisconnectStreak - 1));
      nextNativeRetryAtMs = Date.now() + backoffMs;
      for (const [, fn] of pendingSessionSaveResolvers) {
        try {
          fn({ ok: false });
        } catch {}
      }
      pendingSessionSaveResolvers.clear();
    });

    nativePort.postMessage({ type: "get_rules" });
  } catch (e) {
    console.warn("[Spectra Browser Guard] Running in standalone mode (Native Host not connected):", e);
  }
}

/**
 * Applies updated `declarativeNetRequest` rules and custom URL / `@Creator` rules
 * received from SpectraNetworkManager, then broadcasts them to all open browser tabs.
 *
 * @param {object} payload - Rules update message from Native Host.
 * @returns {Promise<void>}
 */
async function applyDynamicRules(payload) {
  try {
    let addRules = [];
    if (payload.enabled && payload.rulesJson) {
      try {
        const parsed = JSON.parse(payload.rulesJson);
        if (Array.isArray(parsed)) {
          addRules = parsed;
        }
      } catch (err) {
        console.error("[Spectra Browser Guard] Invalid rulesJson:", err);
      }
    }

    if (api.declarativeNetRequest) {
      try {
        const existingRules = await api.declarativeNetRequest.getDynamicRules();
        const removeIds = existingRules.map((r) => r.id);

        await api.declarativeNetRequest.updateDynamicRules({
          removeRuleIds: removeIds,
          addRules: addRules
        });
      } catch (dnrErr) {
        console.warn("[Spectra Browser Guard] declarativeNetRequest update note:", dnrErr);
      }
    }

    const customRulesList = Array.isArray(payload.customRules) ? payload.customRules : [];

    await api.storage.local.set({
      spectraInitialized: true,
      showPlaceholder: payload.placeholder !== false,
      blockYouTubeAds: payload.blockYouTubeAds !== false,
      blockYouTubeAnnotations: payload.blockYouTubeAnnotations !== false,
      blockYouTubeShorts: payload.blockYouTubeShorts === true,
      blockYouTubeStreams: payload.blockYouTubeStreams === true,
      autoSkipBlockedOnAutoplay: payload.autoSkipBlockedOnAutoplay !== false,
      autoApprovePicker: payload.autoApprovePicker === true,
      activeRulesCount: addRules.length,
      customRules: customRulesList
    });

    await broadcastToAllTabs({
      type: "spectra_rules_updated",
      customRules: customRulesList,
      blockYouTubeShorts: payload.blockYouTubeShorts === true,
      blockYouTubeAds: payload.blockYouTubeAds !== false,
      autoSkipBlockedOnAutoplay: payload.autoSkipBlockedOnAutoplay !== false
    });
  } catch (err) {
    console.error("[Spectra Browser Guard] Failed to update dynamic rules:", err);
  }
}

/**
 * Registers right-click browser context menu shortcuts for blocking YouTube Creators
 * and launching the Spectra AI Element Investigator.
 *
 * @returns {void}
 */
function ensureContextMenus() {
  try {
    if (!api.contextMenus || !api.contextMenus.create) return;
    api.contextMenus.removeAll(() => {
      if (api.runtime && api.runtime.lastError) {
        /* ignore benign startup reset */
      }
      api.contextMenus.create({
        id: "spectra-block-youtube-creator",
        title: "👤 Block YouTube Creator with Spectra Guard",
        contexts: ["all"]
      });
      api.contextMenus.create({
        id: "spectra-ai-investigate-element",
        title: "🤖 Investigate Element with Spectra AI",
        contexts: ["all"]
      });
    });
  } catch (err) {
    console.warn("[Spectra Browser Guard] Context menu registration note:", err);
  }
}

if (api.contextMenus && api.contextMenus.onClicked) {
  api.contextMenus.onClicked.addListener((info, tab) => {
    if (!info || !tab || !tab.id) return;
    if (info.menuItemId === "spectra-ai-investigate-element") {
      api.tabs.sendMessage(tab.id, { type: "start_ai_investigator_picker" }).catch(() => {});
    } else if (info.menuItemId === "spectra-block-youtube-creator") {
      api.tabs.sendMessage(tab.id, { type: "start_creator_picker" }).catch(() => {});
    }
  });
}

api.runtime.onInstalled.addListener(() => {
  ensureDefaultSettingsAndRules();
  ensureContextMenus();
  connectNativeHost();
});

api.runtime.onStartup.addListener(() => {
  ensureDefaultSettingsAndRules();
  ensureContextMenus();
  connectNativeHost();
});

if (api.runtime && api.runtime.onMessage) {
  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg) return false;

    if (msg.type === "get_status") {
      api.storage.local.get(
        [
          "blockYouTubeAds",
          "blockYouTubeAnnotations",
          "blockYouTubeShorts",
          "blockYouTubeStreams",
          "autoSkipBlockedOnAutoplay",
          "customRules",
          "adsSkipped"
        ],
        (stored) => {
          sendResponse({
            connected: syncedWithNativeHost,
            blockYouTubeShorts: stored.blockYouTubeShorts === true,
            blockYouTubeStreams: stored.blockYouTubeStreams === true,
            blockYouTubeAds: stored.blockYouTubeAds !== false,
            autoSkipBlockedOnAutoplay: stored.autoSkipBlockedOnAutoplay !== false,
            adsSkipped: stored.adsSkipped || 0,
            diagRecording: activeDiagSession
              ? {
                  active: true,
                  sessionId: activeDiagSession.sessionId,
                  startedAtMs: activeDiagSession.startedAtMs,
                  eventCount: activeDiagSession.events.length
                }
              : { active: false, startedAtMs: 0, eventCount: 0 }
          });
        }
      );
      return true;
    }

    if (msg.type === "start_diag_session") {
      startDiagnosticSession().then((res) => sendResponse(res));
      return true;
    }

    if (msg.type === "get_diag_session_status") {
      sendResponse(
        activeDiagSession
          ? {
              active: true,
              sessionId: activeDiagSession.sessionId,
              startedAtMs: activeDiagSession.startedAtMs,
              eventCount: activeDiagSession.events.length
            }
          : { active: false, startedAtMs: 0, eventCount: 0 }
      );
      return false;
    }

    if (msg.type === "append_diag_events") {
      if (activeDiagSession && Array.isArray(msg.events)) {
        const cap = 4000;
        for (const ev of msg.events) {
          if (activeDiagSession.events.length < cap) {
            activeDiagSession.events.push(ev);
          }
        }
      }
      return false;
    }

    if (msg.type === "stop_diag_session") {
      const targetTabId = msg.notifyTabId || (sender && sender.tab && sender.tab.id) || null;
      stopDiagnosticSession(msg.fromPopup ? targetTabId : null).then((res) => sendResponse(res));
      return true;
    }

    if (msg.type === "ad_skipped") {
      api.storage.local.get(["adsSkipped"], (st) => {
        api.storage.local.set({ adsSkipped: (st.adsSkipped || 0) + 1 });
      });
      return false;
    }

    if (msg.type === "ai_investigate_element") {
      lastAiInvestigateTabId = sender && sender.tab && sender.tab.id ? sender.tab.id : null;
      if (nativePort) {
        try {
          nativePort.postMessage({
            type: "ai_investigate_ad",
            bundle: msg.bundle || {}
          });
          sendResponse({ ok: true, pending: true });
        } catch (e) {
          sendResponse({ ok: false, error: String(e) });
        }
      } else {
        sendResponse({
          ok: false,
          error:
            "Spectra Native Host not connected. Click 'Register Native Host for Browsers' inside SpectraNetworkManager."
        });
      }
      return true;
    }

    if (msg.type === "element_picked") {
      if (nativePort) {
        try {
          nativePort.postMessage({
            type: "element_picked",
            url: msg.url,
            title: msg.title,
            domain: msg.domain,
            videoId: msg.videoId || null,
            creatorHandle: msg.creatorHandle || null,
            creatorChannelId: msg.creatorChannelId || null,
            creatorName: msg.creatorName || null
          });
        } catch (e) {
          console.warn("[Spectra Browser Guard] Native host element picker post error:", e);
        }
      }

      api.storage.local.get(["customRules", "autoApprovePicker"], (res) => {
        const autoApproved = res.autoApprovePicker === true;
        if (autoApproved) {
          const rules = Array.isArray(res.customRules) ? res.customRules : [];
          const isCreator = Boolean(msg.creatorHandle || msg.creatorChannelId);
          rules.push({
            id: "picker-" + Date.now(),
            url: msg.url,
            pattern: msg.url,
            videoId: isCreator ? null : msg.videoId || null,
            creatorHandle: msg.creatorHandle || null,
            creatorChannelId: msg.creatorChannelId || null,
            creatorName: msg.creatorName || null,
            title: msg.title || msg.url,
            action: "block",
            resourceType: isCreator ? "creator" : "all",
            enabled: true
          });
          api.storage.local.set({ customRules: rules });
          broadcastToAllTabs({ type: "spectra_rules_updated", customRules: rules });
        }
        sendResponse({ ok: true, autoApproved });
      });
      return true;
    }

    if (msg.type === "toggle_rule") {
      if (msg.id === "yt-shorts") {
        const enabled = Boolean(msg.enabled);
        api.storage.local.set({ blockYouTubeShorts: enabled }).then(() => {
          broadcastToAllTabs({ type: "spectra_rules_updated", blockYouTubeShorts: enabled });
        });
        if (nativePort) {
          try {
            nativePort.postMessage({ type: "toggle_rule", id: "yt-shorts", enabled });
          } catch {}
        }
      }

      if (msg.id === "yt-video-stream") {
        const enabled = Boolean(msg.enabled);
        api.storage.local.set({ blockYouTubeStreams: enabled });
        if (nativePort) {
          try {
            nativePort.postMessage({ type: "toggle_rule", id: "yt-video-stream", enabled });
          } catch {}
        }
      }

      if (msg.id === "yt-autoskip-blocked") {
        const enabled = Boolean(msg.enabled);
        api.storage.local.set({ autoSkipBlockedOnAutoplay: enabled }).then(() => {
          broadcastToAllTabs({ type: "spectra_rules_updated", autoSkipBlockedOnAutoplay: enabled });
        });
        if (nativePort) {
          try {
            nativePort.postMessage({ type: "toggle_rule", id: "yt-autoskip-blocked", enabled });
          } catch {}
        }
      }

      if (msg.id === "yt-ads") {
        const enabled = Boolean(msg.enabled);
        api.storage.local.set({ blockYouTubeAds: enabled }).then(() => {
          broadcastToAllTabs({ type: "spectra_rules_updated", blockYouTubeAds: enabled });
        });
        if (nativePort) {
          try {
            nativePort.postMessage({ type: "toggle_rule", id: "yt-ads", enabled });
          } catch {}
        }
      }
    }
  });
}

/**
 * Polls or reconnects to the SpectraNetworkManager desktop Native Host every 2.5s
 * and whenever the user focuses a browser window or switches tabs.
 *
 * @returns {void}
 */
function requestRulesSync() {
  if (!nativePort) {
    if (Date.now() < nextNativeRetryAtMs) {
      return;
    }
    connectNativeHost();
  } else {
    try {
      nativePort.postMessage({ type: "get_rules" });
    } catch {
      nativePort = null;
      connectNativeHost();
    }
  }
}

if (api.windows && api.windows.onFocusChanged) {
  api.windows.onFocusChanged.addListener((winId) => {
    if (winId !== (api.windows.WINDOW_ID_NONE || -1)) {
      requestRulesSync();
    }
  });
}

if (api.tabs && api.tabs.onActivated) {
  api.tabs.onActivated.addListener(() => {
    requestRulesSync();
  });
}

setInterval(requestRulesSync, 2500);

/**
 * Updates the toolbar icon badge:
 *   - Red `REC` when a Diagnostic Session Flight Recording is active.
 *   - Magenta `!` when Firefox Temporary Add-on needs `<all_urls>` website access.
 *   - Empty when idle & granted.
 *
 * @returns {Promise<void>}
 */
async function syncHostPermissionBadge() {
  try {
    if (!api.action) return;
    if (activeDiagSession) {
      if (api.action.setBadgeText) api.action.setBadgeText({ text: "REC" });
      if (api.action.setBadgeBackgroundColor) api.action.setBadgeBackgroundColor({ color: "#FF3B5C" });
      return;
    }
    if (!api.permissions || !api.permissions.contains) return;
    const granted = await api.permissions.contains({ origins: ["<all_urls>"] });
    if (!granted) {
      if (api.action.setBadgeText) api.action.setBadgeText({ text: "!" });
      if (api.action.setBadgeBackgroundColor) api.action.setBadgeBackgroundColor({ color: "#FF2BD6" });
    } else {
      if (api.action.setBadgeText) api.action.setBadgeText({ text: "" });
    }
  } catch {}
}

if (api.permissions && api.permissions.onAdded) {
  api.permissions.onAdded.addListener(() => {
    syncHostPermissionBadge();
    ensureDefaultSettingsAndRules();
    requestRulesSync();
  });
}
if (api.permissions && api.permissions.onRemoved) {
  api.permissions.onRemoved.addListener(syncHostPermissionBadge);
}

ensureDefaultSettingsAndRules();
ensureContextMenus();
connectNativeHost();
syncHostPermissionBadge();
