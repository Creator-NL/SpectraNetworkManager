/**
 * ============================================================================
 * FILE: popup.js
 * ============================================================================
 * WHAT THIS FILE DOES:
 *   - Powers the toolbar popup window (`popup.html`) when you click the
 *     Spectra Browser Guard shield icon in Firefox, Chrome, or Edge.
 *   - Shows green `✓ YouTube & All Websites Access Active` when granted or
 *     a 1-click magenta Allow button in Firefox Temporary Add-on mode.
 *   - Launches Zuignap, `@Creator` Blocker, and AI Element Investigator.
 *   - Controls the live **Diagnostic Session Flight Recorder** (`Record`,
 *     `Mark Issue`, `Stop & Send to SpectraNetworkManager`).
 *   - Syncs the 4 protection toggle switches with `background.js`.
 * ============================================================================
 */

document.addEventListener("DOMContentLoaded", async () => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  const badge = document.getElementById("statusBadge");
  const toggleShorts = document.getElementById("toggleShorts");
  const toggleStreams = document.getElementById("toggleStreams");
  const toggleAds = document.getElementById("toggleAds");
  const toggleAutoSkipBlocked = document.getElementById("toggleAutoSkipBlocked");
  const btnElementPicker = document.getElementById("btnElementPicker");
  const btnCreatorPicker = document.getElementById("btnCreatorPicker");
  const btnAiInvestigatePicker = document.getElementById("btnAiInvestigatePicker");
  const btnStartDiagRec = document.getElementById("btnStartDiagRec");
  const diagRecActivePanel = document.getElementById("diagRecActivePanel");
  const diagRecStatsText = document.getElementById("diagRecStatsText");
  const btnMarkDiagIssue = document.getElementById("btnMarkDiagIssue");
  const btnStopDiagRec = document.getElementById("btnStopDiagRec");
  const permWarningBox = document.getElementById("permWarningBox");
  const permGrantedBox = document.getElementById("permGrantedBox");
  const btnGrantHostPerms = document.getElementById("btnGrantHostPerms");

  let diagRecStartedAtMs = 0;
  let diagRecEventCount = 0;
  let diagRecTimer = null;

  /**
   * Formats elapsed milliseconds as `MM:SS` for the popup recorder readout.
   *
   * @param {number} elapsedMs - Elapsed duration in milliseconds.
   * @returns {string} Formatted `MM:SS` string.
   */
  function formatMmSs(elapsedMs) {
    const s = Math.max(0, Math.floor((elapsedMs || 0) / 1000));
    const mm = String(Math.floor(s / 60)).padStart(2, "0");
    const ss = String(s % 60).padStart(2, "0");
    return `${mm}:${ss}`;
  }

  /**
   * Updates the popup UI between idle ("RECORD DIAGNOSTIC SESSION") and active recording controls.
   *
   * @param {boolean} active - Whether a diagnostic session is currently recording.
   * @param {number} startedAtMs - Epoch start timestamp of the recording.
   * @param {number} eventCount - Total diagnostic events captured so far.
   * @returns {void}
   */
  function renderDiagRecUi(active, startedAtMs, eventCount) {
    if (diagRecTimer) {
      clearInterval(diagRecTimer);
      diagRecTimer = null;
    }
    diagRecStartedAtMs = startedAtMs || 0;
    diagRecEventCount = eventCount || 0;

    if (btnStartDiagRec) btnStartDiagRec.style.display = active ? "none" : "flex";
    if (diagRecActivePanel) diagRecActivePanel.style.display = active ? "block" : "none";

    if (active && diagRecStatsText) {
      const updateText = () => {
        diagRecStatsText.textContent = `${formatMmSs(Date.now() - diagRecStartedAtMs)} · ${diagRecEventCount} events`;
      };
      updateText();
      diagRecTimer = setInterval(() => {
        api.runtime.sendMessage({ type: "get_diag_session_status" }, (st) => {
          if (st && st.active) {
            diagRecEventCount = st.eventCount || diagRecEventCount;
            updateText();
          }
        });
      }, 1000);
    }
  }

  /**
   * Checks if `<all_urls>` host permission is active and displays either `#permGrantedBox`
   * (when already allowed) or `#permWarningBox` (when Firefox needs a 1-click grant).
   *
   * @returns {Promise<void>}
   */
  async function checkHostPermissions() {
    try {
      if (!api.permissions || !api.permissions.contains || !permWarningBox) return;
      const granted = await api.permissions.contains({ origins: ["<all_urls>"] });
      permWarningBox.style.display = granted ? "none" : "block";
      if (permGrantedBox) permGrantedBox.style.display = granted ? "block" : "none";
    } catch {}
  }
  checkHostPermissions();

  if (btnGrantHostPerms) {
    btnGrantHostPerms.addEventListener("click", async () => {
      try {
        const ok = await api.permissions.request({ origins: ["<all_urls>"] });
        if (ok) {
          if (permWarningBox) permWarningBox.style.display = "none";
          if (permGrantedBox) permGrantedBox.style.display = "block";
          if (api.action && api.action.setBadgeText) api.action.setBadgeText({ text: "" });
          if (api.tabs && api.tabs.query && api.tabs.reload) {
            const tabs = await api.tabs.query({ active: true, currentWindow: true });
            if (tabs && tabs[0] && tabs[0].id) {
              api.tabs.reload(tabs[0].id);
            }
          }
        }
      } catch (err) {
        console.warn("Permission request note:", err);
      }
    });
  }

  api.runtime.sendMessage({ type: "get_status" }, (res) => {
    if (res) {
      if (badge) {
        badge.className = res.connected ? "badge badge-on" : "badge badge-off";
        badge.innerText = res.connected ? "CONNECTED" : "STANDALONE";
      }
      if (toggleShorts && res.blockYouTubeShorts !== undefined) {
        toggleShorts.checked = res.blockYouTubeShorts;
      }
      if (toggleStreams && res.blockYouTubeStreams !== undefined) {
        toggleStreams.checked = res.blockYouTubeStreams;
      }
      if (toggleAds && res.blockYouTubeAds !== undefined) {
        toggleAds.checked = res.blockYouTubeAds;
      }
      if (toggleAutoSkipBlocked && res.autoSkipBlockedOnAutoplay !== undefined) {
        toggleAutoSkipBlocked.checked = res.autoSkipBlockedOnAutoplay;
      }
      const adsCounter = document.getElementById("adsSkippedCount");
      if (adsCounter) {
        adsCounter.textContent = String(res.adsSkipped || 0);
      }
      if (res.diagRecording) {
        renderDiagRecUi(res.diagRecording.active, res.diagRecording.startedAtMs, res.diagRecording.eventCount);
      }
    }
  });

  /**
   * Returns the currently active browser tab ID in the current window.
   *
   * @returns {Promise<number|null>} Active tab ID or null.
   */
  async function getActiveTabId() {
    try {
      if (!api.tabs || !api.tabs.query) return null;
      const tabs = await api.tabs.query({ active: true, currentWindow: true });
      return tabs && tabs[0] && tabs[0].id ? tabs[0].id : null;
    } catch {
      return null;
    }
  }

  /**
   * Sends a message to the currently active browser tab to activate one of the
   * interactive pickers (`Zuignap`, `Creator Blocker`, or `AI Investigator`) and closes the popup.
   *
   * @param {"start_element_picker"|"start_creator_picker"|"start_ai_investigator_picker"} messageType - Picker command.
   * @returns {void}
   */
  function startPickerInActiveTab(messageType) {
    getActiveTabId().then((tabId) => {
      if (tabId !== null) {
        api.tabs.sendMessage(tabId, { type: messageType }).catch(() => {});
        window.close();
      }
    });
  }

  if (btnStartDiagRec) {
    btnStartDiagRec.addEventListener("click", () => {
      api.runtime.sendMessage({ type: "start_diag_session" }, (res) => {
        if (res && res.active) {
          renderDiagRecUi(true, res.startedAtMs, res.eventCount);
        }
      });
    });
  }

  if (btnMarkDiagIssue) {
    btnMarkDiagIssue.addEventListener("click", async () => {
      const tabId = await getActiveTabId();
      if (tabId !== null) {
        api.tabs.sendMessage(tabId, { type: "diag_mark_issue", note: "Marked from Spectra Guard toolbar popup" }).catch(() => {});
        window.close();
      }
    });
  }

  if (btnStopDiagRec) {
    btnStopDiagRec.addEventListener("click", async () => {
      const tabId = await getActiveTabId();
      api.runtime.sendMessage({ type: "stop_diag_session", fromPopup: true, notifyTabId: tabId }, () => {
        renderDiagRecUi(false, 0, 0);
        window.close();
      });
    });
  }

  if (btnElementPicker) {
    btnElementPicker.addEventListener("click", () => startPickerInActiveTab("start_element_picker"));
  }

  if (btnCreatorPicker) {
    btnCreatorPicker.addEventListener("click", () => startPickerInActiveTab("start_creator_picker"));
  }

  if (btnAiInvestigatePicker) {
    btnAiInvestigatePicker.addEventListener("click", () => startPickerInActiveTab("start_ai_investigator_picker"));
  }

  if (toggleShorts) {
    toggleShorts.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-shorts",
        enabled: toggleShorts.checked
      });
    });
  }

  if (toggleStreams) {
    toggleStreams.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-video-stream",
        enabled: toggleStreams.checked
      });
    });
  }

  if (toggleAds) {
    toggleAds.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-ads",
        enabled: toggleAds.checked
      });
    });
  }

  if (toggleAutoSkipBlocked) {
    toggleAutoSkipBlocked.addEventListener("change", () => {
      api.runtime.sendMessage({
        type: "toggle_rule",
        id: "yt-autoskip-blocked",
        enabled: toggleAutoSkipBlocked.checked
      });
    });
  }
});
