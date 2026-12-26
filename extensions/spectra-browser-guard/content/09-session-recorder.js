/**
 * ============================================================================
 * FILE 09: content/09-session-recorder.js
 * ============================================================================
 * WHAT THIS FILE DOES (DIAGNOSTIC SESSION FLIGHT RECORDER):
 *   1. Stays 100% idle (ZERO allocations, ZERO UI) until you click
 *      "🔴 RECORD DIAGNOSTIC SESSION" in the Spectra Browser Guard popup.
 *   2. While recording is active:
 *        - Shows a sleek unobtrusive floating marker pill in the corner:
 *          `● REC 00:42  |  🚩 Mark Issue  |  ⏹️ Stop`
 *          so you ALWAYS know a recording is active and can bookmark the exact
 *          millisecond an ad freeze, black screen, or pause happens!
 *        - Captures clean delta telemetry across multiple videos & navigations
 *          (`PHASE_CHANGE`, `AD_DETECTED`, `ACTION_TAKEN`, `VIDEO_EVENT`,
 *           `USER_BOOKMARK`, and `ANOMALY_AUTO_DETECTED`) and streams batches
 *          to `background.js`.
 *   3. When you click `⏹️ Stop`, `background.js` sends the full session JSON
 *      to `SpectraNetworkManager` for inspection and Spectra AI evaluation!
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  const isTopFrame = (function () {
    try {
      return window.top === window;
    } catch {
      return true;
    }
  })();

  let recordingActive = false;
  let sessionStartedAtMs = 0;
  let pendingBatch = [];
  let flushTimerId = null;
  let pillEl = null;
  let pillTimerLabel = null;
  let pillTickInterval = null;
  let lastSnapshot = null;

  // Automatic Anomaly Detectors (flag slow ad skips, unmuted ads, or stuck start pauses)
  let adContinuousSinceMs = 0;
  let adSlowAnomalyLogged = false;
  let adUnmutedAnomalyLogged = false;
  let startPausedSinceMs = 0;
  let startPausedAnomalyLogged = false;

  /**
   * Formats elapsed recording duration in milliseconds as `MM:SS`.
   *
   * @param {number} elapsedMs - Elapsed milliseconds since session start.
   * @returns {string} Formatted timer string (e.g. "01:24").
   */
  function formatElapsedMmSs(elapsedMs) {
    const totalSec = Math.max(0, Math.floor((elapsedMs || 0) / 1000));
    const mm = String(Math.floor(totalSec / 60)).padStart(2, "0");
    const ss = String(totalSec % 60).padStart(2, "0");
    return `${mm}:${ss}`;
  }

  /**
   * Creates or removes the floating corner recording marker pill (`● REC 00:00 | 🚩 Mark Issue | ⏹️ Stop`).
   * Shown ONLY in the top browser frame and ONLY while recording is active!
   *
   * @param {boolean} show - True to show pill, false to remove completely.
   * @returns {void}
   */
  function syncFloatingRecorderPill(show) {
    if (!isTopFrame || !document || !document.documentElement) return;

    if (!show) {
      if (pillTickInterval) {
        clearInterval(pillTickInterval);
        pillTickInterval = null;
      }
      if (pillEl && typeof pillEl.remove === "function") {
        pillEl.remove();
      }
      pillEl = null;
      pillTimerLabel = null;
      const stray = typeof document.getElementById === "function" ? document.getElementById("spectra-rec-pill") : null;
      if (stray && typeof stray.remove === "function") stray.remove();
      return;
    }

    if (pillEl) return;
    if (typeof document.createElement !== "function") return;

    const pill = document.createElement("div");
    pill.id = "spectra-rec-pill";
    pill.style.cssText =
      "position:fixed;bottom:16px;right:16px;z-index:2147483647;display:flex;align-items:center;gap:8px;padding:7px 12px;border-radius:999px;background:rgba(11,14,20,0.93);border:1.5px solid #FF3B5C;color:#E6EDF3;font:12px 'Segoe UI',sans-serif;font-weight:600;box-shadow:0 6px 24px rgba(255,59,92,0.35);backdrop-filter:blur(6px);pointer-events:auto;user-select:none;";

    const dot = document.createElement("span");
    dot.textContent = "●";
    dot.style.cssText = "color:#FF3B5C;font-size:13px;line-height:1;";

    const label = document.createElement("span");
    label.textContent = "REC " + formatElapsedMmSs(Date.now() - sessionStartedAtMs);
    label.style.cssText = "font-family:Consolas,monospace;color:#FF7B93;letter-spacing:0.4px;";
    pillTimerLabel = label;

    const btnMark = document.createElement("button");
    btnMark.type = "button";
    btnMark.textContent = "🚩 Mark Issue";
    btnMark.title = "Stamp a bookmark at this exact millisecond in the diagnostic timeline";
    btnMark.style.cssText =
      "background:rgba(255,176,32,0.18)!important;border:1px solid #FFB020!important;color:#FFB020!important;padding:3px 9px!important;border-radius:999px!important;font-size:11px!important;font-weight:700!important;cursor:pointer!important;";
    btnMark.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      addUserBookmark("Marked from YouTube overlay pill");
    });

    const btnStop = document.createElement("button");
    btnStop.type = "button";
    btnStop.textContent = "⏹️ Stop";
    btnStop.title = "Stop recording and send this diagnostic log to SpectraNetworkManager";
    btnStop.style.cssText =
      "background:rgba(255,59,92,0.2)!important;border:1px solid #FF3B5C!important;color:#FFF!important;padding:3px 9px!important;border-radius:999px!important;font-size:11px!important;font-weight:700!important;cursor:pointer!important;";
    btnStop.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      requestStopSession();
    });

    pill.appendChild(dot);
    pill.appendChild(label);
    pill.appendChild(btnMark);
    pill.appendChild(btnStop);

    if (typeof document.documentElement.appendChild === "function") {
      document.documentElement.appendChild(pill);
      pillEl = pill;
    }

    pillTickInterval = setInterval(() => {
      if (pillTimerLabel && recordingActive) {
        pillTimerLabel.textContent = "REC " + formatElapsedMmSs(Date.now() - sessionStartedAtMs);
      }
    }, 500);
  }

  /**
   * Flushes buffered diagnostic events to `background.js` so multi-video recordings survive SPA navigations.
   *
   * @returns {void}
   */
  function flushPendingEvents() {
    if (flushTimerId) {
      clearTimeout(flushTimerId);
      flushTimerId = null;
    }
    if (pendingBatch.length === 0) return;
    const toSend = pendingBatch.splice(0, pendingBatch.length);
    if (G.api && G.api.runtime && typeof G.api.runtime.sendMessage === "function") {
      try {
        const p = G.api.runtime.sendMessage({ type: "append_diag_events", events: toSend });
        if (p && typeof p.catch === "function") p.catch(() => {});
      } catch {}
    }
  }

  /**
   * Records a structured diagnostic event into the active recording session.
   * Returns immediately with zero overhead when no session is recording.
   *
   * @param {string} eventType - Category ("PHASE_CHANGE", "AD_DETECTED", "ACTION_TAKEN", "VIDEO_EVENT", "USER_BOOKMARK", "ANOMALY_AUTO_DETECTED").
   * @param {string} phase - Active phase ("IDLE"|"START"|"MIDDLE"|"END"|"ACTIVE").
   * @param {string} action - Short action or transition name.
   * @param {object} [details] - Compact telemetry properties.
   * @returns {void}
   */
  function logEvent(eventType, phase, action, details) {
    if (!recordingActive) return;

    const entry = {
      tsUtc: new Date().toISOString(),
      elapsedMs: Math.max(0, Date.now() - sessionStartedAtMs),
      videoId: G.extractYouTubeVideoId(window.location.href) || "",
      phase: phase || (lastSnapshot ? lastSnapshot.phase : "IDLE"),
      eventType: String(eventType || "INFO"),
      action: String(action || ""),
      details: details || {}
    };

    pendingBatch.push(entry);
    if (pendingBatch.length >= 12 || eventType === "USER_BOOKMARK" || eventType === "ANOMALY_AUTO_DETECTED") {
      flushPendingEvents();
    } else if (!flushTimerId) {
      flushTimerId = setTimeout(flushPendingEvents, 750);
    }
  }

  /**
   * Captures an on-demand live snapshot directly from `#movie_player` and `<video>`
   * so `USER_BOOKMARK` stamps always show accurate live telemetry even if a tick errored.
   *
   * @returns {{snap: object, health: object, videoReadyState: number}} Live player & engine diagnostics.
   */
  function captureLiveBookmarkDiagnostics() {
    const C = window.SpectraYouTubeCore;
    let snap = lastSnapshot || {};
    let videoReadyState = -1;
    try {
      const player =
        (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
        (typeof document.querySelector === "function" && document.querySelector("#movie_player, .html5-video-player")) ||
        null;
      const video =
        (player &&
          typeof player.querySelector === "function" &&
          (player.querySelector("video.html5-main-video") || player.querySelector("video"))) ||
        null;
      if (video && Number.isFinite(video.readyState)) {
        videoReadyState = video.readyState;
      }
      if (C && typeof C.buildPhaseSnapshot === "function") {
        snap = C.buildPhaseSnapshot(player, video) || snap;
      }
    } catch {}

    const health =
      C && typeof C.getEngineHealth === "function"
        ? C.getEngineHealth()
        : { engineTickCount: 0, lastEngineError: "" };

    return { snap, health, videoReadyState };
  }

  /**
   * Stamps a highlighted `USER_BOOKMARK` event at the current millisecond with full live `#movie_player` telemetry.
   *
   * @param {string} [note="User marked issue"] - Optional label for the bookmark.
   * @returns {void}
   */
  function addUserBookmark(note = "User marked issue") {
    if (!recordingActive) return;
    const { snap, health, videoReadyState } = captureLiveBookmarkDiagnostics();
    logEvent("USER_BOOKMARK", snap.phase || "IDLE", note, {
      url: window.location.href,
      isAd: Boolean(snap.isAd),
      adSignals: snap.adSignals || [],
      playerState: snap.playerState,
      playerClasses: snap.playerClasses || [],
      t: Number((snap.videoCurrentTime || 0).toFixed(2)),
      dur: Number.isFinite(snap.videoDuration) ? Number(snap.videoDuration.toFixed(1)) : -1,
      mainDur: Number((snap.mainVideoDuration || 0).toFixed(1)),
      paused: Boolean(snap.videoPaused),
      muted: Boolean(snap.videoMuted),
      rate: snap.playbackRate || 1,
      playBtn: snap.playButtonLabel || "",
      videoReadyState,
      engineTickCount: health.engineTickCount || 0,
      lastEngineError: health.lastEngineError || ""
    });
    G.showToast("🚩 Issue bookmark stamped at " + formatElapsedMmSs(Date.now() - sessionStartedAtMs), 2200);
  }

  /**
   * Inspects each phase snapshot while recording is active to automatically flag anomalies
   * (slow ad > 1.5s, unmuted ad, or stuck pause at START > 2.5s).
   *
   * @param {object} snapshot - Read-only snapshot from `03-youtube-phase-detector.js`.
   * @returns {void}
   */
  function onPhaseTick(snapshot) {
    lastSnapshot = snapshot;
    if (!recordingActive || !snapshot) return;

    const now = Date.now();

    // 1. Auto-detect ad staying active > 1.5s or playing unmuted audio
    if (snapshot.isAd) {
      if (adContinuousSinceMs === 0) {
        adContinuousSinceMs = now;
        adSlowAnomalyLogged = false;
        adUnmutedAnomalyLogged = false;
      }
      if (!snapshot.videoMuted && !adUnmutedAnomalyLogged) {
        adUnmutedAnomalyLogged = true;
        logEvent("ANOMALY_AUTO_DETECTED", snapshot.phase, "ad_audio_unmuted_during_ad", {
          adSignals: snapshot.adSignals,
          t: Number(snapshot.videoCurrentTime.toFixed(2)),
          dur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
          rate: snapshot.playbackRate
        });
      }
      if (now - adContinuousSinceMs >= 1500 && !adSlowAnomalyLogged) {
        adSlowAnomalyLogged = true;
        logEvent("ANOMALY_AUTO_DETECTED", snapshot.phase, "ad_stuck_over_1500ms", {
          adSignals: snapshot.adSignals,
          playerClasses: snapshot.playerClasses,
          t: Number(snapshot.videoCurrentTime.toFixed(2)),
          dur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
          muted: snapshot.videoMuted,
          rate: snapshot.playbackRate,
          playerState: snapshot.playerState
        });
      }
    } else {
      adContinuousSinceMs = 0;
      adSlowAnomalyLogged = false;
      adUnmutedAnomalyLogged = false;
    }

    // 2. Auto-detect video stuck paused at START > 2.5s without manual user pause
    if (
      snapshot.phase === "START" &&
      !snapshot.isAd &&
      snapshot.videoPaused &&
      !snapshot.videoEnded &&
      !snapshot.userManuallyPaused &&
      !G.state.currentBlockedRule
    ) {
      if (startPausedSinceMs === 0) {
        startPausedSinceMs = now;
        startPausedAnomalyLogged = false;
      } else if (now - startPausedSinceMs >= 2500 && !startPausedAnomalyLogged) {
        startPausedAnomalyLogged = true;
        logEvent("ANOMALY_AUTO_DETECTED", "START", "video_paused_at_start_over_2500ms", {
          playerClasses: snapshot.playerClasses,
          playerState: snapshot.playerState,
          t: Number(snapshot.videoCurrentTime.toFixed(2)),
          dur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
          playBtn: snapshot.playButtonLabel
        });
      }
    } else {
      startPausedSinceMs = 0;
      startPausedAnomalyLogged = false;
    }
  }

  /**
   * Triggers a fallback browser `.json` file download if SpectraNetworkManager desktop host was disconnected.
   *
   * @param {object} sessionObj - Complete recorded session object.
   * @returns {void}
   */
  function downloadSessionFallbackJson(sessionObj) {
    if (!isTopFrame || !sessionObj || typeof Blob !== "function" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
      return;
    }
    try {
      const blob = new Blob([JSON.stringify(sessionObj, null, 2)], { type: "application/json" });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = blobUrl;
      a.download = `spectra-browser-session-${sessionObj.sessionId || Date.now()}.json`;
      document.documentElement.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 2000);
    } catch {}
  }

  /**
   * Requests `background.js` to stop the active recording session and send the log to SpectraNetworkManager.
   *
   * @returns {void}
   */
  function requestStopSession() {
    flushPendingEvents();
    if (!G.api || !G.api.runtime || typeof G.api.runtime.sendMessage !== "function") return;
    G.api.runtime.sendMessage({ type: "stop_diag_session" }, (res) => {
      if (res && res.savedToDesktop) {
        G.showToast(
          `✅ Diagnostic session saved to SpectraNetworkManager (${res.eventCount || 0} events, ${res.anomalies || 0} anomalies)!`,
          4800
        );
      } else if (res && res.session) {
        downloadSessionFallbackJson(res.session);
        G.showToast("💾 Desktop host offline — downloaded session .json file locally!", 4800);
      }
    });
  }

  /**
   * Applies updated recording active/inactive state received from `background.js` or `storage.local`.
   *
   * @param {boolean} active - Whether diagnostic recording is active.
   * @param {number} startedAtMs - Epoch millisecond timestamp when recording began.
   * @returns {void}
   */
  function applyRecordingState(active, startedAtMs) {
    const wasActive = recordingActive;
    recordingActive = Boolean(active);
    sessionStartedAtMs = startedAtMs || Date.now();
    syncFloatingRecorderPill(recordingActive);

    if (recordingActive && !wasActive) {
      logEvent("TAB_ATTACHED", lastSnapshot ? lastSnapshot.phase : "IDLE", "recorder_attached", {
        url: window.location.href,
        blockYouTubeAds: G.state.blockYouTubeAds,
        autoSkipBlocked: G.state.autoSkipBlockedOnAutoplay
      });
    } else if (!recordingActive && wasActive) {
      flushPendingEvents();
    }
  }

  // Sync recording state immediately on page load so multi-video navigations keep the pill visible!
  if (G.api && G.api.runtime && typeof G.api.runtime.sendMessage === "function") {
    try {
      G.api.runtime.sendMessage({ type: "get_diag_session_status" }, (res) => {
        if (res && res.active) {
          applyRecordingState(true, res.startedAtMs);
        }
      });
    } catch {}
  }

  if (G.api && G.api.runtime && G.api.runtime.onMessage) {
    G.api.runtime.onMessage.addListener((msg) => {
      if (!msg) return;
      if (msg.type === "diag_session_state") {
        applyRecordingState(Boolean(msg.active), msg.startedAtMs);
      } else if (msg.type === "diag_mark_issue") {
        addUserBookmark(msg.note || "Marked from Spectra Guard toolbar popup");
      } else if (msg.type === "diag_session_saved_toast") {
        if (msg.savedToDesktop) {
          G.showToast(
            `✅ Diagnostic session saved to SpectraNetworkManager (${msg.eventCount || 0} events, ${msg.anomalies || 0} anomalies)!`,
            4800
          );
        } else if (msg.session) {
          downloadSessionFallbackJson(msg.session);
          G.showToast("💾 Desktop host offline — downloaded session .json file locally!", 4800);
        }
      }
    });
  }

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("beforeunload", flushPendingEvents);
    window.addEventListener("error", (ev) => {
      if (recordingActive && ev && ev.message) {
        logEvent("ANOMALY_AUTO_DETECTED", lastSnapshot ? lastSnapshot.phase : "IDLE", "window_js_error", {
          message: String(ev.message).slice(0, 200)
        });
      }
    });
  }

  window.SpectraSessionRecorder = {
    logEvent,
    onPhaseTick,
    addUserBookmark,
    isRecording: () => recordingActive
  };
})();
