/**
 * ============================================================================
 * FILE 03: content/03-youtube-phase-detector.js
 * ============================================================================
 * WHAT THIS FILE DOES (TRAFFIC CONTROLLER & READ-ONLY PHASE CLASSIFIER):
 *   1. Inspects YouTube's `#movie_player` and `<video>` every 100ms (plus on
 *      fast `<video>` `timeupdate`, `playing`, `ended`, and `volumechange`
 *      events) and classifies the video into ONE exact Phase:
 *        - "IDLE"   : Not watching a video (Home, Search, Shorts, or no player)
 *        - "START"  : Opening a video (0:00 - 0:03), Pre-Roll Ads & initial play
 *        - "MIDDLE" : Actively watching (past 3.0s, before final 2.0s) & Mid-Roll Ads
 *        - "END"    : Video reached 100% end, Post-Roll Ads & Up-Next Autoplay
 *   2. Feeds the rich read-only `snapshot` to `09-session-recorder.js` (when
 *      recording is active) so every phase transition and ad signal is logged.
 *   3. Dispatches strictly to ONE dedicated phase handler:
 *        - START  -> `04-phase-start-handler.js`
 *        - MIDDLE -> `05-phase-middle-handler.js`
 *        - END    -> `06-phase-end-handler.js`
 *   4. Exposes pure shared low-level utilities (`window.SpectraYouTubeCore`)
 *      so each phase handler stays small, readable, and strictly independent!
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  /**
   * Strict YouTube ad-only skip button selectors (safe even for post-ad companion
   * cards like "#1 Sci-Fi Game"). Never matches normal Play/Pause or Endscreen controls.
   */
  const STRICT_AD_SKIP_SELECTORS = [
    ".ytp-ad-skip-button",
    ".ytp-ad-skip-button-modern",
    ".ytp-skip-ad-button",
    "button.ytp-ad-skip-button-modern",
    "button.ytp-skip-ad-button",
    ".ytp-ad-skip-button-slot button",
    ".ytp-ad-skip-button-container button",
    ".ytp-ad-overlay-close-button",
    ".ytp-ad-preview-container button",
    ".video-ads .ytp-ad-skip-button-slot button",
    ".ytp-ad-player-overlay-layout button[class*='skip']",
    ".ytp-ad-action-interstitial button"
  ];

  /**
   * Extra skip button selectors ONLY queried while an ad is actively confirmed.
   */
  const ACTIVE_AD_EXTRA_SKIP_SELECTORS = [
    "button[id^='skip-button']",
    "button[class*='skip-ad']",
    "button[aria-label*='Skip Ad']",
    "button[aria-label*='Skip ad']",
    "button[aria-label*='Advertentie overslaan']"
  ];

  // Authoritative per-video progress tracker (drives START -> MIDDLE -> END classification)
  let trackedVideoId = "";
  let mainVideoDuration = 0;
  let mainVideoMaxProgress = 0;
  let mainVideoReachedEnd = false;
  let lastDispatchedPhase = "IDLE";

  // Safe browser-native WeakSet tracking (ZERO mutation of getter-only DOM properties!)
  const hookedVideos = typeof WeakSet === "function" ? new WeakSet() : null;
  const observedPlayers = typeof WeakSet === "function" ? new WeakSet() : null;
  let tickInProgress = false;
  let engineTickCount = 0;
  let lastEngineError = "";
  let lastEngineErrorLoggedAt = 0;

  /**
   * Checks whether a DOM element is visibly rendered (not `display: none` or `visibility: hidden`).
   *
   * @param {Element|null} el - DOM node to check.
   * @returns {boolean} True if rendered.
   */
  function isDomNodeVisible(el) {
    if (!el) return false;
    if (el.style && (el.style.display === "none" || el.style.visibility === "hidden")) return false;
    if (typeof getComputedStyle === "function" && el.nodeType === 1) {
      try {
        const cs = getComputedStyle(el);
        if (cs && (cs.display === "none" || cs.visibility === "hidden")) return false;
      } catch {}
    }
    return true;
  }

  /**
   * Checks whether the current YouTube URL is a `/watch`, `/embed`, or `/live` video page
   * (excludes `/shorts/` so Shorts stay untouched by the video ad engine).
   *
   * @returns {boolean} True when on a regular watch/embed/live video page.
   */
  function isWatchOrEmbedPage() {
    const p = location.pathname || "";
    return !p.includes("/shorts/") && (p.startsWith("/watch") || p.startsWith("/embed") || p.startsWith("/live"));
  }

  /**
   * Toggles `<html data-spectra-ad-active="1">` so `content.css` hides ad frames cleanly
   * while an ad is being cancelled, and removes it the moment the main video resumes.
   *
   * @param {boolean} active - True while an ad is active, false otherwise.
   * @returns {void}
   */
  function setAdActiveAttribute(active) {
    const root = document.documentElement;
    if (!root) return;
    if (active) {
      if (root.getAttribute("data-spectra-ad-active") !== "1") {
        root.setAttribute("data-spectra-ad-active", "1");
      }
    } else if (root.hasAttribute && root.hasAttribute("data-spectra-ad-active")) {
      root.removeAttribute("data-spectra-ad-active");
    }
  }

  /**
   * Reads YouTube's internal `getAdState()` (`1` or `2` during an ad) via Firefox
   * `wrappedJSObject`, direct property access, or `02-youtube-main-world.js` attribute.
   *
   * @param {any} player - `#movie_player` element.
   * @returns {number} Ad state integer (`1` or `2` during ads, `0` otherwise).
   */
  function readPlayerAdState(player) {
    if (!player) return 0;
    const raw = player.wrappedJSObject || player;
    if (typeof raw.getAdState === "function") {
      try {
        const s = raw.getAdState();
        if (Number.isFinite(s)) return s;
      } catch {}
    }
    if (typeof player.getAttribute === "function") {
      const attr = player.getAttribute("data-spectra-ad-state");
      if (attr !== null && attr !== "") {
        const parsed = Number(attr);
        if (Number.isFinite(parsed)) return parsed;
      }
    }
    return 0;
  }

  /**
   * Reads YouTube's internal `getPlayerState()` (`-1` unstarted, `0` ended, `1` playing,
   * `2` paused, `3` buffering, `5` cued) across both Firefox and Chromium.
   *
   * @param {any} player - `#movie_player` element.
   * @returns {number|null} Player state code, or null if unavailable.
   */
  function readPlayerState(player) {
    if (!player) return null;
    const raw = player.wrappedJSObject || player;
    if (typeof raw.getPlayerState === "function") {
      try {
        const s = raw.getPlayerState();
        if (Number.isFinite(s)) return s;
      } catch {}
    }
    if (typeof player.getAttribute === "function") {
      const attr = player.getAttribute("data-spectra-player-state");
      if (attr !== null && attr !== "") {
        const parsed = Number(attr);
        if (Number.isFinite(parsed)) return parsed;
      }
    }
    return null;
  }

  /**
   * Reads the authoritative main-video duration in seconds from `#movie_player.getDuration()`.
   *
   * @param {any} player - `#movie_player` element.
   * @returns {number} Main video duration in seconds, or 0 if unknown.
   */
  function readAuthoritativeMainDuration(player) {
    if (!player) return 0;
    const raw = player.wrappedJSObject || player;
    if (typeof raw.getDuration === "function") {
      try {
        const d = raw.getDuration();
        if (Number.isFinite(d) && d > 0) return d;
      } catch {}
    }
    if (typeof player.getAttribute === "function") {
      const attr = player.getAttribute("data-spectra-main-duration");
      if (attr !== null && attr !== "") {
        const parsed = Number(attr);
        if (Number.isFinite(parsed) && parsed > 0) return parsed;
      }
    }
    return 0;
  }

  /**
   * Increments the "ads skipped" counter shown in the Spectra Browser Guard popup.
   *
   * @returns {void}
   */
  function reportAdSkippedToPopup() {
    if (!G.api || !G.api.runtime || typeof G.api.runtime.sendMessage !== "function") return;
    try {
      const p = G.api.runtime.sendMessage({ type: "ad_skipped" });
      if (p && typeof p.catch === "function") p.catch(() => {});
    } catch {}
  }

  /**
   * Clicks YouTube ad skip / overlay dismiss buttons inside `#movie_player`.
   * Outside confirmed ad mode, ONLY clicks strict `.ytp-ad-*` / `.ytp-skip-ad-button`
   * elements (e.g. post-ad companion cards) and NEVER touches endscreen or player controls.
   *
   * @param {any} player - `#movie_player` DOM element.
   * @param {boolean} isConfirmedAdMode - True when an ad is currently playing.
   * @param {string} [phase="START"] - Active phase name for session flight recording.
   * @returns {boolean} True if at least one ad skip button was clicked.
   */
  function clickAdSkipButtons(player, isConfirmedAdMode, phase = "START") {
    if (!player || typeof player.querySelectorAll !== "function") return false;
    const selectors = isConfirmedAdMode
      ? STRICT_AD_SKIP_SELECTORS.concat(ACTIVE_AD_EXTRA_SKIP_SELECTORS)
      : STRICT_AD_SKIP_SELECTORS;

    let clicked = false;
    for (let i = 0; i < selectors.length; i++) {
      const btns = player.querySelectorAll(selectors[i]) || [];
      for (let j = 0; j < btns.length; j++) {
        const btn = btns[j];
        if (!btn) continue;
        if (btn.closest && btn.closest(".ytp-autonav-endscreen, .html5-endscreen")) continue;
        try {
          if (typeof MouseEvent === "function" && typeof btn.dispatchEvent === "function") {
            btn.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, view: window }));
          }
          if (typeof btn.click === "function") btn.click();
          if (!clicked) {
            G.recordDiagEvent("ACTION_TAKEN", phase, "clickSkipBtn:" + selectors[i]);
          }
          clicked = true;
        } catch {}
      }
    }
    return clicked;
  }

  /**
   * Commands YouTube's `#movie_player` to start/resume main video playback safely.
   * Strictly refuses to fire while an ad is active, when the video is in END phase,
   * or when a Spectra block overlay is active!
   *
   * @param {any} player - `#movie_player` DOM element.
   * @param {HTMLVideoElement|null} video - Active HTML5 `<video>` element.
   * @param {string} [phase="START"] - Active phase name for session flight recording.
   * @returns {boolean} True if a play command was issued.
   */
  function requestMainVideoPlay(player, video, phase = "START") {
    if (G.state.currentBlockedRule || G.shouldBlockShorts()) return false;
    if (typeof document.getElementById === "function" && document.getElementById("spectra-player-block-overlay")) {
      return false;
    }

    const signals = detectAdSignals(player, video, false);
    if (signals.length > 0) return false;
    if (isVideoAtTrueEnd(player, video)) return false;

    let issued = false;
    const raw = player && (player.wrappedJSObject || player);
    if (raw && typeof raw.playVideo === "function") {
      try {
        const st = readPlayerState(player);
        if (st !== 1 && st !== 0) {
          raw.playVideo();
          issued = true;
        } else if (video && video.paused && !video.ended) {
          raw.playVideo();
          issued = true;
        }
      } catch {}
    }

    G.sendMainWorldPlayerCommand("play-video");

    if (video && video.paused && !video.ended) {
      try {
        const p = video.play();
        if (p && typeof p.catch === "function") p.catch(() => {});
        issued = true;
      } catch {}
    }

    if (issued) {
      G.recordDiagEvent("ACTION_TAKEN", phase, "requestMainVideoPlay", {
        t: video ? Number((video.currentTime || 0).toFixed(2)) : -1,
        dur: video && Number.isFinite(video.duration) ? Number(video.duration.toFixed(1)) : -1,
        playerState: readPlayerState(player)
      });
    }
    return issued;
  }

  /**
   * Collects every active YouTube ad signal (`ad-showing`, `ad-interrupting`, `getAdState()`,
   * and visible ad badge/overlay selectors) so decisions and Session Logs show exact evidence.
   *
   * @param {any} player - `#movie_player` DOM element.
   * @param {HTMLVideoElement|null} video - Active HTML5 `<video>` element.
   * @param {boolean} nearOrAtRealEnd - True when a real main video (>30s) is in its final 2 seconds or ended.
   * @returns {string[]} Array of matched ad signal identifiers (empty when no ad is showing).
   */
  function detectAdSignals(player, video, nearOrAtRealEnd) {
    const signals = [];
    if (!player) return signals;

    if (player.classList && player.classList.contains("ad-showing")) signals.push("class:ad-showing");
    if (player.classList && player.classList.contains("ad-interrupting")) signals.push("class:ad-interrupting");

    const adState = readPlayerAdState(player);
    if (adState === 1 || adState === 2) signals.push("api:getAdState=" + adState);

    // Protect final 2 seconds of a finished/ending real video from leftover hidden ad badge nodes
    if (signals.length === 0 && !nearOrAtRealEnd && typeof player.querySelector === "function") {
      const badge = player.querySelector(
        ".ytp-ad-text, .ytp-ad-badge, [class*='ytp-ad-badge'], .ytp-ad-simple-ad-badge, .ytp-ad-preview-container, .ytp-ad-player-overlay, .ytp-ad-player-overlay-layout"
      );
      if (badge && !(badge.style && badge.style.display === "none")) {
        signals.push("dom:ad-badge");
      }
    }

    return signals;
  }

  /**
   * Checks whether the real main YouTube video has truly finished playing (100% end or endscreen).
   * Designed so it CANNOT falsely fire at 0:00 on a cancelled 15s Pre-Roll Ad!
   *
   * @param {any} player - `#movie_player` DOM element.
   * @param {HTMLVideoElement|null} video - Active HTML5 `<video>` element.
   * @returns {boolean} True ONLY when the real main video has reached its end.
   */
  function isVideoAtTrueEnd(player, video) {
    if (!player) return false;

    if (player.classList && player.classList.contains("ended-mode")) return true;

    if (typeof player.querySelector === "function") {
      const endscreen = player.querySelector(
        ".html5-endscreen.ytp-show-tiles, .ytp-autonav-endscreen-upnext-container, .ytp-upnext"
      );
      if (endscreen && isDomNodeVisible(endscreen)) return true;
    }

    if (mainVideoReachedEnd) return true;

    if (mainVideoDuration > 5) {
      const videoMatchesMain = !video || Math.abs((video.duration || 0) - mainVideoDuration) < 2.0;
      const adClassActive = Boolean(
        player.classList && (player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting"))
      );
      if (mainVideoMaxProgress >= mainVideoDuration - 1.5 && (videoMatchesMain || adClassActive)) {
        return true;
      }
      if (
        videoMatchesMain &&
        video &&
        ((video.ended && video.currentTime >= mainVideoDuration - 1.5) || video.currentTime >= mainVideoDuration - 0.5)
      ) {
        return true;
      }
      return false;
    }

    // Direct load at the end of a real (>30s) non-ad video
    const adClassActive = Boolean(
      player.classList && (player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting"))
    );
    if (!adClassActive && video && video.ended && Number.isFinite(video.duration) && video.duration >= 30) {
      const authDur = readAuthoritativeMainDuration(player);
      const matchesAuth = authDur <= 0 || Math.abs(video.duration - authDur) < 2.0;
      if (matchesAuth && video.currentTime >= video.duration - 1.5) {
        return true;
      }
    }

    return false;
  }

  /**
   * Resets tracked main-video progress whenever the user switches to a different YouTube Video ID.
   *
   * @returns {void}
   */
  function resetProgressIfVideoChanged() {
    const newVid = G.extractYouTubeVideoId(window.location.href) || "";
    if (newVid !== trackedVideoId) {
      if (mainVideoReachedEnd) {
        G.state.lastNaturalVideoEndAt = Date.now();
      }
      trackedVideoId = newVid;
      mainVideoDuration = 0;
      mainVideoMaxProgress = 0;
      mainVideoReachedEnd = false;
      lastDispatchedPhase = "IDLE";

      if (window.SpectraPhaseStart && typeof window.SpectraPhaseStart.resetForNewVideo === "function") {
        window.SpectraPhaseStart.resetForNewVideo(G.getCurrentVideoKey());
      }
      if (window.SpectraPhaseMiddle && typeof window.SpectraPhaseMiddle.resetForNewVideo === "function") {
        window.SpectraPhaseMiddle.resetForNewVideo();
      }
      if (window.SpectraPhaseEnd && typeof window.SpectraPhaseEnd.resetForNewVideo === "function") {
        window.SpectraPhaseEnd.resetForNewVideo();
      }
    }
  }

  /**
   * Samples real main-video duration & furthest watched timestamp strictly during non-ad playback
   * so 15s/30s ad clips never corrupt `mainVideoDuration` or trigger `MIDDLE`/`END` prematurely.
   *
   * @param {any} player - `#movie_player` DOM element.
   * @param {HTMLVideoElement|null} video - Active HTML5 `<video>` element.
   * @returns {void}
   */
  function sampleMainVideoProgress(player, video) {
    if (!video || !Number.isFinite(video.duration) || video.duration <= 0) return;

    const playerDur = readAuthoritativeMainDuration(player);
    const playerState = readPlayerState(player);
    const effectivePlaying = playerState === null ? !video.paused : playerState === 1;
    const matchesPlayerDur = playerDur <= 0 || Math.abs(video.duration - playerDur) < 2.0;
    const notSuddenShortClip = !(mainVideoDuration > 60 && video.duration < mainVideoDuration * 0.5);

    if (!video.paused && !video.ended && video.currentTime > 0.5 && effectivePlaying && matchesPlayerDur && notSuddenShortClip) {
      mainVideoDuration = playerDur > 0 ? playerDur : video.duration;
      if (mainVideoReachedEnd && video.currentTime < mainVideoDuration - 5.0) {
        mainVideoReachedEnd = false;
        mainVideoMaxProgress = video.currentTime;
      } else if (video.currentTime > mainVideoMaxProgress) {
        mainVideoMaxProgress = video.currentTime;
      }
    }

    if (mainVideoDuration > 5 && Math.abs(video.duration - mainVideoDuration) < 2.0) {
      if ((video.ended && video.currentTime >= mainVideoDuration - 1.5) || video.currentTime >= mainVideoDuration - 0.25) {
        if (!mainVideoReachedEnd) {
          mainVideoReachedEnd = true;
          G.state.lastNaturalVideoEndAt = Date.now();
        }
      }
    }
  }

  /**
   * Builds a clean, read-only diagnostic snapshot of `#movie_player` and classifies
   * the current moment into `"IDLE"`, `"START"`, `"MIDDLE"`, or `"END"`.
   *
   * @param {any} player - `#movie_player` DOM element (or null).
   * @param {HTMLVideoElement|null} video - Active HTML5 `<video>` element (or null).
   * @returns {object} Immutable video state snapshot.
   */
  function buildPhaseSnapshot(player, video) {
    const videoId = G.extractYouTubeVideoId(window.location.href) || "";
    if (!G.isYouTubeHost || !isWatchOrEmbedPage() || !player) {
      return {
        phase: "IDLE",
        videoId,
        isAd: false,
        adSignals: [],
        playerState: null,
        playerClasses: [],
        videoCurrentTime: 0,
        videoDuration: NaN,
        mainVideoDuration,
        mainMaxProgress: mainVideoMaxProgress,
        videoPaused: true,
        videoEnded: false,
        videoMuted: false,
        playbackRate: 1,
        playButtonLabel: "",
        msSinceNavigation: Date.now() - G.state.lastNavTime,
        userManuallyPaused: G.didUserManuallyPauseCurrentVideo()
      };
    }

    const trueEnd = isVideoAtTrueEnd(player, video);
    const nearEnd =
      trueEnd ||
      (mainVideoDuration > 30 &&
        video &&
        Number.isFinite(video.duration) &&
        Math.abs(video.duration - mainVideoDuration) < 2.0 &&
        video.currentTime >= mainVideoDuration - 2.0);

    const adSignals = detectAdSignals(player, video, nearEnd);
    const isAd = adSignals.length > 0;

    // Sample real main-video progress whenever NO ad is active
    if (!isAd && video && Number.isFinite(video.duration) && video.duration !== Infinity) {
      sampleMainVideoProgress(player, video);
    }

    // Re-evaluate trueEnd right after sampling (in case video JUST reached duration - 0.25s!)
    const isEndNow = trueEnd || isVideoAtTrueEnd(player, video);
    const isStartPostAdBusy =
      window.SpectraPhaseStart &&
      typeof window.SpectraPhaseStart.isInPostAdRecovery === "function" &&
      window.SpectraPhaseStart.isInPostAdRecovery();

    let phase = "START";
    if (isEndNow && !isStartPostAdBusy) {
      phase = "END";
    } else if (mainVideoMaxProgress >= 3.0) {
      // Once real main video has played past 3.0s, we are strictly in MIDDLE phase!
      phase = "MIDDLE";
    } else {
      phase = "START";
    }

    const playerClasses = [];
    if (player.classList && typeof player.classList.contains === "function") {
      for (const cls of ["ad-showing", "ad-interrupting", "playing-mode", "paused-mode", "buffering-mode", "unstarted-mode", "cued-mode", "ended-mode"]) {
        if (player.classList.contains(cls)) playerClasses.push(cls);
      }
    }

    let playButtonLabel = "";
    if (typeof player.querySelector === "function") {
      const btn = player.querySelector("button.ytp-play-button, .ytp-play-button");
      if (btn && typeof btn.getAttribute === "function") {
        playButtonLabel = String(btn.getAttribute("aria-label") || btn.getAttribute("title") || btn.getAttribute("data-title-no-tooltip") || "");
      }
    }

    return {
      phase,
      videoId,
      isAd,
      adSignals,
      playerState: readPlayerState(player),
      playerClasses,
      videoCurrentTime: video && Number.isFinite(video.currentTime) ? video.currentTime : 0,
      videoDuration: video ? video.duration : NaN,
      mainVideoDuration: readAuthoritativeMainDuration(player) || mainVideoDuration,
      mainMaxProgress: mainVideoMaxProgress,
      videoPaused: video ? Boolean(video.paused) : true,
      videoEnded: video ? Boolean(video.ended) : false,
      videoMuted: video ? Boolean(video.muted) : false,
      playbackRate: video ? video.playbackRate : 1,
      playButtonLabel,
      msSinceNavigation: Date.now() - G.state.lastNavTime,
      userManuallyPaused: G.didUserManuallyPauseCurrentVideo()
    };
  }

  /**
   * Logs an internal phase-engine runtime exception into `09-session-recorder.js` (throttled
   * to once per 2s) so no browser-specific error can ever silently blind the engine again!
   *
   * @param {string} source - Function name where the exception occurred.
   * @param {any} err - Caught Error object.
   * @returns {void}
   */
  function recordEngineException(source, err) {
    const msg = err && err.message ? `${err.name || "Error"}: ${err.message}` : String(err || "unknown");
    lastEngineError = `${source}: ${msg}`.slice(0, 240);
    const now = Date.now();
    if (now - lastEngineErrorLoggedAt >= 2000) {
      lastEngineErrorLoggedAt = now;
      G.recordDiagEvent("ANOMALY_AUTO_DETECTED", lastDispatchedPhase, "engine_exception", {
        source,
        message: msg.slice(0, 200)
      });
    }
  }

  /**
   * Attaches a lightweight `MutationObserver` on `#movie_player`'s `class` attribute strictly
   * for `START` phase (`mainVideoMaxProgress < 3.0`), waking `runYouTubePhaseEngineTick()` in
   * `<1ms` whenever `.ad-showing` or `.ad-interrupting` appears OR clears at video start!
   *
   * @param {any} player - `#movie_player` DOM element.
   * @returns {void}
   */
  function attachStartPlayerClassObserver(player) {
    if (!player || typeof MutationObserver !== "function") return;
    if (observedPlayers) {
      if (observedPlayers.has(player)) return;
      observedPlayers.add(player);
    } else {
      if (player.getAttribute && player.getAttribute("data-spectra-class-observed") === "1") return;
      if (player.setAttribute) player.setAttribute("data-spectra-class-observed", "1");
    }

    try {
      const obs = new MutationObserver(() => {
        if (!G.state.blockYouTubeAds) return;
        // Strictly scoped to START phase (< 3.0s real main playback) so MIDDLE & END timing stay untouched!
        if (mainVideoMaxProgress >= 3.0) return;
        runYouTubePhaseEngineTick();
      });
      obs.observe(player, { attributes: true, attributeFilter: ["class"] });
    } catch {}
  }

  /**
   * Hooks fast `<video>` DOM events (`loadedmetadata`, `play`, `timeupdate`, `playing`,
   * `pause`, `ended`, `volumechange`) using a `WeakSet` (never assigning to read-only
   * `video.dataset`!) so ad-mute lock runs at `0ms` latency and video events are recorded.
   *
   * @param {HTMLVideoElement} video - HTML5 `<video>` element inside `#movie_player`.
   * @returns {void}
   */
  function attachVideoLifecycleListeners(video) {
    if (!video) return;
    if (hookedVideos) {
      if (hookedVideos.has(video)) return;
      hookedVideos.add(video);
    } else if (video.dataset) {
      if (video.dataset.spectraPhaseHooked === "true") return;
      video.dataset.spectraPhaseHooked = "true";
    }

    if (typeof video.addEventListener !== "function") return;

    video.addEventListener("loadedmetadata", () => {
      if (G.state.blockYouTubeAds && mainVideoMaxProgress < 3.0) {
        runYouTubePhaseEngineTick();
      }
    });
    video.addEventListener("play", () => {
      if (G.state.blockYouTubeAds && mainVideoMaxProgress < 3.0) {
        runYouTubePhaseEngineTick();
      }
    });
    video.addEventListener("timeupdate", () => {
      if (G.state.blockYouTubeAds) runYouTubePhaseEngineTick();
    });
    video.addEventListener("playing", () => {
      G.recordDiagEvent("VIDEO_EVENT", lastDispatchedPhase, "playing", {
        t: Number((video.currentTime || 0).toFixed(2)),
        dur: Number.isFinite(video.duration) ? Number(video.duration.toFixed(1)) : -1,
        muted: Boolean(video.muted),
        rate: video.playbackRate
      });
      if (G.state.blockYouTubeAds) runYouTubePhaseEngineTick();
    });
    video.addEventListener("pause", () => {
      G.recordDiagEvent("VIDEO_EVENT", lastDispatchedPhase, "pause", {
        t: Number((video.currentTime || 0).toFixed(2)),
        dur: Number.isFinite(video.duration) ? Number(video.duration.toFixed(1)) : -1,
        ended: Boolean(video.ended)
      });
    });
    video.addEventListener("ended", () => {
      const player = document.querySelector ? document.querySelector("#movie_player, .html5-video-player") : null;
      const adShowing = Boolean(
        player && player.classList && (player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting"))
      );
      G.recordDiagEvent("VIDEO_EVENT", lastDispatchedPhase, "ended", {
        t: Number((video.currentTime || 0).toFixed(2)),
        dur: Number.isFinite(video.duration) ? Number(video.duration.toFixed(1)) : -1,
        adShowing
      });
      if (!adShowing && mainVideoDuration > 5 && Math.abs((video.duration || 0) - mainVideoDuration) < 2.0) {
        if (mainVideoMaxProgress >= mainVideoDuration - 5.0 || video.currentTime >= mainVideoDuration - 1.5) {
          mainVideoReachedEnd = true;
          G.state.lastNaturalVideoEndAt = Date.now();
        }
      }
    });
    // Instant 0ms audio lock: if YouTube tries to unmute <video> while START or MIDDLE ad killer has audio locked, re-mute immediately!
    video.addEventListener("volumechange", () => {
      if (G.state.blockYouTubeAds && G.state.activeAdAudioLock && !video.muted) {
        video.muted = true;
        G.recordDiagEvent("ANOMALY_AUTO_DETECTED", lastDispatchedPhase, "youtube_tried_unmuting_ad_relocked_0ms");
      }
    });
  }

  /**
   * Master 100ms YouTube Phase Engine dispatcher.
   * Classifies the current moment into IDLE / START / MIDDLE / END and routes ONLY
   * to that phase's isolated handler module (`04`, `05`, or `06`).
   *
   * @returns {void}
   */
  function runYouTubePhaseEngineTick() {
    if (!G.isYouTubeHost || !G.state.blockYouTubeAds || tickInProgress) return;
    tickInProgress = true;

    try {
      engineTickCount++;
      resetProgressIfVideoChanged();

      const player =
        (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
        (typeof document.querySelector === "function" && document.querySelector("#movie_player, .html5-video-player")) ||
        null;
      const video =
        (player &&
          typeof player.querySelector === "function" &&
          (player.querySelector("video.html5-main-video") || player.querySelector("video"))) ||
        null;

      if (player) attachStartPlayerClassObserver(player);
      if (video) attachVideoLifecycleListeners(video);

      const snapshot = buildPhaseSnapshot(player, video);

      // Log phase transitions & feed telemetry to Session Flight Recorder
      if (snapshot.phase !== lastDispatchedPhase) {
        G.recordDiagEvent("PHASE_CHANGE", snapshot.phase, `${lastDispatchedPhase} -> ${snapshot.phase}`, {
          videoId: snapshot.videoId,
          t: Number(snapshot.videoCurrentTime.toFixed(2)),
          dur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
          mainDur: Number((snapshot.mainVideoDuration || 0).toFixed(1)),
          mainMax: Number((snapshot.mainMaxProgress || 0).toFixed(1)),
          isAd: snapshot.isAd
        });
        lastDispatchedPhase = snapshot.phase;
      }

      if (window.SpectraSessionRecorder && typeof window.SpectraSessionRecorder.onPhaseTick === "function") {
        window.SpectraSessionRecorder.onPhaseTick(snapshot);
      }

      if (snapshot.phase === "IDLE") {
        setAdActiveAttribute(false);
        G.state.activeAdAudioLock = false;
        return;
      }

      // Live Infinity stream guard (never seek live streams), plus NaN duration guard EXCEPT
      // during a confirmed START Pre-Roll Ad — at 0:00 while duration is still NaN, START must
      // ALREADY engage 0ms mute lock, data-spectra-ad-active="1", skipAd(), and cancelPlayback()!
      const isLiveInfinity = Boolean(video && video.duration === Infinity);
      const isNanDuration = Boolean(video && !Number.isFinite(video.duration));
      if (isLiveInfinity || (isNanDuration && !(snapshot.phase === "START" && snapshot.isAd))) {
        setAdActiveAttribute(false);
        return;
      }

      const ctx = { player, video, snapshot };

      // Route strictly to ONE isolated phase handler!
      if (snapshot.phase === "START") {
        if (window.SpectraPhaseStart && typeof window.SpectraPhaseStart.handleStartPhase === "function") {
          window.SpectraPhaseStart.handleStartPhase(ctx);
        }
        return;
      }

      if (snapshot.phase === "MIDDLE") {
        if (window.SpectraPhaseMiddle && typeof window.SpectraPhaseMiddle.handleMiddlePhase === "function") {
          window.SpectraPhaseMiddle.handleMiddlePhase(ctx);
        }
        return;
      }

      if (snapshot.phase === "END") {
        setAdActiveAttribute(false);
        G.state.pendingStartAutoplay = false;
        if (window.SpectraPhaseEnd && typeof window.SpectraPhaseEnd.handleEndPhase === "function") {
          window.SpectraPhaseEnd.handleEndPhase(ctx);
        }
      }
    } catch (err) {
      recordEngineException("runYouTubePhaseEngineTick", err);
    } finally {
      tickInProgress = false;
    }
  }

  /**
   * Dedicated 500ms timer ONLY for the START phase's 5-second delayed stuck-pause watchdog
   * (runs even when `video.duration` is still `NaN` in Fullscreen autoplay!).
   *
   * @returns {void}
   */
  function runStartWatchdogTick() {
    if (!G.isYouTubeHost || !G.state.blockYouTubeAds) return;
    if (!(location.pathname || "").includes("/watch")) return;

    try {
      resetProgressIfVideoChanged();
      const player =
        (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
        (typeof document.querySelector === "function" && document.querySelector("#movie_player, .html5-video-player")) ||
        null;
      if (!player) return;

      const video =
        (typeof player.querySelector === "function" &&
          (player.querySelector("video.html5-main-video") || player.querySelector("video"))) ||
        null;
      const snapshot = buildPhaseSnapshot(player, video);

      if (snapshot.phase === "START" && window.SpectraPhaseStart && typeof window.SpectraPhaseStart.handleStartDelayedWatchdog5s === "function") {
        window.SpectraPhaseStart.handleStartDelayedWatchdog5s({ player, video, snapshot });
      }
    } catch (err) {
      recordEngineException("runStartWatchdogTick", err);
    }
  }

  /**
   * Returns live phase-engine health metrics (`engineTickCount` and `lastEngineError`)
   * for Diagnostic Session Flight Recorder bookmarks.
   *
   * @returns {{engineTickCount: number, lastEngineError: string}} Current engine health telemetry.
   */
  function getEngineHealth() {
    return {
      engineTickCount,
      lastEngineError
    };
  }

  /**
   * Marks the current video as having reached its natural 100% end (called by END handler).
   *
   * @returns {void}
   */
  function markMainVideoReachedEnd() {
    if (!mainVideoReachedEnd) {
      mainVideoReachedEnd = true;
      G.state.lastNaturalVideoEndAt = Date.now();
    }
  }

  /**
   * Returns the tracked main-video duration in seconds.
   *
   * @returns {number} Duration in seconds.
   */
  function getTrackedMainDuration() {
    return mainVideoDuration;
  }

  /**
   * Returns the furthest watched timestamp on the current main video in seconds.
   *
   * @returns {number} Max watched seconds.
   */
  function getTrackedMaxProgress() {
    return mainVideoMaxProgress;
  }

  G.onNavigation(resetProgressIfVideoChanged);

  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("focus", () => {
      const isWatch = (location.pathname || "").includes("/watch");
      if (
        G.isYouTubeHost &&
        G.state.pendingStartAutoplay &&
        isWatch &&
        Date.now() - G.state.lastNavTime < 10000 &&
        !G.didUserManuallyPauseCurrentVideo()
      ) {
        const player =
          (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
          document.querySelector("#movie_player, .html5-video-player");
        const v = (player && player.querySelector && player.querySelector("video")) || document.querySelector("video");
        if (v && v.paused && !v.ended) {
          requestMainVideoPlay(player, v, "START");
        }
      }
    });
  }

  window.SpectraYouTubeCore = {
    isDomNodeVisible,
    setAdActiveAttribute,
    readPlayerAdState,
    readPlayerState,
    readAuthoritativeMainDuration,
    reportAdSkippedToPopup,
    clickAdSkipButtons,
    requestMainVideoPlay,
    detectAdSignals,
    isVideoAtTrueEnd,
    buildPhaseSnapshot,
    getEngineHealth,
    recordEngineException,
    markMainVideoReachedEnd,
    getTrackedMainDuration,
    getTrackedMaxProgress,
    runYouTubePhaseEngineTick
  };

  setInterval(runYouTubePhaseEngineTick, 100);
  setInterval(runStartWatchdogTick, 500);
})();
