/**
 * ============================================================================
 * FILE 01: content/01-shared-state.js
 * ============================================================================
 * WHAT THIS FILE DOES:
 *   1. Stores user settings & custom rules synced from SpectraNetworkManager
 *      (YouTube Ad Shield toggle, Shorts toggle, Smart Autoplay Skip, @Creator
 *      rules, and Zuignap blocked URLs).
 *   2. Provides shared read-only helper functions (extracting YouTube Video IDs,
 *      parsing @Creator handles, matching block rules, and showing toast alerts).
 *   3. Tracks manual user Pause actions (Spacebar, 'K' key, or mouse click on
 *      the video/play button) so our auto-play helpers NEVER unpause a video
 *      that you paused yourself.
 *   4. Safely detects YouTube SPA & URL navigation WITHOUT mutating Firefox's
 *      read-only Xray `history.pushState` / `history.replaceState` properties!
 *   5. Sends safe DOM-attribute commands to 02-youtube-main-world.js.
 *
 * WHAT THIS FILE DOES NOT DO:
 *   - Does NOT skip ads or control playback (see modules 03, 04, 05, 06).
 *   - Does NOT hide DOM cards or show block overlays (see module 07).
 * ============================================================================
 */

(function () {
  "use strict";

  const api = typeof browser !== "undefined" ? browser : (typeof chrome !== "undefined" ? chrome : null);

  const YOUTUBE_CREATOR_LINK_SELECTOR =
    "a[href*='/@'], a[href*='/channel/'], a[href*='/c/'], a[href*='/user/'], ytd-channel-name a[href], .yt-content-metadata-view-model-wiz__metadata-row a[href]";

  const YOUTUBE_CARD_SELECTOR =
    "ytd-rich-item-renderer, ytd-video-renderer, ytd-compact-video-renderer, ytd-grid-video-renderer, ytd-playlist-panel-video-renderer, ytd-playlist-video-renderer, ytd-channel-renderer, yt-lockup-view-model, ytd-reel-item-renderer, ytm-shorts-lockup-view-model, ytm-shorts-lockup-view-model-v2";

  const isYouTubeHost =
    location.hostname.includes("youtube.com") ||
    location.hostname.includes("youtube-nocookie.com") ||
    location.hostname.includes("youtu.be");

  /**
   * Central shared state object read by modules 03 through 09.
   */
  const state = {
    extensionVersion: "2.6.5",
    showPlaceholder: true,
    blockYouTubeAds: true,
    blockYouTubeAnnotations: true,
    blockYouTubeShorts: false,
    autoSkipBlockedOnAutoplay: true,
    activeCustomRules: [],
    currentBlockedRule: null,
    sessionAllowedOnceUrls: new Set(),
    lastNavTime: Date.now(),
    pendingStartAutoplay: true,
    lastUserPointerActionAt: 0,
    userManuallyPausedVideoKey: "",
    lastNaturalVideoEndAt: 0,
    lastAutoSkipAt: 0,
    consecutiveAutoSkipHops: 0,
    activeAdAudioLock: false
  };

  const settingsSubscribers = [];
  const navigationSubscribers = [];
  let lastObservedHref = window.location.href || "";

  /**
   * Returns a stable key for the currently open YouTube video or page path.
   * Used to reset per-video flags (such as manual pause) when switching videos.
   *
   * @returns {string} Video ID (e.g. "dQw4w9WgXcQ") or current pathname.
   */
  function getCurrentVideoKey() {
    const vid = extractYouTubeVideoId(window.location.href);
    return vid || location.pathname || "";
  }

  /**
   * Writes current Spectra toggle states onto <html> data-* attributes so
   * content.css and 02-youtube-main-world.js immediately reflect user toggles.
   *
   * @returns {void}
   */
  function syncHtmlAttributes() {
    const root = document.documentElement;
    if (!root || typeof root.setAttribute !== "function") return;
    root.setAttribute("data-spectra-yt-ads", state.blockYouTubeAds ? "on" : "off");
    root.setAttribute("data-spectra-yt-annotations", state.blockYouTubeAnnotations ? "on" : "off");
    root.setAttribute("data-spectra-yt-autoskip-blocked", state.autoSkipBlockedOnAutoplay ? "on" : "off");
  }

  /**
   * Checks whether any <video> inside YouTube's #movie_player is actively playing right now.
   * Used to detect whether pressing Space / K / clicking video is a manual PAUSE action.
   *
   * @returns {boolean} True if the player is currently playing or buffering an active stream.
   */
  function isYouTubePlayerCurrentlyPlaying() {
    if (!document || typeof document.querySelector !== "function") return false;
    const player =
      (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
      document.querySelector("#movie_player, .html5-video-player");
    if (!player) return false;

    const raw = player.wrappedJSObject || player;
    if (typeof raw.getPlayerState === "function") {
      try {
        const st = raw.getPlayerState();
        if (st === 1 || st === 3) return true;
      } catch {}
    }

    const vids = player.querySelectorAll ? player.querySelectorAll("video") : [];
    if (vids && vids.length > 0) {
      for (let i = 0; i < vids.length; i++) {
        if (vids[i] && !vids[i].paused && !vids[i].ended) return true;
      }
    } else if (player.querySelector) {
      const v = player.querySelector("video");
      if (v && !v.paused && !v.ended) return true;
    }
    return false;
  }

  /**
   * Checks whether YouTube's `#movie_player` currently has an active ad mounted.
   * Used so clicks or keystrokes during a Pre-Roll/Mid-Roll Ad never mark the main video as manually paused.
   *
   * @returns {boolean} True if `#movie_player` currently has `.ad-showing` or `.ad-interrupting`.
   */
  function isYouTubeAdCurrentlyMounted() {
    if (!document || typeof document.querySelector !== "function") return false;
    const player =
      (typeof document.getElementById === "function" && document.getElementById("movie_player")) ||
      document.querySelector("#movie_player, .html5-video-player");
    if (!player || !player.classList || typeof player.classList.contains !== "function") return false;
    return player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting");
  }

  /**
   * Returns true if the user manually paused the current video via keyboard or mouse.
   * Prevents START auto-play and the 5-Second Watchdog from unpausing a user-paused video.
   *
   * @returns {boolean} True if the current video was paused by the user.
   */
  function didUserManuallyPauseCurrentVideo() {
    const key = getCurrentVideoKey();
    return Boolean(key && state.userManuallyPausedVideoKey === key);
  }

  /**
   * Extracts an 11-character (or 8+ char) YouTube Video ID from any YouTube watch,
   * Shorts, embed, or youtu.be URL.
   *
   * @param {string} urlStr - Full or relative YouTube URL to inspect.
   * @returns {string|null} Extracted video ID, or null if not a YouTube video URL.
   */
  function extractYouTubeVideoId(urlStr) {
    if (!urlStr) return null;
    try {
      const u = new URL(urlStr, location.origin || "https://www.youtube.com");
      if (u.hostname.includes("youtube.com") || u.hostname.includes("youtube-nocookie.com")) {
        const v = u.searchParams.get("v");
        if (v && v.length >= 8) return v;

        const mShorts = u.pathname.match(/\/shorts\/([a-zA-Z0-9_-]{8,})/);
        if (mShorts) return mShorts[1];

        const mEmbed = u.pathname.match(/\/embed\/([a-zA-Z0-9_-]{8,})/);
        if (mEmbed) return mEmbed[1];

        const mV = u.pathname.match(/\/v\/([a-zA-Z0-9_-]{8,})/);
        if (mV) return mV[1];
      } else if (u.hostname === "youtu.be") {
        const m = u.pathname.match(/^\/([a-zA-Z0-9_-]{8,})/);
        if (m) return m[1];
      }
    } catch {}
    return null;
  }

  /**
   * Parses a YouTube creator @Handle, /channel/UC... ID, or legacy /c/ or /user/ URL
   * into normalized lower-case identifiers and a canonical channel URL.
   *
   * @param {string} rawUrlOrPattern - Raw URL, href attribute, or block rule pattern.
   * @returns {{handle: string|null, channelId: string|null, legacyPath?: string, canonicalUrl: string}|null}
   */
  function extractYouTubeCreatorInfo(rawUrlOrPattern) {
    if (!rawUrlOrPattern || typeof rawUrlOrPattern !== "string") return null;
    const s = rawUrlOrPattern.trim().replace(/\*+$/g, "");
    if (!s) return null;

    if (/^@[A-Za-z0-9._\-]{2,60}$/.test(s)) {
      return {
        handle: s.toLowerCase(),
        channelId: null,
        canonicalUrl: "https://www.youtube.com/" + s
      };
    }

    const m = s.match(/(?:youtube\.com|^)\/(?:(@[A-Za-z0-9._%\-]+)|channel\/([A-Za-z0-9_\-]+)|(c|user)\/([A-Za-z0-9._%\-]+))/i);
    if (!m) return null;

    try {
      if (m[1]) {
        const cleanHandle = decodeURIComponent(m[1]).replace(/\*+$/g, "");
        return {
          handle: cleanHandle.toLowerCase(),
          channelId: null,
          canonicalUrl: "https://www.youtube.com/" + cleanHandle
        };
      }
      if (m[2]) {
        const cleanChan = m[2].replace(/\*+$/g, "");
        return {
          handle: null,
          channelId: cleanChan.toLowerCase(),
          canonicalUrl: "https://www.youtube.com/channel/" + cleanChan
        };
      }
      if (m[3] && m[4]) {
        const slug = decodeURIComponent(m[4]).replace(/\*+$/g, "");
        return {
          handle: ("@" + slug).toLowerCase(),
          legacyPath: ("/" + m[3] + "/" + slug).toLowerCase(),
          channelId: null,
          canonicalUrl: "https://www.youtube.com/" + m[3] + "/" + slug
        };
      }
    } catch {}
    return null;
  }

  /**
   * Filters active custom rules down to enabled YouTube Creator (@Handle / Channel ID) block rules.
   *
   * @returns {Array<{rule: object, handle: string, channelId: string, legacyPath: string, creatorName: string}>}
   */
  function getActiveCreatorRules() {
    if (!Array.isArray(state.activeCustomRules) || state.activeCustomRules.length === 0) return [];
    const out = [];
    for (const rule of state.activeCustomRules) {
      if (!rule || rule.enabled === false || rule.action === "allow") continue;
      let handle = rule.creatorHandle ? String(rule.creatorHandle).trim().toLowerCase() : "";
      if (handle && !handle.startsWith("@")) handle = "@" + handle;
      let channelId = rule.creatorChannelId ? String(rule.creatorChannelId).trim().toLowerCase() : "";
      let legacyPath = "";

      if (!handle && !channelId) {
        const parsed = extractYouTubeCreatorInfo(rule.pattern || rule.url || "");
        if (parsed) {
          handle = parsed.handle || "";
          channelId = parsed.channelId || "";
          legacyPath = parsed.legacyPath || "";
        }
      }

      if (handle || channelId || legacyPath) {
        const creatorName = rule.creatorName ? String(rule.creatorName).trim().toLowerCase() : "";
        out.push({ rule, handle, channelId, legacyPath, creatorName });
      }
    }
    return out;
  }

  /**
   * Checks if a single creator anchor href or channel display name matches any blocked Creator rule.
   *
   * @param {string} href - Link href (e.g. "/@AsmonTV").
   * @param {string} textLabel - Visible channel text label.
   * @param {Array} creatorRules - Output from getActiveCreatorRules().
   * @returns {object|null} Matching rule object, or null if unblocked.
   */
  function matchCreatorLinkAgainstRules(href, textLabel, creatorRules) {
    if (!creatorRules || creatorRules.length === 0) return null;
    const parsed = href ? extractYouTubeCreatorInfo(href) : null;
    const cleanText = textLabel ? String(textLabel).replace(/\s+/g, " ").trim().toLowerCase() : "";
    const cleanTextAsHandle = cleanText ? (cleanText.startsWith("@") ? cleanText : "@" + cleanText.replace(/\s+/g, "")) : "";

    for (const entry of creatorRules) {
      if (parsed) {
        if (entry.handle && parsed.handle && entry.handle === parsed.handle) return entry.rule;
        if (entry.channelId && parsed.channelId && entry.channelId === parsed.channelId) return entry.rule;
        if (entry.legacyPath && parsed.legacyPath && entry.legacyPath === parsed.legacyPath) return entry.rule;
      }
      if (cleanText && entry.creatorName && cleanText === entry.creatorName) {
        return entry.rule;
      }
      if (cleanTextAsHandle && entry.handle && cleanText === entry.handle) {
        return entry.rule;
      }
    }
    return null;
  }

  /**
   * Scans a DOM container (such as a YouTube video card or watch-page owner box)
   * for any link or channel name matching a blocked Creator rule.
   *
   * @param {Element} container - DOM element to inspect.
   * @param {Array} creatorRules - Output from getActiveCreatorRules().
   * @returns {object|null} Matching Creator block rule, or null.
   */
  function findMatchedCreatorRuleInContainer(container, creatorRules) {
    if (!container || !container.querySelectorAll) return null;
    const links = container.querySelectorAll(YOUTUBE_CREATOR_LINK_SELECTOR);
    for (let i = 0; i < links.length; i++) {
      const a = links[i];
      const href = (a.getAttribute && a.getAttribute("href")) || a.href || "";
      const txt = a.textContent || "";
      const hit = matchCreatorLinkAgainstRules(href, txt, creatorRules);
      if (hit) return hit;
    }
    const chanEls = container.querySelectorAll("ytd-channel-name, #channel-name");
    for (let i = 0; i < chanEls.length; i++) {
      const txt = chanEls[i].textContent || "";
      const hit = matchCreatorLinkAgainstRules("", txt, creatorRules);
      if (hit) return hit;
    }
    return null;
  }

  /**
   * Tests whether a wildcard pattern, substring, or 11-char YouTube Video ID matches a target URL.
   *
   * @param {string} pattern - Wildcard/URL pattern from a custom rule.
   * @param {string} targetUrl - Full URL to test.
   * @returns {boolean} True if the rule pattern matches targetUrl.
   */
  function patternMatchesUrl(pattern, targetUrl) {
    if (!pattern || !targetUrl) return false;
    const cleanPattern = pattern.trim().toLowerCase();
    const cleanUrl = targetUrl.toLowerCase();

    if (cleanUrl.includes(cleanPattern)) return true;

    if (/^[a-zA-Z0-9_-]{11}$/.test(cleanPattern)) {
      const vid = extractYouTubeVideoId(targetUrl);
      if (vid && vid === cleanPattern) return true;
    }

    try {
      const rxStr =
        "^" +
        cleanPattern
          .replace(/[-/\\^$+?.()|[\]{}]/g, "\\$&")
          .replace(/\*/g, ".*") +
        "$";
      const rx = new RegExp(rxStr);
      if (rx.test(cleanUrl)) return true;
    } catch {}

    return false;
  }

  /**
   * Finds the first enabled page, domain, or single-video block rule matching currentUrl.
   * Safely ignores CSS cosmetic rules and ensures single YouTube video rules never block all of youtube.com.
   *
   * @param {string} currentUrl - URL to check against Spectra's custom block rules.
   * @returns {object|null} Matching block rule, or null if allowed.
   */
  function findMatchingBlockRule(currentUrl) {
    if (!Array.isArray(state.activeCustomRules) || state.activeCustomRules.length === 0) return null;

    const currentVid = extractYouTubeVideoId(currentUrl);

    for (const rule of state.activeCustomRules) {
      if (!rule || rule.action === "allow" || rule.enabled === false) continue;

      if (rule.resourceType === "cosmetic" || (rule.cssSelector && !rule.url && !rule.pattern && !rule.videoId)) {
        continue;
      }

      if (rule.videoId && currentVid && rule.videoId === currentVid) {
        return rule;
      }

      const matchPattern = rule.url || rule.pattern;
      const isPageRule = !rule.resourceType || rule.resourceType === "all" || rule.resourceType === "main_frame";
      if (matchPattern && isPageRule && patternMatchesUrl(matchPattern, currentUrl)) {
        return rule;
      }

      if (rule.domain && !matchPattern && !rule.videoId && !rule.cssSelector) {
        try {
          const u = new URL(currentUrl);
          const host = u.hostname.toLowerCase();
          const dom = rule.domain.toLowerCase();
          if (host === dom || host.endsWith("." + dom)) {
            return rule;
          }
        } catch {}
      }
    }
    return null;
  }

  /**
   * Checks whether YouTube Shorts should currently be blocked on /shorts/ URLs.
   *
   * @returns {boolean} True when on a /shorts/ page and Shorts blocking is active.
   */
  function shouldBlockShorts() {
    if (!isYouTubeHost || !window.location.href.includes("/shorts/")) return false;
    if (state.activeCustomRules && state.activeCustomRules.length > 0) {
      const hasShortsRule = state.activeCustomRules.some(
        (r) => r && r.id === "yt-shorts" && r.enabled !== false && r.action !== "allow"
      );
      return Boolean(state.blockYouTubeShorts && hasShortsRule);
    }
    return Boolean(state.blockYouTubeShorts);
  }

  /**
   * Displays a floating cybernetic status toast at the bottom of the browser viewport.
   *
   * @param {string} message - Human-readable notification text.
   * @param {number} [durationMs=3200] - How long to show the toast in milliseconds.
   * @returns {void}
   */
  function showToast(message, durationMs = 3200) {
    if (!document || !document.documentElement || typeof document.createElement !== "function") return;
    const existing = typeof document.getElementById === "function" ? document.getElementById("spectra-picker-toast") : null;
    if (existing && typeof existing.remove === "function") existing.remove();

    const toast = document.createElement("div");
    toast.id = "spectra-picker-toast";
    toast.style.cssText =
      "position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:#151C28;border:1px solid #00E5FF;color:#E6EDF3;padding:10px 22px;border-radius:6px;font:13px 'Segoe UI',sans-serif;font-weight:600;z-index:2147483647;box-shadow:0 6px 20px rgba(0,0,0,0.7);pointer-events:none;max-width:85vw;text-align:center;";
    toast.textContent = message;
    if (typeof document.documentElement.appendChild === "function") {
      document.documentElement.appendChild(toast);
    }
    setTimeout(() => {
      if (toast.style) {
        toast.style.transition = "opacity 0.4s ease";
        toast.style.opacity = "0";
      }
      setTimeout(() => {
        if (typeof toast.remove === "function") toast.remove();
      }, 400);
    }, durationMs);
  }

  /**
   * Sends a CSP-safe and Firefox-Xray-safe command to `02-youtube-main-world.js`
   * by writing the command name to `<html data-spectra-cmd="...">` and firing a plain CustomEvent.
   *
   * @param {"kill-ad"|"skip-postroll-only"|"play-video"|"next-video"} action - Command name.
   * @returns {void}
   */
  function sendMainWorldPlayerCommand(action) {
    if (!isYouTubeHost || !document || !document.documentElement) return;
    try {
      if (typeof document.documentElement.setAttribute === "function") {
        document.documentElement.setAttribute("data-spectra-cmd", String(action || ""));
      }
      if (typeof CustomEvent === "function" && typeof document.documentElement.dispatchEvent === "function") {
        document.documentElement.dispatchEvent(new CustomEvent("spectra:player-command"));
      }
    } catch {}
  }

  /**
   * Forwards a diagnostic event to `09-session-recorder.js` when a diagnostic recording session is active.
   * Does zero work when no recording is active.
   *
   * @param {string} eventType - Category (e.g. "PHASE_CHANGE", "AD_DETECTED", "ACTION_TAKEN", "VIDEO_EVENT").
   * @param {string} phase - Current phase ("IDLE"|"START"|"MIDDLE"|"END").
   * @param {string} action - Short action/label description.
   * @param {object} [details] - Optional structured telemetry fields.
   * @returns {void}
   */
  function recordDiagEvent(eventType, phase, action, details) {
    const rec = window.SpectraSessionRecorder;
    if (rec && typeof rec.logEvent === "function") {
      rec.logEvent(eventType, phase, action, details);
    }
  }

  /**
   * Registers a callback invoked whenever rules or extension toggle settings change.
   *
   * @param {Function} fn - Callback function to run on settings/rules update.
   * @returns {void}
   */
  function onSettingsUpdated(fn) {
    if (typeof fn === "function") settingsSubscribers.push(fn);
  }

  /**
   * Registers a callback invoked whenever YouTube SPA navigation or browser URL changes.
   *
   * @param {Function} fn - Callback function to run on navigation.
   * @returns {void}
   */
  function onNavigation(fn) {
    if (typeof fn === "function") navigationSubscribers.push(fn);
  }

  /**
   * Notifies all subscribed modules that settings or custom rules were updated.
   *
   * @returns {void}
   */
  function notifySettingsSubscribers() {
    syncHtmlAttributes();
    for (let i = 0; i < settingsSubscribers.length; i++) {
      try {
        settingsSubscribers[i]();
      } catch {}
    }
  }

  /**
   * Resets start-navigation timers and notifies all subscribed modules of a URL/video change.
   *
   * @param {string} [source="spa"] - Event name that detected the navigation.
   * @returns {void}
   */
  function handleSpaOrHistoryNavigation(source = "spa") {
    lastObservedHref = window.location.href || "";
    state.lastNavTime = Date.now();
    state.pendingStartAutoplay = true;
    recordDiagEvent("NAVIGATION", "START", "nav:" + source, {
      url: lastObservedHref,
      videoId: extractYouTubeVideoId(lastObservedHref) || ""
    });
    for (let i = 0; i < navigationSubscribers.length; i++) {
      try {
        navigationSubscribers[i]();
      } catch {}
    }
  }

  /**
   * Checks whether `window.location.href` changed via `history.pushState` / `replaceState`
   * WITHOUT ever monkey-patching Firefox's read-only Xray `window.history` object!
   *
   * @returns {void}
   */
  function pollUrlChangeSafely() {
    const nowHref = window.location.href || "";
    if (nowHref && nowHref !== lastObservedHref) {
      handleSpaOrHistoryNavigation("url-change");
    }
  }

  // Export window.SpectraGuard FIRST so downstream modules 03..09 are guaranteed to find it!
  window.SpectraGuard = {
    api,
    isYouTubeHost,
    YOUTUBE_CREATOR_LINK_SELECTOR,
    YOUTUBE_CARD_SELECTOR,
    state,
    getCurrentVideoKey,
    syncHtmlAttributes,
    didUserManuallyPauseCurrentVideo,
    extractYouTubeVideoId,
    extractYouTubeCreatorInfo,
    getActiveCreatorRules,
    matchCreatorLinkAgainstRules,
    findMatchedCreatorRuleInContainer,
    patternMatchesUrl,
    findMatchingBlockRule,
    shouldBlockShorts,
    showToast,
    sendMainWorldPlayerCommand,
    recordDiagEvent,
    onSettingsUpdated,
    onNavigation
  };

  syncHtmlAttributes();

  // --- Track Manual User Pointer & Keyboard Pause Intent ---
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener(
      "pointerdown",
      (e) => {
        state.lastUserPointerActionAt = Date.now();
        if (!e || e.isTrusted === false || !e.target) return;
        const t = e.target;
        const isOtherControl =
          t.closest &&
          t.closest(
            ".ytp-fullscreen-button, .ytp-size-button, .ytp-miniplayer-button, .ytp-settings-button, .ytp-mute-button, .ytp-volume-area, .ytp-progress-bar-container, .video-ads, #spectra-rec-pill"
          );
        if (isOtherControl) return;
        const isPlaySurface =
          (t.tagName || "").toUpperCase() === "VIDEO" || Boolean(t.closest && t.closest(".ytp-play-button"));
        if (isPlaySurface) {
          if (isYouTubeAdCurrentlyMounted()) return;
          const pausedByClick = isYouTubePlayerCurrentlyPlaying();
          state.userManuallyPausedVideoKey = pausedByClick ? getCurrentVideoKey() : "";
          recordDiagEvent("USER_INPUT", "ACTIVE", pausedByClick ? "user_clicked_pause" : "user_clicked_play", {
            videoId: getCurrentVideoKey()
          });
        }
      },
      true
    );

    document.addEventListener(
      "keydown",
      (e) => {
        if (!e || e.isTrusted === false) return;
        const tag = e.target && e.target.tagName ? e.target.tagName.toUpperCase() : "";
        if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (e.target && e.target.isContentEditable)) {
          return;
        }
        const k = e.key || "";
        if (k === " " || k === "Spacebar" || k === "k" || k === "K" || k === "MediaPlayPause" || k === "MediaStop") {
          if (isYouTubeAdCurrentlyMounted()) return;
          if (isYouTubePlayerCurrentlyPlaying()) {
            state.userManuallyPausedVideoKey = getCurrentVideoKey();
            recordDiagEvent("USER_INPUT", "ACTIVE", "user_key_pause:" + k, { videoId: getCurrentVideoKey() });
          } else if (k !== "MediaStop") {
            state.userManuallyPausedVideoKey = "";
            recordDiagEvent("USER_INPUT", "ACTIVE", "user_key_play:" + k, { videoId: getCurrentVideoKey() });
          }
        }
      },
      true
    );
  }

  // --- Safe YouTube SPA & History Listeners (Zero Xray Mutation!) ---
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("yt-navigate-start", () => handleSpaOrHistoryNavigation("yt-navigate-start"));
    window.addEventListener("yt-navigate-finish", () => handleSpaOrHistoryNavigation("yt-navigate-finish"));
    window.addEventListener("yt-page-data-updated", () => handleSpaOrHistoryNavigation("yt-page-data-updated"));
    window.addEventListener("popstate", () => handleSpaOrHistoryNavigation("popstate"));
    window.addEventListener("hashchange", () => handleSpaOrHistoryNavigation("hashchange"));
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("yt-navigate-start", () => handleSpaOrHistoryNavigation("doc-yt-navigate-start"));
    document.addEventListener("yt-navigate-finish", () => handleSpaOrHistoryNavigation("doc-yt-navigate-finish"));
  }
  setInterval(pollUrlChangeSafely, 150);

  // --- Sync Settings & Rules From Extension Storage & Background Messages ---
  if (api && api.storage && api.storage.local) {
    api.storage.local.get(
      [
        "showPlaceholder",
        "blockYouTubeAds",
        "blockYouTubeAnnotations",
        "blockYouTubeShorts",
        "autoSkipBlockedOnAutoplay",
        "customRules"
      ],
      (res) => {
        if (!res) return;
        if (res.showPlaceholder !== undefined) state.showPlaceholder = res.showPlaceholder;
        if (res.blockYouTubeAds !== undefined) state.blockYouTubeAds = res.blockYouTubeAds;
        if (res.blockYouTubeAnnotations !== undefined) state.blockYouTubeAnnotations = res.blockYouTubeAnnotations;
        if (res.blockYouTubeShorts !== undefined) state.blockYouTubeShorts = res.blockYouTubeShorts;
        if (res.autoSkipBlockedOnAutoplay !== undefined) {
          state.autoSkipBlockedOnAutoplay = res.autoSkipBlockedOnAutoplay !== false;
        }
        if (Array.isArray(res.customRules)) state.activeCustomRules = res.customRules;
        notifySettingsSubscribers();
      }
    );

    if (api.storage.onChanged) {
      api.storage.onChanged.addListener((changes) => {
        const keys = [
          "showPlaceholder",
          "blockYouTubeAds",
          "blockYouTubeAnnotations",
          "blockYouTubeShorts",
          "autoSkipBlockedOnAutoplay",
          "customRules"
        ];
        if (!keys.some((k) => changes[k])) return;
        if (changes.showPlaceholder) state.showPlaceholder = changes.showPlaceholder.newValue;
        if (changes.blockYouTubeAds) state.blockYouTubeAds = changes.blockYouTubeAds.newValue;
        if (changes.blockYouTubeAnnotations) state.blockYouTubeAnnotations = changes.blockYouTubeAnnotations.newValue;
        if (changes.blockYouTubeShorts) state.blockYouTubeShorts = changes.blockYouTubeShorts.newValue;
        if (changes.autoSkipBlockedOnAutoplay) {
          state.autoSkipBlockedOnAutoplay = changes.autoSkipBlockedOnAutoplay.newValue !== false;
        }
        if (changes.customRules) {
          state.activeCustomRules = Array.isArray(changes.customRules.newValue) ? changes.customRules.newValue : [];
        }
        notifySettingsSubscribers();
      });
    }
  }

  if (api && api.runtime && api.runtime.onMessage) {
    api.runtime.onMessage.addListener((msg) => {
      if (msg && msg.type === "spectra_rules_updated") {
        if (Array.isArray(msg.customRules)) state.activeCustomRules = msg.customRules;
        if (msg.blockYouTubeShorts !== undefined) state.blockYouTubeShorts = msg.blockYouTubeShorts;
        if (msg.blockYouTubeAds !== undefined) state.blockYouTubeAds = msg.blockYouTubeAds;
        if (msg.autoSkipBlockedOnAutoplay !== undefined) {
          state.autoSkipBlockedOnAutoplay = msg.autoSkipBlockedOnAutoplay !== false;
        }
        notifySettingsSubscribers();
      }
    });
  }
})();
