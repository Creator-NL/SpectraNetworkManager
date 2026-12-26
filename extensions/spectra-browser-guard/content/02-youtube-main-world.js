/**
 * ============================================================================
 * FILE 02: content/02-youtube-main-world.js
 * ============================================================================
 * WHAT THIS FILE DOES:
 *   - Loaded natively by Firefox / Chrome with Manifest V3 `"world": "MAIN"`.
 *   - Because the browser engine injects this file directly, YouTube's strict
 *     Content-Security-Policy (CSP) CANNOT block it (no `<script>` tag hacks!).
 *   - Provides clean calls to YouTube's internal `#movie_player` API
 *     (`skipAd`, `cancelPlayback`, `playVideo`, `nextVideo`) and mirrors
 *     live player telemetry (`getAdState`, `getPlayerState`, `getDuration`)
 *     onto `#movie_player` data-* attributes for Chrome/Edge compatibility.
 *
 * CRITICAL SAFETY RULE:
 *   - `resumeMainPlaybackSafely()` NEVER calls `player.playVideo()` while
 *     `.ad-showing` / `.ad-interrupting` / `getAdState() === 1` is active!
 *     Calling `playVideo()` while an ad is still mounted undoes `cancelPlayback()`
 *     and restarts the ad with sound.
 * ============================================================================
 */

(function () {
  "use strict";

  if (window.__spectraYtMainWorldBridgeLoaded) return;
  window.__spectraYtMainWorldBridgeLoaded = true;

  /**
   * Finds YouTube's active `#movie_player` controller element in the page DOM.
   *
   * @returns {HTMLElement|null} The `#movie_player` element or null if not mounted yet.
   */
  function getMoviePlayer() {
    if (!document) return null;
    if (typeof document.getElementById === "function") {
      const byId = document.getElementById("movie_player");
      if (byId) return byId;
    }
    return typeof document.querySelector === "function"
      ? document.querySelector("#movie_player, .html5-video-player")
      : null;
  }

  /**
   * Checks whether YouTube's `#movie_player` is currently in an active ad state.
   * Used to guarantee `playVideo()` is NEVER called on an active ad!
   *
   * @param {any} player - YouTube `#movie_player` element.
   * @returns {boolean} True if `#movie_player` still has an active ad mounted.
   */
  function isPlayerStillInAdState(player) {
    if (!player) return false;
    if (
      player.classList &&
      (player.classList.contains("ad-showing") || player.classList.contains("ad-interrupting"))
    ) {
      return true;
    }
    if (typeof player.getAdState === "function") {
      try {
        const s = player.getAdState();
        if (s === 1 || s === 2) return true;
      } catch {}
    }
    return false;
  }

  /**
   * Mirrors YouTube's internal player API numbers (`getAdState`, `getPlayerState`,
   * `getDuration`) onto `#movie_player` attributes so Isolated-World modules can
   * read them synchronously in Chromium browsers as well as Firefox.
   *
   * @returns {void}
   */
  function syncPlayerTelemetryAttributes() {
    const player = getMoviePlayer();
    if (!player || typeof player.setAttribute !== "function") return;

    try {
      if (typeof player.getAdState === "function") {
        player.setAttribute("data-spectra-ad-state", String(player.getAdState()));
      }
      if (typeof player.getPlayerState === "function") {
        player.setAttribute("data-spectra-player-state", String(player.getPlayerState()));
      }
      if (typeof player.getDuration === "function") {
        const dur = player.getDuration();
        if (Number.isFinite(dur) && dur > 0) {
          player.setAttribute("data-spectra-main-duration", String(dur));
        }
      }
    } catch {}
  }

  /**
   * Calls `player.playVideo()` safely ONLY when NO ad is active and YouTube is paused,
   * cued, or unstarted (never during an ad, never when already playing `1`, and never when ended `0`).
   *
   * @param {any} player - YouTube `#movie_player` instance.
   * @returns {void}
   */
  function resumeMainPlaybackSafely(player) {
    if (!player || typeof player.playVideo !== "function") return;
    try {
      if (isPlayerStillInAdState(player)) return;
      if (player.classList && player.classList.contains("ended-mode")) return;
      const st = typeof player.getPlayerState === "function" ? player.getPlayerState() : 2;
      // 1 = PLAYING, 0 = ENDED -> never touch!
      if (st === 1 || st === 0) return;
      player.playVideo();
    } catch {}
  }

  /**
   * Executes an explicit player command sent by 03-youtube-ad-skipper.js or
   * 04-youtube-end-and-autoplay.js.
   *
   * @param {string} action - Command identifier ("kill-ad", "skip-postroll-only", "play-video", "next-video").
   * @returns {void}
   */
  function executePlayerCommand(action) {
    const player = getMoviePlayer();
    if (!player) return;

    if (action === "kill-ad" || action === "kill-ad-and-play") {
      try {
        if (typeof player.skipAd === "function") player.skipAd();
      } catch {}
      try {
        if (typeof player.cancelPlayback === "function") player.cancelPlayback();
      } catch {}
      // Only resume main playback if cancelPlayback() ALREADY cleared the ad state!
      // Never call playVideo() while .ad-showing is still active (that would restart the ad!).
      if (!isPlayerStillInAdState(player)) {
        resumeMainPlaybackSafely(player);
      }
      setTimeout(() => {
        const p = getMoviePlayer();
        if (p && !isPlayerStillInAdState(p)) {
          resumeMainPlaybackSafely(p);
        }
        syncPlayerTelemetryAttributes();
      }, 60);
      syncPlayerTelemetryAttributes();
      return;
    }

    if (action === "skip-postroll-only") {
      try {
        if (typeof player.skipAd === "function") player.skipAd();
      } catch {}
      syncPlayerTelemetryAttributes();
      return;
    }

    if (action === "play-video") {
      resumeMainPlaybackSafely(player);
      syncPlayerTelemetryAttributes();
      return;
    }

    if (action === "next-video") {
      try {
        if (typeof player.nextVideo === "function") player.nextVideo();
      } catch {}
      syncPlayerTelemetryAttributes();
    }
  }

  if (document && document.documentElement && typeof document.documentElement.addEventListener === "function") {
    document.documentElement.addEventListener("spectra:player-command", () => {
      const action = document.documentElement.getAttribute("data-spectra-cmd") || "";
      if (action) executePlayerCommand(action);
    });
  }

  setInterval(syncPlayerTelemetryAttributes, 100);
})();
