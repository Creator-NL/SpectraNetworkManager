/**
 * ============================================================================
 * FILE 06: content/06-phase-end-handler.js
 * ============================================================================
 * DEDICATED PHASE HANDLER: "END" PHASE ONLY (100% FINISHED VIDEO & UP-NEXT)
 *
 * WHAT THIS FILE CONTROLS:
 *   1. `handleEndPostRollAd(ctx)`        - Gently skips Post-Roll Ads using
 *      `skipAd()` + skip-button click + 16x seek ONLY (NEVER `cancelPlayback()`
 *      and NEVER `playVideo()`!), keeping YouTube's native Up-Next Autoplay intact.
 *   2. `handleEndFinishedProtection(ctx)` - Guarantees finished videos NEVER
 *      restart from 0:00 and records `lastNaturalVideoEndAt`.
 *   3. `tryAdvanceToNextUnblockedYouTubeVideo(reason)` - Smart Autoplay Skip
 *      over blocked `@Creators` and blocked videos when Autoplay transitions.
 *
 * STRICT ISOLATION GUARANTEE:
 *   - Runs ONLY when `snapshot.phase === "END"` (or when Smart Autoplay Skip
 *     hops over a blocked video right after the previous video ended).
 *   - NEVER interferes with `START` or `MIDDLE`!
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  let postRollReportedForCurrentEnd = false;

  /**
   * Resets per-video END-phase flags whenever the user navigates to a new video.
   *
   * @returns {void}
   */
  function resetForNewVideo() {
    postRollReportedForCurrentEnd = false;
  }

  /**
   * Gently skips a Post-Roll Ad at 100% video end WITHOUT calling `cancelPlayback()`
   * or `playVideo()`, preserving YouTube's native Up-Next Autoplay transition!
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleEndPostRollAd(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video, snapshot } = ctx;

    if (!postRollReportedForCurrentEnd) {
      postRollReportedForCurrentEnd = true;
      C.reportAdSkippedToPopup();
      G.recordDiagEvent("AD_DETECTED", "END", "postroll_ad_gentle_skip", {
        signals: snapshot.adSignals
      });
    }

    G.state.activeAdAudioLock = true;
    const raw = player && (player.wrappedJSObject || player);

    // Gentle skip ONLY: skipAd() + skip button — NEVER cancelPlayback() and NEVER playVideo()!
    try {
      if (raw && typeof raw.skipAd === "function") raw.skipAd();
    } catch {}
    G.sendMainWorldPlayerCommand("skip-postroll-only");
    C.clickAdSkipButtons(player, true, "END");

    if (video) {
      video.muted = true;
      try {
        video.playbackRate = 16;
      } catch {}
      if (Number.isFinite(video.duration) && video.duration > 0.1 && !video.ended) {
        try {
          video.currentTime = video.duration;
        } catch {}
      }
    }
  }

  /**
   * Protects a 100% finished video from accidental replay loops while waiting for YouTube's
   * native Up-Next Autoplay countdown to advance to the next video.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleEndFinishedProtection(ctx) {
    const { video } = ctx;
    G.state.activeAdAudioLock = false;
    if (video && video.playbackRate > 2) {
      try {
        video.playbackRate = 1;
      } catch {}
    }
  }

  /**
   * Entry point called by `03-youtube-phase-detector.js` strictly when `snapshot.phase === "END"`.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleEndPhase(ctx) {
    const C = window.SpectraYouTubeCore;
    if (C && typeof C.markMainVideoReachedEnd === "function") {
      C.markMainVideoReachedEnd();
    }
    if (ctx.snapshot.isAd) {
      handleEndPostRollAd(ctx);
    } else {
      handleEndFinishedProtection(ctx);
    }
  }

  /**
   * Determines whether a newly opened `/watch` video was reached automatically via YouTube's
   * end-of-video Autoplay (rather than a deliberate manual click by the user).
   *
   * @returns {boolean} True if this navigation was an automatic end-of-video transition.
   */
  function isLikelyAutomaticEndOfVideoTransition() {
    if (!G.state.autoSkipBlockedOnAutoplay || !G.isYouTubeHost) return false;
    const now = Date.now();
    if (
      G.state.lastUserPointerActionAt > 0 &&
      now - G.state.lastUserPointerActionAt < 1800 &&
      now - G.state.lastAutoSkipAt > 1800
    ) {
      return false;
    }
    const recentlyFinishedPrevVideo =
      G.state.lastNaturalVideoEndAt > 0 && now - G.state.lastNaturalVideoEndAt < 18000;
    const continuingAutoSkipChain = G.state.lastAutoSkipAt > 0 && now - G.state.lastAutoSkipAt < 10000;
    return recentlyFinishedPrevVideo || continuingAutoSkipChain;
  }

  /**
   * Automatically advances to the next unblocked YouTube recommendation or playlist item
   * when Smart Autoplay lands on a blocked `@Creator` or blocked single video.
   *
   * @param {string} reasonLabel - Display label for the toast & session log.
   * @returns {boolean} True if navigation to an unblocked video was triggered.
   */
  function tryAdvanceToNextUnblockedYouTubeVideo(reasonLabel) {
    if (!G.isYouTubeHost || !document) return false;

    if (window.SpectraBlocker && typeof window.SpectraBlocker.purgeBlockedCreators === "function") {
      window.SpectraBlocker.purgeBlockedCreators();
    }

    const creatorRules = G.getActiveCreatorRules();
    const currentVid = G.extractYouTubeVideoId(window.location.href);

    if (typeof document.querySelectorAll === "function") {
      const candidates = document.querySelectorAll(
        "ytd-playlist-panel-video-renderer:not([selected]), ytd-compact-video-renderer, yt-lockup-view-model, ytd-rich-item-renderer, ytd-video-renderer"
      );
      for (let i = 0; i < candidates.length; i++) {
        const card = candidates[i];
        if (!card || (card.dataset && card.dataset.spectraCreatorBlocked)) continue;
        if (card.style && card.style.display === "none") continue;
        if (creatorRules.length > 0 && G.findMatchedCreatorRuleInContainer(card, creatorRules)) continue;

        const link = card.querySelector
          ? card.querySelector("a#video-title, a#video-title-link, a#wc-endpoint, a[href*='/watch?v=']")
          : null;
        if (!link) continue;
        const rawHref = (link.getAttribute && link.getAttribute("href")) || link.href || "";
        if (!rawHref) continue;

        let targetUrl = rawHref;
        try {
          targetUrl = new URL(rawHref, location.origin || "https://www.youtube.com").href;
        } catch {}

        const targetVid = G.extractYouTubeVideoId(targetUrl);
        if (!targetVid || (currentVid && targetVid === currentVid)) continue;
        if (G.findMatchingBlockRule(targetUrl)) continue;

        G.state.lastAutoSkipAt = Date.now();
        G.recordDiagEvent("ACTION_TAKEN", "END", "smartAutoplayHop:" + targetVid, { reasonLabel });
        if (reasonLabel) {
          G.showToast("⏭️ Spectra Guard skipped blocked content (" + reasonLabel + ") — advancing to next video", 3200);
        }
        try {
          if (typeof link.click === "function") {
            link.click();
            return true;
          }
        } catch {}
        try {
          window.location.href = targetUrl;
          return true;
        } catch {}
      }
    }

    const player = document.querySelector ? document.querySelector("#movie_player, .html5-video-player") : null;
    if (player) {
      try {
        const rawPlayer = player.wrappedJSObject || player;
        if (typeof rawPlayer.nextVideo === "function") {
          G.state.lastAutoSkipAt = Date.now();
          G.recordDiagEvent("ACTION_TAKEN", "END", "smartAutoplayNextVideo", { reasonLabel });
          if (reasonLabel) {
            G.showToast("⏭️ Spectra Guard skipped blocked content (" + reasonLabel + ") — advancing to next video", 3200);
          }
          rawPlayer.nextVideo();
          return true;
        }
      } catch {}

      G.sendMainWorldPlayerCommand("next-video");

      const nextBtn = player.querySelector ? player.querySelector("a.ytp-next-button, .ytp-next-button") : null;
      if (nextBtn && typeof nextBtn.click === "function") {
        G.state.lastAutoSkipAt = Date.now();
        nextBtn.click();
        return true;
      }
    }

    return false;
  }

  window.SpectraPhaseEnd = {
    resetForNewVideo,
    handleEndPhase,
    handleEndPostRollAd,
    handleEndFinishedProtection,
    isLikelyAutomaticEndOfVideoTransition,
    tryAdvanceToNextUnblockedYouTubeVideo
  };
})();
