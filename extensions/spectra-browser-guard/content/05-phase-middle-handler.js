/**
 * ============================================================================
 * FILE 05: content/05-phase-middle-handler.js
 * ============================================================================
 * DEDICATED PHASE HANDLER: "MIDDLE" PHASE ONLY (0:03 -> END - 2s)
 *
 * WHAT THIS FILE CONTROLS:
 *   1. `handleMiddleMidRollAd(ctx)`     - Kills Mid-Roll Ads (including 2-ad
 *      mid-roll pods) cleanly while keeping your custom playback speed (e.g. 1.5x)
 *      and mute preference safe, with an instant 0ms `volumechange` mute lock.
 *   2. `handleMiddlePostAdResume(ctx)`  - Smoothly resumes your main video right
 *      at your mid-video timestamp (e.g. 5:00) and restores volume & speed.
 *
 * STRICT ISOLATION GUARANTEE:
 *   - Runs ONLY when `snapshot.phase === "MIDDLE"`.
 *   - Completely separate from `04-phase-start-handler.js` (0:00 Start/Autoplay)
 *     and `06-phase-end-handler.js` (100% Video End)!
 *   - Tweaking Start autoplay or End-of-Video can NEVER break Mid-Roll skipping!
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  let midAdActive = false;
  let midWasMutedBeforeAd = null;
  let midUserPlaybackRate = 1;
  let midLastCancelAtMs = 0;
  let midLastCancelledDur = -1;
  let midPostAdResumeUntilMs = 0;
  let midPostAdGapTicks = 0;

  /**
   * Resets all MIDDLE-phase state whenever the user navigates to a new video.
   *
   * @returns {void}
   */
  function resetForNewVideo() {
    midAdActive = false;
    midWasMutedBeforeAd = null;
    midLastCancelAtMs = 0;
    midLastCancelledDur = -1;
    midPostAdResumeUntilMs = 0;
    midPostAdGapTicks = 0;
  }

  /**
   * Dedicated Mid-Roll Ad Killer (runs ONLY when `phase === "MIDDLE"` and `snapshot.isAd === true`).
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleMiddleMidRollAd(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video, snapshot } = ctx;

    if (!midAdActive) {
      midAdActive = true;
      midLastCancelAtMs = 0;
      midLastCancelledDur = -1;
      midPostAdGapTicks = 0;
      C.reportAdSkippedToPopup();
      G.recordDiagEvent("AD_DETECTED", "MIDDLE", "midroll_ad_started", {
        signals: snapshot.adSignals,
        adDur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
        mainProgress: Number((snapshot.mainMaxProgress || 0).toFixed(1))
      });
    }

    midPostAdResumeUntilMs = Date.now() + 2800;
    G.state.activeAdAudioLock = true;
    C.setAdActiveAttribute(true);

    // 1. Preserve user's exact mid-video mute state & custom speed (e.g. 1.5x), then mute immediately
    if (video) {
      if (midWasMutedBeforeAd === null) {
        midWasMutedBeforeAd = Boolean(video.muted);
        if (!video.paused && video.playbackRate > 0 && video.playbackRate <= 2) {
          midUserPlaybackRate = video.playbackRate;
        }
      }
      video.muted = true;
    }

    // 2. Abort Mid-Roll Ad pod via skipAd() + throttled cancelPlayback()
    const raw = player && (player.wrappedJSObject || player);
    const now = Date.now();
    const curAdDur = video && Number.isFinite(video.duration) ? video.duration : -1;
    const isFreshAdClip =
      Math.abs(curAdDur - midLastCancelledDur) > 0.25 ||
      (video && video.currentTime < 0.4 && now - midLastCancelAtMs > 180);

    try {
      if (raw && typeof raw.skipAd === "function") raw.skipAd();
    } catch {}

    if (isFreshAdClip || now - midLastCancelAtMs >= 400) {
      midLastCancelAtMs = now;
      midLastCancelledDur = curAdDur;
      try {
        if (raw && typeof raw.cancelPlayback === "function") {
          raw.cancelPlayback();
          G.recordDiagEvent("ACTION_TAKEN", "MIDDLE", "cancelPlayback(midroll)", { adDur: curAdDur });
        }
      } catch {}
      G.sendMainWorldPlayerCommand("kill-ad");
    }

    // 3. Click skip buttons
    C.clickAdSkipButtons(player, true, "MIDDLE");

    // 4. If cancelPlayback() already cleared the mid-roll ad synchronously, resume main video immediately!
    if (C.detectAdSignals(player, video, false).length === 0) {
      midAdActive = false;
      G.state.activeAdAudioLock = false;
      C.setAdActiveAttribute(false);
      G.recordDiagEvent("AD_CLEARED", "MIDDLE", "midroll_cleared_sync");
      handleMiddlePostAdResume(ctx);
      return;
    }

    // 5. Fast-forward Mid-Roll Ad clip to end (`d - 0.05` at 16x, re-seeking if YouTube resets to 0)
    if (video) {
      video.muted = true;
      const d = video.duration;
      try {
        video.playbackRate = 16;
      } catch {}
      if (Number.isFinite(d) && d > 0.1 && !video.ended) {
        if (video.currentTime < d - 0.25) {
          try {
            video.currentTime = Math.max(0, d - 0.05);
            G.recordDiagEvent("ACTION_TAKEN", "MIDDLE", `seekMidRoll(${(d - 0.05).toFixed(2)}/${d.toFixed(1)})`);
          } catch {}
        }
        if (video.paused && !video.ended) {
          try {
            const p = video.play();
            if (p && typeof p.catch === "function") p.catch(() => {});
          } catch {}
        }
      }
      C.clickAdSkipButtons(player, true, "MIDDLE");
    }
  }

  /**
   * Dedicated MIDDLE Main-Video Resumer (runs ONLY when `phase === "MIDDLE"` and NO ad is active).
   * Smoothly resumes playback at the user's mid-video timestamp and restores their volume & custom speed.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleMiddlePostAdResume(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video } = ctx;

    if (midAdActive) {
      midAdActive = false;
      midLastCancelAtMs = 0;
      midLastCancelledDur = -1;
      midPostAdResumeUntilMs = Date.now() + 2800;
      G.recordDiagEvent("AD_CLEARED", "MIDDLE", "midroll_cleared");
    }

    G.state.activeAdAudioLock = false;
    C.setAdActiveAttribute(false);

    // Dismiss any strict post-ad companion card safely
    C.clickAdSkipButtons(player, false, "MIDDLE");

    // 1. Resume playback right where the user left off (only during post-midroll recovery window!)
    if (Date.now() < midPostAdResumeUntilMs && !G.didUserManuallyPauseCurrentVideo()) {
      C.requestMainVideoPlay(player, video, "MIDDLE");
    }

    // 2. Restore user's pre-ad mute & speed (holding max 4 ticks during a 50ms 2-ad pod gap)
    const expectedMainDur = C.readAuthoritativeMainDuration(player) || C.getTrackedMainDuration();
    const stillHoldingShortBuffer =
      Boolean(video) &&
      expectedMainDur > 0 &&
      Number.isFinite(video.duration) &&
      Math.abs(video.duration - expectedMainDur) >= 2.0;

    if (midWasMutedBeforeAd !== null && video) {
      if (stillHoldingShortBuffer && video.ended && midPostAdGapTicks < 4) {
        midPostAdGapTicks++;
        return;
      }
      video.muted = midWasMutedBeforeAd;
      if (video.playbackRate > 2) {
        video.playbackRate = midUserPlaybackRate || 1;
      }
      G.recordDiagEvent("ACTION_TAKEN", "MIDDLE", "restoreMidRollAudioAndSpeed", {
        muted: video.muted,
        rate: video.playbackRate,
        t: Number((video.currentTime || 0).toFixed(1))
      });
      midWasMutedBeforeAd = null;
      midPostAdGapTicks = 0;
    }

    // 3. Track user's chosen mid-video playback speed (e.g. 1.25x / 1.5x / 2x) while watching normally
    if (video) {
      if (video.playbackRate > 2) {
        video.playbackRate = midUserPlaybackRate || 1;
      } else if (!video.paused && video.playbackRate > 0 && video.playbackRate <= 2) {
        midUserPlaybackRate = video.playbackRate;
      }

      if (!stillHoldingShortBuffer && !video.paused && !video.ended) {
        midPostAdResumeUntilMs = 0;
      }
    }
  }

  /**
   * Entry point called by `03-youtube-phase-detector.js` strictly when `snapshot.phase === "MIDDLE"`.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleMiddlePhase(ctx) {
    if (ctx.snapshot.isAd) {
      handleMiddleMidRollAd(ctx);
    } else {
      handleMiddlePostAdResume(ctx);
    }
  }

  window.SpectraPhaseMiddle = {
    resetForNewVideo,
    handleMiddlePhase,
    handleMiddleMidRollAd,
    handleMiddlePostAdResume
  };
})();
