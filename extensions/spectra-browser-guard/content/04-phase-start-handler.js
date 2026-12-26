/**
 * ============================================================================
 * FILE 04: content/04-phase-start-handler.js
 * ============================================================================
 * DEDICATED PHASE HANDLER: "START" PHASE ONLY (0:00 -> 0:03 OF VIDEO)
 *
 * WHAT THIS FILE CONTROLS:
 *   1. `handleStartPreRollAd(ctx)`       - Kills Pre-Roll Ads at the start of a
 *      video (instant 0ms mute lock, `skipAd()`, `cancelPlayback()`, skip-button
 *      click, and `d - 0.05` 16x fallback without ever calling `playVideo()`
 *      while `.ad-showing` is still active).
 *   2. `handleStartMainPlayback(ctx)`    - Restores volume & speed once Pre-Roll
 *      clears and calls `playVideo()` + `video.play()` so `#movie_player` starts
 *      playing cleanly at 0:00 instead of staying paused!
 *   3. `handleStartDelayedWatchdog5s(ctx)` - Wakes Fullscreen / Autoplay videos
 *      stuck on "Play" after 5.0 seconds (respecting manual user Pause & live
 *      Dutch/English `aria-label`).
 *
 * STRICT ISOLATION GUARANTEE:
 *   - Once a video plays past 3.0s, Phase switches to "MIDDLE" (`05-phase-middle-handler.js`)
 *     and THIS FILE STOPS RUNNING COMPLETELY! You can edit Start behavior freely
 *     without ever breaking Middle or End!
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  let startAdActive = false;
  let startWasMutedBeforeAd = null;
  let startUserPlaybackRate = 1;
  let startLastCancelAtMs = 0;
  let startLastCancelledDur = -1;
  let startPostAdResumeUntilMs = 0;
  let startPostAdGapTicks = 0;

  // 5-second delayed Start Watchdog state
  let delayedWatchVid = "";
  let delayedWatchEnteredAt = Date.now();
  let delayedWatchDoneForVid = "";
  let frozenPausedStreak = 0;
  let stage1PlaySent = false;
  let lastObservedTime = -1;

  /**
   * Resets all START-phase state whenever the user navigates to a new video.
   *
   * @param {string} nextVideoKey - New video ID or pathname.
   * @returns {void}
   */
  function resetForNewVideo(nextVideoKey) {
    startAdActive = false;
    startWasMutedBeforeAd = null;
    startLastCancelAtMs = 0;
    startLastCancelledDur = -1;
    startPostAdResumeUntilMs = 0;
    startPostAdGapTicks = 0;

    delayedWatchVid = nextVideoKey || G.getCurrentVideoKey();
    delayedWatchEnteredAt = Date.now();
    delayedWatchDoneForVid = "";
    frozenPausedStreak = 0;
    stage1PlaySent = false;
    lastObservedTime = -1;
  }

  /**
   * Returns true while START phase is actively finishing an ad or resuming immediately after one.
   *
   * @returns {boolean} True during pre-roll ad kill or 2.8s post-ad resume window.
   */
  function isInPostAdRecovery() {
    return startAdActive || Date.now() < startPostAdResumeUntilMs;
  }

  /**
   * Dedicated Pre-Roll Ad Killer (runs ONLY when `phase === "START"` and `snapshot.isAd === true`).
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleStartPreRollAd(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video, snapshot } = ctx;

    if (!startAdActive) {
      startAdActive = true;
      startLastCancelAtMs = 0;
      startLastCancelledDur = -1;
      startPostAdGapTicks = 0;
      C.reportAdSkippedToPopup();
      G.recordDiagEvent("AD_DETECTED", "START", "preroll_ad_started", {
        signals: snapshot.adSignals,
        dur: Number.isFinite(snapshot.videoDuration) ? Number(snapshot.videoDuration.toFixed(1)) : -1,
        mainDur: Number((snapshot.mainVideoDuration || 0).toFixed(1))
      });
    }

    startPostAdResumeUntilMs = Date.now() + 2800;
    G.state.activeAdAudioLock = true;
    C.setAdActiveAttribute(true);

    // 1. Snapshot user's pre-ad audio/speed and mute immediately
    if (video) {
      if (startWasMutedBeforeAd === null) {
        startWasMutedBeforeAd = Boolean(video.muted);
        if (!video.paused && video.playbackRate > 0 && video.playbackRate <= 2) {
          startUserPlaybackRate = video.playbackRate;
        }
      }
      video.muted = true;
    }

    // 2. Abort Pre-Roll Ad pod via skipAd() + throttled cancelPlayback() (NEVER playVideo() while ad is still mounted!)
    const raw = player && (player.wrappedJSObject || player);
    const now = Date.now();
    const curAdDur = video && Number.isFinite(video.duration) ? video.duration : -1;
    const isFreshAdClip =
      Math.abs(curAdDur - startLastCancelledDur) > 0.25 ||
      (video && video.currentTime < 0.4 && now - startLastCancelAtMs > 180);

    try {
      if (raw && typeof raw.skipAd === "function") raw.skipAd();
    } catch {}

    if (isFreshAdClip || now - startLastCancelAtMs >= 400) {
      startLastCancelAtMs = now;
      startLastCancelledDur = curAdDur;
      try {
        if (raw && typeof raw.cancelPlayback === "function") {
          raw.cancelPlayback();
          G.recordDiagEvent("ACTION_TAKEN", "START", "cancelPlayback(preroll)", { adDur: curAdDur });
        }
      } catch {}
      G.sendMainWorldPlayerCommand("kill-ad");
    }

    // 3. Click skip buttons
    C.clickAdSkipButtons(player, true, "START");

    // 4. Re-check if cancelPlayback() already cleared the ad synchronously!
    if (C.detectAdSignals(player, video, false).length === 0) {
      startAdActive = false;
      G.state.activeAdAudioLock = false;
      C.setAdActiveAttribute(false);
      G.recordDiagEvent("AD_CLEARED", "START", "preroll_cleared_sync");
      handleStartMainPlayback(ctx);
      return;
    }

    // 5. Fallback fast-forward while Pre-Roll Ad is still mounted (no single-shot lockout if YouTube resets t=0!)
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
            G.recordDiagEvent("ACTION_TAKEN", "START", `seekPreRoll(${(d - 0.05).toFixed(2)}/${d.toFixed(1)})`);
          } catch {}
        }
        if (video.paused && !video.ended) {
          try {
            const p = video.play();
            if (p && typeof p.catch === "function") p.catch(() => {});
          } catch {}
        }
      }
      C.clickAdSkipButtons(player, true, "START");
    }
  }

  /**
   * Dedicated START Main-Video Resumer (runs ONLY when `phase === "START"` and NO ad is active).
   * Wakes `#movie_player` out of `cancelPlayback()`'s paused state, restores audio & speed,
   * and starts newly navigated `/watch` videos smoothly at 0:00.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleStartMainPlayback(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video, snapshot } = ctx;

    if (startAdActive) {
      startAdActive = false;
      startLastCancelAtMs = 0;
      startLastCancelledDur = -1;
      startPostAdResumeUntilMs = Date.now() + 2800;
      G.recordDiagEvent("AD_CLEARED", "START", "preroll_cleared");
    }

    G.state.activeAdAudioLock = false;
    C.setAdActiveAttribute(false);

    // Dismiss any lingering strict post-ad companion card (e.g. "#1 Sci-Fi Game")
    C.clickAdSkipButtons(player, false, "START");

    // 1. If recovering from a cancelled Pre-Roll Ad, actively wake #movie_player with playVideo()!
    if (Date.now() < startPostAdResumeUntilMs && !G.didUserManuallyPauseCurrentVideo()) {
      C.requestMainVideoPlay(player, video, "START");
    }

    // 2. Restore user's mute & playback speed once main stream mounts (hold max 4 ticks during inter-ad pod gap)
    // At START phase, a real main video has NEVER naturally ended — so if `video.ended` is still true right
    // after killing Ad 1 of 2, hold mute cleanly for up to 4 ticks until Ad 2 or the real main video mounts!
    const expectedMainDur = C.readAuthoritativeMainDuration(player) || C.getTrackedMainDuration();
    const stillHoldingCancelledShortBuffer =
      Boolean(video) &&
      expectedMainDur > 0 &&
      Number.isFinite(video.duration) &&
      Math.abs(video.duration - expectedMainDur) >= 2.0;

    if (startWasMutedBeforeAd !== null && video) {
      const inInterAdOrPostCancelGap =
        (video.ended || (stillHoldingCancelledShortBuffer && video.currentTime < 0.25)) && startPostAdGapTicks < 4;
      if (inInterAdOrPostCancelGap) {
        video.muted = true;
        startPostAdGapTicks++;
        return;
      }
      video.muted = startWasMutedBeforeAd;
      if (video.playbackRate > 2) {
        video.playbackRate = startUserPlaybackRate || 1;
      }
      G.recordDiagEvent("ACTION_TAKEN", "START", "restoreAudioAndSpeed", {
        muted: video.muted,
        rate: video.playbackRate
      });
      startWasMutedBeforeAd = null;
      startPostAdGapTicks = 0;
    }

    if (video) {
      if (video.playbackRate > 2) {
        video.playbackRate = startUserPlaybackRate || 1;
      } else if (!video.paused && video.playbackRate > 0 && video.playbackRate <= 2) {
        startUserPlaybackRate = video.playbackRate;
      }

      if (!stillHoldingCancelledShortBuffer && !video.paused && !video.ended && video.currentTime > 0.2) {
        startPostAdResumeUntilMs = 0;
      }
    }

    // 3. Initial 0s - 4s navigation autoplay helper for clean watch-page starts (without pre-roll ads)
    const isWatch = (location.pathname || "").includes("/watch");
    if (
      G.state.pendingStartAutoplay &&
      isWatch &&
      snapshot.msSinceNavigation < 4000 &&
      !G.didUserManuallyPauseCurrentVideo()
    ) {
      if (video && video.paused && !video.ended) {
        C.requestMainVideoPlay(player, video, "START");
      }
    }

    if (video && !video.paused && video.currentTime > 0.3) {
      G.state.pendingStartAutoplay = false;
    }
  }

  /**
   * Entry point called by `03-youtube-phase-detector.js` strictly when `snapshot.phase === "START"`.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleStartPhase(ctx) {
    if (ctx.snapshot.isAd) {
      handleStartPreRollAd(ctx);
    } else {
      handleStartMainPlayback(ctx);
    }
  }

  /**
   * Standalone 5-Second Delayed Stuck-Pause Watchdog (START Phase ONLY).
   * Wakes Fullscreen / Autoplay videos genuinely frozen on "Play" after 5.0 seconds
   * using Stage 1 idempotent `playVideo()` -> Stage 2 single `.ytp-play-button` fallback.
   *
   * @param {{player: any, video: HTMLVideoElement|null, snapshot: object}} ctx - Current phase context.
   * @returns {void}
   */
  function handleStartDelayedWatchdog5s(ctx) {
    const C = window.SpectraYouTubeCore;
    if (!C) return;
    const { player, video, snapshot } = ctx;

    const curVid = G.getCurrentVideoKey();
    if (curVid !== delayedWatchVid) {
      resetForNewVideo(curVid);
      return;
    }
    if (!curVid || delayedWatchDoneForVid === curVid || G.didUserManuallyPauseCurrentVideo()) return;

    const elapsed = Date.now() - delayedWatchEnteredAt;
    if (elapsed < 5000) return;
    if (elapsed > 18000) {
      delayedWatchDoneForVid = curVid;
      return;
    }

    if (G.state.currentBlockedRule) return;
    if (typeof document.getElementById === "function" && document.getElementById("spectra-player-block-overlay")) return;

    // Never interfere during an ad or post-ad resume
    if (startAdActive || Date.now() < startPostAdResumeUntilMs || snapshot.isAd) {
      frozenPausedStreak = 0;
      return;
    }

    if (player.classList && (player.classList.contains("playing-mode") || player.classList.contains("ended-mode"))) {
      delayedWatchDoneForVid = curVid;
      return;
    }
    if (player.classList && (player.classList.contains("buffering-mode") || player.classList.contains("unstarted-mode"))) {
      frozenPausedStreak = 0;
      return;
    }

    const vidNodes = player.querySelectorAll ? player.querySelectorAll("video") : [];
    const allVideos = vidNodes && vidNodes.length > 0 ? vidNodes : video ? [video] : [];
    for (let i = 0; i < allVideos.length; i++) {
      const v = allVideos[i];
      if (v && !v.paused && !v.ended) {
        delayedWatchDoneForVid = curVid;
        return;
      }
    }

    const curTime = video && Number.isFinite(video.currentTime) ? video.currentTime : 0;
    if (snapshot.mainMaxProgress >= 2.0 || curTime >= 2.0) {
      delayedWatchDoneForVid = curVid;
      return;
    }
    if (lastObservedTime >= 0 && Math.abs(curTime - lastObservedTime) > 0.01) {
      delayedWatchDoneForVid = curVid;
      return;
    }
    lastObservedTime = curTime;

    const pState = snapshot.playerState;
    if (pState !== null) {
      if (pState === 1 || pState === 0) {
        delayedWatchDoneForVid = curVid;
        return;
      }
      if (pState === -1 || pState === 3 || (pState !== 2 && pState !== 5)) {
        frozenPausedStreak = 0;
        return;
      }
    }

    const playBtn = player.querySelector
      ? player.querySelector("button.ytp-play-button, .ytp-play-button, button.ytp-large-play-button")
      : null;
    if (!playBtn || !C.isDomNodeVisible(playBtn)) return;

    const ariaLabel = String((playBtn.getAttribute && playBtn.getAttribute("aria-label")) || "").trim().toLowerCase();
    const titleAttr = String((playBtn.getAttribute && playBtn.getAttribute("title")) || "").trim().toLowerCase();
    const dataTitleAttr = String((playBtn.getAttribute && playBtn.getAttribute("data-title-no-tooltip")) || "")
      .trim()
      .toLowerCase();
    const textBody = String(playBtn.textContent || "").trim().toLowerCase();
    const combined = ariaLabel + " | " + titleAttr + " | " + dataTitleAttr + " | " + textBody;

    if (
      combined.includes("pause") ||
      combined.includes("pauze") ||
      combined.includes("replay") ||
      combined.includes("opnieuw") ||
      combined.includes("nochmal") ||
      combined.includes("rejouer")
    ) {
      if (combined.includes("pause") || combined.includes("pauze")) {
        delayedWatchDoneForVid = curVid;
      }
      frozenPausedStreak = 0;
      return;
    }

    const hasExplicitPlayWord =
      combined.includes("play") ||
      combined.includes("afspelen") ||
      combined.includes("wiedergabe") ||
      combined.includes("lecture") ||
      combined.includes("reproducir");

    const hasExplicitPausedState =
      Boolean(player.classList && (player.classList.contains("paused-mode") || player.classList.contains("cued-mode"))) ||
      pState === 2 ||
      pState === 5;

    if (!hasExplicitPausedState || (!hasExplicitPlayWord && ariaLabel.length > 0)) {
      frozenPausedStreak = 0;
      return;
    }

    frozenPausedStreak++;
    if (frozenPausedStreak === 3 && !stage1PlaySent) {
      stage1PlaySent = true;
      G.recordDiagEvent("ACTION_TAKEN", "START", "watchdog5s_stage1_playVideo", { elapsedMs: elapsed });
      C.requestMainVideoPlay(player, video, "START");
      return;
    }

    if (frozenPausedStreak >= 6) {
      delayedWatchDoneForVid = curVid;
      G.recordDiagEvent("ACTION_TAKEN", "START", "watchdog5s_stage2_clickPlayBtn", { elapsedMs: elapsed });
      try {
        if (typeof playBtn.click === "function") playBtn.click();
      } catch {}
    }
  }

  window.SpectraPhaseStart = {
    resetForNewVideo,
    isInPostAdRecovery,
    handleStartPhase,
    handleStartPreRollAd,
    handleStartMainPlayback,
    handleStartDelayedWatchdog5s
  };
})();
