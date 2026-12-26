/**
 * ============================================================================
 * FILE 07: content/07-page-and-creator-blocker.js
 * ============================================================================
 * WHAT THIS FILE DOES (SINGLE RESPONSIBILITY):
 *   1. Hides all YouTube video cards, search results, recommendations, and
 *      Shorts uploaded by blocked YouTube Creators (`@Handle` / Channel ID)
 *      or matching blocked single-video rules (`purgeBlockedCreators`).
 *   2. Blocks the YouTube player with a cybernetic overlay if you open a
 *      blocked video or a video uploaded by a blocked `@Creator` — or calls
 *      `SpectraPhaseEnd.tryAdvanceToNextUnblockedYouTubeVideo()` if Autoplay
 *      took you there after a finished video!
 *   3. Enforces whole-website block rules (`blockEntireWebPage`), YouTube
 *      Shorts feed suppression (`inspectShortsElements`), homepage/feed
 *      sponsored ad tile removal (`purgeFeedAds`), and Spectra AI CSS cosmetic
 *      + scroll-lock repair rules (`applyAiCssAndLayoutFixes`).
 *
 * WHAT THIS FILE NEVER TOUCHES:
 *   - NEVER touches YouTube video ad skipping or Play/Pause resume on allowed
 *     videos (see modules 03, 04, 05, 06).
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  let lastCheckedUrl = "";

  /**
   * Checks if a YouTube feed/recommendation card links to an individually blocked video URL/ID.
   *
   * @param {Element} card - YouTube video renderer card element.
   * @returns {object|null} Matching block rule or null.
   */
  function findBlockedVideoRuleInCard(card) {
    if (!card || !card.querySelector || !Array.isArray(G.state.activeCustomRules) || G.state.activeCustomRules.length === 0) {
      return null;
    }
    const link = card.querySelector(
      "a#video-title-link, a#video-title, a#thumbnail, a[href*='/watch?v='], a[href*='/shorts/']"
    );
    if (!link) return null;
    const href = (link.getAttribute && link.getAttribute("href")) || link.href || "";
    if (!href) return null;
    let fullUrl = href;
    try {
      fullUrl = new URL(href, location.origin || "https://www.youtube.com").href;
    } catch {}
    return G.findMatchingBlockRule(fullUrl);
  }

  /**
   * Hides every YouTube card on Home, Search, Subscriptions, and Watch sidebar
   * belonging to a blocked `@Creator` or blocked single video, and unhides cards
   * immediately if the user removes the rule in SpectraNetworkManager.
   *
   * @returns {void}
   */
  function purgeBlockedCreators() {
    if (!G.isYouTubeHost || !document || typeof document.querySelectorAll !== "function") return;
    const creatorRules = G.getActiveCreatorRules();

    try {
      const cards = document.querySelectorAll(G.YOUTUBE_CARD_SELECTOR);
      for (let i = 0; i < cards.length; i++) {
        const card = cards[i];
        if (!card || !card.style) continue;

        const matchedRule =
          (creatorRules.length > 0 ? G.findMatchedCreatorRuleInContainer(card, creatorRules) : null) ||
          findBlockedVideoRuleInCard(card);

        if (matchedRule) {
          if (card.dataset) {
            card.dataset.spectraCreatorBlocked = matchedRule.id || "1";
          } else if (typeof card.setAttribute === "function") {
            card.setAttribute("data-spectra-creator-blocked", matchedRule.id || "1");
          }
          if (typeof card.style.setProperty === "function") {
            card.style.setProperty("display", "none", "important");
          } else {
            card.style.display = "none";
          }
        } else if (
          (card.dataset && card.dataset.spectraCreatorBlocked) ||
          (typeof card.hasAttribute === "function" && card.hasAttribute("data-spectra-creator-blocked"))
        ) {
          if (card.dataset) delete card.dataset.spectraCreatorBlocked;
          if (typeof card.removeAttribute === "function") card.removeAttribute("data-spectra-creator-blocked");
          if (card.style.display === "none") {
            card.style.display = "";
          }
        }
      }
    } catch {}
  }

  /**
   * Checks if the currently open YouTube `/watch` or `/shorts/` video was uploaded
   * by a blocked `@Creator`.
   *
   * @returns {object|null} Matching Creator block rule, or null if allowed.
   */
  function findBlockedCreatorOnActiveWatchOrShorts() {
    if (!G.isYouTubeHost || !document || typeof document.querySelectorAll !== "function") return null;
    const path = location.pathname || "";
    const isWatch = path.includes("/watch");
    const isShorts = path.includes("/shorts/");
    if (!isWatch && !isShorts) return null;
    if (G.state.sessionAllowedOnceUrls.has(window.location.href)) return null;

    const creatorRules = G.getActiveCreatorRules();
    if (creatorRules.length === 0) return null;

    const ownerRoots = isWatch
      ? document.querySelectorAll("#owner, ytd-video-owner-renderer, #upload-info, #above-the-fold ytd-channel-name")
      : document.querySelectorAll("ytd-reel-video-renderer[is-active], ytd-reel-player-header-renderer");

    for (let i = 0; i < ownerRoots.length; i++) {
      const matched = G.findMatchedCreatorRuleInContainer(ownerRoots[i], creatorRules);
      if (matched) return matched;
    }
    return null;
  }

  /**
   * Immediately pauses and mutes all `<video>` elements on a blocked page or blocked video.
   *
   * @returns {void}
   */
  function haltBlockedPageVideos() {
    if (!document || typeof document.querySelectorAll !== "function") return;
    const videos = document.querySelectorAll("video");
    for (let i = 0; i < videos.length; i++) {
      const v = videos[i];
      try {
        v.pause();
        v.currentTime = 0;
        v.playbackRate = 0;
        v.muted = true;
      } catch {}
    }
  }

  /**
   * Covers `#movie_player` with Spectra's cybernetic block screen ("Allow Once" / "Skip to Next Video")
   * when the current YouTube video or its `@Creator` is blocked.
   *
   * @param {object} matchedRule - The custom block rule that matched this video/creator.
   * @returns {void}
   */
  function blockYouTubeVideoPlayer(matchedRule) {
    const player = document.querySelector("#movie_player, .html5-video-player");
    if (!player) return;

    haltBlockedPageVideos();

    let overlay =
      typeof document.getElementById === "function" ? document.getElementById("spectra-player-block-overlay") : null;
    if (!overlay) {
      overlay = document.createElement("div");
      overlay.id = "spectra-player-block-overlay";
      overlay.className = "spectra-media-blocked-overlay";
      overlay.style.position = "absolute";
      overlay.style.inset = "0";
      overlay.style.zIndex = "2147483647";
      overlay.style.background = "linear-gradient(135deg, rgba(13, 17, 23, 0.96) 0%, rgba(21, 28, 40, 0.98) 100%)";

      const iconEl = document.createElement("div");
      iconEl.className = "spectra-overlay-icon";
      iconEl.textContent = "🛡️";

      const isCreatorBlock = Boolean(
        matchedRule.creatorHandle || matchedRule.creatorChannelId || matchedRule.resourceType === "creator"
      );
      const titleEl = document.createElement("div");
      titleEl.className = "spectra-overlay-title";
      titleEl.textContent = isCreatorBlock
        ? "YOUTUBE CREATOR BLOCKED BY SPECTRA GUARD"
        : "ACCESS RESTRICTED BY SPECTRA NETWORK MANAGER";

      const descEl = document.createElement("div");
      descEl.className = "spectra-overlay-desc";
      const ruleLabel =
        matchedRule.title ||
        matchedRule.creatorHandle ||
        matchedRule.name ||
        matchedRule.url ||
        matchedRule.videoId ||
        "Spectra Security Policy";
      descEl.textContent = `This content is blocked by Spectra Browser Guard (${ruleLabel}).`;

      const btnRow = document.createElement("div");
      btnRow.style.display = "flex";
      btnRow.style.gap = "10px";
      btnRow.style.flexWrap = "wrap";
      btnRow.style.justifyContent = "center";

      const allowBtn = document.createElement("button");
      allowBtn.className = "spectra-allow-once-btn";
      allowBtn.textContent = "Allow Once for this Video";
      allowBtn.onclick = () => {
        G.state.sessionAllowedOnceUrls.add(window.location.href);
        G.state.currentBlockedRule = null;
        if (typeof overlay.remove === "function") overlay.remove();
        const v = player.querySelector ? player.querySelector("video") : null;
        if (v) {
          v.muted = false;
          v.playbackRate = 1;
          v.play().catch(() => {});
        }
      };

      const skipNextBtn = document.createElement("button");
      skipNextBtn.className = "spectra-allow-once-btn";
      skipNextBtn.style.borderColor = "#00E5FF";
      skipNextBtn.style.color = "#00E5FF";
      skipNextBtn.textContent = "⏭️ Skip to Next Video";
      skipNextBtn.onclick = () => {
        if (window.SpectraPhaseEnd) {
          window.SpectraPhaseEnd.tryAdvanceToNextUnblockedYouTubeVideo(ruleLabel);
        }
      };

      btnRow.appendChild(allowBtn);
      btnRow.appendChild(skipNextBtn);

      overlay.appendChild(iconEl);
      overlay.appendChild(titleEl);
      overlay.appendChild(descEl);
      overlay.appendChild(btnRow);

      player.appendChild(overlay);
    }
  }

  /**
   * Covers the full browser viewport when a non-YouTube website or full domain is blocked.
   *
   * @param {object} matchedRule - The custom block rule that matched this website.
   * @returns {void}
   */
  function blockEntireWebPage(matchedRule) {
    if (typeof document.getElementById === "function" && document.getElementById("spectra-page-block-overlay")) return;

    haltBlockedPageVideos();

    const overlay = document.createElement("div");
    overlay.id = "spectra-page-block-overlay";
    overlay.className = "spectra-media-blocked-overlay";
    overlay.style.position = "fixed";
    overlay.style.top = "0";
    overlay.style.left = "0";
    overlay.style.width = "100vw";
    overlay.style.height = "100vh";
    overlay.style.zIndex = "2147483647";
    overlay.style.display = "flex";
    overlay.style.flexDirection = "column";
    overlay.style.alignItems = "center";
    overlay.style.justifyContent = "center";
    overlay.style.background = "#0D1117";

    const iconEl = document.createElement("div");
    iconEl.className = "spectra-overlay-icon";
    iconEl.textContent = "🛡️";

    const titleEl = document.createElement("div");
    titleEl.className = "spectra-overlay-title";
    titleEl.textContent = "WEBSITE BLOCKED BY SPECTRA BROWSER GUARD";

    const descEl = document.createElement("div");
    descEl.className = "spectra-overlay-desc";
    const ruleLabel =
      matchedRule.title || matchedRule.name || matchedRule.url || matchedRule.domain || "Spectra Security Policy";
    descEl.textContent = `Access to this website is restricted (${ruleLabel}).`;

    const backBtn = document.createElement("button");
    backBtn.className = "spectra-allow-once-btn";
    backBtn.textContent = "Go Back";
    backBtn.onclick = () => {
      window.history.back();
    };

    overlay.appendChild(iconEl);
    overlay.appendChild(titleEl);
    overlay.appendChild(descEl);
    overlay.appendChild(backBtn);

    const target = document.body || document.documentElement;
    if (target && typeof target.appendChild === "function") target.appendChild(overlay);
  }

  /**
   * Removes any active Spectra video or webpage block overlay when navigating to an allowed URL.
   *
   * @returns {void}
   */
  function removeBlockOverlayIfExists() {
    if (typeof document.getElementById !== "function") return;
    const playerOverlay = document.getElementById("spectra-player-block-overlay");
    if (playerOverlay && typeof playerOverlay.remove === "function") playerOverlay.remove();
    const pageOverlay = document.getElementById("spectra-page-block-overlay");
    if (pageOverlay && typeof pageOverlay.remove === "function") pageOverlay.remove();
  }

  /**
   * Evaluates whether the current URL or active YouTube video uploader is blocked,
   * triggering Smart Autoplay Skip (if arriving via Autoplay) or showing the block overlay.
   *
   * @param {boolean} [force=false] - Force re-evaluation even if `location.href` did not change.
   * @returns {void}
   */
  function checkPageBlockRules(force = false) {
    const currentUrl = window.location.href;
    if (!force && currentUrl === lastCheckedUrl) return;
    lastCheckedUrl = currentUrl;

    const matchedRule =
      (G.state.sessionAllowedOnceUrls.has(currentUrl) ? null : G.findMatchingBlockRule(currentUrl)) ||
      findBlockedCreatorOnActiveWatchOrShorts();

    if (matchedRule) {
      G.state.currentBlockedRule = matchedRule;
      haltBlockedPageVideos();

      if (
        G.isYouTubeHost &&
        (currentUrl.includes("/watch") || currentUrl.includes("/embed/") || currentUrl.includes("/shorts/"))
      ) {
        const endHandler = window.SpectraPhaseEnd;
        if (
          currentUrl.includes("/watch") &&
          endHandler &&
          endHandler.isLikelyAutomaticEndOfVideoTransition() &&
          G.state.consecutiveAutoSkipHops < 5
        ) {
          G.state.consecutiveAutoSkipHops++;
          const ruleLabel = matchedRule.creatorHandle || matchedRule.title || matchedRule.videoId || "Blocked Rule";
          if (endHandler.tryAdvanceToNextUnblockedYouTubeVideo(ruleLabel)) {
            return;
          }
        }
        blockYouTubeVideoPlayer(matchedRule);
      } else {
        blockEntireWebPage(matchedRule);
      }
    } else {
      G.state.currentBlockedRule = null;
      if (Date.now() - G.state.lastAutoSkipAt > 4000) {
        G.state.consecutiveAutoSkipHops = 0;
      }
      removeBlockOverlayIfExists();
    }
  }

  /**
   * Hides or restores YouTube Shorts containers (`ytd-shorts`, `#shorts-container`)
   * according to the "Block YouTube Shorts" popup toggle.
   *
   * @returns {void}
   */
  function inspectShortsElements() {
    if (!document || typeof document.querySelectorAll !== "function") return;
    const shortsContainers = document.querySelectorAll("ytd-shorts, #shorts-container, ytd-reel-video-renderer");

    if (G.shouldBlockShorts()) {
      for (let i = 0; i < shortsContainers.length; i++) {
        const container = shortsContainers[i];
        if (!container) continue;
        const alreadyGuarded = container.dataset
          ? container.dataset.spectraGuarded === "true"
          : typeof container.getAttribute === "function" && container.getAttribute("data-spectra-guarded") === "true";
        if (!alreadyGuarded) {
          if (container.dataset) {
            container.dataset.spectraGuarded = "true";
          } else if (typeof container.setAttribute === "function") {
            container.setAttribute("data-spectra-guarded", "true");
          }
          if (container.style) container.style.display = "none";
        }
      }
      haltBlockedPageVideos();

      let overlay =
        typeof document.getElementById === "function" ? document.getElementById("spectra-shorts-blocked-overlay") : null;
      if (!overlay) {
        overlay = document.createElement("div");
        overlay.id = "spectra-shorts-blocked-overlay";
        overlay.className = "spectra-media-blocked-overlay spectra-shorts-overlay";

        const iconEl = document.createElement("div");
        iconEl.className = "spectra-overlay-icon";
        iconEl.textContent = "🛡️";

        const titleEl = document.createElement("div");
        titleEl.className = "spectra-overlay-title";
        titleEl.textContent = "SHORTS FEED BLOCKED BY SPECTRA GUARD";

        const descEl = document.createElement("div");
        descEl.className = "spectra-overlay-desc";
        descEl.textContent = "YouTube Shorts feeds are blocked by your Spectra Browser Guard settings.";

        overlay.appendChild(iconEl);
        overlay.appendChild(titleEl);
        overlay.appendChild(descEl);

        const firstContainer = document.querySelector("ytd-shorts, #shorts-container");
        if (firstContainer && firstContainer.parentNode) {
          firstContainer.parentNode.insertBefore(overlay, firstContainer);
        } else if (document.body) {
          document.body.appendChild(overlay);
        }
      }
    } else {
      const overlay =
        typeof document.getElementById === "function" ? document.getElementById("spectra-shorts-blocked-overlay") : null;
      if (overlay && typeof overlay.remove === "function") overlay.remove();

      const genericOverlays = document.querySelectorAll(
        ".spectra-media-blocked-overlay.spectra-shorts-overlay, #spectra-shorts-blocked-overlay"
      );
      for (let i = 0; i < genericOverlays.length; i++) {
        if (typeof genericOverlays[i].remove === "function") genericOverlays[i].remove();
      }

      for (let i = 0; i < shortsContainers.length; i++) {
        const container = shortsContainers[i];
        if (!container) continue;
        if (container.dataset) {
          container.dataset.spectraGuarded = "false";
        } else if (typeof container.setAttribute === "function") {
          container.setAttribute("data-spectra-guarded", "false");
        }
        if (container.style && container.style.display === "none") {
          container.style.display = "";
        }
      }
    }
  }

  /**
   * Hides sponsored ad tiles on YouTube's Home page, Search results, and Watch sidebar
   * without touching anything inside `#movie_player`.
   *
   * @returns {void}
   */
  function purgeFeedAds() {
    if (!G.isYouTubeHost || !G.state.blockYouTubeAds || !document || typeof document.querySelectorAll !== "function") {
      return;
    }
    try {
      const selectors = [
        "#masthead-ad",
        "ytd-ad-slot-renderer",
        "ad-slot-renderer",
        "ytd-in-feed-ad-layout-renderer",
        "ytd-banner-promo-renderer",
        "ytd-statement-banner-renderer",
        "ytd-promoted-sparkles-web-renderer",
        "ytd-promoted-sparkles-text-search-renderer",
        "ytd-promoted-video-renderer",
        "ytm-promoted-video-renderer",
        "ytd-compact-promoted-video-renderer",
        "ytd-video-masthead-ad-v3-renderer",
        "ytd-primetime-promo-renderer",
        ".badge-shape-wiz--ad",
        "[class*='badge-shape-wiz--ad']",
        ".yt-badge-shape--ad",
        "[class*='yt-badge-shape--ad']",
        ".badge-style-type-ad"
      ];
      const elements = document.querySelectorAll(selectors.join(", "));
      for (let i = 0; i < elements.length; i++) {
        const el = elements[i];
        if (el.closest && el.closest("#movie_player, .html5-video-player")) continue;
        const container =
          (el.closest &&
            el.closest(
              "ytd-rich-item-renderer, ytd-rich-section-renderer, ytd-video-renderer, ytd-compact-video-renderer, ytd-ad-slot-renderer, ad-slot-renderer"
            )) ||
          el;
        if (container && container.style && container.style.display !== "none") {
          container.style.display = "none";
        }
      }
    } catch {}
  }

  /**
   * Checks whether a custom CSS cosmetic rule applies to the current website's hostname.
   *
   * @param {object} rule - Custom rule object.
   * @returns {boolean} True if rule domain matches `location.hostname`.
   */
  function doesRuleMatchCurrentHost(rule) {
    if (!rule) return false;
    if (!rule.domain || rule.domain.trim() === "") return true;
    const host = (location && location.hostname ? location.hostname : "").toLowerCase();
    const target = rule.domain.trim().toLowerCase();
    return host === target || host.endsWith("." + target);
  }

  /**
   * Injects `<style id="spectra-ai-cosmetic-rules">` generated by Spectra AI Element Investigator
   * and repairs `overflow: hidden` scroll locks placed by anti-adblock modals.
   *
   * @returns {void}
   */
  function applyAiCssAndLayoutFixes() {
    if (
      typeof document === "undefined" ||
      typeof document.getElementById !== "function" ||
      typeof document.createElement !== "function"
    ) {
      return;
    }

    const matchingCssRules = Array.isArray(G.state.activeCustomRules)
      ? G.state.activeCustomRules.filter(
          (r) =>
            r &&
            r.enabled !== false &&
            r.action !== "allow" &&
            r.cssSelector &&
            typeof r.cssSelector === "string" &&
            r.cssSelector.trim().length > 0 &&
            doesRuleMatchCurrentHost(r)
        )
      : [];

    const existingStyle = document.getElementById("spectra-ai-cosmetic-rules");
    if (matchingCssRules.length === 0) {
      if (existingStyle && typeof existingStyle.remove === "function") existingStyle.remove();
      return;
    }

    const cssBlocks = [];
    let needsScrollRestore = false;
    for (let i = 0; i < matchingCssRules.length; i++) {
      const rule = matchingCssRules[i];
      const sel = rule.cssSelector.trim();
      cssBlocks.push(`${sel} { display: none !important; visibility: hidden !important; pointer-events: none !important; }`);
      if (rule.restoreBodyScroll) needsScrollRestore = true;
    }

    if (needsScrollRestore) {
      cssBlocks.push("html, body { overflow: auto !important; overflow-y: auto !important; pointer-events: auto !important; }");
      try {
        if (document.documentElement && document.documentElement.style && document.documentElement.style.setProperty) {
          document.documentElement.style.setProperty("overflow", "auto", "important");
          document.documentElement.style.setProperty("overflow-y", "auto", "important");
          document.documentElement.style.setProperty("pointer-events", "auto", "important");
        }
        if (document.body && document.body.style && document.body.style.setProperty) {
          document.body.style.setProperty("overflow", "auto", "important");
          document.body.style.setProperty("overflow-y", "auto", "important");
          document.body.style.setProperty("pointer-events", "auto", "important");
          document.body.style.setProperty("position", "static", "important");
        }
      } catch {}
    }

    let styleEl = existingStyle;
    if (!styleEl) {
      styleEl = document.createElement("style");
      styleEl.id = "spectra-ai-cosmetic-rules";
      const mountTarget = document.head || document.documentElement;
      if (mountTarget && typeof mountTarget.appendChild === "function") {
        mountTarget.appendChild(styleEl);
      }
    }
    if (styleEl) {
      styleEl.textContent = cssBlocks.join("\n");
    }
  }

  /**
   * Periodic & MutationObserver enforcement pass for page blocks, `@Creator` hiding,
   * Shorts blocking, and YouTube feed ad cleanup.
   *
   * @returns {void}
   */
  function runPageAndCreatorBlockTick() {
    G.syncHtmlAttributes();
    checkPageBlockRules(false);

    if (
      !G.state.currentBlockedRule &&
      G.isYouTubeHost &&
      ((location.pathname || "").includes("/watch") || (location.pathname || "").includes("/shorts/"))
    ) {
      const watchCreatorRule = findBlockedCreatorOnActiveWatchOrShorts();
      if (watchCreatorRule) {
        G.state.currentBlockedRule = watchCreatorRule;
        haltBlockedPageVideos();
        blockYouTubeVideoPlayer(watchCreatorRule);
      }
    }

    purgeBlockedCreators();
    purgeFeedAds();
    inspectShortsElements();
  }

  /**
   * Attaches a DOM MutationObserver so newly scrolled YouTube cards and SPA updates
   * are filtered immediately as they render.
   *
   * @returns {void}
   */
  function startDomBlockObserver() {
    const target = document.documentElement || document.body;
    if (!target) {
      if (typeof requestAnimationFrame === "function") requestAnimationFrame(startDomBlockObserver);
      return;
    }
    if (typeof MutationObserver !== "function") return;
    const observer = new MutationObserver(() => {
      checkPageBlockRules(false);
      purgeBlockedCreators();
      purgeFeedAds();
      inspectShortsElements();
      if (window.SpectraYouTubeCore && typeof window.SpectraYouTubeCore.runYouTubePhaseEngineTick === "function") {
        window.SpectraYouTubeCore.runYouTubePhaseEngineTick();
      }
    });
    observer.observe(target, { childList: true, subtree: true, attributes: true, attributeFilter: ["class"] });
  }

  G.onSettingsUpdated(() => {
    checkPageBlockRules(true);
    purgeBlockedCreators();
    applyAiCssAndLayoutFixes();
    inspectShortsElements();
  });

  G.onNavigation(() => {
    checkPageBlockRules(true);
    inspectShortsElements();
  });

  window.SpectraBlocker = {
    purgeBlockedCreators,
    findBlockedCreatorOnActiveWatchOrShorts,
    checkPageBlockRules,
    inspectShortsElements,
    purgeFeedAds,
    applyAiCssAndLayoutFixes
  };

  startDomBlockObserver();
  setInterval(runPageAndCreatorBlockTick, 150);
})();
