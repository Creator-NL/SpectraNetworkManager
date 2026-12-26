/**
 * ============================================================================
 * FILE 08: content/08-picker-and-ai-investigator.js
 * ============================================================================
 * WHAT THIS FILE DOES (SINGLE RESPONSIBILITY):
 *   1. Runs the interactive visual pickers when you click one of the 3 buttons
 *      in the Spectra Browser Guard popup (or right-click context menu):
 *        - 🎯 Zuignap / Pick Element to Block (`mode = "block"`)
 *        - 👤 Block YouTube Creator (@Handle) (`mode = "creator"`)
 *        - 🤖 Investigate Element with AI (`mode = "ai"`)
 *   2. Collects DOM / CSS / script diagnostics for Spectra AI when investigating
 *      stubborn overlays or anti-adblock popups (`collectElementDiagnosticBundle`).
 *
 * ZERO BACKGROUND OVERHEAD:
 *   - This file runs ZERO `setInterval` timers! It stays 100% asleep until you
 *     explicitly activate a picker from the toolbar popup or right-click menu.
 * ============================================================================
 */

(function () {
  "use strict";

  const G = window.SpectraGuard;
  if (!G) return;

  let isPickerActive = false;
  let pickerMode = "block";
  let hoveredTarget = null;
  let pickerHud = null;
  let pickerSubText = null;
  let prevOutline = "";
  let prevCursor = "";

  /**
   * Displays a toast summarizing the CSS selector, domain block, and scroll-lock repair
   * applied by SpectraNetworkManager's AI Element Investigator.
   *
   * @param {object} res - AI investigation result payload from Native Host.
   * @returns {void}
   */
  function showAiResultToast(res) {
    if (!res) return;
    const parts = [];
    if (res.identifiedSummary) parts.push("🔍 " + res.identifiedSummary);
    if (res.cssSelector) parts.push("✂️ CSS: " + res.cssSelector);
    if (res.networkBlockDomain) parts.push("🧱 Blocked Domain: " + res.networkBlockDomain);
    if (res.restoreBodyScroll) parts.push("🔓 Restored page scrolling");
    G.showToast(parts.join("  •  ") || "🤖 Spectra AI applied rule countermeasure", 6500);
  }

  /**
   * Captures a compact diagnostic snapshot of a clicked DOM element (HTML snippet,
   * ancestor path, computed `z-index`/`position`, body scroll-lock state, and 3rd-party
   * script URLs) to send to SpectraNetworkManager's local AI Investigator.
   *
   * @param {Element} target - Clicked DOM element to analyze.
   * @returns {object} Diagnostic telemetry bundle for Spectra AI.
   */
  function collectElementDiagnosticBundle(target) {
    const attrMap = {};
    if (target && target.attributes) {
      for (let i = 0; i < Math.min(target.attributes.length, 16); i++) {
        const a = target.attributes[i];
        if (a && a.name) attrMap[a.name] = String(a.value || "").slice(0, 180);
      }
    }

    const ancestorPath = [];
    let cur = target ? target.parentElement : null;
    while (cur && ancestorPath.length < 6) {
      const tag = (cur.tagName || "").toLowerCase();
      if (!tag) break;
      let label = tag;
      if (cur.id) label += "#" + cur.id;
      else if (cur.classList && cur.classList.length > 0) label += "." + cur.classList[0];
      ancestorPath.unshift(label);
      cur = cur.parentElement;
    }

    let computedPosition = "";
    let computedZIndex = "";
    let bodyOverflow = "";
    let htmlOverflow = "";
    let bodyPointerEvents = "";
    let fullscreenBackdropDetected = false;

    try {
      if (typeof getComputedStyle === "function") {
        const cs = getComputedStyle(target);
        computedPosition = cs.position || "";
        computedZIndex = cs.zIndex || "";
        if (document.body) {
          const bcs = getComputedStyle(document.body);
          bodyOverflow = bcs.overflow || bcs.overflowY || "";
          bodyPointerEvents = bcs.pointerEvents || "";
        }
        if (document.documentElement) {
          const hcs = getComputedStyle(document.documentElement);
          htmlOverflow = hcs.overflow || hcs.overflowY || "";
        }
        if ((computedPosition === "fixed" || computedPosition === "sticky") && target.getBoundingClientRect) {
          const rect = target.getBoundingClientRect();
          const vw = window.innerWidth || 1200;
          const vh = window.innerHeight || 800;
          if (rect.width >= vw * 0.45 && rect.height >= vh * 0.45) {
            fullscreenBackdropDetected = true;
          }
        }
      }
    } catch {}

    const scriptUrls = [];
    const seenScripts = new Set();
    try {
      document.querySelectorAll("script[src], iframe[src]").forEach((el) => {
        if (scriptUrls.length >= 25) return;
        const src = (el.getAttribute && el.getAttribute("src")) || el.src;
        if (src && !seenScripts.has(src)) {
          seenScripts.add(src);
          scriptUrls.push(String(src).slice(0, 220));
        }
      });
    } catch {}

    const thirdPartyUrls = [];
    const seenRes = new Set();
    try {
      if (typeof performance !== "undefined" && typeof performance.getEntriesByType === "function") {
        const entries = performance.getEntriesByType("resource") || [];
        const pageHost = (location.hostname || "").toLowerCase();
        for (let i = entries.length - 1; i >= 0 && thirdPartyUrls.length < 35; i--) {
          const name = entries[i] && entries[i].name;
          if (!name || seenRes.has(name)) continue;
          try {
            const u = new URL(name);
            if (u.hostname.toLowerCase() !== pageHost) {
              seenRes.add(name);
              thirdPartyUrls.push(name.slice(0, 220));
            }
          } catch {}
        }
      }
    } catch {}

    const classes = target && target.classList ? Array.from(target.classList).slice(0, 12) : [];
    let selectorHint = (target.tagName || "div").toLowerCase();
    if (target.id) selectorHint = "#" + target.id;
    else if (classes.length > 0) selectorHint += "." + classes[0];

    return {
      pageUrl: location.href,
      domain: location.hostname,
      pageTitle: (document.title || "").slice(0, 180),
      elementTag: (target.tagName || "div").toLowerCase(),
      elementId: target.id || "",
      elementClasses: classes,
      elementAttributes: attrMap,
      elementHtmlSnippet: (target.outerHTML || "").slice(0, 1400),
      selectorHint,
      ancestorPath,
      computedPosition,
      computedZIndex,
      bodyOverflow,
      htmlOverflow,
      bodyPointerEvents,
      fullscreenBackdropDetected,
      thirdPartyUrls,
      scriptUrls
    };
  }

  /**
   * Resolves a YouTube Creator (`@Handle` or `/channel/UC...`) from a hovered or clicked DOM element.
   *
   * @param {Element} target - Hovered or clicked DOM node.
   * @param {boolean} allowCardOrPageExtraction - When true (`creator` mode), extracts creator from anywhere on a video card or watch page.
   * @returns {{url: string, creatorHandle: string|null, creatorChannelId: string|null, creatorName: string, card: Element|null}|null}
   */
  function resolveCreatorFromDomTarget(target, allowCardOrPageExtraction) {
    if (!target || typeof target.closest !== "function") return null;

    const directCreatorEl = target.closest(
      "a[href*='/@'], a[href*='/channel/'], a[href*='/c/'], a[href*='/user/'], ytd-channel-name, #channel-name, #avatar-link, a#avatar-link"
    );
    if (directCreatorEl) {
      const anchor =
        directCreatorEl.tagName && directCreatorEl.tagName.toLowerCase() === "a"
          ? directCreatorEl
          : (directCreatorEl.querySelector ? directCreatorEl.querySelector("a[href]") : null) ||
            directCreatorEl.closest("a[href]");

      if (anchor) {
        const href = (anchor.getAttribute && anchor.getAttribute("href")) || anchor.href || "";
        const info = G.extractYouTubeCreatorInfo(href);
        if (info) {
          const nameEl = directCreatorEl.querySelector
            ? directCreatorEl.querySelector("#text, yt-formatted-string") || anchor
            : anchor;
          const rawName = (nameEl && nameEl.textContent ? nameEl.textContent : "").replace(/\s+/g, " ").trim();
          const cardContainer = target.closest(G.YOUTUBE_CARD_SELECTOR);
          return {
            url: info.canonicalUrl,
            creatorHandle: info.handle || null,
            creatorChannelId: info.channelId || null,
            creatorName: rawName || info.handle || info.channelId,
            card: cardContainer
          };
        }
      }
    }

    if (!allowCardOrPageExtraction) return null;

    const card = target.closest(G.YOUTUBE_CARD_SELECTOR);
    if (card && card.querySelectorAll) {
      const links = card.querySelectorAll(G.YOUTUBE_CREATOR_LINK_SELECTOR);
      for (let i = 0; i < links.length; i++) {
        const a = links[i];
        const href = (a.getAttribute && a.getAttribute("href")) || a.href || "";
        const info = G.extractYouTubeCreatorInfo(href);
        if (info) {
          const chanNameEl = card.querySelector("ytd-channel-name #text, #channel-name #text, ytd-channel-name");
          const rawName = ((chanNameEl && chanNameEl.textContent) || a.textContent || "").replace(/\s+/g, " ").trim();
          return {
            url: info.canonicalUrl,
            creatorHandle: info.handle || null,
            creatorChannelId: info.channelId || null,
            creatorName: rawName || info.handle || info.channelId,
            card
          };
        }
      }
    }

    if (G.isYouTubeHost && document && typeof document.querySelectorAll === "function") {
      const ownerLinks = document.querySelectorAll(
        "#owner a[href*='/@'], #owner a[href*='/channel/'], ytd-video-owner-renderer a[href], ytd-reel-video-renderer[is-active] a[href*='/@'], ytd-reel-player-header-renderer a[href*='/@']"
      );
      for (let i = 0; i < ownerLinks.length; i++) {
        const a = ownerLinks[i];
        const href = (a.getAttribute && a.getAttribute("href")) || a.href || "";
        const info = G.extractYouTubeCreatorInfo(href);
        if (info) {
          const rawName = (a.textContent || "").replace(/\s+/g, " ").trim();
          return {
            url: info.canonicalUrl,
            creatorHandle: info.handle || null,
            creatorChannelId: info.channelId || null,
            creatorName: rawName || info.handle || info.channelId,
            card: null
          };
        }
      }

      const pageCreator = G.extractYouTubeCreatorInfo(location.href);
      if (pageCreator) {
        return {
          url: pageCreator.canonicalUrl,
          creatorHandle: pageCreator.handle || null,
          creatorChannelId: pageCreator.channelId || null,
          creatorName: pageCreator.handle || pageCreator.channelId,
          card: null
        };
      }
    }

    return null;
  }

  /**
   * Starts the visual floating HUD and crosshair element picker in `"block"`, `"creator"`, or `"ai"` mode.
   *
   * @param {"block"|"creator"|"ai"} [mode="block"] - Which picker workflow to launch.
   * @returns {void}
   */
  function startElementPicker(mode = "block") {
    if (isPickerActive) {
      stopElementPicker();
    }
    isPickerActive = true;
    pickerMode = mode === "ai" ? "ai" : mode === "creator" ? "creator" : "block";

    const isAi = pickerMode === "ai";
    const isCreator = pickerMode === "creator";
    const borderCol = isAi ? "#00E5FF" : isCreator ? "#00E676" : "#FF2BD6";

    pickerHud = document.createElement("div");
    pickerHud.id = "spectra-picker-hud";
    pickerHud.style.cssText = `position:fixed;top:16px;left:50%;transform:translateX(-50%);background:rgba(13,17,23,0.96);border:1.5px solid ${borderCol};color:#FFF;padding:10px 18px;border-radius:8px;font:13px 'Segoe UI',sans-serif;z-index:2147483647;display:flex;align-items:center;gap:12px;box-shadow:0 8px 30px rgba(0,229,255,0.3);backdrop-filter:blur(6px);pointer-events:auto;`;

    const textWrap = document.createElement("div");
    textWrap.innerHTML = isAi
      ? "<strong style='color:#00E5FF;'>🤖 Spectra AI Ad Investigator Active:</strong> Click any stubborn ad, sponsored tile, or anti-adblock overlay."
      : isCreator
      ? "<strong style='color:#00E676;'>👤 Spectra Creator Blocker Active:</strong> Click any video card, @Handle, or player to block the entire YouTube creator."
      : "<strong style='color:#00E5FF;'>🛡️ Spectra Zuignap Picker Active:</strong> Click a video to block it, or click a creator's @Handle to block their channel.";

    const sub = document.createElement("div");
    sub.style.cssText = "font-size:11px;color:#8B949E;margin-top:2px;";
    sub.textContent = isAi
      ? "Captures DOM subtree, CSS overlay locks & scripts for AI rule generation. Press ESC to cancel."
      : isCreator
      ? "Blocks all videos, Shorts, recommendations & channel pages from the clicked creator. Press ESC to cancel."
      : "Tip: Click a creator name (@Handle) directly — or switch to '👤 Creator' on the right — to block an entire channel.";
    pickerSubText = sub;
    textWrap.appendChild(sub);
    pickerHud.appendChild(textWrap);

    if (!isAi && G.isYouTubeHost) {
      const modeSwitch = document.createElement("div");
      modeSwitch.style.cssText =
        "display:flex;gap:4px;background:#161B26;padding:3px;border-radius:6px;border:1px solid #263248;";

      const btnVideo = document.createElement("button");
      btnVideo.type = "button";
      btnVideo.textContent = "🎬 Video";
      btnVideo.style.cssText = `padding:4px 9px!important;border-radius:4px!important;font-size:11px!important;font-weight:700!important;cursor:pointer!important;border:1px solid ${
        !isCreator ? "#FF2BD6" : "transparent"
      }!important;background:${!isCreator ? "rgba(255,43,214,0.2)" : "transparent"}!important;color:${
        !isCreator ? "#FF7BE5" : "#8B949E"
      }!important;`;
      btnVideo.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        startElementPicker("block");
      });

      const btnCreatorMode = document.createElement("button");
      btnCreatorMode.type = "button";
      btnCreatorMode.textContent = "👤 Creator";
      btnCreatorMode.style.cssText = `padding:4px 9px!important;border-radius:4px!important;font-size:11px!important;font-weight:700!important;cursor:pointer!important;border:1px solid ${
        isCreator ? "#00E676" : "transparent"
      }!important;background:${isCreator ? "rgba(0,230,118,0.2)" : "transparent"}!important;color:${
        isCreator ? "#00E676" : "#8B949E"
      }!important;`;
      btnCreatorMode.addEventListener("click", (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        startElementPicker("creator");
      });

      modeSwitch.appendChild(btnVideo);
      modeSwitch.appendChild(btnCreatorMode);
      pickerHud.appendChild(modeSwitch);
    }

    const cancelBtn = document.createElement("button");
    cancelBtn.style.cssText =
      "background:rgba(255,43,214,0.15)!important;border:1px solid #FF2BD6!important;color:#FF2BD6!important;padding:6px 12px!important;border-radius:4px!important;font-weight:700!important;font-size:11px!important;cursor:pointer!important;transition:all 0.15s ease!important;white-space:nowrap!important;";
    cancelBtn.textContent = "✕ ESC";
    cancelBtn.addEventListener("click", stopElementPicker);

    pickerHud.appendChild(cancelBtn);
    if (document.documentElement && typeof document.documentElement.appendChild === "function") {
      document.documentElement.appendChild(pickerHud);
    }

    document.addEventListener("mousemove", onPickerMouseMove, true);
    document.addEventListener("click", onPickerClick, true);
    document.addEventListener("keydown", onPickerKeyDown, true);
  }

  /**
   * Stops the active element picker, removes the HUD, and restores any hovered element's outline.
   *
   * @returns {void}
   */
  function stopElementPicker() {
    if (!isPickerActive) return;
    isPickerActive = false;
    if (pickerHud) {
      if (typeof pickerHud.remove === "function") pickerHud.remove();
      pickerHud = null;
    }
    pickerSubText = null;
    if (hoveredTarget && hoveredTarget.style) {
      hoveredTarget.style.outline = prevOutline;
      hoveredTarget.style.cursor = prevCursor;
      hoveredTarget = null;
    }
    document.removeEventListener("mousemove", onPickerMouseMove, true);
    document.removeEventListener("click", onPickerClick, true);
    document.removeEventListener("keydown", onPickerKeyDown, true);
  }

  /**
   * Cancels the active picker when the user presses the `Escape` key.
   *
   * @param {KeyboardEvent} e - Keydown event.
   * @returns {void}
   */
  function onPickerKeyDown(e) {
    if (e && e.key === "Escape") {
      stopElementPicker();
    }
  }

  /**
   * Highlights the element under the mouse cursor with a color-coded dashed border.
   *
   * @param {MouseEvent} e - Mousemove event.
   * @returns {void}
   */
  function onPickerMouseMove(e) {
    if (!isPickerActive || typeof document.elementFromPoint !== "function") return;
    const target = document.elementFromPoint(e.clientX, e.clientY);
    if (
      !target ||
      (target.closest &&
        (target.closest("#spectra-picker-hud") || target.closest("#spectra-picker-toast") || target.closest("#spectra-rec-pill")))
    ) {
      return;
    }

    const creatorPreview =
      G.isYouTubeHost && pickerMode !== "ai" ? resolveCreatorFromDomTarget(target, pickerMode === "creator") : null;

    if (hoveredTarget !== target) {
      if (hoveredTarget && hoveredTarget.style) {
        hoveredTarget.style.outline = prevOutline;
        hoveredTarget.style.cursor = prevCursor;
      }
      hoveredTarget = target;
      prevOutline = target.style ? target.style.outline : "";
      prevCursor = target.style ? target.style.cursor : "";
      if (target.style) {
        const outlineColor = pickerMode === "ai" ? "#00E5FF" : creatorPreview ? "#00E676" : "#FF2BD6";
        target.style.outline = `3px dashed ${outlineColor}`;
        target.style.cursor = "crosshair";
      }
    }

    if (pickerSubText && pickerMode !== "ai" && G.isYouTubeHost) {
      if (creatorPreview) {
        const label = creatorPreview.creatorHandle || creatorPreview.creatorName || creatorPreview.creatorChannelId;
        pickerSubText.textContent = `👤 Target Creator: ${label} — Click to block ALL videos & Shorts from this channel!`;
        pickerSubText.style.color = "#00E676";
      } else {
        pickerSubText.textContent =
          "🎬 Target: Single Video / Element — (Click creator @Handle or switch to '👤 Creator' to block channel)";
        pickerSubText.style.color = "#8B949E";
      }
    }
  }

  /**
   * Handles the user's click on a target element while the picker is active, sending
   * either an `ai_investigate_element` bundle or an `element_picked` block rule to `background.js`.
   *
   * @param {MouseEvent} e - Click event.
   * @returns {void}
   */
  function onPickerClick(e) {
    if (!isPickerActive) return;
    const target = e.target;
    if (!target || (target.closest && target.closest("#spectra-picker-hud"))) return;

    e.preventDefault();
    e.stopPropagation();

    if (pickerMode === "ai") {
      const bundle = collectElementDiagnosticBundle(target);
      stopElementPicker();
      G.showToast("🤖 Sending DOM telemetry to SpectraNetworkManager AI Investigator...", 5000);
      if (G.api && G.api.runtime && typeof G.api.runtime.sendMessage === "function") {
        G.api.runtime.sendMessage({ type: "ai_investigate_element", bundle }, (res) => {
          if (res && !res.ok) {
            G.showToast("⚠️ " + (res.error || "Unable to contact Spectra AI host"), 5500);
          }
        });
      }
      return;
    }

    let pickedUrl = "";
    let pickedTitle = "";
    let pickedVideoId = null;
    let pickedCreatorHandle = null;
    let pickedCreatorChannelId = null;
    let pickedCreatorName = null;

    const cleanPickedTitle = (raw) => {
      if (!raw) return "";
      let s = String(raw).replace(/\s+/g, " ").trim();
      const noiseIdx = s.toLowerCase().indexOf("tap to unmute");
      if (noiseIdx > 0) s = s.slice(0, noiseIdx).trim();
      if (s.length > 120) s = s.slice(0, 117).trim() + "...";
      return s;
    };

    const creatorHit = G.isYouTubeHost ? resolveCreatorFromDomTarget(target, pickerMode === "creator") : null;
    const ytCard = (creatorHit && creatorHit.card) || (target.closest ? target.closest(G.YOUTUBE_CARD_SELECTOR) : null);

    if (creatorHit) {
      pickedUrl = creatorHit.url;
      pickedCreatorHandle = creatorHit.creatorHandle;
      pickedCreatorChannelId = creatorHit.creatorChannelId;
      pickedCreatorName = cleanPickedTitle(creatorHit.creatorName);
      const disp =
        pickedCreatorName && pickedCreatorHandle && !pickedCreatorName.includes("@")
          ? `${pickedCreatorName} (${pickedCreatorHandle})`
          : pickedCreatorHandle || pickedCreatorName || pickedCreatorChannelId;
      pickedTitle = `👤 Block YouTube Creator: ${disp}`;
    } else if (pickerMode === "creator" && G.isYouTubeHost) {
      stopElementPicker();
      G.showToast(
        "⚠️ Could not detect a YouTube creator @Handle on that element. Try clicking directly on a video card or @Creator name.",
        4200
      );
      return;
    }

    if (!pickedUrl && ytCard && ytCard.querySelector) {
      const link = ytCard.querySelector(
        "a#video-title-link, a#video-title, a#thumbnail, a[href*='/watch?v='], a[href*='/shorts/']"
      );
      if (link && link.href) {
        pickedUrl = link.href;
        pickedVideoId = G.extractYouTubeVideoId(pickedUrl);
      }
      const titleEl = ytCard.querySelector("a#video-title-link, #video-title, #title, h3");
      if (titleEl) {
        pickedTitle = cleanPickedTitle(
          (titleEl.getAttribute && (titleEl.getAttribute("title") || titleEl.getAttribute("aria-label"))) ||
            titleEl.textContent
        );
      }
      if (!pickedTitle && link && link.getAttribute) {
        pickedTitle = cleanPickedTitle(link.getAttribute("title") || link.getAttribute("aria-label"));
      }
    }

    if (!pickedUrl && target.closest) {
      const link = target.closest("a[href]");
      if (link && link.href) {
        pickedUrl = link.href;
        const linkCreator = G.isYouTubeHost ? G.extractYouTubeCreatorInfo(pickedUrl) : null;
        if (linkCreator) {
          pickedUrl = linkCreator.canonicalUrl;
          pickedCreatorHandle = linkCreator.handle;
          pickedCreatorChannelId = linkCreator.channelId;
          pickedCreatorName = cleanPickedTitle(link.textContent) || linkCreator.handle || linkCreator.channelId;
          pickedTitle = `👤 Block YouTube Creator: ${pickedCreatorName}`;
        } else {
          pickedVideoId = G.extractYouTubeVideoId(pickedUrl);
          pickedTitle = cleanPickedTitle(
            (link.getAttribute && (link.getAttribute("title") || link.getAttribute("aria-label"))) || link.textContent
          );
        }
      }
    }

    if (!pickedUrl && target.closest) {
      const iframe = target.closest("iframe[src]");
      if (iframe && iframe.src) {
        pickedUrl = iframe.src;
        pickedVideoId = G.extractYouTubeVideoId(pickedUrl);
      }
    }

    if (!pickedUrl && G.isYouTubeHost && (location.pathname || "").includes("/watch")) {
      pickedUrl = location.href;
      pickedVideoId = G.extractYouTubeVideoId(pickedUrl);
      pickedTitle = document.title;
    }

    if (!pickedUrl) {
      pickedUrl = location.href;
      pickedTitle = (target.tagName || "div").toLowerCase() + (target.id ? "#" + target.id : "");
    }

    const elementToAnimate = ytCard || target;
    stopElementPicker();

    if (elementToAnimate && elementToAnimate.style) {
      elementToAnimate.style.transition = "all 0.4s ease";
      elementToAnimate.style.opacity = "0.2";
      elementToAnimate.style.filter = "grayscale(100%)";
    }

    G.showToast("🎯 Sending to SpectraNetworkManager: " + (pickedTitle || pickedUrl));

    if (G.api && G.api.runtime && typeof G.api.runtime.sendMessage === "function") {
      G.api.runtime.sendMessage(
        {
          type: "element_picked",
          url: pickedUrl,
          title: pickedTitle,
          videoId: pickedVideoId,
          creatorHandle: pickedCreatorHandle,
          creatorChannelId: pickedCreatorChannelId,
          creatorName: pickedCreatorName,
          domain: location.hostname
        },
        (res) => {
          if (res && res.autoApproved) {
            if (elementToAnimate && elementToAnimate.style) {
              elementToAnimate.style.display = "none";
            }
            if ((pickedCreatorHandle || pickedCreatorChannelId) && window.SpectraBlocker) {
              window.SpectraBlocker.purgeBlockedCreators();
              window.SpectraBlocker.checkPageBlockRules(true);
            }
            G.showToast("🛡️ Auto-Approved & Blocked: " + (pickedTitle || pickedUrl));
          } else {
            G.showToast("⏳ Sent to SpectraNetworkManager Confirmation Queue");
          }
        }
      );
    }
  }

  if (G.api && G.api.runtime && G.api.runtime.onMessage) {
    G.api.runtime.onMessage.addListener((msg) => {
      if (!msg) return;
      if (msg.type === "start_element_picker") {
        startElementPicker("block");
      } else if (msg.type === "start_creator_picker") {
        startElementPicker("creator");
      } else if (msg.type === "start_ai_investigator_picker") {
        startElementPicker("ai");
      } else if (msg.type === "ai_investigate_applied" && msg.result) {
        if (msg.result.rulesUpdate && Array.isArray(msg.result.rulesUpdate.customRules)) {
          G.state.activeCustomRules = msg.result.rulesUpdate.customRules;
        }
        if (window.SpectraBlocker && typeof window.SpectraBlocker.applyAiCssAndLayoutFixes === "function") {
          window.SpectraBlocker.applyAiCssAndLayoutFixes();
        }
        showAiResultToast(msg.result);
      }
    });
  }
})();
