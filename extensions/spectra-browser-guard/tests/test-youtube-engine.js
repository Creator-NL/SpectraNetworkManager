/**
 * ============================================================================
 * Spectra Browser Guard v2.2.0 — Realistic YouTube & CSP Automated Test Suite
 * ============================================================================
 * Upgrades over legacy test harness:
 *   1. Loads the exact modular files declared in `manifest.json` (`01..06`).
 *   2. Enforces STRICT YouTube Content-Security-Policy (CSP): any attempt to
 *      inject an inline `<script>` tag throws an immediate CSP violation!
 *   3. Simulates Firefox's `player.wrappedJSObject` Xray wrapper AND Chrome's
 *      Manifest V3 `"world": "MAIN"` CustomEvent bridge (`02-youtube-main-world.js`).
 *   4. Simulates REAL YouTube `cancelPlayback()` behavior (killing a 15s ad pod
 *      pauses `#movie_player` and keeps the dead 15s buffer mounted until
 *      `playVideo()` is explicitly called — the exact 1-in-2 bug from v2.1.6!).
 *   5. Verifies JSDoc hover tooltip (`/** ... *\/`) coverage across modules.
 * ============================================================================
 */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const extRoot = path.resolve(__dirname, "..");
const manifestPath = path.join(extRoot, "manifest.json");
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

const mainWorldEntry = manifest.content_scripts.find((cs) => cs.world === "MAIN");
const isolatedEntry = manifest.content_scripts.find((cs) => cs.world !== "MAIN");

if (!mainWorldEntry || !isolatedEntry) {
  console.error("FATAL: manifest.json must define both world:MAIN and Isolated content_scripts entries.");
  process.exit(1);
}

const mainWorldSources = mainWorldEntry.js.map((rel) => ({
  rel,
  code: fs.readFileSync(path.join(extRoot, rel), "utf8")
}));

const isolatedSources = isolatedEntry.js.map((rel) => ({
  rel,
  code: fs.readFileSync(path.join(extRoot, rel), "utf8")
}));

// 1. Syntax Validation Across Every JS File in Extension
for (const rel of ["background.js", "popup.js", ...mainWorldEntry.js, ...isolatedEntry.js]) {
  const full = path.join(extRoot, rel);
  const src = fs.readFileSync(full, "utf8");
  try {
    new Function(src);
  } catch (err) {
    console.error(`SYNTAX ERROR in ${rel}:`, err);
    process.exit(1);
  }
}

/**
 * Creates a realistic Firefox / Chromium YouTube sandbox enforcing strict CSP.
 */
function createTestHarness(options = {}) {
  const {
    duration = 600,
    currentTime = 0,
    pathname = "/watch",
    hostname = "www.youtube.com",
    isAd = false,
    hasAdText = false,
    hasSkipButton = false,
    skipButtonLabel = "Skip",
    userSpeed = 1,
    userMuted = false,
    authoritativeMainDuration = null,
    exposeWrappedJSObject = true,
    realisticStatefulCancelPlayback = false,
    cancelTeardownDelayMs = 0,
    playVideoDuringAdUncancelsAndUnmutes = false
  } = options;

  const intervals = [];
  const timeouts = [];
  const stats = {
    playCalls: 0,
    restarts: 0,
    skipClicks: 0,
    reloads: 0,
    injectedSkipAdCalls: 0,
    injectedPlayVideoCalls: 0,
    cancelPlaybackCalls: 0,
    nextVideoCalls: 0,
    overlayAdded: false
  };

  let waitingForPlayVideoToSwapMainStream = false;
  let cancelReadyForPlayAtMs = 0;
  const videoListeners = {};
  const defineGetterOnly = (obj, prop, val) => {
    Object.defineProperty(obj, prop, {
      get() {
        return val;
      },
      enumerable: true,
      configurable: true
    });
  };

  const video = {
    muted: userMuted,
    paused: true,
    ended: false,
    readyState: Number.isFinite(duration) ? 4 : 0,
    playbackRate: userSpeed,
    duration,
    _currentTime: currentTime,
    get currentTime() {
      return this._currentTime;
    },
    set currentTime(val) {
      this._currentTime = val;
      if (Number.isFinite(this.duration) && val >= this.duration) {
        this.ended = true;
        this.paused = true;
      }
    },
    addEventListener(evt, fn) {
      if (!videoListeners[evt]) videoListeners[evt] = [];
      videoListeners[evt].push(fn);
    },
    emitVideoEvent(evt) {
      (videoListeners[evt] || []).forEach((fn) => fn());
    },
    play() {
      // In real YouTube after cancelPlayback(), HTML5 video.play() on the cancelled ad buffer
      // cannot load the 600s main stream by itself — player.playVideo() MUST be called!
      if (waitingForPlayVideoToSwapMainStream) {
        return Promise.resolve();
      }
      stats.playCalls++;
      if (this.ended) {
        stats.restarts++;
        this._currentTime = 0;
        this.ended = false;
      }
      this.paused = false;
      return Promise.resolve();
    },
    pause() {
      this.paused = true;
    }
  };
  // Enforce REAL HTML5 getter-only properties (no setters!) — assigning `video.dataset = ...` in strict mode MUST throw TypeError!
  defineGetterOnly(video, "dataset", {});
  defineGetterOnly(video, "style", { setProperty() {} });
  defineGetterOnly(video, "tagName", "VIDEO");

  const adClasses = new Set(["html5-video-player"]);
  if (isAd) adClasses.add("ad-showing");

  const skipBtn = {
    closest: () => null,
    getAttribute: (attr) => (attr === "aria-label" ? skipButtonLabel : null),
    textContent: skipButtonLabel,
    dispatchEvent() {},
    click() {
      stats.skipClicks++;
    }
  };

  const playerAttributes = {};
  const playerClassList = {
    contains: (cls) => adClasses.has(cls),
    add: (cls) => adClasses.add(cls),
    delete: (cls) => adClasses.delete(cls)
  };
  const playerRaw = {
    id: "movie_player",
    hasSkipButton,
    hasAdText,
    authoritativeMainDuration,
    setAttribute(k, v) {
      playerAttributes[k] = String(v);
    },
    getAttribute(k) {
      return k in playerAttributes ? playerAttributes[k] : null;
    },
    skipAd() {
      stats.injectedSkipAdCalls++;
    },
    cancelPlayback() {
      stats.cancelPlaybackCalls++;
      if (realisticStatefulCancelPlayback) {
        // Real YouTube behavior: cancelPlayback() kills the ad pod AND pauses #movie_player,
        // leaving the dead 15s ended ad clip mounted until playVideo() is called!
        adClasses.delete("ad-showing");
        adClasses.delete("ad-interrupting");
        adClasses.add("paused-mode");
        this.hasAdText = false;
        this.hasSkipButton = false;
        video.paused = true;
        video.ended = true;
        waitingForPlayVideoToSwapMainStream = true;
        cancelReadyForPlayAtMs = simulatedNow + cancelTeardownDelayMs;
      }
    },
    playVideo() {
      stats.injectedPlayVideoCalls++;
      if (playVideoDuringAdUncancelsAndUnmutes && (adClasses.has("ad-showing") || adClasses.has("ad-interrupting"))) {
        // Real YouTube trap: calling playVideo() while .ad-showing is still active undoes cancelPlayback(),
        // restarts the ad at 0:00 (1x), and syncs YouTube's unmuted volume back onto <video>!
        stats.adRestartedByPlayVideo = (stats.adRestartedByPlayVideo || 0) + 1;
        video._currentTime = 0;
        video.playbackRate = 1;
        video.muted = false;
        video.paused = false;
        video.emitVideoEvent("volumechange");
        return;
      }
      if (waitingForPlayVideoToSwapMainStream) {
        if (simulatedNow < cancelReadyForPlayAtMs) {
          // Simulate YouTube ignoring early playVideo() while tearing down the cancelled ad pod!
          return;
        }
        waitingForPlayVideoToSwapMainStream = false;
        adClasses.delete("paused-mode");
        adClasses.add("playing-mode");
        video.duration = this.authoritativeMainDuration || 600;
        video._currentTime = 0;
        video.ended = false;
        video.paused = false;
        stats.playCalls++;
        return;
      }
      video.play();
    },
    nextVideo() {
      stats.nextVideoCalls++;
    },
    getDuration() {
      return this.authoritativeMainDuration !== null ? this.authoritativeMainDuration : video.duration;
    },
    getPlayerState() {
      if (waitingForPlayVideoToSwapMainStream) return 2; // PAUSED after cancelPlayback()
      return video.ended ? 0 : video.paused ? 2 : 1;
    },
    getAdState() {
      return adClasses.has("ad-showing") || this.hasAdText || (isAd && this.hasSkipButton) ? 1 : 0;
    },
    querySelector(selector) {
      if (selector === "video" || selector === "video.html5-main-video" || selector.startsWith("video")) return video;
      if (this.hasAdText && (selector.includes("ytp-ad-text") || selector.includes("ytp-ad-badge") || selector.includes("video-ads"))) {
        return { style: {} };
      }
      if (
        this.hasSkipButton &&
        (selector.includes("ytp-skip-ad-button") ||
          selector.includes("ytp-ad-skip-button") ||
          selector.includes("skip-button-slot"))
      ) {
        return skipBtn;
      }
      if (adClasses.has("ad-showing") && selector.includes("ytp-ad-module")) return {};
      return null;
    },
    querySelectorAll(selector) {
      if (selector === "video") return [video];
      if (
        this.hasSkipButton &&
        (selector.includes("ytp-ad-skip-button") ||
          selector.includes("ytp-skip-ad-button") ||
          selector.includes("skip-ad"))
      ) {
        return [skipBtn];
      }
      return [];
    },
    appendChild(child) {
      if (child && child.id === "spectra-ad-cover") stats.overlayAdded = true;
      if (child && child.id === "spectra-player-block-overlay") stats.playerBlockedOverlay = child;
    }
  };
  defineGetterOnly(playerRaw, "classList", playerClassList);
  defineGetterOnly(playerRaw, "dataset", {});
  defineGetterOnly(playerRaw, "style", { setProperty() {} });

  // In Firefox Isolated World, direct player API methods live on player.wrappedJSObject (Xray protection)!
  const isolatedPlayerView = exposeWrappedJSObject
    ? Object.assign(Object.create(playerRaw), { wrappedJSObject: playerRaw })
    : {
        id: "movie_player",
        setAttribute: playerRaw.setAttribute.bind(playerRaw),
        getAttribute: playerRaw.getAttribute.bind(playerRaw),
        querySelector: playerRaw.querySelector.bind(playerRaw),
        querySelectorAll: playerRaw.querySelectorAll.bind(playerRaw),
        appendChild: playerRaw.appendChild.bind(playerRaw)
      };
  if (!exposeWrappedJSObject) {
    defineGetterOnly(isolatedPlayerView, "classList", playerClassList);
    defineGetterOnly(isolatedPlayerView, "dataset", {});
    defineGetterOnly(isolatedPlayerView, "style", { setProperty() {} });
  }

  const rootAttributes = {};
  const rootEventListeners = {};
  const docListeners = {};
  const winListeners = {};
  const headChildren = [];

  const enforceStrictYouTubeCsp = (el) => {
    if (el && String(el.tag || el.tagName || "").toUpperCase() === "SCRIPT") {
      throw new Error("CSP VIOLATION: YouTube blocks inline <script> injection! Use manifest world:MAIN or wrappedJSObject.");
    }
  };

  const makeReadOnlyFirefoxXrayHistory = () => {
    const h = {};
    Object.defineProperty(h, "pushState", { value: function () {}, writable: false, configurable: false });
    Object.defineProperty(h, "replaceState", { value: function () {}, writable: false, configurable: false });
    Object.defineProperty(h, "back", { value: function () {}, writable: false, configurable: false });
    return h;
  };

  const appendedRootNodes = [];
  const documentElement = {
    style: { setProperty() {} },
    setAttribute: (k, v) => {
      rootAttributes[k] = String(v);
    },
    getAttribute: (k) => (k in rootAttributes ? rootAttributes[k] : null),
    hasAttribute: (k) => k in rootAttributes,
    removeAttribute: (k) => {
      delete rootAttributes[k];
    },
    appendChild(el) {
      enforceStrictYouTubeCsp(el);
      appendedRootNodes.push(el);
    },
    addEventListener(evt, fn) {
      if (!rootEventListeners[evt]) rootEventListeners[evt] = [];
      rootEventListeners[evt].push(fn);
    },
    dispatchEvent(ev) {
      if (ev && ev.type && rootEventListeners[ev.type]) {
        rootEventListeners[ev.type].forEach((fn) => fn(ev));
      }
      return true;
    }
  };

  const makeDoc = (playerView) => ({
    documentElement,
    body: {
      style: { setProperty() {} },
      appendChild(el) {
        enforceStrictYouTubeCsp(el);
      }
    },
    head: {
      appendChild(el) {
        enforceStrictYouTubeCsp(el);
        headChildren.push(el);
      }
    },
    getElementById: (id) => {
      if (id === "movie_player") return playerView;
      const inRoot = appendedRootNodes.find((c) => c && c.id === id);
      if (inRoot) return inRoot;
      return headChildren.find((c) => c && c.id === id) || null;
    },
    querySelector: (selector) => {
      if (selector.includes("movie_player") || selector.includes(".html5-video-player")) return playerView;
      if (selector === "video") return video;
      return null;
    },
    querySelectorAll: (selector) => {
      if (selector === "video") return [video];
      return [];
    },
    createElement: (tag) => {
      const elStyle = { setProperty() {} };
      const elDataset = {};
      const elChildren = [];
      const el = {
        tag,
        id: "",
        textContent: "",
        innerHTML: "",
        appendChild(child) {
          elChildren.push(child);
        },
        remove() {
          const idx = appendedRootNodes.indexOf(el);
          if (idx >= 0) appendedRootNodes.splice(idx, 1);
        },
        addEventListener() {}
      };
      defineGetterOnly(el, "tagName", String(tag).toUpperCase());
      defineGetterOnly(el, "style", elStyle);
      defineGetterOnly(el, "dataset", elDataset);
      defineGetterOnly(el, "children", elChildren);
      return el;
    },
    addEventListener: (evt, fn) => {
      if (!docListeners[evt]) docListeners[evt] = [];
      docListeners[evt].push(fn);
    },
    removeEventListener: () => {}
  });

  const sharedLocation = {
    pathname,
    hostname,
    origin: "https://" + hostname,
    href: "https://" + hostname + (pathname.includes("?") ? pathname : pathname + "?v=vidInit00001"),
    reload() {
      stats.reloads++;
    }
  };

  let simulatedNow = Date.now();
  const MockDate = Object.assign(
    function (...args) {
      return new Date(...args);
    },
    {
      now: () => simulatedNow,
      parse: Date.parse,
      UTC: Date.UTC
    }
  );
  MockDate.prototype = Date.prototype;

  function MockCustomEvent(type, init) {
    this.type = type;
    this.detail = (init && init.detail) || {};
  }

  const runtimeSentMessages = [];
  const runtimeMessageListeners = [];

  // 1. Execute Main-World Script (world: "MAIN") if on YouTube
  const mainDoc = makeDoc(playerRaw);
  const mainWindow = {
    location: sharedLocation,
    document: mainDoc,
    addEventListener: (evt, fn) => {
      if (!winListeners[evt]) winListeners[evt] = [];
      winListeners[evt].push(fn);
    },
    history: makeReadOnlyFirefoxXrayHistory()
  };
  const mainContext = vm.createContext({
    document: mainDoc,
    window: mainWindow,
    location: sharedLocation,
    history: mainWindow.history,
    CustomEvent: MockCustomEvent,
    MouseEvent: function () {},
    setInterval: (cb) => {
      intervals.push(cb);
      return intervals.length;
    },
    setTimeout: (cb) => {
      timeouts.push(cb);
      cb();
      return timeouts.length;
    },
    console,
    Promise,
    Number,
    Math,
    Date: MockDate,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set,
    WeakSet,
    Map,
    WeakMap
  });

  if (hostname.includes("youtube")) {
    for (const src of mainWorldSources) {
      vm.runInContext(src.code, mainContext, { filename: src.rel });
    }
  }

  // 2. Execute Isolated-World Modular Scripts (01..09) with FROZEN Firefox Xray history!
  const isoDoc = makeDoc(isolatedPlayerView);
  const isoWindow = {
    location: sharedLocation,
    document: isoDoc,
    addEventListener: (evt, fn) => {
      if (!winListeners[evt]) winListeners[evt] = [];
      winListeners[evt].push(fn);
    },
    history: makeReadOnlyFirefoxXrayHistory()
  };
  isoWindow.top = isoWindow;
  const mutationObservers = [];
  const isoContext = vm.createContext({
    document: isoDoc,
    window: isoWindow,
    location: sharedLocation,
    history: isoWindow.history,
    chrome: {
      storage: {
        local: { get: (k, cb) => cb && cb({}) },
        onChanged: { addListener() {} }
      },
      runtime: {
        onMessage: { addListener: (fn) => runtimeMessageListeners.push(fn) },
        sendMessage: (msg, cb) => {
          runtimeSentMessages.push(msg);
          if (cb) cb({});
          return Promise.resolve();
        }
      }
    },
    MutationObserver: function (cb) {
      this._cb = cb;
      this.observe = (target, opts) => {
        mutationObservers.push({ cb, target, opts: opts || {} });
      };
      this.disconnect = () => {};
    },
    requestAnimationFrame: (cb) => cb(),
    setInterval: (cb) => {
      intervals.push(cb);
      return intervals.length;
    },
    clearInterval: () => {},
    setTimeout: (cb) => {
      timeouts.push(cb);
      return timeouts.length;
    },
    clearTimeout: () => {},
    CustomEvent: MockCustomEvent,
    MouseEvent: function () {},
    decodeURIComponent,
    console,
    Promise,
    Number,
    Math,
    Date: MockDate,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set,
    WeakSet,
    Map,
    WeakMap
  });

  for (const src of isolatedSources) {
    vm.runInContext(src.code, isoContext, { filename: src.rel });
  }

  const tick = () => {
    intervals.forEach((fn) => fn());
    if (!video.paused && !video.ended) {
      video.currentTime = video._currentTime + 0.1 * video.playbackRate;
    }
  };

  const emitDoc = (evt, payload = {}) => {
    (docListeners[evt] || []).forEach((fn) => fn(payload));
  };
  const emitWin = (evt, payload = {}) => {
    (winListeners[evt] || []).forEach((fn) => fn(payload));
  };
  const sendRuntimeMessage = (msg) => {
    runtimeMessageListeners.forEach((fn) => fn(msg));
  };
  const advanceTime = (ms) => {
    simulatedNow += ms;
  };
  const flushMutations = (target = isolatedPlayerView, attributeName = "class") => {
    for (const obs of mutationObservers) {
      if (obs.target === target || obs.target === playerRaw) {
        obs.cb([{ type: "attributes", attributeName, target: obs.target }]);
      }
    }
  };

  return {
    video,
    player: playerRaw,
    stats,
    tick,
    advanceTime,
    flushMutations,
    rootAttributes,
    headChildren,
    appendedRootNodes,
    runtimeSentMessages,
    contextWindow: isoWindow,
    emitDoc,
    emitWin,
    sendRuntimeMessage
  };
}

/**
 * Helper to load all Isolated-World scripts into a custom DOM mock (for specialized DOM/Picker tests).
 */
function runIsolatedModulesInContext(ctx) {
  for (const src of isolatedSources) {
    vm.runInContext(src.code, ctx, { filename: src.rel });
  }
}

// Test Runner Framework
let passedCount = 0;
let failedCount = 0;

function runTest(name, runner) {
  try {
    runner();
    console.log(`  \x1b[32m[PASS]\x1b[0m ${name}`);
    passedCount++;
  } catch (err) {
    console.error(`  \x1b[31m[FAIL]\x1b[0m ${name}`);
    console.error(`         Reason: ${err.message}`);
    failedCount++;
  }
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

console.log("\n=====================================================================");
console.log(" Spectra Browser Guard v2.6.5: Firefox Xray, CSP & Phase Engine Test Suite");
console.log("=====================================================================\n");

// --- Test 1: Clean Autoplay (Normal video, no ads) ---
runTest("Scenario 1: Clean main video autoplay on watch page", () => {
  const h = createTestHarness({ duration: 900, isAd: false });
  h.tick();
  assert(h.stats.playCalls >= 1, "Video play() should be called on navigation");
  assert(!h.video.muted, "Video should not be muted");
  assert(h.video.playbackRate === 1, "Video should play at normal speed (1x)");
  assert(!h.rootAttributes["data-spectra-ad-active"], "Ad-active attribute must not be set");
});

// --- Test 2: Skippable Pre-Roll Ad ---
runTest("Scenario 2: Skippable pre-roll ad is muted, fast-forwarded and skipped", () => {
  const h = createTestHarness({ duration: 30, isAd: true, hasSkipButton: true });
  h.tick();
  assert(h.video.muted, "Ad video must be immediately muted");
  assert(h.video.playbackRate === 16, "Ad video must be accelerated to 16x speed");
  assert(h.video.currentTime >= 29.5, "Ad video must seek to d - 0.05");
  assert(h.stats.skipClicks >= 1, "Skip button must be automatically clicked");

  h.player.classList.delete("ad-showing");
  h.player.hasSkipButton = false;
  h.video.duration = 600;
  h.video.ended = false;
  h.video.currentTime = 0;
  h.tick();

  assert(!h.video.muted, "Audio must be unmuted when main video begins");
  assert(h.video.playbackRate === 1, "Playback rate must be restored to 1x");
  assert(!h.rootAttributes["data-spectra-ad-active"], "Ad-active flag must be cleared");
});

// --- Test 3: Unskippable Bumper Ad (Scapino style) ---
runTest("Scenario 3: Unskippable bumper ad (15s) detected via ytp-ad-text and accelerated", () => {
  const h = createTestHarness({ duration: 15, isAd: false, hasAdText: true, hasSkipButton: false });
  h.tick();
  assert(h.video.muted, "Bumper ad must be muted immediately");
  assert(h.video.playbackRate === 16, "Bumper ad must be accelerated to 16x");
  assert(h.video.currentTime >= 14.7, "Bumper ad must seek directly to the end");
});

// --- Test 4: Mid-Roll Ad in Middle of Video ---
runTest("Scenario 4: Mid-roll ad at 5:00 is accelerated and smoothly resumes main video at 5:00", () => {
  const h = createTestHarness({ duration: 1200, currentTime: 300, isAd: false });
  h.tick();
  assert(h.video.currentTime >= 300, "Main video playing at t=300s");

  h.player.classList.add("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 0;
  h.tick();

  assert(h.video.muted, "Mid-roll ad must be muted");
  assert(h.video.playbackRate === 16, "Mid-roll ad must run at 16x speed");

  h.player.classList.delete("ad-showing");
  h.video.duration = 1200;
  h.video.ended = false;
  h.video.currentTime = 300;
  h.video.paused = true;
  h.tick();

  assert(!h.video.muted, "Volume must be restored on mid-roll resumption");
  assert(h.video.playbackRate === 1, "Speed must be restored on mid-roll resumption");
  assert(!h.video.paused, "Main video must resume playing smoothly");
});

// --- Test 5: Post-Ad Interstitial End-Card Dismissal ---
runTest('Scenario 5: Post-ad companion card ("#1 Sci-Fi Game") is dismissed immediately', () => {
  const h = createTestHarness({ duration: 15, currentTime: 15, isAd: false, hasSkipButton: true });
  h.video.ended = true;
  h.tick();
  assert(h.stats.skipClicks >= 1, "Interstitial Skip button must be clicked immediately");
});

// --- Test 6: End-of-Video Protection (No Replay Loop) ---
runTest("Scenario 6: Finished real video (t=600/600s) is strictly protected from replay loops", () => {
  const h = createTestHarness({ duration: 600, currentTime: 600, isAd: false });
  h.video.ended = true;
  h.video.paused = true;
  const initialPlayCalls = h.stats.playCalls;

  for (let i = 0; i < 50; i++) h.tick();

  assert(h.stats.restarts === 0, "Finished video must NEVER be restarted from 0:00");
  assert(h.stats.playCalls === initialPlayCalls, "Finished video must not receive automated play() calls");
  assert(h.video.ended, "Finished video must remain in ended state");
});

// --- Test 7: Shorts and Live Streams Preservation ---
runTest("Scenario 7: Shorts and Live streams are untouched by ad accelerator", () => {
  const hShorts = createTestHarness({ duration: 15, pathname: "/shorts/xyz", isAd: true });
  hShorts.tick();
  assert(hShorts.video.playbackRate === 1, "Shorts must not be accelerated");

  const hLive = createTestHarness({ duration: Infinity, pathname: "/watch", isAd: true });
  hLive.tick();
  assert(hLive.video.playbackRate === 1, "Live streams must not be accelerated");
});

// --- Test 8: User Volume & Speed Preservation ---
runTest("Scenario 8: Custom user playback speed (1.5x) is preserved after ad skips", () => {
  const h = createTestHarness({ duration: 600, isAd: false, userSpeed: 1.5 });
  h.video.paused = false;
  h.tick();

  h.player.classList.add("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 0;
  h.tick();
  assert(h.video.playbackRate === 16, "Ad accelerated to 16x");

  h.player.classList.delete("ad-showing");
  h.video.duration = 600;
  h.video.ended = false;
  h.video.currentTime = 10;
  h.tick();

  assert(h.video.playbackRate === 1.5, `User speed 1.5x must be restored (got ${h.video.playbackRate})`);
});

// --- Test 9: Native Prototype Integrity Check ---
runTest("Scenario 9: Built-in JavaScript prototypes remain native", () => {
  assert(JSON.parse.toString().includes("[native code]"), "JSON.parse must remain native");
});

// --- Test 10: Ad Cover Overlay Not Appended ---
runTest("Scenario 10: No black DOM cover element is inserted into player", () => {
  const h = createTestHarness({ duration: 15, isAd: true });
  h.tick();
  assert(!h.stats.overlayAdded, "spectra-ad-cover overlay must not be appended");
});

// --- Test 11: Long Infomercial Ad (2:22 / 142s) ---
runTest("Scenario 11: Long infomercial ad (2:22 / 142s) is accelerated and skipped", () => {
  const h = createTestHarness({ duration: 142, isAd: true, hasAdText: true });
  h.tick();
  assert(h.video.muted, "2:22 ad video must be immediately muted");
  assert(h.video.playbackRate === 16, "2:22 ad video must be accelerated to 16x speed");
  assert(h.video.currentTime >= 141.5, "2:22 ad video must seek to end");
});

// --- Test 12: AI Ad Investigator Live Cosmetic Injection & Scroll Lock Repair ---
runTest("Scenario 12: AI CSS rule injects cosmetic stylesheet & restores body scroll", () => {
  const listeners = [];
  const headChildren = [];
  const bodyProps = {};
  const htmlProps = {};
  const makeStyleObj = (store) => ({
    setProperty: (k, v) => {
      store[k] = v;
    }
  });
  const docMock = {
    documentElement: {
      setAttribute() {},
      getAttribute() {
        return null;
      },
      style: makeStyleObj(htmlProps),
      appendChild() {}
    },
    body: { style: makeStyleObj(bodyProps), appendChild() {} },
    head: {
      appendChild(el) {
        headChildren.push(el);
      }
    },
    getElementById: (id) => headChildren.find((c) => c.id === id) || null,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => ({ tagName: tag.toUpperCase(), style: {}, textContent: "", appendChild() {} }),
    addEventListener() {}
  };
  const winMock = {
    location: { pathname: "/article", hostname: "articles.example", href: "https://articles.example/article", reload() {} },
    addEventListener() {},
    history: { pushState() {}, replaceState() {} }
  };
  const ctx = vm.createContext({
    document: docMock,
    window: winMock,
    location: winMock.location,
    history: winMock.history,
    chrome: {
      storage: { local: { get: (k, cb) => cb && cb({}) }, onChanged: { addListener() {} } },
      runtime: { onMessage: { addListener: (fn) => listeners.push(fn) }, sendMessage: () => {} }
    },
    MutationObserver: function () {
      this.observe = () => {};
    },
    setInterval() {
      return 1;
    },
    setTimeout() {
      return 1;
    },
    decodeURIComponent,
    console,
    Promise,
    Number,
    Math,
    Date,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set
  });
  runIsolatedModulesInContext(ctx);

  listeners.forEach((fn) =>
    fn({
      type: "spectra_rules_updated",
      customRules: [
        {
          id: "ai-css-1",
          action: "block",
          enabled: true,
          domain: "articles.example",
          cssSelector: 'div[class*="anti-adblock"]',
          restoreBodyScroll: true
        }
      ]
    })
  );

  const styleEl = headChildren.find((c) => c.id === "spectra-ai-cosmetic-rules");
  assert(styleEl && styleEl.textContent.includes('div[class*="anti-adblock"]'), "Injected stylesheet must contain AI CSS selector");
  assert(styleEl.textContent.includes("display: none !important"), "Injected CSS rule must hide target element");
  assert(bodyProps.overflow === "auto" && htmlProps.overflow === "auto", "Body and HTML scroll lock must be restored");
});

// --- Test 13: Single YouTube Video Rule Must Never Block Whole YouTube Homepage ---
runTest("Scenario 13: Picked YouTube video rule blocks only that video and never whole youtube.com", () => {
  const listeners = [];
  let pageBlocked = false;
  let playerBlocked = false;
  const docMock = {
    documentElement: {
      setAttribute() {},
      getAttribute() {
        return null;
      },
      style: { setProperty() {} },
      appendChild(el) {
        if (el && el.id === "spectra-page-block-overlay") pageBlocked = true;
      }
    },
    body: {
      style: { setProperty() {} },
      appendChild(el) {
        if (el && el.id === "spectra-page-block-overlay") pageBlocked = true;
      }
    },
    head: { appendChild() {} },
    getElementById: () => null,
    querySelector: (sel) => {
      if (sel && sel.includes("movie_player")) {
        return {
          style: {},
          appendChild(el) {
            if (el && el.id === "spectra-player-block-overlay") playerBlocked = true;
          }
        };
      }
      return null;
    },
    querySelectorAll: () => [],
    createElement: (tag) => ({
      tagName: tag.toUpperCase(),
      id: "",
      style: {},
      textContent: "",
      innerHTML: "",
      appendChild() {},
      querySelector: () => null
    }),
    addEventListener() {}
  };
  const winMock = {
    location: { pathname: "/", hostname: "www.youtube.com", origin: "https://www.youtube.com", href: "https://www.youtube.com/", reload() {} },
    addEventListener() {},
    history: { pushState() {}, replaceState() {} }
  };
  const ctx = vm.createContext({
    document: docMock,
    window: winMock,
    location: winMock.location,
    history: winMock.history,
    chrome: {
      storage: { local: { get: (k, cb) => cb && cb({}) }, onChanged: { addListener() {} } },
      runtime: { onMessage: { addListener: (fn) => listeners.push(fn) }, sendMessage: () => {} }
    },
    MutationObserver: function () {
      this.observe = () => {};
    },
    setInterval() {
      return 1;
    },
    setTimeout() {
      return 1;
    },
    decodeURIComponent,
    console,
    Promise,
    Number,
    Math,
    Date,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set
  });
  runIsolatedModulesInContext(ctx);

  const rulesMsg = {
    type: "spectra_rules_updated",
    customRules: [
      {
        id: "picker-yt-1",
        title: "Single Blocked Video",
        pattern: "*://*.youtube.com/watch*v=FqcEyssjtvI*",
        url: "*://*.youtube.com/watch*v=FqcEyssjtvI*",
        videoId: "FqcEyssjtvI",
        domain: "www.youtube.com",
        action: "block",
        resourceType: "all",
        enabled: true
      }
    ]
  };
  listeners.forEach((fn) => fn(rulesMsg));
  assert(!pageBlocked && !playerBlocked, "YouTube homepage must NOT be blocked by a single-video rule");

  winMock.location.pathname = "/watch";
  winMock.location.href = "https://www.youtube.com/watch?v=Different99";
  listeners.forEach((fn) => fn(rulesMsg));
  assert(!pageBlocked && !playerBlocked, "Different YouTube video must NOT be blocked");

  winMock.location.href = "https://www.youtube.com/watch?v=FqcEyssjtvI";
  listeners.forEach((fn) => fn(rulesMsg));
  assert(playerBlocked && !pageBlocked, "Exact picked YouTube video must trigger player block overlay");
});

// --- Test 14: YouTube Creator (@AsmonTV) Zuignap Click & Feed/Watch Enforcement ---
runTest("Scenario 14: Clicking @AsmonTV picks Creator & hides all @AsmonTV cards + blocks watch owner", () => {
  const runtimeListeners = [];
  const docListeners = {};
  const sentMessages = [];
  let playerOverlayAdded = false;

  const makeCard = (videoId, handle, channelDisplay) => {
    const videoLink = {
      tagName: "A",
      href: `https://www.youtube.com/watch?v=${videoId}`,
      textContent: `Video ${videoId}`,
      getAttribute: (k) => (k === "href" ? `/watch?v=${videoId}` : `Video ${videoId}`),
      closest: () => null
    };
    const creatorLink = {
      tagName: "A",
      href: `https://www.youtube.com/${handle}`,
      textContent: channelDisplay,
      style: {},
      getAttribute: (k) => (k === "href" ? `/${handle}` : null),
      querySelector: () => null
    };
    const card = {
      tagName: "YTD-RICH-ITEM-RENDERER",
      style: { display: "" },
      dataset: {},
      querySelector: (sel) => {
        if (sel.includes("video-title") || sel.includes("/watch?v=")) return videoLink;
        if (sel.includes("ytd-channel-name")) return creatorLink;
        return null;
      },
      querySelectorAll: (sel) => (sel.includes("/@") ? [creatorLink] : [])
    };
    creatorLink.closest = (sel) => {
      if (sel.includes("/@") || sel.includes("a[href]")) return creatorLink;
      if (sel.includes("ytd-rich-item-renderer")) return card;
      return null;
    };
    videoLink.closest = (sel) => {
      if (sel.includes("ytd-rich-item-renderer")) return card;
      if (sel.includes("a[href]")) return videoLink;
      return null;
    };
    return { card, videoLink, creatorLink };
  };

  const asmonCard1 = makeCard("vidAsmon001", "@AsmonTV", "AsmonTV");
  const asmonCard2 = makeCard("vidAsmon002", "@AsmonTV", "AsmonTV");
  const otherCard = makeCard("vidOther999", "@LinusTechTips", "Linus Tech Tips");
  const allCards = [asmonCard1.card, asmonCard2.card, otherCard.card];

  let watchOwnerHandle = "@LinusTechTips";
  const ownerBox = {
    querySelectorAll: (sel) =>
      sel.includes("/@")
        ? [
            {
              href: `https://www.youtube.com/${watchOwnerHandle}`,
              textContent: watchOwnerHandle,
              getAttribute: (k) => (k === "href" ? `/${watchOwnerHandle}` : null)
            }
          ]
        : []
  };

  const docMock = {
    documentElement: {
      style: { setProperty() {} },
      setAttribute() {},
      getAttribute: () => null,
      hasAttribute: () => false,
      removeAttribute() {},
      appendChild() {}
    },
    body: { style: { setProperty() {} }, appendChild() {} },
    head: { appendChild() {} },
    getElementById: () => null,
    querySelector: (sel) => {
      if (sel && sel.includes("movie_player")) {
        return {
          style: {},
          querySelector: () => ({ pause() {}, play: () => Promise.resolve(), style: {} }),
          appendChild(el) {
            if (el && el.id === "spectra-player-block-overlay") playerOverlayAdded = true;
          }
        };
      }
      return null;
    },
    querySelectorAll: (sel) => {
      if (sel.includes("ytd-rich-item-renderer")) return allCards;
      if (sel.includes("#owner")) return [ownerBox];
      return [];
    },
    createElement: (tag) => ({
      tagName: tag.toUpperCase(),
      id: "",
      style: {},
      textContent: "",
      innerHTML: "",
      appendChild() {},
      remove() {},
      addEventListener() {},
      querySelector: () => null
    }),
    addEventListener: (evt, fn) => {
      docListeners[evt] = fn;
    },
    removeEventListener: (evt) => {
      delete docListeners[evt];
    }
  };

  const winMock = {
    location: { pathname: "/", hostname: "www.youtube.com", origin: "https://www.youtube.com", href: "https://www.youtube.com/" },
    addEventListener() {},
    history: { pushState() {}, replaceState() {} }
  };

  const ctx = vm.createContext({
    document: docMock,
    window: winMock,
    location: winMock.location,
    history: winMock.history,
    chrome: {
      storage: { local: { get: (k, cb) => cb && cb({}) }, onChanged: { addListener() {} } },
      runtime: {
        onMessage: { addListener: (fn) => runtimeListeners.push(fn) },
        sendMessage: (payload, cb) => {
          sentMessages.push(payload);
          if (cb) cb({ autoApproved: true });
        }
      }
    },
    MutationObserver: function () {
      this.observe = () => {};
    },
    setInterval() {
      return 1;
    },
    setTimeout() {
      return 1;
    },
    decodeURIComponent,
    console,
    Promise,
    Number,
    Math,
    Date,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set
  });

  runIsolatedModulesInContext(ctx);

  runtimeListeners.forEach((fn) => fn({ type: "start_element_picker" }));
  docListeners.click({ target: asmonCard1.creatorLink, preventDefault() {}, stopPropagation() {} });
  const pickedMsgs1 = sentMessages.filter((m) => m && m.type === "element_picked");
  assert(pickedMsgs1.length === 1 && pickedMsgs1[0].creatorHandle === "@asmontv", "Zuignap on @AsmonTV must pick creator");
  assert(pickedMsgs1[0].videoId === null, "Creator block must not send a single videoId");

  runtimeListeners.forEach((fn) => fn({ type: "start_creator_picker" }));
  docListeners.click({ target: asmonCard2.videoLink, preventDefault() {}, stopPropagation() {} });
  const pickedMsgs2 = sentMessages.filter((m) => m && m.type === "element_picked");
  assert(pickedMsgs2.length === 2 && pickedMsgs2[1].creatorHandle === "@asmontv", "Creator mode on card must extract @asmontv");

  const creatorRuleUpdate = {
    type: "spectra_rules_updated",
    customRules: [
      {
        id: "picker-creator-1",
        title: "👤 Block YouTube Creator: @AsmonTV",
        pattern: "*://*.youtube.com/@AsmonTV*",
        url: "*://*.youtube.com/@AsmonTV*",
        creatorHandle: "@asmontv",
        resourceType: "creator",
        action: "block",
        enabled: true
      }
    ]
  };
  runtimeListeners.forEach((fn) => fn(creatorRuleUpdate));

  assert(asmonCard1.card.style.display === "none" && asmonCard2.card.style.display === "none", "@AsmonTV cards must hide");
  assert(otherCard.card.style.display === "", "@LinusTechTips card must stay visible");

  winMock.location.pathname = "/watch";
  winMock.location.href = "https://www.youtube.com/watch?v=anyVideo111";
  watchOwnerHandle = "@LinusTechTips";
  runtimeListeners.forEach((fn) => fn(creatorRuleUpdate));
  assert(!playerOverlayAdded, "Allowed creator watch page must not be blocked");

  watchOwnerHandle = "@AsmonTV";
  winMock.location.href = "https://www.youtube.com/watch?v=asmonUpload1";
  runtimeListeners.forEach((fn) => fn(creatorRuleUpdate));
  assert(playerOverlayAdded, "Blocked creator watch page must block player");
});

// --- Test 15: Post-Roll Ad at End of Video Must NOT Cancel Playback or Spam playVideo() ---
runTest("Scenario 15: Post-roll ad at end of video (599.8/600s) skips gently without cancelPlayback() or playVideo() loop", () => {
  const h = createTestHarness({ duration: 600, currentTime: 599.8, isAd: false });
  h.video.paused = false;
  h.tick();
  h.tick();
  assert(h.video.ended, "Main video reaches natural ended state at 600/600s");

  h.player.classList.add("ad-showing");
  h.player.hasSkipButton = true;
  h.video.duration = 15;
  h.video.ended = false;
  h.video.paused = false;
  h.video.currentTime = 0;
  h.tick();

  assert(h.stats.cancelPlaybackCalls === 0, "Post-roll ad must NEVER call player.cancelPlayback()");
  assert(h.stats.skipClicks >= 1, "Post-roll skip button must be clicked");
  assert(h.video.ended, "Post-roll ad stream seeks cleanly to ended");

  h.player.classList.delete("ad-showing");
  h.player.hasSkipButton = false;
  h.video.duration = 600;
  h.video.currentTime = 600;
  h.video.ended = true;
  h.video.paused = true;

  const playBefore = h.stats.playCalls;
  const injectedPlayBefore = h.stats.injectedPlayVideoCalls;
  for (let i = 0; i < 30; i++) h.tick();

  assert(h.stats.playCalls === playBefore, "Ended main video after post-roll must NOT receive play() calls");
  assert(h.stats.injectedPlayVideoCalls === injectedPlayBefore, "Ended main video after post-roll must NOT receive playVideo()");
  assert(h.stats.restarts === 0, "Ended main video must never restart from 0:00");
});

// --- Test 16: One-Shot Ad Seek Crosses Duration Naturally ---
runTest("Scenario 16: Unskippable 15s ad seeks to d - 0.05 once and crosses 15.0s naturally", () => {
  const h = createTestHarness({ duration: 15, isAd: true, hasSkipButton: false });
  h.tick();
  h.tick();
  assert(
    h.video.ended === true && h.video.currentTime >= 15,
    `Ad video must cross 15.0s and reach ended=true (got currentTime=${h.video.currentTime}, ended=${h.video.ended})`
  );
});

// --- Test 17: Hidden Leftover Ad Overlay Near End of Main Video Is Ignored ---
runTest("Scenario 17: Main video at 599/600s with hidden leftover ad badge is NOT misclassified as an ad", () => {
  const h = createTestHarness({ duration: 600, currentTime: 590, isAd: false });
  h.video.paused = false;
  h.tick();

  h.video.currentTime = 599.0;
  const origQs = h.player.querySelector.bind(h.player);
  h.player.querySelector = (sel) => {
    if (sel.includes("ytp-ad-text")) return { style: { display: "none" } };
    return origQs(sel);
  };
  h.tick();

  assert(!h.video.muted, "Ending main video must not be muted by hidden leftover ad node");
  assert(h.video.playbackRate === 1, "Ending main video must remain at 1x playbackRate");
  assert(!h.rootAttributes["data-spectra-ad-active"], "Ending main video must not trigger ad-active state");
});

// --- Test 18: User Manual Mute State Is Respected ---
runTest("Scenario 18: User-muted YouTube video stays muted when no ad occurred", () => {
  const h = createTestHarness({ duration: 600, currentTime: 120, isAd: false, userMuted: true });
  h.video.paused = false;
  for (let i = 0; i < 10; i++) h.tick();
  assert(h.video.muted === true, "User manual mute must never be overridden by Spectra");
});

// --- Test 19: Smart Autoplay Automatically Skips Blocked Video/Creator After Natural Video End ---
runTest("Scenario 19: Smart Autoplay landing on a blocked video after natural end hops to next unblocked video", () => {
  const runtimeListeners = [];
  const winListeners = {};
  const intervals = [];
  let clickedNextHref = null;

  const videoEl = {
    muted: false,
    paused: false,
    ended: false,
    playbackRate: 1,
    duration: 300,
    currentTime: 299.0,
    dataset: {},
    addEventListener() {},
    play: () => Promise.resolve(),
    pause() {
      this.paused = true;
    }
  };

  const makeRecCard = (vid, handle) => {
    const a = {
      href: `https://www.youtube.com/watch?v=${vid}`,
      getAttribute: (k) => (k === "href" ? `/watch?v=${vid}` : null),
      click() {
        clickedNextHref = a.href;
      }
    };
    const cLink = {
      href: `https://www.youtube.com/${handle}`,
      textContent: handle,
      getAttribute: (k) => (k === "href" ? `/${handle}` : null)
    };
    return {
      style: {
        display: "",
        setProperty(k, v) {
          if (k === "display") this.display = v;
        }
      },
      dataset: {},
      querySelector: (sel) => (sel.includes("/watch?v=") || sel.includes("video-title") ? a : null),
      querySelectorAll: (sel) => (sel.includes("/@") ? [cLink] : [])
    };
  };

  const blockedRec = makeRecCard("blockedVid2", "@AsmonTV");
  const cleanRec = makeRecCard("cleanNext03", "@LinusTechTips");

  const playerObj = {
    id: "movie_player",
    classList: { contains: () => false },
    getAdState: () => 0,
    getDuration: () => 300,
    getPlayerState: () => (videoEl.ended ? 0 : 1),
    querySelector: (sel) => (sel.startsWith("video") ? videoEl : null),
    querySelectorAll: () => [],
    appendChild() {}
  };

  const docMock = {
    documentElement: {
      style: { setProperty() {} },
      setAttribute() {},
      getAttribute: () => null,
      hasAttribute: () => false,
      removeAttribute() {},
      appendChild() {}
    },
    body: { style: { setProperty() {} }, appendChild() {} },
    head: { appendChild() {} },
    getElementById: (id) => (id === "movie_player" ? playerObj : null),
    querySelector: (sel) => (sel.includes("movie_player") ? playerObj : null),
    querySelectorAll: (sel) => {
      if (sel.includes("video") && !sel.includes("renderer")) return [videoEl];
      if (sel.includes("ytd-compact-video-renderer")) return [blockedRec, cleanRec];
      return [];
    },
    createElement: (tag) => ({ tagName: tag.toUpperCase(), style: {}, appendChild() {}, remove() {} }),
    addEventListener() {}
  };

  const winMock = {
    location: {
      pathname: "/watch",
      search: "?v=cleanVid001",
      hostname: "www.youtube.com",
      origin: "https://www.youtube.com",
      href: "https://www.youtube.com/watch?v=cleanVid001"
    },
    addEventListener: (evt, fn) => {
      if (!winListeners[evt]) winListeners[evt] = [];
      winListeners[evt].push(fn);
    },
    history: { pushState() {}, replaceState() {} }
  };

  const ctx = vm.createContext({
    document: docMock,
    window: winMock,
    location: winMock.location,
    history: winMock.history,
    chrome: {
      storage: { local: { get: (k, cb) => cb && cb({}) }, onChanged: { addListener() {} } },
      runtime: { onMessage: { addListener: (fn) => runtimeListeners.push(fn) }, sendMessage: () => Promise.resolve() }
    },
    MutationObserver: function () {
      this.observe = () => {};
    },
    setInterval: (fn) => {
      intervals.push(fn);
      return intervals.length;
    },
    setTimeout: () => 1,
    MouseEvent: function () {},
    decodeURIComponent,
    console,
    Promise,
    Number,
    Math,
    Date,
    Boolean,
    Array,
    Object,
    String,
    Error,
    JSON,
    URL,
    RegExp,
    Set
  });

  runIsolatedModulesInContext(ctx);

  runtimeListeners.forEach((fn) =>
    fn({
      type: "spectra_rules_updated",
      autoSkipBlockedOnAutoplay: true,
      customRules: [
        {
          id: "creator-asmon",
          pattern: "*://*.youtube.com/@AsmonTV*",
          creatorHandle: "@asmontv",
          resourceType: "creator",
          action: "block",
          enabled: true
        },
        {
          id: "vid-blocked-2",
          pattern: "*://*.youtube.com/watch*v=blockedVid2*",
          url: "*://*.youtube.com/watch*v=blockedVid2*",
          videoId: "blockedVid2",
          resourceType: "all",
          action: "block",
          enabled: true
        }
      ]
    })
  );

  intervals.forEach((fn) => fn());
  videoEl.currentTime = 300;
  videoEl.ended = true;
  videoEl.paused = true;
  intervals.forEach((fn) => fn());

  winMock.location.search = "?v=blockedVid2";
  winMock.location.href = "https://www.youtube.com/watch?v=blockedVid2";
  (winListeners["yt-navigate-finish"] || []).forEach((fn) => fn());

  assert(
    clickedNextHref === "https://www.youtube.com/watch?v=cleanNext03",
    `Expected Smart Autoplay to hop to cleanNext03, got ${clickedNextHref}`
  );
});

// --- Test 20: 2-Ad Mid-Roll Pod at 2:00 of 10:00 Video ---
runTest("Scenario 20: 2-ad mid-roll pod at 2:00/10:00 aborts pod via cancelPlayback() and resumes smoothly", () => {
  const h = createTestHarness({ duration: 600, currentTime: 120, isAd: false, authoritativeMainDuration: 600 });
  h.video.paused = false;
  h.tick();

  h.player.classList.add("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 0;
  h.video.ended = false;
  h.video.paused = false;
  h.tick();

  assert(h.stats.cancelPlaybackCalls >= 1, "Mid-roll Ad 1 must call player.cancelPlayback()");
  assert(h.video.muted === true, "Mid-roll Ad 1 must be muted");

  h.player.classList.delete("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 15;
  h.video.ended = true;
  h.video.paused = true;
  h.tick();

  const cancelBeforeAd2 = h.stats.cancelPlaybackCalls;
  h.player.classList.add("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 0;
  h.video.ended = false;
  h.video.paused = false;
  h.tick();

  assert(h.stats.cancelPlaybackCalls > cancelBeforeAd2, "Mid-roll Ad 2 must also be aborted via cancelPlayback()");

  h.player.classList.delete("ad-showing");
  h.video.duration = 600;
  h.video.currentTime = 120;
  h.video.ended = false;
  h.video.paused = true;

  for (let i = 0; i < 40; i++) h.tick();

  assert(!h.video.paused && !h.video.ended, "Main video must resume playing smoothly at 2:00");
  assert(!h.video.muted, "Main video audio must be unmuted");
  assert(h.video.playbackRate === 1, "Main video speed must be restored to 1x");
  assert(h.video.currentTime >= 123.5, `Main video must continue playing past 123.5s (got ${h.video.currentTime})`);
  assert(h.stats.nextVideoCalls === 0, "Mid-roll ad recovery must NEVER jump prematurely to nextVideo()");
});

// --- Test 21: 2-Ad Pre-Roll Pod With Inter-Ad Gap ---
runTest("Scenario 21: 2-ad pre-roll pod at 0:00 aborts via cancelPlayback() and plays 600s main video", () => {
  const h = createTestHarness({ duration: 15, currentTime: 0, isAd: true, authoritativeMainDuration: 600 });
  h.tick();
  assert(h.stats.cancelPlaybackCalls >= 1, "Pre-roll Ad 1 must call player.cancelPlayback()");

  h.player.classList.delete("ad-showing");
  h.video.duration = 15;
  h.video.currentTime = 15;
  h.video.ended = true;
  h.video.paused = true;
  h.tick();

  h.video.duration = 600;
  h.video.currentTime = 0;
  h.video.ended = false;
  h.video.paused = true;
  for (let i = 0; i < 30; i++) h.tick();

  assert(!h.video.paused && !h.video.ended, "600s main video must start and keep playing after pre-roll pod");
  assert(!h.video.muted, "Main video must unmute cleanly after pre-roll pod");
  assert(h.video.playbackRate === 1, "Main video must run at 1x");
});

// --- Test 22: 5-Second Delayed Play-Button Check Wakes Paused Autoplayed Video (CSP-Proof!) ---
runTest("Scenario 22: CSP-proof 5s Play-at-Start tries playVideo() first, then clicks Play once if gesture-blocked", () => {
  const h = createTestHarness({ duration: 500, currentTime: 0, isAd: false, authoritativeMainDuration: 500 });
  let playBtnClicks = 0;
  let stage1PlayVideoCalls = 0;
  let playBtnTooltip = "Play (k)";

  h.contextWindow.location.href = "https://www.youtube.com/watch?v=vidNext22222";
  h.emitDoc("yt-navigate-finish");
  h.player.classList.add("paused-mode");
  h.video.duration = NaN;
  h.video.paused = true;
  h.player.playVideo = () => {
    stage1PlayVideoCalls++;
  };
  h.video.play = () => Promise.resolve();

  const playButtonMock = {
    style: {},
    textContent: "",
    getAttribute: (attr) => (attr === "data-title-no-tooltip" || attr === "aria-label" ? playBtnTooltip : null),
    click() {
      playBtnClicks++;
      h.player.classList.delete("paused-mode");
      h.player.classList.add("playing-mode");
      playBtnTooltip = "Pause (k)";
      h.video.duration = 500;
      h.video.paused = false;
    }
  };
  const origPlayerQs = h.player.querySelector.bind(h.player);
  h.player.querySelector = (sel) => {
    if (sel.includes("ytp-play-button")) return playButtonMock;
    return origPlayerQs(sel);
  };

  h.advanceTime(2000);
  h.tick();
  h.advanceTime(2500);
  h.tick();
  assert(playBtnClicks === 0 && stage1PlayVideoCalls === 0, "5s watchdog must wait full 5 seconds");

  h.advanceTime(700);
  h.tick();
  h.tick();
  h.tick();
  assert(stage1PlayVideoCalls >= 1, "Stage 1 must try idempotent player.playVideo() first");
  assert(playBtnClicks === 0, "Stage 1 must NOT click toggle Play button yet");

  h.tick();
  h.tick();
  h.tick();
  assert(playBtnClicks === 1, `Expected Stage 2 Play button fallback to click once, got ${playBtnClicks}`);
  assert(!h.video.paused, "New video must start playing after Stage 2 fallback");

  h.advanceTime(2000);
  for (let i = 0; i < 10; i++) h.tick();
  assert(playBtnClicks === 1, "Play button must never be clicked a second time once playing");
});

// --- Test 23: 5-Second Check Never Clicks When Button Is Set to "Replay" ---
runTest('Scenario 23: 5-second Play-button check never clicks when button shows "Replay"', () => {
  const h = createTestHarness({ duration: 500, currentTime: 0, isAd: false });
  let playBtnClicks = 0;
  h.player.classList.add("ended-mode");
  h.video.paused = true;
  h.video.ended = true;

  const playButtonMock = {
    style: {},
    textContent: "",
    getAttribute: () => "Replay",
    click() {
      playBtnClicks++;
    }
  };
  const origPlayerQs = h.player.querySelector.bind(h.player);
  h.player.querySelector = (sel) => {
    if (sel.includes("ytp-play-button")) return playButtonMock;
    return origPlayerQs(sel);
  };

  h.advanceTime(6000);
  for (let i = 0; i < 10; i++) h.tick();
  assert(playBtnClicks === 0, "5s check must NEVER click Replay on an ended video");
});

// --- Test 24: Manual User Pause via Space / K Prevents 5-Second Auto-Play Click ---
runTest("Scenario 24: Manual user pause (Space / K key) is respected and never overridden", () => {
  const h = createTestHarness({ duration: 600, currentTime: 0, isAd: false });
  let playBtnClicks = 0;
  const playButtonMock = {
    style: {},
    textContent: "",
    getAttribute: () => "Play (k)",
    click() {
      playBtnClicks++;
    }
  };
  const origPlayerQs = h.player.querySelector.bind(h.player);
  h.player.querySelector = (sel) => {
    if (sel.includes("ytp-play-button")) return playButtonMock;
    return origPlayerQs(sel);
  };

  h.tick();
  assert(!h.video.paused, "Video starts playing initially");

  h.advanceTime(4200);
  h.emitDoc("keydown", { key: " ", isTrusted: true, target: { tagName: "DIV" } });
  h.video.pause();
  h.player.classList.add("paused-mode");

  h.advanceTime(1500);
  for (let i = 0; i < 10; i++) h.tick();

  assert(playBtnClicks === 0, "5s check must not click Play after manual user pause");
  assert(h.video.paused === true, "Video must remain paused when paused manually by user");
});

// --- Test 25: Stale Dutch data-title-no-tooltip="Afspelen" With Live aria-label="Pauzeren (k)" ---
runTest('Scenario 25: Live aria-label="Pauzeren (k)" wins over stale data-title-no-tooltip="Afspelen"', () => {
  const h = createTestHarness({ duration: 600, currentTime: 0.15, isAd: false });
  let playBtnClicks = 0;
  let currentPlayerState = -1;

  h.contextWindow.location.href = "https://www.youtube.com/watch?v=vidDutch5555";
  h.emitDoc("yt-navigate-finish");
  h.video.paused = true;
  h.player.getPlayerState = () => currentPlayerState;

  const playButtonMock = {
    style: {},
    textContent: "",
    getAttribute: (attr) => {
      if (attr === "data-title-no-tooltip") return "Afspelen";
      if (attr === "aria-label") return "Pauzeren (k)";
      return null;
    },
    click() {
      playBtnClicks++;
    }
  };
  const origPlayerQs = h.player.querySelector.bind(h.player);
  h.player.querySelector = (sel) => {
    if (sel.includes("ytp-play-button")) return playButtonMock;
    return origPlayerQs(sel);
  };

  h.advanceTime(5500);
  for (let i = 0; i < 8; i++) h.tick();
  assert(playBtnClicks === 0, "UNSTARTED (-1) loading stream must never receive toggle button click");

  currentPlayerState = 2;
  h.player.classList.add("paused-mode");
  for (let i = 0; i < 8; i++) h.tick();
  assert(playBtnClicks === 0, 'Live aria-label="Pauzeren (k)" must prevent clicking Pause');
});

// --- Test 26: REAL FIREFOX 1-IN-2 REGRESSION TEST (Stateful cancelPlayback Pauses #movie_player Until playVideo()) ---
runTest("Scenario 26 [CRITICAL]: Real Firefox Pre-Roll Ad where cancelPlayback() pauses #movie_player & holds 15s ad buffer resumes 600s main video immediately!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600,
    exposeWrappedJSObject: true,
    realisticStatefulCancelPlayback: true
  });

  // Tick 1 & 2: Pre-roll ad is cancelled via wrappedJSObject.cancelPlayback() -> pauses #movie_player with dead 15s ended buffer;
  // v2.2.0 MUST call playVideo() to swap to the 600s main video, unmute, and start playing!
  h.tick();
  h.tick();
  h.tick();

  assert(h.stats.cancelPlaybackCalls >= 1, "Pre-roll ad must be aborted via cancelPlayback()");
  assert(h.stats.injectedPlayVideoCalls >= 1, "playVideo() MUST be called after cancelPlayback() to unpause #movie_player!");
  assert(h.video.duration === 600, `Expected main 600s stream to mount via playVideo(), got duration=${h.video.duration}`);
  assert(!h.video.paused && !h.video.ended, "600s main video MUST be actively playing (NOT stuck on Pause at 0:00!)");
  assert(!h.video.muted, "Main 600s video audio MUST be unmuted after pre-roll cancel");
  assert(h.video.playbackRate === 1, "Main 600s video playbackRate MUST be 1x");
});

// --- Test 27: CHROMIUM / EDGE MODE (No wrappedJSObject — Pure MV3 world:MAIN CustomEvent Bridge) ---
runTest("Scenario 27 [CRITICAL]: Chromium/Edge (no wrappedJSObject) kills Pre-Roll Ad & resumes 600s main video via CSP-proof world:MAIN bridge!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600,
    exposeWrappedJSObject: false,
    realisticStatefulCancelPlayback: true
  });

  h.tick();
  h.tick();
  h.tick();

  assert(h.stats.cancelPlaybackCalls >= 1, "Main-World bridge must execute cancelPlayback() without inline <script>");
  assert(h.stats.injectedPlayVideoCalls >= 1, "Main-World bridge must execute playVideo() to resume playback");
  assert(h.video.duration === 600 && !h.video.paused && !h.video.muted, "Main 600s video must play unmuted in Chromium mode");
});

// --- Test 28: Manifest Hygiene & JSDoc Function Tooltip Coverage Check ---
runTest("Scenario 28: Manifest has 0 Firefox warnings, clean folders, and 100% JSDoc hover tooltip coverage", () => {
  assert(!("key" in manifest), 'Firefox manifest.json must NOT contain Chromium-only "key" property');
  assert(
    typeof manifest.description === "string" && manifest.description.length > 0 && manifest.description.length <= 132,
    `manifest.description must be 1..132 chars (passes both Firefox AMO 250-char and Chrome Web Store 132-char limits; got ${manifest.description ? manifest.description.length : 0})`
  );
  assert(fs.existsSync(path.join(extRoot, "README.md")), "Human README.md developer guide must exist");
  assert(!fs.existsSync(path.join(extRoot, "content.js")), "Monolithic content.js must be removed");

  const rootArchives = fs.readdirSync(extRoot).filter((n) => n.endsWith(".zip") || n.endsWith(".xpi"));
  assert(rootArchives.length === 0, `Root extension folder must contain 0 .zip/.xpi files (found: ${rootArchives.join(", ")})`);

  for (const rel of ["background.js", "popup.js", ...mainWorldEntry.js, ...isolatedEntry.js]) {
    const src = fs.readFileSync(path.join(extRoot, rel), "utf8");
    assert(
      src.includes("WHAT THIS FILE DOES") || src.includes("WHAT THIS FILE CONTROLS"),
      `${rel} must include a plain-English header banner`
    );

    // Verify every named function declaration has a preceding /** ... */ JSDoc tooltip block
    const lines = src.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const m = lines[i].match(/^\s*(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(/);
      if (m) {
        const fnName = m[1];
        const prevWindow = lines.slice(Math.max(0, i - 6), i).join("\n");
        assert(
          prevWindow.includes("*/"),
          `Function '${fnName}' in ${rel}:${i + 1} is missing a JSDoc hover tooltip (/** ... */)!`
        );
      }
    }
  }
});

// --- Test 29: ASYNC 250ms AD-POD TEARDOWN DELAY AFTER cancelPlayback() ---
runTest("Scenario 29 [CRITICAL]: When YouTube ignores playVideo() for 250ms while tearing down a cancelled Pre-Roll Ad, recovery retries playVideo() and starts main video!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600,
    exposeWrappedJSObject: true,
    realisticStatefulCancelPlayback: true,
    cancelTeardownDelayMs: 250
  });

  // t = 0ms: cancelPlayback() kills ad, immediate playVideo() is ignored during 250ms teardown
  h.tick();
  assert(h.video.paused === true && h.video.duration === 15, "During 250ms teardown, #movie_player is still paused on dead 15s ad buffer");

  // t = 100ms & 200ms: still tearing down
  h.advanceTime(100);
  h.tick();
  h.advanceTime(100);
  h.tick();

  // t = 300ms (>= 250ms): post-ad recovery retries playVideo() -> mounts 600s main stream, unmutes, and plays!
  h.advanceTime(100);
  h.tick();

  assert(h.video.duration === 600, `Expected 600s main stream after 250ms teardown, got ${h.video.duration}`);
  assert(!h.video.paused && !h.video.ended, "600s main video must start playing automatically after async ad teardown");
  assert(!h.video.muted, "600s main video must be unmuted once main stream mounts");
  assert(h.video.playbackRate === 1, "600s main video must play at 1x speed");
});

// --- Test 30: BLACK-SCREEN AD AUDIO REGRESSION TEST (playVideo() Must NEVER Fire While .ad-showing Is Active!) ---
runTest("Scenario 30 [CRITICAL]: Never calls playVideo() while .ad-showing is still active (preventing ad un-cancel & black-screen ad audio!)", () => {
  const h = createTestHarness({
    duration: 20,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600,
    playVideoDuringAdUncancelsAndUnmutes: true
  });

  // Ad stays in .ad-showing across initial tick (async cancelPlayback or DAI pre-roll)
  h.tick();
  assert(!h.stats.adRestartedByPlayVideo, "playVideo() must NEVER be called while .ad-showing is still active!");
  assert(h.video.muted === true, "Ad audio must stay 100% muted");
  assert(h.video.currentTime >= 19.8, `Ad must jump straight to end (got ${h.video.currentTime})`);

  // Even if YouTube internally tries to unmute <video> mid-ad, volumechange lock re-mutes in 0ms!
  h.video.muted = false;
  h.video.emitVideoEvent("volumechange");
  assert(h.video.muted === true, "0ms volumechange lock must immediately block YouTube from unmuting an active ad!");

  // Ad finishes, main 600s video mounts paused -> NOW playVideo() fires and unmutes cleanly!
  h.player.classList.delete("ad-showing");
  h.player.hasAdText = false;
  h.video.duration = 600;
  h.video.currentTime = 0;
  h.video.ended = false;
  h.video.paused = true;
  h.tick();

  assert(!h.video.paused, "600s main video must start playing once .ad-showing clears");
  assert(!h.video.muted, "600s main video must unmute cleanly once .ad-showing clears");
});

// --- Test 31: STUBBORN DAI PRE-ROLL AD RESETTING currentTime TO 0 MID-AD (No Single-Shot Seek Lockout!) ---
runTest("Scenario 31 [CRITICAL]: Stubborn Pre-Roll Ad that resets currentTime=0 & unmutes on buffer load is immediately re-muted and re-sought to end!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600,
    playVideoDuringAdUncancelsAndUnmutes: true
  });

  // Tick 1: seeks to 14.95s
  h.tick();
  assert(h.video.currentTime >= 14.9 && h.video.muted === true, "Initial seek to 14.95s & mute");

  // Simulate YouTube's DAI ad player resetting currentTime back to 0.05s with the SAME 15s duration & unmuting!
  h.video._currentTime = 0.05;
  h.video.ended = false;
  h.video.playbackRate = 1;
  h.video.muted = false;
  h.video.emitVideoEvent("volumechange");
  assert(h.video.muted === true, "volumechange listener must re-mute in 0ms");

  // Tick 2: MUST re-seek back to 14.95s (never locked out by previous 15s seek!) and cross 15.0s!
  h.tick();
  assert(h.video.currentTime >= 15.0 && h.video.ended === true, `Stubborn ad must re-seek and finish (got currentTime=${h.video.currentTime})`);
});

// --- Test 32: STRICT START -> MIDDLE -> END PHASE ISOLATION & FIREFOX XRAY READ-ONLY HISTORY ---
runTest("Scenario 32 [CRITICAL]: Phase Classifier routes START (0-3s), MIDDLE (>3s), and END (100%) strictly to isolated handlers under read-only Firefox Xray history!", () => {
  const h = createTestHarness({
    duration: 600,
    currentTime: 0,
    isAd: false,
    authoritativeMainDuration: 600
  });

  // Verify Firefox Xray read-only history did NOT crash 01-shared-state.js!
  assert(Boolean(h.contextWindow.SpectraGuard), "window.SpectraGuard must initialize cleanly under strict Firefox Xray read-only history!");
  assert(Boolean(h.contextWindow.SpectraPhaseStart && h.contextWindow.SpectraPhaseMiddle && h.contextWindow.SpectraPhaseEnd), "All 3 isolated phase handlers (04, 05, 06) must be loaded");

  let startCalls = 0;
  let middleCalls = 0;
  let endCalls = 0;

  const origStart = h.contextWindow.SpectraPhaseStart.handleStartPhase;
  const origMiddle = h.contextWindow.SpectraPhaseMiddle.handleMiddlePhase;
  const origEnd = h.contextWindow.SpectraPhaseEnd.handleEndPhase;

  h.contextWindow.SpectraPhaseStart.handleStartPhase = (ctx) => { startCalls++; return origStart(ctx); };
  h.contextWindow.SpectraPhaseMiddle.handleMiddlePhase = (ctx) => { middleCalls++; return origMiddle(ctx); };
  h.contextWindow.SpectraPhaseEnd.handleEndPhase = (ctx) => { endCalls++; return origEnd(ctx); };

  // 1. At 0:00 -> MUST route strictly to START only
  h.tick();
  assert(startCalls >= 1 && middleCalls === 0 && endCalls === 0, `At 0:00 expected START only (got S=${startCalls}, M=${middleCalls}, E=${endCalls})`);

  // 2. Advance past 3.0s (e.g. 45s) -> MUST route strictly to MIDDLE only
  const sBeforeMid = startCalls;
  h.video.currentTime = 45;
  h.video.paused = false;
  h.tick();
  assert(middleCalls >= 1 && startCalls === sBeforeMid && endCalls === 0, `At 45s expected MIDDLE only (got S=${startCalls}, M=${middleCalls}, E=${endCalls})`);

  // 3. Advance to 600/600s -> MUST route strictly to END only
  const mBeforeEnd = middleCalls;
  h.video.currentTime = 600;
  h.video.ended = true;
  h.video.paused = true;
  h.tick();
  assert(endCalls >= 1 && middleCalls === mBeforeEnd, `At 600/600s expected END only (got S=${startCalls}, M=${middleCalls}, E=${endCalls})`);
});

// --- Test 33: LIVE DIAGNOSTIC SESSION FLIGHT RECORDER + FLOATING CORNER PILL + BOOKMARK ---
runTest("Scenario 33 [CRITICAL]: Session Flight Recorder shows floating pill while recording, captures Phase/Ad/Bookmark/Anomaly events, and cleans up on Stop!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600
  });

  // Before recording: NO floating pill!
  assert(!h.appendedRootNodes.some((n) => n && n.id === "spectra-rec-pill"), "Floating REC pill must NOT appear when not recording");

  // Start recording session
  h.sendRuntimeMessage({ type: "diag_session_state", active: true, startedAtMs: Date.now() });
  assert(h.appendedRootNodes.some((n) => n && n.id === "spectra-rec-pill"), "Floating REC pill MUST appear when recording is active");

  // Run an ad tick, advance >1.5s to trigger auto-anomaly, and stamp a user bookmark!
  h.tick();
  h.advanceTime(1700);
  h.tick();
  h.sendRuntimeMessage({ type: "diag_mark_issue", note: "User spotted black screen test" });

  // Verify flushed append_diag_events batches contain AD_DETECTED, ANOMALY_AUTO_DETECTED, and USER_BOOKMARK!
  const appendedEvents = h.runtimeSentMessages
    .filter((m) => m && m.type === "append_diag_events" && Array.isArray(m.events))
    .flatMap((m) => m.events);

  assert(appendedEvents.some((e) => e.eventType === "AD_DETECTED" && e.phase === "START"), "Recorder must capture START AD_DETECTED");
  assert(appendedEvents.some((e) => e.eventType === "ANOMALY_AUTO_DETECTED" && e.action === "ad_stuck_over_1500ms"), "Recorder must auto-flag ad_stuck_over_1500ms anomaly");
  assert(appendedEvents.some((e) => e.eventType === "USER_BOOKMARK" && e.action.includes("black screen")), "Recorder must capture USER_BOOKMARK");

  // Stop recording -> floating pill MUST disappear cleanly!
  h.sendRuntimeMessage({ type: "diag_session_state", active: false, startedAtMs: 0 });
  assert(!h.appendedRootNodes.some((n) => n && n.id === "spectra-rec-pill"), "Floating REC pill MUST vanish when recording stops");
});

// --- Test 34: REAL HTML5 GETTER-ONLY DOM DESCRIPTORS (Catches `video.dataset =` & `card.dataset =` Strict-Mode Bugs!) ---
runTest("Scenario 34 [CRITICAL]: Strict HTML5 getter-only DOM properties (video.dataset, player.classList, card.dataset) throw on assignment and produce ZERO engine errors!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600
  });

  // Prove the harness itself strictly enforces HTML5 getter-only `dataset` (just like Firefox 162!)
  let threwOnDatasetAssign = false;
  try {
    (function () {
      "use strict";
      h.video.dataset = {};
    })();
  } catch (err) {
    threwOnDatasetAssign = err instanceof TypeError;
  }
  assert(threwOnDatasetAssign, "Test harness MUST throw TypeError on strict-mode `video.dataset = ...`!");

  h.tick();
  const health = h.contextWindow.SpectraYouTubeCore.getEngineHealth();
  assert(health.engineTickCount >= 1, `Engine must run cleanly (ticks=${health.engineTickCount})`);
  assert(health.lastEngineError === "", `Engine must record ZERO strict-mode errors (got: ${health.lastEngineError})`);
  assert(h.video.muted === true, "START Pre-Roll Ad must mute cleanly under real HTML5 getter-only DOM");
});

// --- Test 35: START PRE-ROLL AD WITH NaN DURATION AT 0:00 (Instant 0ms Mute & Cancel Before Metadata Loads!) ---
runTest("Scenario 35 [CRITICAL]: START Pre-Roll Ad with video.duration === NaN at 0:00 IMMEDIATELY mutes, hides frames, and calls skipAd()/cancelPlayback()!", () => {
  const h = createTestHarness({
    duration: NaN,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    hasSkipButton: true,
    authoritativeMainDuration: 600,
    realisticStatefulCancelPlayback: false
  });

  // Tick 1: duration is STILL NaN (buffering first 100ms of Pre-Roll Ad)
  h.tick();
  assert(h.video.muted === true, "START Pre-Roll Ad MUST mute immediately even when video.duration is still NaN!");
  assert(h.contextWindow.SpectraGuard.state.activeAdAudioLock === true, "0ms activeAdAudioLock MUST engage during NaN Pre-Roll Ad!");
  assert(h.rootAttributes["data-spectra-ad-active"] === "1", "Ad frame hiding attribute MUST be active during NaN Pre-Roll Ad!");
  assert(h.stats.cancelPlaybackCalls >= 1 || h.stats.injectedSkipAdCalls >= 1, "skipAd()/cancelPlayback() must fire immediately while duration is NaN!");
  assert(h.stats.skipClicks >= 1, "Skip button must be clicked while duration is NaN!");
  assert(h.contextWindow.SpectraYouTubeCore.getEngineHealth().lastEngineError === "", "No NaN seek exception allowed");

  // Tick 2: duration finishes loading as 15s ad -> immediately seeks to 14.95s!
  h.video.duration = 15;
  h.tick();
  assert(h.video.currentTime >= 14.9, `Once duration becomes finite (15s), START must seek to end (got ${h.video.currentTime})`);

  // Tick 3: ad clears, main 600s video mounts -> unmutes and plays cleanly!
  h.player.classList.delete("ad-showing");
  h.player.hasAdText = false;
  h.player.hasSkipButton = false;
  h.video.duration = 600;
  h.video.currentTime = 0;
  h.video.ended = false;
  h.video.paused = true;
  h.tick();
  assert(h.video.muted === false, "Main video must unmute cleanly once Pre-Roll Ad clears");
  assert(h.video.paused === false, "Main video must start playing cleanly once Pre-Roll Ad clears");
});

// --- Test 36: START DOUBLE PRE-ROLL AD POD (Ad 1 -> 1-Tick Ended Gap -> Ad 2 -> Main Video: ZERO Audio Leak!) ---
runTest("Scenario 36 [CRITICAL]: Double START Pre-Roll Ad Pod keeps audio 100% muted across 1-tick ended gap between Ad 1 and Ad 2, then unmutes on Main Video!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: null // Real YouTube during Pre-Roll: player.getDuration() returns 15s (the ad duration)!
  });

  // Tick 1: Ad 1 (15s) gets muted & fast-forwarded to ended
  h.tick();
  assert(h.video.muted === true, "Ad 1 must be muted");

  // Simulate 1-tick inter-ad gap: .ad-showing flickers OFF while Ad 1 buffer is still ended (`video.ended === true`)
  h.player.classList.delete("ad-showing");
  h.player.hasAdText = false;
  h.video.ended = true;
  h.video.paused = true;
  h.tick();
  assert(h.video.muted === true, "MUST stay muted during 1-tick ended gap between Ad 1 and Ad 2 (zero audio bleed!)");

  // Ad 2 (20s) mounts!
  h.player.classList.add("ad-showing");
  h.player.hasAdText = true;
  h.video.duration = 20;
  h.video._currentTime = 0;
  h.video.ended = false;
  h.video.paused = false;
  h.tick();
  assert(h.video.muted === true, "Ad 2 must stay 100% muted");
  assert(h.video.currentTime >= 19.9, `Ad 2 must jump straight to end (got ${h.video.currentTime})`);

  // Ad 2 finishes -> real 600s main video mounts (`video.ended === false`) -> unmutes & plays immediately!
  h.player.classList.delete("ad-showing");
  h.player.hasAdText = false;
  h.video.duration = 600;
  h.video._currentTime = 0;
  h.video.ended = false;
  h.video.paused = true;
  h.tick();
  assert(h.video.muted === false, "600s main video must unmute immediately once real video mounts");
  assert(h.video.paused === false, "600s main video must play immediately");
});

// --- Test 37: START <1ms MUTATION OBSERVER REACTION + AD CLICK NEVER POISONS MANUAL PAUSE ---
runTest("Scenario 37 [CRITICAL]: START MutationObserver kills .ad-showing in <1ms before interval ticks AND clicking video during an ad never poisons manual pause!", () => {
  const h = createTestHarness({
    duration: 600,
    currentTime: 0,
    isAd: false,
    authoritativeMainDuration: 600
  });

  // First tick registers the START MutationObserver on #movie_player
  h.tick();

  // Now YouTube injects .ad-showing mid-interval (NO h.tick() called!)
  h.video.duration = 15;
  h.video._currentTime = 0;
  h.video.paused = false;
  h.video.muted = false;
  h.player.classList.add("ad-showing");

  // Simulate browser MutationObserver microtask (<1ms reaction!)
  h.flushMutations();
  assert(h.video.muted === true, "START MutationObserver MUST mute Pre-Roll Ad in <1ms before 100ms interval fires!");
  assert(h.stats.cancelPlaybackCalls >= 1, "START MutationObserver MUST trigger cancelPlayback() in <1ms!");

  // Clicking on the video while .ad-showing is active must NOT poison userManuallyPausedVideoKey!
  h.emitDoc("pointerdown", { isTrusted: true, target: { tagName: "VIDEO", closest: () => null } });
  assert(
    !h.contextWindow.SpectraGuard.didUserManuallyPauseCurrentVideo(),
    "Clicking video during an active Pre-Roll Ad MUST NOT mark the main video as manually paused!"
  );
});

// --- Test 38: FLIGHT RECORDER LIVE BOOKMARK TELEMETRY + ENGINE EXCEPTION CAPTURE ---
runTest("Scenario 38 [CRITICAL]: Flight Recorder USER_BOOKMARK reads live player telemetry and recordEngineException logs ANOMALY_AUTO_DETECTED!", () => {
  const h = createTestHarness({
    duration: 15,
    currentTime: 0,
    isAd: true,
    hasAdText: true,
    authoritativeMainDuration: 600
  });

  h.sendRuntimeMessage({ type: "diag_session_state", active: true, startedAtMs: Date.now() });

  // Even BEFORE any 100ms tick has run, clicking "Mark Issue" MUST read live #movie_player & <video> state!
  h.sendRuntimeMessage({ type: "diag_mark_issue", note: "Immediate pre-tick bookmark" });

  // Simulate an internal engine exception -> MUST log ANOMALY_AUTO_DETECTED: engine_exception!
  h.contextWindow.SpectraYouTubeCore.recordEngineException("testHook", new TypeError("simulated DOM error"));

  const appendedEvents = h.runtimeSentMessages
    .filter((m) => m && m.type === "append_diag_events" && Array.isArray(m.events))
    .flatMap((m) => m.events);

  const bm = appendedEvents.find((e) => e.eventType === "USER_BOOKMARK");
  assert(Boolean(bm), "Live USER_BOOKMARK must be captured");
  assert(bm.phase === "START" && bm.details.isAd === true, `Live bookmark must report START + isAd=true even pre-tick (got phase=${bm.phase}, isAd=${bm.details.isAd})`);
  assert(bm.details.dur === 15 && bm.details.videoReadyState === 4, `Live bookmark must include dur=15 and videoReadyState=4 (got dur=${bm.details.dur}, rs=${bm.details.videoReadyState})`);

  const ex = appendedEvents.find((e) => e.eventType === "ANOMALY_AUTO_DETECTED" && e.action === "engine_exception");
  assert(Boolean(ex) && String(ex.details.message).includes("simulated DOM error"), "Engine exceptions MUST be captured as ANOMALY_AUTO_DETECTED: engine_exception!");
});

console.log("\n---------------------------------------------------------------------");
console.log(` Results: ${passedCount} Passed, ${failedCount} Failed`);
console.log("=====================================================================\n");

if (failedCount > 0) process.exit(1);
