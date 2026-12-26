# 🛡️ Spectra Browser Guard & YouTube AdShield (`v2.6.5`) — Human Developer Guide

Welcome! You **never** need to open or edit inside a `.zip` file. Everything in this folder is organized into small, isolated, single-responsibility files, and **every single function** has a `/** ... */` JSDoc tooltip so hovering over any function in VS Code explains exactly what it does.

---

## 📁 Folder & File Map (Strict `START` / `MIDDLE` / `END` Isolation)

```text
extensions/spectra-browser-guard/
├── manifest.json                          # 👈 Select THIS file in Firefox about:debugging for live editing!
├── README.md                              # This guide
├── background.js                          # Network ad-request blocker, Native Messaging bridge & Session Recorder hub
├── content.css                            # Pure CSS hider for YouTube homepage/feed ad slots & ad video frames
├── popup.html / popup.js                  # Toolbar popup window (pickers, toggles, & Record Diagnostic Session)
├── rules.json                             # Static declarativeNetRequest ruleset container
├── icons/                                 # Extension icons (16, 32, 48, 128 px)
├── content/                               # 9 clean, strictly separated modules (every function has hover tooltips!):
│   ├── 01-shared-state.js                 # Settings, URL/@Creator parsers, manual-pause tracker (0 Xray mutations!)
│   ├── 02-youtube-main-world.js           # CSP-proof Main-World bridge to YouTube's #movie_player API
│   ├── 03-youtube-phase-detector.js       # Read-only Phase Classifier: IDLE / START / MIDDLE / END + Master Router
│   ├── 04-phase-start-handler.js          # ONLY START (0:00 - 0:03): Pre-Roll Ads, post-ad Play resume & 5s Watchdog
│   ├── 05-phase-middle-handler.js         # ONLY MIDDLE (0:03 - End-2s): Isolated Mid-Roll Ads & mid-video resume
│   ├── 06-phase-end-handler.js            # ONLY END (100% finished): Gentle Post-Roll skip & Smart Autoplay Skip
│   ├── 07-page-and-creator-blocker.js     # ONLY Website blocks, Shorts blocker, @Creator hiding & AI CSS rules
│   ├── 08-picker-and-ai-investigator.js   # ONLY Interactive Zuignap picker, @Creator picker & AI DOM Investigator
│   └── 09-session-recorder.js             # ONLY Diagnostic Flight Recorder + floating `🔴 REC | 🚩 Mark Issue | ⏹️ Stop` pill
├── dist/                                  # Packaged output archives ONLY (never edit inside here!)
│   ├── spectra-browser-guard-signed-v2.0.2.xpi
│   └── spectra-browser-guard-v2.6.5-amo.zip
├── scripts/
│   └── build-amo-zip.ps1                  # 1-click script to build dist/spectra-browser-guard-v2.6.5-amo.zip
└── tests/
    └── test-youtube-engine.js             # Strict Firefox Xray + CSP + Phase Engine + Recorder automated test suite
```

---

## ⚡ How to Edit & Test Live in Firefox (No `.zip` Needed!)

1. Open Firefox and go to: `about:debugging#/runtime/this-firefox`
2. Click **"Load Temporary Add-on..."** (*Tijdelijke add-on laden...*)
3. Select **`manifest.json`** right here in `extensions\spectra-browser-guard\manifest.json` (**do NOT select a `.zip` file!**)
4. Click the Spectra shield icon in Firefox's toolbar once: if Firefox hasn't granted website access yet, click **"⚡ CLICK TO ALLOW YOUTUBE & ALL WEBSITES"** (if Firefox already remembers the permission on your PC, that magenta warning hides automatically and shows **`✓ YouTube & All Websites Access Active`** instead!).
5. Edit any `.js` file directly in VS Code, save it, click **"Reload"** (*Opnieuw laden*) in `about:debugging`, and refresh your YouTube tab!

---

## 🔴 How to Record a Diagnostic Session (Flight Recorder)

1. Click the Spectra shield icon in Firefox and click **`🔴 RECORD DIAGNOSTIC SESSION`**.
2. A compact floating marker pill (`● REC 00:00 | 🚩 Mark Issue | ⏹️ Stop`) appears in the bottom-right corner so you can watch multiple YouTube videos naturally.
3. If an ad freezes, plays sound, or pauses at start, click **`🚩 Mark Issue`** right away to bookmark that exact millisecond!
4. When done, click **`⏹️ Stop`** (on the floating pill or in the toolbar popup). Your full diagnostic log is saved automatically into **SpectraNetworkManager $\rightarrow$ Browser Guard $\rightarrow$ 📼 Recorded Sessions**, where you can inspect the timeline, click **`🤖 Analyze with Spectra AI`**, or click **`📋 Copy Report for AI / Antigravity`**!

---

## 🧪 Running Tests & Building the Mozilla AMO `.zip`

```powershell
node .\tests\test-youtube-engine.js
powershell -ExecutionPolicy Bypass -File .\scripts\build-amo-zip.ps1
```
