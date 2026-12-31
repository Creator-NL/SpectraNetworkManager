# 🧪 SpectraNetworkManager v2.7.0 — Complete Testing & Verification Guide

Welcome! This hands-on guide walks through every major feature in **SpectraNetworkManager v2.7.0** and shows practical ways to test each one safely on your Windows PC and non-RTX laptops.

> **Important Prerequisite:** Many network features (Strict Mode, Windows Filtering Platform Event `5157` auditing, Controlled Uninstall Air-Gap blackout, raw packet capture, DNS Sinkhole port 53 binding, Geo-Fence Windows Firewall rules, and Upload/Download Traffic Limiting) require Administrator privileges. Launch `SpectraNetworkManager` as Administrator (or click the **`ADMINISTRATOR`** switch in the top-right header) before testing.

---

## 📑 Table of Contents
1. [Installation, Clean Install & Integrity Check](#1-installation-clean-install--integrity-check)
2. [Strict Mode Command Center (`⏱ This Session`, Live Auditing & Outbound Attempt History Investigator)](#2-strict-mode-command-center-v270)
3. [Controlled Uninstall Suite (`Programs` → `🧹 Controlled Uninstall`)](#3-controlled-uninstall-suite-v270)
4. [Interactive DNS Tab & Modeless Floating Popups](#4-interactive-dns-tab--modeless-floating-popups-v270)
5. [Dark UX Overhaul, Window Chrome Modes & Keyboard Shortcuts](#5-dark-ux-overhaul-window-chrome-modes--keyboard-shortcuts-v270)
6. [Autonomous AI Sentinel, Memory Shield & Learned Knowledge](#6-autonomous-ai-sentinel-memory-shield--learned-knowledge)
7. [Automated Threat Hunting Triggers (`🎯 Threat Hunting`)](#7-automated-threat-hunting-triggers)
8. [Minimal / Training Mode (`0-VRAM` & `1B-Only`) & 2-Step Sentinel](#8-minimal--training-mode-0-vram--1b-only--2-step-sentinel)
9. [Network Prompt WHOIS & `✨ Investigate AI` Escalation](#9-network-prompt-whois--investigate-ai-escalation)
10. [Traffic Limiter (`Upload` + `Download`) & Grouped Tabs](#10-traffic-limiter-upload--download--grouped-tabs)
11. [Wireshark-Grade Packet Forensics (`Follow TCP`, `Latency/Ladder`, `Carve Files`, `TLS Decrypt`, `SMB/SQL/VoIP`)](#11-wireshark-grade-packet-forensics)
12. [Browser Guard (`v2.6.5`), Non-RTX CPU AI & Controlled Install](#12-browser-guard-non-rtx-cpu-ai--controlled-install)
13. [Running the Automated Test Suites](#13-running-the-automated-test-suites)

---

## 1. Installation, Clean Install & Integrity Check

### Release Artifacts (`v2.7.0`)
- **Windows Installer:** `installer\output\SpectraNetworkManager-v2.7.0-Setup.exe`
  - SHA-256: `C59F4256BEA8A950EB1C1763D7831A1F6CDA1910D8F985E70AF182B638F9A44E`
- **Portable Archive:** `installer\output\SpectraNetworkManager-v2.7.0-Portable.zip`
  - SHA-256: `2C86610C1397FCA428A41BD07E674485F58CB5CDDA542C5ABD3C2B69E8ED4F38`
- **Mozilla-Signed Firefox Extension (`v2.6.5`):** `extensions\spectra-browser-guard\dist\4f3218a9228640cd957b-2.6.5.xpi` *(SHA-256: `A566CD54BA380A05838F737507F31196A21CD8FC0C183FBE28A118D0482C0C26` — bundled inside both Setup.exe & Portable.zip for 1-click offline install!)*

### Test Steps
1. Optionally verify the checksum in PowerShell:
   ```powershell
   Get-FileHash .\installer\output\SpectraNetworkManager-v2.7.0-Setup.exe -Algorithm SHA256
   ```
2. Run `SpectraNetworkManager-v2.7.0-Setup.exe`:
   - For a normal upgrade, leave **Clean Install** unchecked so your rules, blocklists, Strict Mode outbound history, and Sentinel baselines are preserved.
   - To start fresh, check the optional **Clean Install** task in the wizard to wipe previous local config/databases cleanly (downloaded `.gguf` AI models are preserved).
3. Launch SpectraNetworkManager as Administrator and verify **`Quick Start`**, **`Keyboard Shortcuts`**, **`Window Header Mode`**, and **`Check for Update`** are accessible from the **`⚙️ Settings`** dropdown.

---

## 2. Strict Mode Command Center (`v2.7.0`)

Open the **`🔒 Strict mode`** tab (as Administrator):

### A. Live Blocked-Connection Auditing Toggle
1. Check the live status pill next to the auditing button (**`🟢 Auditing: ON`** or **`⚪ Auditing: OFF`**).
2. Click **`Enable blocked-connection auditing`** ➔ confirm the button dynamically flips to **`Disable blocked-connection auditing`** and the pill turns **`🟢 Auditing: ON`**.
3. If Strict Mode is active and you click Disable, confirm the safety warning explains that Event `5157` auditing is required for Strict Mode prompts and Outbound History.

### B. `⏱ This Session` & Quick Timed Allow (`15m` / `30m` / `1h` / `2h`)
1. Enable **Strict Mode** (confirm within the 60-second safety rollback window) and ensure **Ask about new programs** is enabled.
2. Launch an undecided browser or app (e.g. `firefox.exe`) and wait for the **Network Prompt** toast / inline Ask bar.
3. Click **`⏱ This Session`** (or click the **`▾`** dropdown next to it to pick `15m`, `30m`, `1h`, or `2h`):
   - Confirm the app immediately connects and appears in **`⏱ ACTIVE TEMPORARY ALLOWS`** on the left side of the Strict Mode tab.
   - Close all windows of that app ➔ confirm `This Session` automatically revokes within **~2–3 seconds** and removes its temporary Windows Firewall rule!
   - Re-launch the app (or click **`✕ Revoke`** manually while it is open) ➔ confirm outbound access stops immediately **and** a fresh **Network Prompt** pops up within ~1–2 seconds (even with Minimal Mode ON!).

### C. Resizable Outbound Attempt History & Deep Event Investigator
1. On the right half of the **`Strict mode`** tab, verify **`🛡️ OUTBOUND ATTEMPT HISTORY`**:
   - Toggle between **`📦 By Program`** (1 clean row per executable showing attempt count, unique remote endpoints, last target, signer, and live decision badge) and **`🕒 Timeline`** (chronological burst-coalesced events).
   - Click filter chips (`All`, `⚠️ Undecided`, `🚫 Blocked`, `⏱ Session`, `✔ Allowed`, `🔓 Unsigned`), type in the search box (`Ctrl+F`), click **`🔄 Sync Log`** (`F5`) to backfill recent Windows Security Log blocks, and test **`💾 CSV`** export.
2. Click any program/event row to inspect it in **`🔍 EVENT INVESTIGATOR`** below:
   - Verify live running state (`🟢 Running now` / `⚪ Not running`), Authenticode signer, file size/date, **SHA-256** (with copy button), Reverse DNS hostname, GeoIP/ASN, and live **WHOIS / RDAP** owner.
   - If the program tried multiple remote IPs, click different chips in **`ATTEMPTED DESTINATIONS`** and confirm the Destination & Threat Intel card updates per IP.
   - Test **`✨ Investigate AI`**, **`🔎 Full WHOIS`**, **`🛡️ VirusTotal (File)`**, **`🌐 VirusTotal (IP)`**, **`🚨 AbuseIPDB`**, **`🛰️ Shodan`**, **`📋 Copy Report`**, **`✔ Allow`**, **`⏱ This Session ▾`**, **`🚫 Block...`**, **`🧱 Block Remote IP`**, **`☣️ Quarantine...`**, **`↺ Forget`**, and **`📦 Programs Tab`**.
3. Restart SpectraNetworkManager ➔ confirm your Outbound Attempt History persists across restarts (`strict-outbound-history.json`).

---

## 3. Controlled Uninstall Suite (`v2.7.0`)

Open **`📦 Programs`** ➔ **`🧹 Controlled Uninstall`**:

1. Select any test application from the installed apps list (or pick a folder/executable manually) and inspect its discovered footprint (install path, Registry keys, services, scheduled tasks, startup hooks, running processes).
2. Review the 4 isolation modes:
   - **Full Air-Gap Internet Blackout** (drops 100% of outbound traffic for the uninstall duration with an automatic safety rollback timer & crash-recovery sidecar).
   - **App & Child-Tree Firewall Cage** (blocks only the uninstaller & target process tree).
   - **Zero-Execution Brute-Force Surgical Removal** (removes files, services, tasks, and Registry entries without ever running the vendor uninstaller).
   - **Monitor Only** (logs network/file activity without blocking).
3. Run a test uninstall on a disposable test program, inspect any caught phone-home attempts and leftover candidates, test **Sweep Selected Leftovers** into the **reversible Backup Vault**, and verify **Export HTML / JSON Report** + 1-click Vault Restore.

---

## 4. Interactive DNS Tab & Modeless Floating Popups (`v2.7.0`)

Open **`🛡️ DNS`** (with the DNS Sinkhole running):

1. Hover over any button, chip, checkbox, or setting (including **Restore System DNS**) to verify 100% plain-English tooltips.
2. Click each of the **7 metric chips** in the top bar:
   - **`Queries`**, **`🚫 Blocked`**, **`⚡ Cached`**, **`🌐 Forwarded`**, and **`⚠️ Failed`** filter the live log immediately (pulling from dedicated per-outcome 500-entry rings + SQLite history so rare failures never scroll away!).
   - Click **`🛡️ Domains on lists`** ➔ opens the floating **Active Blocklists & Custom Rules** popup (compact summary with **`Expand Deeper View`** and quick Domain Tester) that stays open while you click around other tabs.
   - Click **`💾 Cache`** ➔ opens the floating **Live DNS Memory Cache** popup showing cached domains, record types, remaining TTLs, hit rate, and 1-click Refresh / Flush Cache.

---

## 5. Dark UX Overhaul, Window Chrome Modes & Keyboard Shortcuts (`v2.7.0`)

1. **Window Header Modes (`Alt+B` or header switch button or `⚙️ Settings`):**
   - Verify the refined **Spectra shield emblem** + Biohazard Corp Cyan → Magenta → Purple `Spectra NetworkManager` title and native dark Windows titlebar on dialogs/popups.
   - Cycle across all 3 modes: **`Borderless`** (default), **`Auto-Hide Titlebar`** (hovers at top edge), and **`Standard Titlebar`**. Restart the app and confirm your chosen mode and window position/size persist cleanly.
2. **Global Shortcuts (Push-To-Talk `Insert` is never captured!):**
   - **`Ctrl+F`**: Focuses the active tab's search box (including Strict Mode Outbound History search).
   - **`F5`**: Refreshes/syncs the currently open tab.
   - **`F1`**: Opens the updated `v2.7.0` Interactive Section Tour for the active tab.
   - **`Alt+1` .. `Alt+9`, `Alt+0`**: Instant tab jump across all 10 tabs.
   - **`Esc`**: Closes open popups/inspectors or clears focused search text.
3. **Ergonomics:** Click bottom status bar counters to jump/filter directly, hover any DataGrid column header across any tab to see plain-English tooltips, and test quick filter chips on `Connections`, `Programs`, and `TV & Mobile`.

---

## 6. Autonomous AI Sentinel, Memory Shield & Learned Knowledge

Open **`🎯 Threat Hunting`** ➔ **`🤖 Autonomous AI Sentinel & Memory Shield`** and **`📚 Learned Knowledge & Review`**.

1. **Modes & Zero-VRAM Idle:**
   - Select **Protection Mode** (`Off`, `View Only`, `Learn Mode`, `Ask Mode`, `Assisted Guardian`, or `100% Autonomous`).
   - Confirm **`🖥️ AI THINKING CONSOLE`** shows transparent triage traces and **`VRAM: Idle Sleep`** when idle (`0 MB` VRAM).
   - Click **`⚡ Audit Active Background Apps`** to test live triage + **CommitManager RWX X-Ray**.
2. **Learned Knowledge & Review (`📚`):**
   - Filter by **`⚠ Needs Review / Queued`**, select an entry, and verify **`✔ Mark Reviewed`**, **`✔ Trust Program`**, **`⚠ Flag Suspicious`**, **`🔄 Reset & Re-Learn`**, **`🗑️ Remove Entry`**, and **`✨ AI Inspect`** all update the list immediately.
   - Click **`🧪 CommitManager`** (or open **`📊 SysMon`**) to inspect live CPU, RAM, and per-process GPU VRAM telemetry.

---

## 7. Automated Threat Hunting Triggers

Open the **`🎯 Threat Hunting`** tab (hover any badge, checkbox, preset, dropdown, or table for plain-English tooltips):

- **DGA Entropy Detector:** Test `cloudflare.com` (Safe) vs `qxrtmzwklpvn.top` (High Risk) in **Test Domain**, and optionally test live DNS Auto-Block with `nslookup qxrtmzwklpvn.top 127.0.0.1`.
- **C2 Beaconing Detector:** Lower Min Pulses to `4`, run 5 periodic TCP connects to `1.1.1.1:443` every 5 seconds in PowerShell, click **`🔄 Scan Now`**, and inspect cadence/jitter.
- **Geo-Fencing & ASN Blocker:** Test Country/ASN/CIDR rules in `Alert Only` or `Block`, click **`🌐 Identify Unknown Public IPs`**, and click **`🧱 Sync Geo Firewall Rules`**.

---

## 8. Minimal / Training Mode (`0-VRAM` & `1B-Only`) & 2-Step Sentinel

1. Click **`Minimal Mode`** in the top header to test **`0-VRAM`** vs **`Small 1B Model Only`**, and confirm manually toggling Minimal Mode OFF stays OFF reliably.
2. In **`Spectra AI`**, configure **2-Step Sentinel** (Step 1 Gatekeeper + Step 2 Specialist + sleep timer), save, restart, and switch User/Admin modes ➔ confirm settings persist without re-prompting.

---

## 9. Network Prompt WHOIS & `✨ Investigate AI` Escalation

1. Trigger a Network Prompt in Ask Mode or Strict Mode.
2. Verify both the inline top bar and floating toast display **WHOIS / Owner** intel (with **`🔍 WHOIS`** popup button), **`⏱ This Session | ▾`**, and **`✨ Investigate AI`** (which opens Spectra AI while keeping the top prompt active).

---

## 10. Traffic Limiter (`Upload` + `Download`) & Grouped Tabs

1. Verify the clean 10-tab layout (`Connections`, `Programs`, `SysMon`, `TV & Mobile`, `Browser Guard`, `Spectra AI`, `Threat Hunting`, `Rules`, `Strict mode`, `DNS`).
2. Right-click any active program in **`Connections`** or **`Programs`** ➔ expand **`⚡ Traffic Limiter`** ➔ test **`⬆️ Upload Limiter...`** (NetQoS) and **`⬇️ Download Limiter...`** (ETW token-bucket pacing).

---

## 11. Wireshark-Grade Packet Forensics

In **`Connections` ➔ `🔬 Packets`** (`▶ Start Capture`):
- **Follow TCP Stream:** Capture HTTP traffic (e.g. `curl.exe -s http://neverssl.com/`) and click **`🧵 Follow TCP Stream`**.
- **RTT Latency & SYN→FIN Ladder:** Click **`📈 Latency & Ladder`** to inspect per-process RTT, jitter, retransmissions, and swimlane arrows.
- **File Carving:** Download an HTTP asset (`curl.exe http://httpbin.org/image/png --output nul`) and click **`🗂️ Carve Files...`** to extract objects with SHA-256 & VirusTotal triage.
- **TLS / HTTPS Decryption Hub:** Click **`🔐 TLS Decrypt...`** ➔ **`🚀 Launch Clean Session`** to inspect decrypted HTTP/2 headers & streams via `SSLKEYLOGFILE`.
- **Specialized Dissectors:** Filter by `SMB2 / SMB3`, `Databases (SQL)`, or `VoIP / RTP Audio` (`🎙️ VoIP Audio...` waveform & WAV export).

---

## 12. Browser Guard, Non-RTX CPU AI & Controlled Install

1. **Browser Guard (`v2.6.5` Mozilla-Signed):** Install via **`Install Extensions` → `Mozilla Firefox`** (`4f3218a9228640cd957b-2.6.5.xpi`). Verify isolated `START`/`MIDDLE`/`END` YouTube AdShield, Zuignap single-video & `@Creator` blocking, **🔴 Diagnostic Session Flight Recorder** (`📼 Recorded Sessions`), **🤖 AI Ad Investigator**, **Date Added**, and **`🧹 Check Duplicates`**.
2. **Non-RTX Laptop CPU / Normal RAM AI & Local Model Delete:** Load any `.gguf` model in `Auto` or `CPU RAM` mode without CUDA 13; in **SpectraGravity Model Manager**, verify 1-click safe deletion of unused local `.gguf` models.
3. **Controlled Install (`Programs` → `🧪 Controlled Install`):** Monitor any `.exe`/`.msi` setup with pre-install guardrails, inspect the recorded diff (Files/SHA-256, Registry, Services/Drivers, Network), and export HTML/JSON reports.

---

## 13. Running the Automated Test Suites

### A. Browser Guard Extension Tests (Node.js)
```powershell
node .\extensions\spectra-browser-guard\tests\test-youtube-engine.js
```
Expected output: **`Results: 38 Passed, 0 Failed`**.

### B. Full Solution Build & All 4 .NET Automated Suites
```powershell
dotnet build .\SpectraNetworkManager.sln -c Release
dotnet test .\SpectraNetworkManager.sln --no-build -c Release
```
Expected totals (`v2.7.0`): **396 passed, 0 failed, 0 skipped** (`289` Core, `56` Platform.Windows, `43` CommitManager, `8` SpectraGravity) with **`0 Warning(s), 0 Error(s)`** across all 18 projects.
