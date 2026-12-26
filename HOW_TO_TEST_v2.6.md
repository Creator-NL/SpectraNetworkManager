# 🧪 SpectraNetworkManager v2.6.5 — Complete Testing & Verification Guide

Welcome! This hands-on guide walks through every major feature in **SpectraNetworkManager v2.6.5** and shows practical ways to test each one safely on your Windows PC and non-RTX laptops.

> **Important Prerequisite:** Many network features (raw packet capture, DNS Sinkhole port 53 binding, Geo-Fence Windows Firewall rules, and Upload/Download Traffic Limiting) require Administrator privileges. Launch `SpectraNetworkManager` as Administrator (or click the **`ADMINISTRATOR`** switch in the top-right header) before testing.

---

## 📑 Table of Contents
1. [Installation, Clean Install & Integrity Check](#1-installation-clean-install--integrity-check)
2. [Autonomous AI Sentinel, Memory Shield & Learned Knowledge](#2-autonomous-ai-sentinel-memory-shield--learned-knowledge)
3. [Automated Threat Hunting Triggers (`🎯 Threat Hunting`)](#3-automated-threat-hunting-triggers)
4. [Minimal / Training Mode (`0-VRAM` & `1B-Only`) & 2-Step Sentinel](#4-minimal--training-mode-0-vram--1b-only--2-step-sentinel)
5. [Network Prompt WHOIS & `✨ Investigate AI` Escalation](#5-network-prompt-whois--investigate-ai-escalation)
6. [Traffic Limiter (`Upload` + `Download`) & Grouped Tabs](#6-traffic-limiter-upload--download--grouped-tabs)
7. [Follow TCP Stream (Bidirectional Dialogue)](#7-follow-tcp-stream-bidirectional-dialogue)
8. [Interactive Traffic & Latency Diagnostic Graphs](#8-interactive-traffic--latency-diagnostic-graphs)
9. [File Carving & Stream Object Extraction + VirusTotal Audit](#9-file-carving--stream-object-extraction--virustotal-audit)
10. [TLS / HTTPS Decryption Hub (`SSLKEYLOGFILE`)](#10-tls--https-decryption-hub-sslkeylogfile)
11. [Specialized Protocol Dissectors (SMB2/SMB3, SQL & VoIP RTP Audio)](#11-specialized-protocol-dissectors-smb2smb3-sql--voip-rtp-audio)
12. [Browser Guard: AI Ad Investigator, Zuignap & Deduplication](#12-browser-guard-ai-ad-investigator-zuignap--deduplication)
13. [Running the Automated Test Suites](#13-running-the-automated-test-suites)

---

## 1. Installation, Clean Install & Integrity Check

### Release Artifacts
- **Windows Installer:** `installer\output\SpectraNetworkManager-v2.6.5-Setup.exe`
  - SHA-256: `EF433BC0CC4575C71F1505F47DD15CA03744C8D4B628086507F49779483E978D`
- **Portable Archive:** `installer\output\SpectraNetworkManager-v2.6.5-Portable.zip`
  - SHA-256: `CE7387C6C5C8D4534695725905C4B3B818FAB4B0318FFBCE90D2E8EF4FE73BF8`
- **Mozilla-Signed Firefox Extension (`v2.6.5`):** `extensions\spectra-browser-guard\dist\4f3218a9228640cd957b-2.6.5.xpi` *(SHA-256: `A566CD54BA380A05838F737507F31196A21CD8FC0C183FBE28A118D0482C0C26` — also bundled inside both Setup.exe & Portable.zip for 1-click install!)*

### Test Steps
1. Optionally verify the checksum in PowerShell:
   ```powershell
   Get-FileHash .\installer\output\SpectraNetworkManager-v2.6.5-Setup.exe -Algorithm SHA256
   ```
2. Run `SpectraNetworkManager-v2.6.5-Setup.exe`:
   - For a normal upgrade, leave **Clean Install** unchecked so your rules, blocklists, and Sentinel baselines are preserved.
   - To start fresh, check the optional **Clean Install** task in the wizard to wipe previous local config/databases cleanly.
3. Launch SpectraNetworkManager as Administrator and verify **`Quick Start`** and **`Check for Update`** are accessible from the **`⚙️ Settings`** dropdown.

---

## 2. Autonomous AI Sentinel, Memory Shield & Learned Knowledge

Open **`🎯 Threat Hunting`** ➔ **`🤖 Autonomous AI Sentinel & Memory Shield`** and **`📚 Learned Knowledge & Review`**.

1. **Modes & Zero-VRAM Idle:**
   - Select **Protection Mode** (`Off`, `View Only`, `Learn Mode`, `Ask Mode`, `Assisted Guardian`, or `100% Autonomous`).
   - Confirm **`🖥️ AI THINKING CONSOLE`** shows transparent triage traces and **`VRAM: Idle Sleep`** when idle (`0 MB` VRAM).
   - Click **`⚡ Audit Active Background Apps`** to test live triage + **CommitManager RWX X-Ray**.
2. **Learned Knowledge & Review (`📚`):**
   - Filter by **`⚠ Needs Review / Queued`**, select an entry, and verify **`✔ Mark Reviewed`**, **`✔ Trust Program`**, **`⚠ Flag Suspicious`**, **`🔄 Reset & Re-Learn`**, **`🗑️ Remove Entry`**, and **`✨ AI Inspect`** all update the list immediately.
   - Click **`🧪 CommitManager`** (or open the **`SysMon`** tab) to inspect live CPU, RAM, and per-process GPU VRAM telemetry.

---

## 3. Automated Threat Hunting Triggers

Open the **`🎯 Threat Hunting`** tab in the top navigation bar (hover any badge, checkbox, preset, dropdown, or table to view the built-in plain-English tooltips).

### A. Testing the DGA Entropy Detector & Auto-Blocking
1. Ensure **`🔤 DGA Entropy Detector`** is checked. Leave **`🚫 Auto-Block High DGA in Live DNS`** unchecked first if you only want alerts, or check it to enforce live sinkhole blocking.
2. In the **`🔤 DGA Entropy Detector & DNS Guard`** sub-tab:
   - Enter `cloudflare.com` in **Test Domain** and click **`Analyze Domain`** ➔ verifies low score (`Safe` / normal linguistic vowel balance).
   - Enter `qxrtmzwklpvn.top` in **Test Domain** and click **`Analyze Domain`** ➔ verifies high score (`High Risk` / consonant clusters + high Shannon entropy).
3. *(Optional Live DNS Test)*:
   - Make sure **DNS Sinkhole** is running (top-right **`DNS`** toggle) and enable **`🚫 Auto-Block High DGA in Live DNS`**.
   - Run `nslookup qxrtmzwklpvn.top 127.0.0.1` in PowerShell.
   - Switch back to **`DGA Findings`** ➔ confirms live detection and `Auto-Blocked (DNS Sinkhole)` action! Right-click any false positive and pick **`🛡️ Whitelist Domain (False Positive)`** to verify allowlist precedence.

### B. Testing the C2 Beaconing Detector
1. Open the **`📡 C2 Beaconing Detector`** sub-tab and temporarily lower **Min Pulses** (e.g., to `4`) so you don't need to wait long.
2. Simulate a periodic external callback in PowerShell (uses Cloudflare `1.1.1.1:443` safely with 5-second cadence):
   ```powershell
   1..5 | ForEach-Object {
     $c = [System.Net.Sockets.TcpClient]::new()
     $c.Connect('1.1.1.1', 443)
     $c.Close()
     Start-Sleep -Seconds 5
   }
   ```
3. Wait a few seconds and click **`🔄 Scan Now`**.
4. Verify a beacon entry appears for `powershell.exe` ➔ `1.1.1.1:443` showing interval cadence and jitter percentage. Right-click to test **`✨ Investigate Process with Spectra AI`** or **`🔕 Ignore / Suppress Benign Flow`**.

### C. Testing Geo-Fencing & ASN Rules
1. Open the **`🌍 Geo-Fencing & ASN Blocker`** sub-tab and review the **How Geo-Fencing & ASN Blocker Works** guide banner at the top.
2. Use **Custom Rule** with Type = `Country`, `ASN`, or `CIDR` and Policy = **`Alert Only`** (recommended first when learning so you don't cut off a desired service), or click a 1-click preset like **`+ Block Tor Exits`** (hover each preset for its tooltip).
3. Click **`🌐 Identify Unknown Public IPs`** to resolve ASN/Country metadata for active connections.
4. Click **`🧱 Sync Geo Firewall Rules`** to enforce checked Block rules in Windows Firewall and confirm the **`FW Geo Rules`** KPI counter updates cleanly.
5. *(Optional Offline DB)*: Load any DB-IP / GeoLite2 CSV (`startIp,endIp,CC,Country` or `CIDR,CC,Country`) via **`📂 Import GeoIP CSV...`**.

---

## 4. Minimal / Training Mode (`0-VRAM` & `1B-Only`) & 2-Step Sentinel

1. **Minimal Mode:**
   - Click the top-right **`Minimal Mode`** button to open its options popover, or toggle it directly with the adjacent on/off button.
   - Test **0-VRAM (No AI Loading)** vs **Small 1B Model Only**, and verify you can selectively keep live **Traffic** active while Minimal Mode is enabled.
2. **2-Step Sentinel Persistence:**
   - In **`Spectra AI`**, enable **`2-Step Sentinel`** (or click **`⚙️ Configure`**), pick your Step 1 Gatekeeper (e.g. `Llama-3.2-1B-Instruct-Q4_K_M.gguf`), Step 2 Specialist (e.g. `Qwen2.5-14B-Instruct-Q6_K.gguf`), and sleep timer, and click **`💾 Save & Enable 2-Step Sentinel`**.
   - Restart SpectraNetworkManager and switch between Standard User and Administrator mode ➔ confirm your saved models and sleep timer persist cleanly **without** re-opening the setup popup automatically.

---

## 5. Network Prompt WHOIS & `✨ Investigate AI` Escalation

1. Enable **Ask Mode** (or trigger a new outbound app prompt).
2. Verify both the **inline top decision bar** and the **floating Network Prompt toast** automatically display **WHOIS / Owner** metadata (with a **`🔍 WHOIS`** details button on the toast).
3. Click **`✨ Investigate AI`** on either the inline banner or the floating toast:
   - Confirm SpectraNetworkManager comes to the foreground, switches to **`Spectra AI`**, and starts a deep forensic investigation for that program—while keeping the top network prompt open so you can click **Allow**, **Block...**, or **Trust** afterward.

---

## 6. Traffic Limiter (`Upload` + `Download`) & Grouped Tabs

1. Verify the clean 10-tab layout:
   - **`Connections`** (`Active` • `Traffic` • `Port Scanner` • `Packets`)
   - **`Programs`** (`Active` • `Startup`)
   - **`SysMon`**
   - **`Rules`** (`Firewall Rules` • `Quarantine` • `Firewall Blocks`)
2. Right-click any active program in **`Connections`** or **`Programs`** ➔ expand **`🚦 Traffic Limiter`** ➔ test **`⬆️ Limit Upload Speed...`** (Windows NetQoS) and **`⬇️ Limit Download Speed...`** (ETW token-bucket pacing), confirming the dialog scrolls cleanly to show every preset and custom speed control.

---

## 7. Follow TCP Stream (Bidirectional Dialogue)

1. Switch to **`Connections` ➔ `🔬 Packets`**, select your active network adapter (or leave automatic), and click **`▶ Start Capture`**.
2. Visit a plain HTTP test endpoint (e.g. `curl.exe -s http://neverssl.com/` in PowerShell, or any HTTP LAN page).
3. In the packet table, filter by `HTTP` or search `neverssl`, right-click a packet in that flow, and select **`🧵 Follow TCP Stream...`** (or click **`🧵 Follow TCP Stream`** in the bottom inspector bar).
4. **Verify:**
   - Outbound **Client requests** appear in **Cyan**; inbound **Server responses** appear in **Magenta**.
   - Switch **Show As** between `ASCII Text`, `UTF-8 Text`, `Hex Dump`, and `C Byte Array (\x)`.
   - Toggle **Direction** (`Entire Conversation`, `Client Request Only`, `Server Response Only`).

---

## 8. Interactive Traffic & Latency Diagnostic Graphs

1. With packets captured in **`Connections` ➔ `🔬 Packets`**, click **`📈 Latency & Ladder`** in the top-right toolbar (or right-click any TCP/HTTP/TLS/SMB/SQL packet and click **`📈 RTT Latency & SYN→FIN Ladder...`**).
2. In **`TcpLatencyDiagnosticsWindow`**:
   - **Per-Process Summary Grid**: Check `AVG RTT`, `P95 RTT`, `MAX RTT`, `JITTER`, `RETRANS`, and `ZERO-WIN` per process, or select a specific flow in **`TCP Flow:`**.
   - **Graphs View (`📈 RTT Latency & Window Scaling Charts`)**: Verify the RTT timeline and Window Scaling / Buffer Bloat chart plus any retransmission/zero-window markers.
   - **Ladder Diagram (`🪜 Interactive SYN → FIN Ladder Sequence Diagram`)**: Inspect the `Client ↔ Server` swimlane arrows and click any arrow to inspect its `Seq`, `Ack`, scaled window, and `ΔRTT`.

---

## 9. File Carving & Stream Object Extraction + VirusTotal Audit

1. Make sure packet capture is active in **`Connections` ➔ `🔬 Packets`** (`▶ Start Capture`).
2. Transfer a file over unencrypted HTTP (e.g. `curl.exe http://httpbin.org/image/png --output nul`).
3. Click **`🗂️ Carve Files...`** in the **`Packets`** toolbar (or right-click a stream ➔ **`🗂️ Carve Objects & Files from Stream...`**).
4. **Verify:**
   - Filter by **`🖼️ Images`**, **`🌐 Web Assets`**, or **`⚠️ Executables & Archives`**.
   - Select any carved object to inspect its hex/preview and auto-computed **SHA-256** hash.
   - Right-click to test **`🛡️ Audit SHA-256 on VirusTotal`** or **`✨ Triage Object with Spectra AI`**.

---

## 10. TLS / HTTPS Decryption Hub (`SSLKEYLOGFILE`)

1. Start packet capture in **`Connections` ➔ `🔬 Packets`** (`▶ Start Capture`).
2. Click **`🔐 TLS Decrypt...`** in the **`Packets`** toolbar (or right-click any TLS/HTTPS packet ➔ **`🔐 Decrypt TLS / HTTP2 (SSLKEYLOGFILE)...`**).
3. In **`TlsDecryptionHubWindow`**:
   - **Cleanest Way to Test (No permanent system changes):** Choose an installed browser in **`Launch Keylogged Browser:`** (Chrome / Edge / Brave / Firefox) and click **`🚀 Launch Clean Session`**. *(Or click **`🗝️ Enable Windows SSLKEYLOGFILE Env`** to log system-wide, then click **`Remove Env & Clear`** when done.)*
   - In the newly launched browser window, browse to `https://example.com` or `https://httpbin.org/json`.
4. Back in **`TlsDecryptionHubWindow`**, click **`🔄 Reload Keys & Decrypt`**.
5. **Verify:**
   - Captured TLS 1.2 / TLS 1.3 flows show **`🟢 DECRYPTED`** with decrypted byte counts.
   - Check **`🌐 Decoded HTTP/2 & Headers`**, **`💬 Decrypted Plaintext Stream`**, **`🔒 TLS Record Layers`**, and **`🗂️ Carve Decrypted Objects`**.

---

## 11. Specialized Protocol Dissectors (SMB2/SMB3, SQL & VoIP RTP Audio)

### A. Testing Windows SMB2 / SMB3 (`Port 445`)
1. Start capture in **`Connections` ➔ `🔬 Packets`** and set **Filter** to **`SMB2 / SMB3`**.
2. Browse any LAN file share (`\\<NAS-OR-PC-IP>\<Share>`).
3. Verify SMB1/SMB2/SMB3 packets decode dialect versions (`3.1.1`, `3.0.2`, etc.), `TREE_CONNECT \\host\share`, `CREATE` file paths, and `READ`/`WRITE` offsets.

### B. Testing Database Protocols (`SQL Server TDS :1433`, `MySQL :3306`, `PostgreSQL :5432`)
1. Start capture in **`Packets`** and set **Filter** to **`Databases (SQL)`**.
2. Connect or execute a query against a local/LAN PostgreSQL (`:5432`), MySQL (`:3306`), or SQL Server (`:1433`) instance and confirm `PgSQL`, `MySQL`, or `SQL-TDS` decoding.

### C. Testing VoIP / RTP Audio Detection, Waveform & WAV Playback
1. Start capture in **`Packets`** on an active interface.
2. Run this PowerShell script to transmit 50 RFC 3550 G.711 μ-law (`PT=0`, 8 kHz) RTP packets playing a clean audible beep tone:
   ```powershell
   $targetIp = "192.168.1.254" # or any unreachable/test IP on your default LAN subnet
   $udp = [System.Net.Sockets.UdpClient]::new()
   $ssrc = [uint32]0x1234ABCD
   for ($seq = 1; $seq -le 50; $seq++) {
     $pkt = New-Object byte[] 172 # 12B RTP header + 160B (20ms) PCMU audio
     $pkt[0] = 0x80; $pkt[1] = 0x00 # V=2, PT=0 (PCMU u-law)
     $pkt[2] = [byte](($seq -shr 8) -band 0xFF); $pkt[3] = [byte]($seq -band 0xFF)
     $ts = $seq * 160
     $pkt[4] = [byte](($ts -shr 24) -band 0xFF); $pkt[5] = [byte](($ts -shr 16) -band 0xFF)
     $pkt[6] = [byte](($ts -shr 8) -band 0xFF);  $pkt[7] = [byte]($ts -band 0xFF)
     $pkt[8] = 0x12; $pkt[9] = 0x34; $pkt[10] = 0xAB; $pkt[11] = 0xCD
     for ($i = 0; $i -lt 160; $i++) {
       $pkt[12 + $i] = if ((($seq * 160 + $i) % 18) -lt 9) { 0x1E } else { 0x9E }
     }
     [void]$udp.Send($pkt, $pkt.Length, $targetIp, 16384)
     Start-Sleep -Milliseconds 15
   }
   $udp.Close()
   ```
3. Filter by **`VoIP / RTP Audio`**, click **`🎙️ VoIP Audio...`**, and verify waveform rendering, **`▶ Play Audio`**, and **`💾 Export .wav...`**.

---

## 12. Browser Guard: AI Ad Investigator, Zuignap & Deduplication

Open the **`Browser Guard`** tab in **SpectraNetworkManager**.

### A. Date Added, Duplicate Cleanup & Precision YouTube Zuignap
1. Confirm newly added rules display a **`DATE ADDED`** timestamp and can be searched/filtered by date, title, URL, or video ID.
2. Click **`🧹 Check Duplicates`** to detect and remove any duplicate custom rules while keeping built-in shields and descriptive titles.
3. With the official Mozilla-signed Firefox extension (**`v2.6.5`**, bundled in `extensions\spectra-browser-guard\dist\4f3218a9228640cd957b-2.6.5.xpi` for 1-click install via **`Install Extensions` → `Mozilla Firefox`**) connected, test **Isolated `START`/`MIDDLE`/`END` YouTube AdShield**, **Zuignap Video & Creator Blocking**, **Diagnostic Session Flight Recorder**, and **Smart Autoplay Skip**:
   - Click a video thumbnail/title in normal mode: confirm **only that single video** is blocked, while `https://www.youtube.com/` and other videos continue working normally.
   - Click a creator link (e.g. `www.youtube.com/@AsmonTV`) directly under a video card—or click **`👤 BLOCK YOUTUBE CREATOR (@HANDLE)`** in the extension popup / toggle **`👤 Creator`** in the Zuignap HUD—and confirm all video cards, Shorts, watch playback, and channel pages for that creator are blocked.
   - You can also type `@CreatorHandle` directly into **Browser Guard → `+ Add Block Rule`**.
   - Click **`🔴 RECORD DIAGNOSTIC SESSION`** in the extension toolbar popup to watch the floating YouTube corner marker pill (`● REC 00:00 | 🚩 Mark Issue | ⏹️ Stop`), stamp a bookmark, click **`⏹️ Stop`**, and inspect the full timeline inside **Browser Guard → `📼 Recorded Sessions`** (with **`🤖 Analyze with Spectra AI`** and **`📋 Copy Report`**).

### C. Non-RTX Laptop CPU / Normal RAM AI & Controlled Install (`v2.6.5`)
1. **CPU / Normal RAM Model Loading (Laptops without RTX GPU):**
   - Open **`Spectra AI`** (or **2-Step Sentinel Setup** / **SpectraGravity Model Manager**), set **Memory** to **`Auto`** (or **`CPU RAM`**), and load a local `.gguf` model (e.g., `Llama-3.2-1B-Instruct-Q4_K_M.gguf`). Confirm it loads cleanly into **Normal System RAM (`0/N layers`)** without requiring CUDA 13 or NVIDIA drivers.
2. **Controlled Install (`Programs` → `🧪 Controlled Install`):**
   - Browse any `.exe` or `.msi` installer, optionally toggle **Offline Install Sandbox**, **Auto-Disable New Startup Items**, or **Create System Restore Point**, and click **`▶ Start Controlled Install`**.
   - Once setup completes, click **`⏹ Finish & Save Report`** to inspect recorded **Files & Binaries (SHA-256 + Signer)**, **Registry Changes**, **Services/Drivers/Startup**, and **Processes/Network**, then try **`✨ Audit Install with Spectra AI`**, **`📄 Export HTML`**, and **`🧹 Controlled Uninstall & Sweep Leftovers...`**.

### B. AI Ad Investigator Sandbox & Live Browser Test
1. Click **`🤖 AI Ad Investigator...`** ➔ **`🧪 Analyze Custom DOM Bundle`**:
   - Test **`Sample: Sponsored Ad`** and **`Sample: Anti-Adblock Wall`** ➔ verify safe CSS selector synthesis, 3rd-party-only domain blocking, and body scroll-lock repair (`🔓 Restored Page Scrolling`).
2. In your browser, right-click any stubborn ad or anti-adblock overlay ➔ choose **`"🤖 Investigate Element with Spectra AI"`** to inject live cosmetic CSS without refreshing the page.

---

## 13. Running the Automated Test Suites

### A. Browser Guard Extension Tests (Node.js)
Verify all 38 extension scenarios (real HTML5 getter-only DOM descriptors, CSP-proof MV3 `world: "MAIN"` bridge, Firefox Xray read-only `history`, isolated `START`/`MIDDLE`/`END` YouTube phase engines, `<1ms` Pre-Roll `MutationObserver` & `NaN`-duration mute lock, double-ad pod zero-bleed silence, post-roll & natural end-of-video lifecycle, 5s Play-at-Start watchdog, manual pause protection, Smart Autoplay Skip, Diagnostic Flight Recorder, AI cosmetic stylesheet & scroll-lock repair, single-video isolation, and YouTube Creator `@Handle` picking & blocking):
```powershell
node .\extensions\spectra-browser-guard\tests\test-youtube-engine.js
```
Expected output: **`Results: 38 Passed, 0 Failed`**.

### B. Full Solution Build & All 4 .NET Automated Suites
```powershell
dotnet build .\SpectraNetworkManager.sln -c Release
dotnet test .\SpectraNetworkManager.sln --no-build -c Release
```
Expected totals (v2.6.5): **376 passed, 0 failed, 0 skipped** (`272` Core, `53` Platform.Windows, `43` CommitManager, `8` Gravity).
