# SpectraNetworkManager v2.7.0

[![Release](https://img.shields.io/badge/Release-v2.7.0-00E676?style=flat-square&logo=github)](https://github.com/Creator-NL/SpectraNetworkManager/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-00D4FF?style=flat-square&logo=windows)](https://github.com/Creator-NL/SpectraNetworkManager)
[![Framework](https://img.shields.io/badge/.NET-8.0%20(Self--Contained)-7928CA?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/)
[![License](https://img.shields.io/badge/License-MIT-F5A623?style=flat-square)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/Privacy-100%25%20Local%20%7C%20Zero%20Telemetry-22E8FF?style=flat-square)](docs/PRIVACY.md)

**SpectraNetworkManager** is a 100% local, open-source Windows network security, threat-hunting, and system defense suite combining **real-time socket monitoring**, **Strict Mode Outbound Firewall with Temporary Session Allows & Forensic Event Investigator**, **per-application upload/download traffic limiting**, an **interactive in-memory DNS sinkhole (Pi-hole style)**, **Controlled Install & Air-Gapped Controlled Uninstall**, **Wireshark-grade zero-driver packet forensics**, **automated threat hunting (C2 Beaconing, DGA Entropy, Geo-Fencing & ASN)**, a **5-stage reversible active defense quarantine vault**, **Spectra Browser Guard (Mozilla-Signed `v2.6.5` Manifest V3 + AI Ad Investigator)**, **SysMon & bundled SpectraCommitManager memory optimizer**, and an **Autonomous AI Sentinel powered by the bundled native C++/CUDA/CPU SpectraGravity AI Core**.

> [!TIP]
> **Try the Interactive Online Demo:** Test core functions right in your browser before downloading or installing!  
> 🌐 **[https://biohazard-corp.nl/spectranetworkmanager.html](https://biohazard-corp.nl/spectranetworkmanager.html)**  
> 🏠 Official Hub: **[https://biohazard-corp.nl](https://biohazard-corp.nl)**

---

## 🌐 Live Interactive Demo & Official Website

You can test SpectraNetworkManager directly in your browser without installing anything:
- 🔗 **Interactive Web Demo & Simulator**: [https://biohazard-corp.nl/spectranetworkmanager.html](https://biohazard-corp.nl/spectranetworkmanager.html)
  - **Live Connection Monitor**: Experience real-time connection inspection and test Allow / Block actions.
  - **Interactive Rule Builder**: Experiment with protocol, port, and address filter rule generation.
  - **DNS Sinkhole Simulator**: Test domain blocking, wildcard rules, and CNAME cloaking defenses.
  - **Strict Mode Simulation**: Experience the 60-second safety rollback countdown mechanism.
- 🏠 **Official Website**: [https://biohazard-corp.nl](https://biohazard-corp.nl) — explore more software, updates, and community projects.

---

## 🚀 What's New in Version 2.7.0

Version 2.7.0 upgrades SpectraNetworkManager into a complete **Strict Mode Command Center, Air-Gapped Controlled Uninstall Suite, Interactive DNS Diagnostics Hub, and Dark-Native UX Overhaul**:

* **🔒 Strict Mode Command Center (`⏱ This Session` + Live Auditing Toggle + Outbound Attempt History & Event Investigator)**:
  * **🛡️ Resizable Outbound Attempt History & Deep Event Investigator**: Dedicated right-hand panel inside **Strict Mode** capturing every outbound attempt (`Event 5157` + Ask Mode prompts) with **2-second burst coalescing**, persistent history across restarts (`strict-outbound-history.json`), **Windows Security Log sync (`🔄 Sync Log`)**, **`📦 By Program`** & **`🕒 Timeline`** views, clickable filter chips (`All`, `⚠️ Undecided`, `🚫 Blocked`, `⏱ Session`, `✔ Allowed`, `🔓 Unsigned`), and **CSV export**.
  * **🔍 Built-In Forensic Event Investigator**: Select any program or event to inspect live running status, Authenticode signer, file size/date, **SHA-256 hash**, every attempted `IP:Port` endpoint (clickable per-endpoint chips), async **Reverse DNS**, offline **GeoIP/ASN**, live cached **WHOIS/RDAP owner**, plus 1-click **`✨ Investigate AI`**, **`🔎 Full WHOIS`**, **`🛡️ VirusTotal (File)`**, **`🌐 VirusTotal (IP)`**, **`🚨 AbuseIPDB`**, **`🛰️ Shodan`**, **`🧱 Block Remote IP`**, **`☣️ 5-Stage Quarantine`**, and direct Allow / `⏱ This Session` / Block / Trust / Forget controls.
  * **`⏱ This Session` & Quick Timed Allow (`15m` / `30m` / `1h` / `2h`)**: Split button on both the floating Network Prompt toast and inline Ask bar (plus right-click menus in `Programs` & `Connections`), backed by a cache-free Win32 live process-exit monitor (auto-revokes ~2 seconds after the last process closes), instant post-revoke re-prompting, crash-recovery sidecar (`session-allows.json`), and an **`ACTIVE TEMPORARY ALLOWS`** live management card.
  * **🟢 Live Blocked-Connection Auditing Toggle**: Queries real Windows WFP audit policy state (`🟢 Auditing: ON` / `⚪ Auditing: OFF`) and switches cleanly between Enable and Disable with safety warnings when Strict Mode is active.
* **🧹 Controlled Uninstall Suite (`Programs` → `Controlled Uninstall`)**:
  * Safely remove **any** installed, portable, or stubborn application with **4 isolation modes**: **Full Air-Gap Internet Blackout** (0 packets leave your PC during uninstall, with automatic safety timeout & crash-recovery rollback), **App/Child-Tree Firewall Cage**, **Zero-Execution Brute-Force Surgical Removal** (removes files/services/tasks/Registry without ever executing the vendor uninstaller), or **Monitor Only**.
  * Captures blocked phone-home attempts red-handed, discovers and sweeps leftover files, folders, Registry keys, Windows Services, kernel drivers, and scheduled tasks into a **reversible Backup Vault** (protected by strict Windows OS & Spectra self-protection guards), and exports HTML/JSON forensic uninstall reports.
* **🌐 Interactive DNS Tab & Modeless Floating Diagnostics**:
  * **7 Clickable Metric Chips** (`Queries`, `Blocked`, `Cached`, `Forwarded`, `Failed`, `Domains on lists`, `Cache`) backed by dedicated per-outcome 500-entry memory rings + SQLite `GetRecentByOutcomesAsync` filtering so rare upstream failures never scroll away.
  * **Modeless Floating Popups** (**Live DNS Memory Cache** & **Active Blocklists & Custom Rules** with Compact → Expand Deeper View) that stay open on screen while you investigate across other tabs, plus **100% DNS tab tooltips**.
* **🎨 Full-Program Dark UX Overhaul & Switchable Window Chrome Modes**:
  * **3 Window Header Modes**: **`Borderless`** (default), **`Auto-Hide Titlebar`**, and **`Standard Windows Titlebar`** — switchable in 1 click from the header button, Settings dropdown, or **`Alt+B`**.
  * **Refined Spectra Branding**: Spectra shield emblem in front of the Biohazard Corp Cyan → Magenta → Purple `Spectra NetworkManager` header, native Dark Windows Titlebars (`DWMWA_USE_IMMERSIVE_DARK_MODE`), and unified dark styles across all ComboBoxes, ContextMenus, ToolTips, and ScrollBars.
  * **Power-User Ergonomics**: Global keyboard shortcuts (`Ctrl+F`, `F5`, `F1`, `Esc`, `Alt+1..0`, `Alt+B`, with `Insert` always preserved for Push-To-Talk), persisted window size/position/monitor clamping, global plain-English **Column Header Tooltip Registry**, clickable bottom status bar, quick filter chips on `Connections` / `Programs` / `TV & Mobile`, guided empty states, upgraded System Tray menu, updated `v2.7.0` Tour / Quick Start / First-Run Wizard, and Dutch UI navigation parity.
* **🤖 SpectraGravity Model Manager**: Added 1-click local `.gguf` model deletion (automatically unloads active model safely before removing disk file) alongside universal **CPU Normal RAM (0 VRAM)** & **CUDA GPU VRAM** loading.

### Highlights Included from v2.6.x
* **🦊 Mozilla-Signed Spectra Browser Guard `v2.6.5`**: 9 modular scripts with isolated **`START` / `MIDDLE` / `END`** YouTube phase engines (`<1ms` Pre-Roll interception, `0ms` mute lock, double-ad pod silence, Smart Autoplay Skip), **🔴 Diagnostic Session Flight Recorder**, **`@Creator` blocking**, **AI Ad Investigator**, and bundled Mozilla-signed Firefox `.xpi`.
* **🧪 Controlled Install Manager (`Programs` → `Controlled Install`)**: Pre-install guardrails, full file/Registry/Service/Driver/Startup/network diffing, Spectra AI footprint audit, and 1-click leftover cleanup.
* **🧠 Autonomous AI Sentinel & Threat Hunting**: Local `.gguf` SpectraGravity AI Core (2-Step 1B Gatekeeper + 14B Specialist with Dynamic VRAM Standby), SQLite Learned Knowledge Inspector, **C2 Beaconing**, **DGA Entropy & DNS Auto-Block**, and **Geo-Fencing & ASN Blocker**.
* **🔬 Wireshark-Grade Zero-Driver Packet Forensics**: Follow TCP Stream, RTT Latency & SYN→FIN Ladder graphs, Stream File Carving, TLS 1.2/1.3 Decryption (`SSLKEYLOGFILE` + HTTP/2), SMB2/3, SQL, and VoIP RTP audio playback.

---

## 🧭 Comprehensive Feature Tour (10 Grouped Tabs)

### 1. 🔌 Connections (`Active` • `Traffic` • `Port Scanner` • `Packets`)
- **Active**: Real-time TCP and UDP sockets mapped to process name, PID, icon, full disk path, Authenticode signature, reverse DNS hostname, Country/ASN, quick filter chips, and live in/out speeds. Context actions include Allow, **⏱ Allow Temporarily (`This Session` / `15m` / `30m` / `1h` / `2h`)**, Block, **Traffic Limiter (Upload / Download)**, 5-Stage Quarantine, **Investigate with Spectra AI**, WHOIS, VirusTotal / AbuseIPDB / Shodan, Open File Location, and End Process.
- **Traffic**: Live bandwidth charts, top talkers with resilient process identity resolution, protocol breakdown, and persistent SQLite traffic history.
- **Port Scanner**: Multithreaded LAN subnet discovery identifying active IPs, MAC vendors, hostnames, open TCP/UDP ports, Smart TVs, consoles, and IoT devices.
- **Packets**: Zero-driver packet capture with HTTP, TLS SNI, DNS, QUIC, SMB2/3, SQL, VoIP RTP, ARP, and ICMP dissectors, **Follow TCP Stream**, **File Carving**, **TLS Decryption Hub**, **TCP RTT & Ladder Graphs**, and Wireshark `.pcapng` export.

### 2. 📦 Programs (`Active` • `Startup` • `Controlled Install` • `Controlled Uninstall`)
- **Active**: Complete catalog of every program seen on your network with quick filter chips (`All`, `NEW`, `Allowed`, `Blocked`, `Unsigned`), publisher verification badges, lifetime speeds, temporary session allows, and 1-click Allow/Block/Quarantine/Controlled Uninstall actions.
- **Startup**: Full persistence audit across Registry (`HKLM`/`HKCU`/`WOW6432Node` Run/RunOnce), Startup folders, Task Scheduler, Store/MSIX `StartupTask` contracts, and 3rd-Party Auto-Start Services — synced 1:1 with Windows Task Manager `StartupApproved`.
- **Controlled Install**: Monitored software installation & rollback manager logging every file, Registry key, Windows Service, kernel driver, startup entry, child process, and network connection — with pre-install guardrails, Spectra AI footprint audit, and HTML/JSON reports.
- **Controlled Uninstall**: Safe air-gapped or brute-force software removal suite blocking uninstall phone-home traffic, neutralizing services/tasks/watchdogs, sweeping leftovers into a reversible Backup Vault, and exporting forensic HTML/JSON reports.

### 3. 📊 SysMon (System Monitor & SpectraCommitManager)
- Real-time CPU, RAM, and per-process GPU VRAM tree telemetry with adjustable polling intervals, Windows memory tweak guides, and 1-click launch into bundled **SpectraCommitManager** for private commit X-Ray and leak diagnostics.

### 4. 📺 TV & Mobile (LAN Protection Hub)
- Network-wide protection for smartphones, tablets, Smart TVs (Samsung, LG webOS, Android TV), and IoT devices via QR-code mobile companion pairing, a 3-in-1 Smart Proxy / L3 Gateway Router / DHCP Server, quick protection status chips, per-device **Curfew Schedules**, and independent `tv-mobile-rules.json` policies.

### 5. 🛡️ Browser Guard (Mozilla-Signed `v2.6.5` Manifest V3 Extension + AI Ad Investigator)
- Official Mozilla-signed Firefox `.xpi` (`v2.6.5`, bundled for 1-click offline install) plus Chromium/Edge/Brave/Vivaldi/Opera Manifest V3 support synced via `SpectraNetworkManager.BrowserHost.exe`.
- Modular isolated **`START` / `MIDDLE` / `END`** YouTube phase engines, **Zuignap Element & `@Creator` Picker** (`🎬 Video` | `👤 Creator`), **🔴 Diagnostic Session Flight Recorder** + **`📼 Recorded Sessions`** inspector, **🤖 Investigate Element with Spectra AI**, **Date Added** filtering, and 1-click duplicate cleanup.

### 6. 🧠 Spectra AI (Threat Intelligence & Chat Assistant)
- Evidence-based process and binary forensics producing a **0–100 Risk Score** (`🟢 SAFE`, `🔵 LOW RISK`, `🟡 SUSPICIOUS`, `🔴 MALICIOUS`), powered locally by **SpectraGravity AI Core** (CUDA GPU VRAM or universal CPU Normal RAM) with **Dynamic VRAM Standby**, optional Gemini cloud provider, Deterministic Offline Engine, and interactive **`💬 Ask Spectra AI`** chat.

### 7. 🎯 Threat Hunting (`Autonomous AI Sentinel` • `Learned Knowledge` • `C2 Beaconing` • `DGA Entropy` • `Geo-Fencing & ASN`)
- Multi-model (1B → 14B) local AI watchdog with CommitManager RWX memory X-Ray, live AI Thinking Console, SQLite Learned Knowledge & Review Inspector, C2 Beaconing Detector, DGA Entropy Detector & DNS Guard, and Geo-Fencing & ASN Blocker with full tooltips.

### 8. 📋 Rules (`Firewall Rules` • `Quarantine` • `Firewall Blocks`)
- Persistent granular firewall rules with live Windows Firewall verification, **5-Stage Reversible Quarantine Vault** (Process/socket kill, IFEO lockout, Service disable, Startup disable, Firewall block), and live WFP **Firewall Blocks** forensic drawer.

### 9. 🔒 Strict Mode (Block Outbound by Default + Outbound Attempt History & Event Investigator)
- Locks Windows Firewall outbound policy to BLOCK across all profiles with an automatic **60-Second Safety Rollback**, live **Blocked-Connection Auditing ON/OFF** toggle, **`⏱ This Session` & Timed Allow (`15m` / `30m` / `1h` / `2h`)** management card with automatic ~2s post-exit revocation, and the resizable right-hand **🛡️ Outbound Attempt History & Deep Event Investigator** panel.

### 10. 🛡️ DNS (Interactive Local DNS Sinkhole & Encrypted Upstream Guard)
- High-speed in-memory DNS sinkhole preloaded with 85,000+ ad and tracker domains, **7 clickable outcome & diagnostics chips**, modeless floating **Live DNS Memory Cache** and **Active Blocklists & Custom Rules** popups, 1-click System DNS Switch with 60-second safety rollback, **DoH / DoT** encrypted upstreams, SQLite query history (`dns-history.db`), and DGA Auto-Block integration.

---

## 🛑 Emergency Recovery & Safety Mechanisms

SpectraNetworkManager is built with zero-lockout safety principles:

1. **PANIC Emergency Reset Button**: Available in Settings and in the system tray menu. Instantly restores Windows Firewall outbound policy to Allow, deletes all SpectraNetworkManager firewall rules, and restores original adapter DNS configurations.
2. **Safe Recovery Mode (`--safe`)**: Run `SpectraNetworkManager.exe --safe` (or click **"SpectraNetworkManager (Safe Recovery Mode)"** in the Start Menu) to immediately reset all firewall, Air-Gap blackout, IFEO lockout, and DNS configurations offline without opening the UI.
3. **Manual Command Prompt Recovery**:
   ```cmd
   netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
   ```
4. **Emergency IFEO Cleaner Script**: Located at [`scripts/Unlock-QuarantineLockouts.ps1`](scripts/Unlock-QuarantineLockouts.ps1) to clear any orphaned execution debugger lockouts.

---

## 📦 Installation & System Requirements

### Requirements
- **OS**: Windows 10 (version 1809 or higher) or Windows 11 (64-bit x64).
- **Privileges**: Administrator rights (recommended for Strict Mode, Windows Filtering Platform auditing, firewall rules, Controlled Uninstall Air-Gap, packet capture, QoS/download limiting, and system DNS switching).
- **Runtime**: Self-contained (no external .NET installation required).

### Installation Methods
1. **Production Installer**:
   Download and run `SpectraNetworkManager-v2.7.0-Setup.exe`. Follow the guided wizard (includes an optional **Clean Install** reset option while preserving settings by default on normal upgrades).
2. **Portable Package**:
   Download `SpectraNetworkManager-v2.7.0-Portable.zip`, extract to any folder, and run `SpectraNetworkManager.exe` as Administrator.

### Automated Package Build
To compile and package the installer, portable ZIP, and `SHA256SUMS.txt` locally:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build-package.ps1
```
Output artifacts are written directly to `installer\output\`:
- `SpectraNetworkManager-v2.7.0-Setup.exe`
- `SpectraNetworkManager-v2.7.0-Portable.zip`
- `SHA256SUMS.txt`

---

## 💻 Building from Source

1. Clone the repository:
   ```bash
   git clone https://github.com/Creator-NL/SpectraNetworkManager.git
   cd SpectraNetworkManager
   ```
2. Open `SpectraNetworkManager.sln` in **Visual Studio 2022** (v17.8 or newer with *.NET desktop development* workload).
3. Ensure **`SpectraNetworkManager.App`** is set as the startup project.
4. Or build via the .NET CLI:
   ```powershell
   dotnet build SpectraNetworkManager.sln -c Release
   ```
5. Run all 4 automated .NET test suites (**396 tests**) and the Browser Guard JS test suite (**38 tests**):
   ```powershell
   dotnet test SpectraNetworkManager.sln -c Release
   node extensions/spectra-browser-guard/tests/test-youtube-engine.js
   ```

---

## 🔒 Privacy & Security Commitments

* **100% Local Execution**: All network inspections, Strict Mode outbound history, DNS sinkhole operations, packet dissections, Sentinel baselines, Controlled Install/Uninstall manifests, and SpectraGravity AI analyses run locally on your PC.
* **Zero Telemetry**: SpectraNetworkManager contains no tracking code, telemetry pings, advertising SDKs, or mandatory cloud dependencies.
* **Encrypted DNS**: Outbound DNS queries use DNS-over-HTTPS or DNS-over-TLS directly with your chosen independent upstream resolver.
* Review our complete policies in [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/SECURITY.md](docs/SECURITY.md).

---

## 📄 License & Credits

- Developed by **Biohazard Corp / Creator-NL**.
- Licensed under the open-source **[MIT License](LICENSE)**.
- Official Website: [https://biohazard-corp.nl](https://biohazard-corp.nl)
- Interactive Online Demo: [https://biohazard-corp.nl/spectranetworkmanager.html](https://biohazard-corp.nl/spectranetworkmanager.html)
