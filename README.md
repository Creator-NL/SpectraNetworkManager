# SpectraNetworkManager v2.6.5

[![Release](https://img.shields.io/badge/Release-v2.6.5-00E676?style=flat-square&logo=github)](https://github.com/Creator-NL/SpectraNetworkManager/releases)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-00D4FF?style=flat-square&logo=windows)](https://github.com/Creator-NL/SpectraNetworkManager)
[![Framework](https://img.shields.io/badge/.NET-8.0%20(Self--Contained)-7928CA?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/)
[![License](https://img.shields.io/badge/License-MIT-F5A623?style=flat-square)](LICENSE)
[![Zero Telemetry](https://img.shields.io/badge/Privacy-100%25%20Local%20%7C%20Zero%20Telemetry-22E8FF?style=flat-square)](docs/PRIVACY.md)

**SpectraNetworkManager** is a 100% local, open-source Windows network security, threat-hunting, and system defense suite combining **real-time socket monitoring**, **per-application outbound firewall & upload/download traffic limiting**, an **in-memory DNS sinkhole (Pi-hole style)**, **Wireshark-grade zero-driver packet forensics**, **automated threat hunting (C2 Beaconing, DGA Entropy, Geo-Fencing & ASN)**, a **5-stage reversible active defense quarantine vault**, **Spectra Browser Guard (Manifest V3 + AI Ad Investigator)**, **SysMon & bundled SpectraCommitManager memory optimizer**, and an **Autonomous AI Sentinel powered by the bundled native C++/CUDA SpectraGravity AI Core**.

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

## 🚀 What's New in Version 2.6.5

Version 2.6.5 expands the complete Spectra security ecosystem with **non-RTX CPU/Normal RAM AI model loading**, a full **Controlled Install & Clean Rollback Manager**, **Mozilla-Signed Browser Guard v2.6.5** with isolated **`START` / `MIDDLE` / `END`** YouTube phase engines & **Diagnostic Session Flight Recorder**, and **YouTube Creator (`@Handle`) blocking**:

* **🦊 Mozilla-Signed Spectra Browser Guard `v2.6.5` (Isolated Phase Engine + Flight Recorder)**: Re-architected into 9 clean, JSDoc-documented modular scripts (`01..09`) with strictly isolated **`START`** (Pre-Roll + `<1ms` `.ad-showing` MutationObserver + `NaN`-duration mute lock + double-ad pod silence), **`MIDDLE`** (Mid-Roll + speed preservation), and **`END`** (Post-Roll + Up-Next Autoplay + Smart Autoplay Skip) phase handlers — paired with a built-in **🔴 Diagnostic Session Flight Recorder** (floating YouTube corner pill, **🚩 Mark Issue** live telemetry bookmarks, and **`📼 Recorded Sessions`** AI analyzer inside SpectraNetworkManager) and a bundled, cryptographically Mozilla-signed Firefox `.xpi` for 1-click installation.
* **💻 Universal Non-RTX Laptop CPU / Normal RAM AI Engine**: Rebuilt dynamic-backend `ggml.dll` with bundled VC++ & OpenMP runtime DLLs so local `.gguf` models load cleanly into normal System RAM on laptops without NVIDIA RTX GPUs or CUDA 13, while preserving full CUDA GPU acceleration on RTX desktops — with explicit **`Auto` / `CPU Normal RAM (0 VRAM)` / `GPU VRAM (CUDA)`** controls across Spectra AI, 2-Step Sentinel, and SpectraGravity.
* **🧪 Controlled Install & Clean Rollback Manager (`Programs` → `Controlled Install`)**: Launch or attach to any `.exe` / `.msi` installer in a monitored session to record every created/modified file (with SHA-256 & Authenticode signer), Registry change, Windows Service, Ring-0 `.sys` kernel driver, auto-start hook, shortcut, child process tree, and live network callout — featuring optional **Offline Install Sandbox**, **Auto-Disable New Startup**, **System Restore Point**, **✨ Audit Install with Spectra AI**, **HTML/JSON report export**, and **🧹 Controlled Uninstall & Leftover Sweeper**.
* **👤 Browser Guard YouTube Creator Blocking (`@Handle` & `/channel/UC...`)**: Fixed Zuignap creator link picking inside video cards, added a dedicated **`👤 Block YouTube Creator`** button & live HUD **`🎬 Video` | `👤 Creator`** mode toggle, desktop `@Handle` rule entry, and full Creator enforcement across YouTube Home/Search/Sidebar feeds, Shorts, `/watch?v=...` owner checks, and direct channel URLs.
* **💬 Ask Spectra AI & Minimal Mode Fixes**: Fixed interactive **`Ask Spectra AI`** conversation routing, prevented premature SpectraGravity sidecar shutdown during chat queries, and ensured manually toggling Minimal Mode off stays off reliably.

* **🤖 Bundled SpectraGravity AI Core (Native C++/CUDA)**: Integrated local `.gguf` inference engine (`127.0.0.1:8080/api/spectra/*` via `llama.dll` + `ggml-cuda.dll`) with GBNF JSON grammar enforcement, **Dynamic VRAM Standby / Auto-Wake** (`0 MB` idle GPU footprint), live model switching, and **2-Step Sentinel Architecture** (fast 1B Gatekeeper screening + automatic 14B Specialist escalation).
* **🧠 Autonomous AI Sentinel & Memory Shield + Learned Knowledge Inspector**: Real-time ETW process launch monitoring, startup diff watching, and **CommitManager private RWX memory X-Ray** with 6 safety modes (`Off`, `View Only`, `Learn Mode`, `Ask Mode`, `Assisted Guardian`, `100% Autonomous`), a **100% Transparent Live AI Thinking Console**, and a local SQLite **Learned Knowledge & Review Inspector** (software-only, 0% user tracking) with Trust, Flag, Mark Reviewed, Reset, and Delete controls.
* **🎯 Automated Threat Hunting Triggers**:
  * **📡 C2 Beaconing Detector**: Periodic outbound callback cadence and jitter analysis per process.
  * **🔤 DGA Entropy Detector & DNS Guard**: Real-time Shannon entropy, vowel-starvation, and consonant-cluster detection with optional automatic Live DNS blocking and 1-click whitelisting.
  * **🌍 Geo-Fencing & ASN Blocker**: 1-click country/ASN presets (e.g. `KP`, `RU`, `CN`, `IR`, `BY`, `Tor Exits`, `AS44477`, `AS9009`), custom Country/ASN/CIDR rules (`Block`, `Alert Only`, `Allow`), Windows Firewall sync, on-demand public IP enrichment, and offline GeoIP CSV import — complete with built-in plain-English guides and tooltips across the entire Threat Hunting tab.
* **🔬 Wireshark-Grade Deep Packet Forensics (Zero-Driver)**:
  * **Follow TCP Stream** (bidirectional Client/Server dialogue in ASCII, UTF-8, Hex, and C-array views).
  * **Interactive TCP RTT Latency, Window Scaling & SYN→FIN Ladder Diagrams**.
  * **File Carving & Stream Object Extraction** with instant SHA-256 hashing and 1-click VirusTotal / Spectra AI triage.
  * **TLS / HTTPS Decryption Hub (`SSLKEYLOGFILE`)** with HTTP/2 HPACK decoding and clean keylogged browser launch.
  * **Specialized Protocol Dissectors** for SMB2/SMB3, SQL (TDS / MySQL / PostgreSQL), and VoIP RTP audio playback.
* **⚡ Minimal / Training Mode (0-VRAM & 1B-Only Options)**: Quick top-bar toggle and settings popover to drop GPU usage to `0 MB` VRAM during gaming or AI training, or restrict AI triage to the lightweight **1B-Only** model while selectively keeping individual monitors (such as live Traffic) active.
* **🚦 Per-App Traffic Limiter (Upload + Download)**: Native Windows NetQoS outbound upload limiter paired with an ETW-paced inbound download rate limiter, grouped cleanly under a unified **Traffic Limiter** menu.
* **🔍 Network Prompt WHOIS & `✨ Investigate AI` Escalation**: Automatic IP WHOIS/RDAP ownership lookup right inside Network Prompts, plus a 1-click **`✨ Investigate AI`** button on both the inline decision bar and floating toast popup to escalate any program directly into Spectra AI before deciding.
* **🛡️ Browser Guard AI Ad Investigator & Zuignap Improvements**: In-browser **Investigate Element with Spectra AI** cosmetic CSS & 3rd-party tracker neutralization with scroll-lock repair, rule **Date Added** tracking, **Check & Remove Duplicates**, and precision YouTube single-video Zuignap isolation (never blocking the whole YouTube domain).
* **📊 SysMon + Bundled SpectraCommitManager**: Live CPU, RAM, and GPU VRAM process tree telemetry with built-in **SpectraCommitManager** commit-charge X-Ray and Leak Radar.
* **🧹 Clean Install Option & Grouped UI**: Reorganized 10-tab navigation (`Connections`, `Programs`, `SysMon`, `TV & Mobile`, `Browser Guard`, `Spectra AI`, `Threat Hunting`, `Rules`, `Strict mode`, `DNS`), combined header Administrator/DNS controls, Quick Start & Check for Updates inside Settings, and an optional **Clean Install** task in the Windows installer.

---

## 🧭 Comprehensive Feature Tour (10 Grouped Tabs)

### 1. 🔌 Connections (`Active` • `Traffic` • `Port Scanner` • `Packets`)
- **Active**: Real-time TCP and UDP sockets mapped to process name, PID, icon, full disk path, Authenticode signature, reverse DNS hostname, Country/ASN, and live in/out speeds. Context actions include Allow, Block, **Traffic Limiter (Upload / Download)**, 5-Stage Quarantine, **Investigate with Spectra AI**, WHOIS, Open File Location, and End Process.
- **Traffic**: Live bandwidth charts, top talkers with resilient process identity resolution, protocol breakdown, and persistent SQLite traffic history.
- **Port Scanner**: Multithreaded LAN subnet discovery identifying active IPs, MAC vendors, hostnames, open TCP/UDP ports, Smart TVs, consoles, and IoT devices.
- **Packets**: Zero-driver packet capture with HTTP, TLS SNI, DNS, QUIC, SMB2/3, SQL, VoIP RTP, ARP, and ICMP dissectors, **Follow TCP Stream**, **File Carving**, **TLS Decryption Hub**, **TCP RTT & Ladder Graphs**, and Wireshark `.pcapng` export.

### 2. 📦 Programs (`Active` • `Startup` • `Controlled Install`)
- **Active**: Complete catalog of every program seen on your network, publisher verification badges (`✔ Publisher`, `(Windows)`, `✘ untrusted`, `not signed`), lifetime bytes sent/received, and **NEW** program indicators.
- **Startup**: Full persistence audit across Registry (`HKLM`/`HKCU`/`WOW6432Node` Run/RunOnce), Startup folders, Task Scheduler, Store/MSIX `StartupTask` contracts, and 3rd-Party Auto-Start Services — synced 1:1 with Windows Task Manager `StartupApproved` with live red/green firewall status and 1-click 5-Stage Quarantine.
- **Controlled Install**: Monitored software installation & rollback manager logging every file, Registry key, Windows Service, kernel driver, startup entry, child process, and network connection — with pre-install guardrails, Spectra AI footprint audit, HTML/JSON reports, and 1-click leftover cleanup.

### 3. 📊 SysMon (System Monitor & SpectraCommitManager)
- Real-time CPU, RAM, and per-process GPU VRAM tree telemetry with adjustable polling intervals, Windows memory tweak guides, and 1-click launch into bundled **SpectraCommitManager** for private commit X-Ray and leak diagnostics.

### 4. 📺 TV & Mobile (LAN Protection Hub)
- Network-wide protection for smartphones, tablets, Smart TVs (Samsung, LG webOS, Android TV), and IoT devices via QR-code mobile companion pairing, a 3-in-1 Smart Proxy / L3 Gateway Router / DHCP Server, per-device **Curfew Schedules**, and independent `tv-mobile-rules.json` policies.

### 5. 🛡️ Browser Guard (Mozilla-Signed `v2.6.5` Manifest V3 Extension + AI Ad Investigator)
- Official Mozilla-signed Firefox `.xpi` (`v2.6.5`, bundled for 1-click offline install) plus Chromium/Edge/Brave/Vivaldi/Opera Manifest V3 support synced via `SpectraNetworkManager.BrowserHost.exe`.
- Modular isolated **`START` / `MIDDLE` / `END`** YouTube phase engines with `<1ms` Pre-Roll `.ad-showing` interception, `0ms` mute lock, double-ad pod silence, Smart Autoplay Skip over blocked content, and optional YouTube Shorts suppression.
- **Zuignap Element & `@Creator` Picker** (`🎬 Video` | `👤 Creator`), **🔴 Diagnostic Session Flight Recorder** + **`📼 Recorded Sessions`** inspector, **🤖 Investigate Element with Spectra AI** (cosmetic CSS + 3rd-party tracker neutralization + anti-adblock scroll-lock repair), **Date Added** filtering, and 1-click duplicate cleanup.

### 6. 🧠 Spectra AI (Threat Intelligence & Chat Assistant)
- Evidence-based process and binary forensics (Authenticode signatures, SHA-256 hashing, VirusTotal lookup, listening/outbound telemetry, and historical Sentinel context) producing a **0–100 Risk Score** (`🟢 SAFE`, `🔵 LOW RISK`, `🟡 SUSPICIOUS`, `🔴 MALICIOUS`).
- Powered locally by the bundled **SpectraGravity AI Core** (`.gguf` models with Dynamic VRAM Standby/Auto-Wake and **2-Step Gatekeeper + Specialist** mode), optional Gemini cloud provider, and a built-in **Deterministic Offline Engine**.
- Interactive **`💬 Ask Spectra AI`** chat with customizable Analyst Personas and quick prompt chips.

### 7. 🎯 Threat Hunting (`Autonomous AI Sentinel` • `Learned Knowledge` • `C2 Beaconing` • `DGA Entropy` • `Geo-Fencing & ASN`)
- **Autonomous AI Sentinel & Memory Shield**: Multi-model (1B → 14B) local AI watchdog with CommitManager RWX memory X-Ray, live AI Thinking Console, and safety circuit breaker.
- **Learned Knowledge & Review**: Inspect, filter, trust, flag, mark reviewed, reset, or delete local SQLite software baselines (software-only, 0% user tracking).
- **C2 Beaconing Detector**, **DGA Entropy Detector & DNS Guard**, and **Geo-Fencing & ASN Blocker** with 1-click presets, custom rules, Windows Firewall enforcement, and full in-app guides & tooltips.

### 8. 📋 Rules (`Firewall Rules` • `Quarantine` • `Firewall Blocks`)
- **Firewall Rules**: Granular persistent application rules (direction, protocol, ports, IPv4/IPv6 CIDR/ranges) with live Windows Firewall verification (`active`, `PARTIAL`, `MISSING`) and Trusted Publisher management.
- **Quarantine (5-Stage Active Defense Vault)**: Reversible containment across (1) Process & socket kill, (2) IFEO execution lockout, (3) Windows Service disabling, (4) Auto-start removal, and (5) Windows Firewall block — with 1-click restore and OS self-healing.
- **Firewall Blocks**: Live Windows Filtering Platform (WFP) drop monitor with forensic drawer and 1-click Allow or Spectra AI escalation.

### 9. 🔒 Strict Mode ("Block Outbound by Default")
- Locks Windows Firewall outbound policy to BLOCK across all profiles, permitting only explicitly allowed programs, trusted publishers, and essential Windows networking — guarded by an automatic **60-Second Safety Rollback** with live connectivity testing.

### 10. 🛡️ DNS (Local DNS Sinkhole & Encrypted Upstream Guard)
- High-speed in-memory DNS sinkhole preloaded with 83,000+ ad and tracker domains, 1-click System DNS Switch with 60-second safety rollback, **DNS-over-HTTPS (DoH)** and **DNS-over-TLS (DoT)** with automatic failover, Firefox DoH canary protection, SQLite query history (`dns-history.db`), and DGA Auto-Block integration.

---

## 🛑 Emergency Recovery & Safety Mechanisms

SpectraNetworkManager is built with zero-lockout safety principles:

1. **PANIC Emergency Reset Button**: Available in Settings and in the system tray menu. Instantly restores Windows Firewall outbound policy to Allow, deletes all SpectraNetworkManager firewall rules, and restores original adapter DNS configurations.
2. **Safe Recovery Mode (`--safe`)**: Run `SpectraNetworkManager.exe --safe` (or click **"SpectraNetworkManager (Safe Recovery Mode)"** in the Start Menu) to immediately reset all firewall, IFEO lockout, and DNS configurations offline without opening the UI.
3. **Manual Command Prompt Recovery**:
   ```cmd
   netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
   ```
4. **Emergency IFEO Cleaner Script**: Located at [`scripts/Unlock-QuarantineLockouts.ps1`](scripts/Unlock-QuarantineLockouts.ps1) to clear any orphaned execution debugger lockouts.

---

## 📦 Installation & System Requirements

### Requirements
- **OS**: Windows 10 (version 1809 or higher) or Windows 11 (64-bit x64).
- **Privileges**: Administrator rights (recommended for Windows Filtering Platform, firewall rules, packet capture, QoS/download limiting, and system DNS switching).
- **Runtime**: Self-contained (no external .NET installation required).

### Installation Methods
1. **Production Installer**:
   Download and run `SpectraNetworkManager-v2.6.5-Setup.exe`. Follow the guided wizard (includes an optional **Clean Install** reset option while preserving settings by default on normal upgrades).
2. **Portable Package**:
   Download `SpectraNetworkManager-v2.6.5-Portable.zip`, extract to any folder, and run `SpectraNetworkManager.exe` as Administrator.

### Automated Package Build
To compile and package the installer, portable ZIP, and `SHA256SUMS.txt` locally:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build-package.ps1
```
Output artifacts are written directly to `installer\output\`:
- `SpectraNetworkManager-v2.6.5-Setup.exe`
- `SpectraNetworkManager-v2.6.5-Portable.zip`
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
5. Run all 4 automated .NET test suites and the Browser Guard JS test suite:
   ```powershell
   dotnet test SpectraNetworkManager.sln -c Release
   node extensions/spectra-browser-guard/tests/test-youtube-engine.js
   ```

---

## 🔒 Privacy & Security Commitments

* **100% Local Execution**: All network inspections, DNS sinkhole operations, packet dissections, Sentinel baselines, and SpectraGravity AI analyses run locally on your PC.
* **Zero Telemetry**: SpectraNetworkManager contains no tracking code, telemetry pings, advertising SDKs, or mandatory cloud dependencies.
* **Encrypted DNS**: Outbound DNS queries use DNS-over-HTTPS or DNS-over-TLS directly with your chosen independent upstream resolver.
* Review our complete policies in [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/SECURITY.md](docs/SECURITY.md).

---

## 📄 License & Credits

- Developed by **Biohazard Corp / Creator-NL**.
- Licensed under the open-source **[MIT License](LICENSE)**.
- Official Website: [https://biohazard-corp.nl](https://biohazard-corp.nl)
- Interactive Online Demo: [https://biohazard-corp.nl/spectranetworkmanager.html](https://biohazard-corp.nl/spectranetworkmanager.html)
