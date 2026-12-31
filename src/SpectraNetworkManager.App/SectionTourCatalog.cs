namespace SpectraNetworkManager.Ui;

public sealed record SectionTourStep(
    string Key,
    string SidebarLabel,
    string Title,
    string Subtitle,
    string Overview,
    string KeyControls,
    string RecommendedWorkflow,
    string SafetyNote);

public static class SectionTourCatalog
{
    public static IReadOnlyList<SectionTourStep> Steps { get; } = new SectionTourStep[]
    {
        new(
            Key: "Connections",
            SidebarLabel: "🔌 Connections",
            Title: "LIVE CONNECTIONS, TRAFFIC, SCANNER & PACKETS",
            Subtitle: "Real-time sockets plus grouped Traffic analytics, LAN Port Scanner, and Packet Inspector",
            Overview: "Displays every active network socket on Windows with owning Process Name, PID, Authenticode signature status, Remote IP/Hostname, Port, and live Upload/Download throughput, alongside Traffic, Port Scanner, and Packets sub-tabs.",
            KeyControls: "• Sub-Tabs: Switch between '🔌 Active' sockets, '📊 Traffic' talkers & history, '🛰️ Port Scanner' LAN discovery, and '🔬 Packets' deep dissector.\n• Search Box & Filters: Filter by program, IP, hostname, port, or PID.\n• Right-Click Menu: Close socket, Kill PID, Block/Allow program in Windows Firewall, Traffic Limiter (Download & Upload), Check VirusTotal / AbuseIPDB, or Investigate with Spectra AI.",
            RecommendedWorkflow: "1. Watch Connections on a fresh install in Watch Only mode to learn what runs normally.\n2. Sort by Remote Address or Bandwidth to spot unexpected background connections.\n3. Right-click any unfamiliar program and choose 'Investigate with Spectra AI' before blocking.",
            SafetyNote: "In Watch Only mode nothing is blocked automatically. System core processes stay protected by default allow rules."),

        new(
            Key: "Programs",
            SidebarLabel: "📦 Programs",
            Title: "APPLICATIONS, STARTUP, CONTROLLED INSTALL & UNINSTALL",
            Subtitle: "Per-executable firewall status, Startup manager, Controlled Install, and Zero-Internet Controlled Uninstall Suite",
            Overview: "Groups every observed executable by disk path, shows whether its Authenticode digital signature is Valid, Unsigned, or Tampered, displays its current rule, and includes Startup, Controlled Install, and Controlled Uninstall sub-tabs.",
            KeyControls: "• Sub-Tabs: Switch between '📦 Active' programs, '🚀 Startup' persistence, '🧪 Controlled Install', and '🧹 Controlled Uninstall' right at the top of Programs.\n• Controlled Install: Run any .exe or .msi setup in a monitored session to record every file, Registry key, Windows Service, kernel driver (.sys), child process, and network callout.\n• Controlled Uninstall: Remove ANY installed, portable, or stubborn app under 🛡️ Full Air-Gap Blackout (0 outbound packets leave your PC), 🔒 App/Child-Tree Cage, or 🚫 Zero-Execution Brute-Force Removal — logging every blocked phone-home attempt red-handed and sweeping remaining files, services, drivers, tasks, and Registry keys with a Reversible Backup Vault.",
            RecommendedWorkflow: "1. Review Unsigned or Unverified apps first.\n2. Use '🧪 Controlled Install' for new third-party software.\n3. When removing sketchy or telemetry-heavy software, open '🧹 Controlled Uninstall' with 🛡️ Full Air-Gap Blackout so zero packets escape during removal (or escalate to 💥 Brute-Force if it refuses to uninstall offline).",
            SafetyNote: "Essential Windows binaries and system folders are protected by ProtectedPrograms and ControlledInstallSafetyGuard."),

        new(
            Key: "Startup",
            SidebarLabel: "🚀 Startup (in Programs)",
            Title: "WINDOWS STARTUP & PERSISTENCE MANAGER",
            Subtitle: "Located inside Programs → 🚀 Startup — inspect what launches on boot or logon",
            Overview: "Scans HKCU/HKLM Run keys, Startup folders, Scheduled Tasks, and Windows Services, displaying Authenticode signatures and firewall rules for each persistence entry.",
            KeyControls: "• Enable / Disable toggles: Safely disable non-essential auto-updaters or suspect startup entries without deleting keys blindly.\n• Right-Click: Jump to file location, run Spectra AI investigation, or block network access.",
            RecommendedWorkflow: "1. Open Startup after installing software to verify what registered persistence.\n2. Disable unwanted telemetry updaters or investigate Unsigned scripts launching from AppData/Temp.",
            SafetyNote: "Autonomous Sentinel's Startup Diff monitor (when enabled) watches these same persistence locations for unexpected silent additions."),

        new(
            Key: "ControlledInstall",
            SidebarLabel: "🧪 Controlled Install",
            Title: "CONTROLLED INSTALL & FULL FOOTPRINT TRACKER",
            Subtitle: "Located inside Programs → 🧪 Controlled Install — record every file, Registry key, service, and network call",
            Overview: "Launches or attaches to any .exe or .msi setup in a monitored session so you see the exact footprint left on disk, Windows Registry, Services, kernel drivers (.sys), Scheduled Tasks, startup keys, and outbound connections — with optional Offline Install Sandbox.",
            KeyControls: "• Browse .exe / .msi or Attach Running: Monitor any installer before or during execution.\n• Guardrails: Offline Install Sandbox (blocks installer internet), Auto-Disable New Startup Items, and System Restore Point.\n• Post-Install Firewall Policy: Automatically apply Ask, Allow, or Block rules to newly installed binaries.",
            RecommendedWorkflow: "1. Use Controlled Install whenever testing unfamiliar third-party software.\n2. Review Files, Registry, Services/Drivers, and Network tabs once installation finishes.\n3. Hand off any recorded installation directly into Controlled Uninstall for surgical cleanup later.",
            SafetyNote: "System-critical Windows directories and core OS files are protected automatically by ControlledInstallSafetyGuard."),

        new(
            Key: "ControlledUninstall",
            SidebarLabel: "🧹 Controlled Uninstall",
            Title: "ZERO-INTERNET CONTROLLED UNINSTALL SUITE",
            Subtitle: "Located inside Programs → 🧹 Controlled Uninstall — air-gapped removal + deep leftover sweeper",
            Overview: "Safely removes Win32, MSI, Store/MSIX, portable, or stubborn software under complete network blackout so uninstallers cannot phone home, log telemetry, or sabotage removal — then hunts down surviving files, folders, Registry keys, services, and tasks.",
            KeyControls: "• 3 Removal Modes: 🛡️ Full Air-Gap Blackout (0 outbound packets leave PC), 🔒 App/Child-Tree Firewall Cage, or 🚫 Zero-Execution Brute-Force Removal (deletes without running the vendor uninstaller).\n• Deep Leftover Sweeper: Exact vs Heuristic confidence badges with Reversible Backup Vault (1-click restore).\n• Blocked Phone-Homes Log: Captures every outbound packet attempted during uninstall.",
            RecommendedWorkflow: "1. Select the installed app on the left and review its discovered footprint.\n2. Pick 🛡️ Full Air-Gap Blackout to run the uninstaller completely offline (or Brute-Force for untrusted software).\n3. Review Exact leftover matches and click Sweep Selected Leftovers — backups stay safely restorable in the Vault.",
            SafetyNote: "Crash-safe air-gap recovery automatically restores your firewall/internet on exit, PANIC, or '--safe' startup recovery."),

        new(
            Key: "Traffic",
            SidebarLabel: "📊 Traffic (in Connections)",
            Title: "HISTORICAL TRAFFIC & BANDWIDTH ANALYTICS",
            Subtitle: "Located inside Connections → 📊 Traffic — SQLite history and per-program usage",
            Overview: "Tracks cumulative Sent/Received bytes and historical remote endpoints stored strictly in your local SQLite database with zero cloud uploads.",
            KeyControls: "• Time Range & App Filters: Inspect which programs transferred data while you were away.\n• Export / Clear Controls: Review or wipe stored traffic history in Settings → Clean Stored Data.",
            RecommendedWorkflow: "1. Check Traffic periodically to spot quiet background uploaders.\n2. Cross-reference unfamiliar domains against Threat Hunting → DGA / Geo-Fence.",
            SafetyNote: "All history stays 100% local on your machine."),

        new(
            Key: "Scanner",
            SidebarLabel: "🛰️ Port Scanner (in Connections)",
            Title: "LOCAL NETWORK & PORT SCANNER",
            Subtitle: "Located inside Connections → 🛰️ Port Scanner — LAN discovery and TCP port sweep",
            Overview: "Discovers live devices on your local subnet (routers, NAS boxes, phones, Smart TVs, cameras) and probes common TCP ports + service banners.",
            KeyControls: "• Subnet Target: Auto-fills your active IPv4 /24 subnet.\n• Scan Profiles: Quick discovery or deeper TCP port sweep.\n• Export / Jump: Send discovered LAN devices directly into TV & Mobile shield controls.",
            RecommendedWorkflow: "1. Run a LAN scan to verify only your own devices are present on Wi-Fi/Ethernet.\n2. Inspect open exposed ports like SMB (445), RDP (3389), or telnet (23) on your router or PC.",
            SafetyNote: "Designed strictly for your own authorized local subnet diagnostics."),

        new(
            Key: "Packets",
            SidebarLabel: "🔬 Packets (in Connections)",
            Title: "LIVE PACKET INSPECTOR & PROTOCOL DISSECTOR",
            Subtitle: "Located inside Connections → 🔬 Packets — raw capture, TLS SNI, and PCAPNG export",
            Overview: "Captures live IPv4/IPv6 packet headers and payloads directly inside Windows, dissecting TLS SNI hostnames, DNS queries, HTTP headers, SMB/mDNS discovery, Follow TCP Stream, File Carving, and VoIP audio.",
            KeyControls: "• Start / Pause Capture & Filter Bar: Focus on specific PIDs, IPs, ports, or protocols.\n• Right-Click Tools: Follow TCP Stream, File Carving, TLS Decryption Hub, or Export to Wireshark (.pcapng).",
            RecommendedWorkflow: "1. Start capture only when diagnosing a specific connection or suspicious destination.\n2. Use TLS SNI parsing to see the domain requested inside HTTPS handshakes without breaking encryption.",
            SafetyNote: "Requires Administrator privileges to open raw socket filters; leave stopped when not needed to save CPU."),

        new(
            Key: "TvMobile",
            SidebarLabel: "📺 TV & Mobile",
            Title: "SMART TV & MOBILE COMPANION SHIELD",
            Subtitle: "Block Smart TV ACR tracking and protect phones via Local DNS + QR Companion",
            Overview: "Identifies Samsung/LG/Roku/Android Smart TVs and smartphones on your LAN, manages dedicated 'tv-mobile-rules.json' blocklists, and pairs phones via a temporary QR companion code.",
            KeyControls: "• Shield All Smart TVs / Shield All Mobile Devices: Applies curated ACR & mobile ad/telemetry SDK blocklists.\n• DNS Setup Guide: Step-by-step LAN DNS setup for TVs & phones.\n• Launch Mobile Companion & QR: Pair your phone over local Wi-Fi.",
            RecommendedWorkflow: "1. Start the Spectra DNS Sinkhole (on LAN mode if pointing TV/phone DNS to your PC's LAN IP).\n2. Open 'DNS Setup Guide' for your TV brand or phone.",
            SafetyNote: "TV & Mobile custom rules stay isolated in tv-mobile-rules.json without cluttering your Windows firewall rule list."),

        new(
            Key: "BrowserGuard",
            SidebarLabel: "🧩 Browser Guard",
            Title: "BROWSER GUARD, ZUIGNAP & CREATOR SHIELD",
            Subtitle: "Native URL blocking, YouTube Video & Creator (@Handle) blocking, Shorts filtering, and MV3 extension",
            Overview: "Connects SpectraNetworkManager with the Spectra Browser Guard Chrome/Edge/Firefox extension to block tracking URLs, ads, YouTube Shorts, individual videos, and entire YouTube Creators / Channels across feeds, search, watch pages, and Shorts.",
            KeyControls: "• Zuignap Element & Creator Picker: Click a video thumbnail/title to block a single video, or click a creator name (@Handle) — or switch Zuignap to '👤 Creator Mode' — to block that entire YouTube channel everywhere.\n• Desktop Creator Rule Entry: Type '@CreatorHandle' (e.g. @AsmonTV) directly in Browser Guard to block a YouTube creator in 1 click.\n• Native Host Integration: Uses SpectraNetworkManager.BrowserHost.",
            RecommendedWorkflow: "1. Check extension status here if you installed Browser Guard in Chrome/Edge/Firefox.\n2. Use Zuignap or add '@Handle' rules to clean up unwanted videos and creators permanently.",
            SafetyNote: "Operates locally via native messaging without third-party cloud relays."),

        new(
            Key: "Ai",
            SidebarLabel: "✨ Spectra AI",
            Title: "SPECTRA AI FORENSIC INVESTIGATOR",
            Subtitle: "Local SpectraGravity GGUF on GPU VRAM (CUDA) or Normal System RAM (CPU) + deep binary analysis",
            Overview: "Collects cryptographic Authenticode evidence, SHA-256 hashes, parent lineage, open sockets, startup persistence, and virtual memory context into a prompt-injection-hardened forensic report — running locally on NVIDIA RTX GPU VRAM or automatically on Normal System RAM (CPU) on laptops without discrete GPUs.",
            KeyControls: "• Target Process Picker / Browse .exe: Investigate any live PID, file on disk, or Controlled Install footprint.\n• Compute Target (Auto / CPU RAM / GPU VRAM): Runs GGUF models cleanly in normal RAM on non-RTX laptops or full CUDA VRAM on RTX desktops.\n• Model & Idle Sleep Selector: Pick your GGUF model and Dynamic Sleep timer so memory unloads cleanly when idle.",
            RecommendedWorkflow: "1. Leave Compute on 'Auto (GPU -> CPU)' so RTX desktops use CUDA VRAM and non-RTX laptops load automatically into System RAM.\n2. Even with 0 models loaded, Spectra AI runs Deterministic Gatekeeper analysis cleanly.",
            SafetyNote: "Forensic evidence is wrapped in untrusted telemetry delimiters and validated against hard C# cryptographic rules—malicious process names or command lines cannot trick the AI into returning 'Safe'."),

        new(
            Key: "ThreatHunting",
            SidebarLabel: "🎯 Threat Hunting",
            Title: "THREAT HUNTING (BEACONS / DGA / GEO-FENCE)",
            Subtitle: "Continuous C2 callback pulse detection, random DNS entropy blocking & Geo-Fencing",
            Overview: "Combines three real-time network hunters: (1) C2 Beaconing interval/jitter detector, (2) DGA high-entropy domain blocker plugged into live DNS, and (3) Country/ASN/CIDR Geo-Fencing synced to Windows Firewall.",
            KeyControls: "• Sub-Tabs: Switch between Autonomous Sentinel, C2 Beaconing, DGA Entropy Guard, and Geo-Fencing.\n• Geo Sync / Import CSV: Load DB-IP/GeoLite2 CSV offline or enforce Country/ASN blocks.\n• Auto-Block DGA: Immediately sinkholes high-confidence DGA malware domains.",
            RecommendedWorkflow: "1. Tune Beaconing sample threshold and DGA threshold if your developer tools hit false positives.\n2. Leave Geo-Fence rules on 'Alert Only' first before switching high-impact countries to 'Block'.",
            SafetyNote: "Forwarded detections feed directly into Autonomous Sentinel (when enabled) for correlated host response."),

        new(
            Key: "Sentinel",
            SidebarLabel: "🤖 Autonomous Sentinel",
            Title: "AUTONOMOUS SENTINEL & COMMITMANAGER SHIELD",
            Subtitle: "6 protection modes (Off / View / Learn / Ask / Guardian / Autonomous) + 1B→14B AI & RWX X-Ray",
            Overview: "Monitors newly starting background processes (ETW + fallback diff), Startup persistence changes, and native Win32 VirtualQueryEx private RWX executable memory (from SpectraCommitManager) using a SQLite behavioral baseline and multi-model 1B→14B AI triage.",
            KeyControls: "• Protection Mode Selector (OFF BY DEFAULT):\n" +
                         "  ⏻ Off: Completely idle (recommended until you're ready).\n" +
                         "  👁️ View Only: Passive anomaly feed, zero prompts, zero blocks.\n" +
                         "  🧠 Learn Mode (100% Silent, Software-Only): Studies ONLY programs (hashes, parents, CLI patterns, memory envelopes) — 0% user tracking — with ZERO popups over days/weeks.\n" +
                         "  ❓ Ask Mode: Prompts you whenever a new/unlearned or drifted app runs (switch to this later once you're ready).\n" +
                         "  🛡️ Assisted Guardian: 1B→14B AI triages first and asks only when risk >= threshold.\n" +
                         "  🤖 100% Autonomous: Suspends high-risk processes first (NtSuspendProcess) & freezes critical threats.\n" +
                         "• Green 'Sentinel: LEARN xx%' Badge: Click anytime to jump straight to Learned Knowledge & Review!\n" +
                         "• ⚡ Audit Active Background Apps: On-demand RWX + AI sweep even while background monitoring is Off.",
            RecommendedWorkflow: "1. Start in Off or silent Learn Mode on a brand-new PC and let it study normal software quietly across days/weeks (60+ apps & 7+ days span for true 100% maturity) without annoying popups.\n2. Click the green 'Sentinel: LEARN xx%' badge or open '📚 Learned Knowledge & Review' anytime to inspect what was learned, trust good tools, or delete mistaken entries.\n3. Enable Ask Mode or 100% Autonomous only once your baseline bar reaches mature readiness.",
            SafetyNote: "Learn Mode tracks 0% of the user and 100% software behavior only. High-risk events during Learn Mode never poison the baseline and queue silently for calm review."),

        new(
            Key: "LearnedKnowledge",
            SidebarLabel: "📚 Learned Knowledge",
            Title: "SENTINEL LEARNED KNOWLEDGE & REVIEW INSPECTOR",
            Subtitle: "Full transparency, inspection, trust control, and deletion over every learned program baseline",
            Overview: "Shows every single executable profile stored in Spectra Sentinel's local SQLite baseline so nothing is a black box: exact SHA-256 binary hashes, Authenticode publisher, normal parent launchers, normalized command-line templates, remote destinations, memory envelopes, and any anomalies queued quietly during Learn Mode.",
            KeyControls: "• Filter Pills & Search: Switch between All Learned, Needs Review / Queued Alerts, User Trusted, Flagged Suspicious, and Unsigned/Unverified.\n• Right-Side Forensic Inspector: Click any program row to read everything Sentinel learned about it plus any queued alerts.\n• Management Actions: Mark Trusted, Flag Suspicious, Delete Bad Learned Program (scrub completely), Reset & Re-Learn Program (0 obs fresh start), or Purge All Baselines.",
            RecommendedWorkflow: "1. Check 'Needs Review / Queued Alerts' calmly whenever convenient — Learn Mode logs suspicious items here with zero popup stress.\n2. If a faulty or test tool accidentally entered the baseline, click '🗑️ Delete Program' or '🔄 Reset & Re-Learn' to fix it cleanly.\n3. Only trust software whose disk path and publisher match what you installed.",
            SafetyNote: "100% local SQLite storage on your PC. Studies only executable behavior (0% user documents, keystrokes, or personal browsing)."),

        new(
            Key: "SysMon",
            SidebarLabel: "📈 SysMon & Commit",
            Title: "SYSTEM MONITOR & COMMITMANAGER BRIDGE",
            Subtitle: "CPU topology, RAM vs Commit charge, Dedicated/Shared GPU VRAM, and Kernel Memory Purge",
            Overview: "Shows real-time CPU load per process, physical RAM + Windows Commit Charge breakdown, Dedicated GPU Resident vs GPU Commit vs Shared VRAM (RTX/GPU pipelines), and direct bridge buttons into SpectraCommitManager.",
            KeyControls: "• Trim Working Sets / Flush Standby Cache / Flush Modified Pages / Reclaim GPU VRAM: Reclaim stale memory cleanly.\n• CommitManager Button: Launch SpectraCommitManager for deep Commit X-Ray and Leak Radar analysis.\n• Tweak Guide: Practical tips for cutting Discord/browser VRAM usage.",
            RecommendedWorkflow: "1. Watch RAM TOTAL vs COMMIT when testing heavy AI models or games.\n2. Use Trim Working Sets gently before launching large local LLMs if RAM is tight.",
            SafetyNote: "Memory purge commands use official Windows NT memory APIs safely without terminating user apps."),

        new(
            Key: "Rules",
            SidebarLabel: "📜 Rules",
            Title: "UNIFIED FIREWALL RULES, QUARANTINE & BLOCKS",
            Subtitle: "Allow/Block rules, Trusted Publishers, plus grouped Quarantine Vault and Firewall Blocks",
            Overview: "Central control center for all Allow/Block rules, Cryptographic Trusted Publishers, the 5-Stage Quarantine Vault sub-tab, and the live WFP Firewall Blocks log sub-tab.",
            KeyControls: "• Sub-Tabs: Switch between '📜 Active' rules, '🔒 Quarantine' vault, and '🚫 Firewall blocks' right inside Rules.\n• Rule Direction (Inbound / Outbound / Both) & Traffic Scope.\n• Delete / Toggle Rule: Immediately updates live Windows Firewall rules under the SpectraNetworkManager group.",
            RecommendedWorkflow: "1. Clean up stale temporary Block or Allow rules here.\n2. Remember: Blocked or Allowed rules persist until changed, or reset cleanly via PANIC / Safe Mode.",
            SafetyNote: "Spectra tags every rule in the 'SpectraNetworkManager' Windows Firewall group so it never corrupts built-in Windows rules."),

        new(
            Key: "Quarantine",
            SidebarLabel: "🔒 Quarantine (in Rules)",
            Title: "5-STAGE REVERSIBLE ACTIVE DEFENSE QUARANTINE",
            Subtitle: "Located inside Rules → 🔒 Quarantine — restore isolated apps anytime in 1 click",
            Overview: "Displays every executable isolated by Active Defense or Autonomous Sentinel along with its timestamp, reason, SHA-256 hash, and reversible 5-stage containment steps (process termination, firewall block, IFEO lockout, ACL lock, compressed vault backup).",
            KeyControls: "• Restore from Quarantine: Reverses all 5 stages and restores the binary back to its original disk path safely.\n• Delete Permanently: Removes the isolated vault copy once confirmed unwanted.",
            RecommendedWorkflow: "1. Never panic if a false positive gets quarantined—open Quarantine, review the reason, and click Restore.\n2. In Sentinel Decisions you can also click 'Allow & Trust' to restore AND teach the baseline.",
            SafetyNote: "Protected Windows core files and Spectra executables are blocked from quarantine automatically."),

        new(
            Key: "Strict",
            SidebarLabel: "🛡️ Strict Mode",
            Title: "STRICT MODE (DENY-FIRST OUTBOUND LOCKDOWN)",
            Subtitle: "Blocks all unauthorized outbound connections with a 60-second safety rollback timer",
            Overview: "Switches Windows Firewall outbound default action to Block so ONLY explicitly allowed apps and critical Windows network essentials (DNS/DHCP/system core) can reach the internet.",
            KeyControls: "• Enable Strict Mode: Starts a 60-second countdown confirmation banner—if you do not click Keep (e.g., lost network control), Windows automatically rolls back!\n• PANIC Button: Instantly restores Windows default outbound policy.",
            RecommendedWorkflow: "1. Build your Allow rules in Watch or Ask Mode FIRST before switching on Strict Mode.\n2. Ideal on untrusted public Wi-Fi or high-security testing sessions.",
            SafetyNote: "Protected by automatic 60s dead-man switch rollback plus offline 'SpectraNetworkManager.exe --safe' recovery."),

        new(
            Key: "Dns",
            SidebarLabel: "🌐 DNS Sinkhole",
            Title: "HIGH-SPEED LOCAL DNS SINKHOLE & INTERACTIVE METRICS",
            Subtitle: "Blocks ads, trackers, malware, and DGA domains system-wide via 127.0.0.1:53 with clickable filters & popups",
            Overview: "Runs a local UDP/TCP/DoH/DoT DNS sinkhole that filters every lookup against curated blocklists, custom block/allow lists, Threat Hunting DGA scores, and TV/Mobile rules — with dedicated per-outcome memory + SQLite history so rare failures never scroll away.",
            KeyControls: "• Clickable Metric Chips: Click '⚠️ Failed', '🚫 Blocked', '⚡ Cached', or '🌐 Forwarded' to filter instantly (plus '🪟 Pop Out' to keep filtered results on screen while browsing other tabs!).\n• Floating Compact→Expandable Popups: Click '🛡️ Domains on lists' or '💾 Cache' to open stay-on-screen summary popups with '🔍 Expand Deeper View ▾'.\n• Point PC to SpectraNetworkManager / Restore original DNS: 1-click adapter switching backed by an automatic 60-second safety rollback.",
            RecommendedWorkflow: "1. Start DNS and run 'Test my DNS server' to verify filtering.\n2. Click any metric chip (e.g. Failed or Blocked) or hover any column header/cell for plain-English explanations.\n3. Use '🪟 Pop Out' or the Blocklists/Cache popups when investigating across multiple tabs.",
            SafetyNote: "Uninstalling, clicking 'Restore original DNS', or running '--safe' automatically reverts network adapters back to automatic DHCP DNS."),

        new(
            Key: "MinimalMode",
            SidebarLabel: "⚡ Minimal / Training Mode",
            Title: "MINIMAL / ZERO-VRAM GPU TRAINING MODE",
            Subtitle: "Top-right header toggle & system tray — guarantees 0 MB AI VRAM while training models or gaming",
            Overview: "Designed for heavy local AI model training (12 GB+ VRAM / 59 GB+ RAM) and ultra-low overhead operation. Activating Minimal Mode immediately unloads GPU GGUF models to 0 MB VRAM and pauses heavy background scanners while keeping your firewall and DNS active.",
            KeyControls: "• AI VRAM Policy: Choose '🔒 0 MB VRAM Lock (Default)', '⚡ Small 1B Model Only (~1 GB)', or '🧠 Allow All Models'.\n• Selective Subsystems: Independently keep ETW Traffic tracking, CPU-only Sentinel baseline, Threat Hunting, or SysMon running if desired.\n• Smart Training Guard: Optionally auto-enables Minimal Mode if python/pytorch allocates ≥12 GB RAM.",
            RecommendedWorkflow: "1. Toggle Minimal Mode ON from the top-right header or System Tray before launching heavy GPU training.\n2. Click the ⚙ cog next to Minimal Mode to customize which CPU-only trackers stay active.",
            SafetyNote: "Your Windows Firewall rules, Strict Mode, and DNS Sinkhole remain 100% active during Minimal Mode."),

        new(
            Key: "Blocks",
            SidebarLabel: "🧱 Firewall Blocks (in Rules)",
            Title: "LIVE WINDOWS KERNEL FIREWALL BLOCK LOG",
            Subtitle: "Located inside Rules → 🚫 Firewall blocks — WFP Event 5157 blocked packet stream",
            Overview: "Reads Windows Security Audit Event 5157 telemetry so you see the exact executable, direction, protocol, IP, and port blocked by Windows Firewall in real time.",
            KeyControls: "• Live Refresh & Search: Spot immediately if strict rules or block rules stopped a legitimate program you want to Allow.",
            RecommendedWorkflow: "1. If something stops working while Strict Mode or Sentinel Block is active, check Firewall Blocks first.\n2. One-click convert a blocked executable into an Allow rule if legitimate.",
            SafetyNote: "Read-only diagnostic stream from Windows WFP auditing.")
    };

    public static int FindIndex(string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return 0;
        for (int i = 0; i < Steps.Count; i++)
        {
            if (string.Equals(Steps[i].Key, key, StringComparison.OrdinalIgnoreCase))
                return i;
        }
        return 0;
    }
}
