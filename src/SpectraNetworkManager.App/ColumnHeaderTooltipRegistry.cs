using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace SpectraNetworkManager.Ui;

/// <summary>
/// Centralized plain-English column header tooltip registry for all DataGrids across SpectraNetworkManager.
/// Automatically attaches descriptive tooltips to every DataGridColumnHeader on load without overriding
/// any explicit XAML HeaderStyle tooltip already defined on a column.
/// </summary>
public static class ColumnHeaderTooltipRegistry
{
    private static bool _registered;

    private static readonly Dictionary<(string GridName, string Header), string> GridSpecific = new(new GridHeaderComparer())
    {
        [("BeaconingGrid", "SCORE")] = "Beaconing confidence score (0–100) based on periodic callback regularity, low timing jitter, and sustained pulse count.",
        [("DgaFindingsGrid", "SCORE")] = "DGA randomness score (0–100) combining Shannon entropy, consonant runs, vowel starvation, and digit transitions.",
        [("StartupGrid", "STATUS")] = "Whether this startup/persistence entry is currently Enabled (runs on boot/logon) or Disabled.",
        [("QuarantineGrid", "STATUS")] = "Current containment status of the quarantined binary (Isolated in 5-Stage Vault or Restored).",
        [("TvMobileGrid", "STATUS")] = "Live protection state: Direct Protected (using Spectra DNS), Gateway Routed, or Unprotected.",
        [("LearnedProgramsGrid", "STATUS")] = "Sentinel baseline trust state: Learning, Trusted, Needs Review, or Flagged Suspicious.",
        [("CuInstalledAppsGrid", "SIGNALS")] = "Number of discovered footprint clues (install folder, uninstall entry, services, tasks, AppData) ready to inspect or sweep.",
        [("CuHistoryGrid", "🚫")] = "Number of outbound phone-home network attempts blocked red-handed during the air-gapped uninstall session.",
        [("CuHistoryGrid", "SWEPT")] = "Total leftover files, folders, Registry keys, scheduled tasks, or services cleanly swept into the Backup Vault.",
        [("CuCandidatesGrid", "SWEEP")] = "Tick to include this leftover item when clicking 'Sweep Selected Leftovers' (originals are safely backed up to the Vault first).",
        [("CuCandidatesGrid", "MATCH")] = "Confidence level: EXACT (directly tied to the app's install path/GUID/publisher) vs HEURISTIC (name match — review before sweeping).",
        [("SysMonRamGrid", "COMMIT")] = "Private Virtual Commit Charge (MB) reserved in RAM + Pagefile by this process — critical for spotting memory leaks and AI model allocations.",
        [("SysMonRamGrid", "RAM TOTAL")] = "Physical Working Set RAM (MB) currently resident in system memory for this process.",
        [("SysMonVramGrid", "CATEGORY")] = "Process classification (AI Engine, Game, Browser, System, or App) to help identify GPU VRAM consumers.",
        [("SentinelDecisionsGrid", "TIMING")] = "Total decision latency (ms) across deterministic rules and optional local 1B/14B AI triage.",
        [("SentinelDecisionsGrid", "AI CHAIN")] = "Which analysis tier made the call: Deterministic Rules, 1B Gatekeeper, or 14B Deep Specialist.",
        [("GeoRulesGrid", "ON")] = "Tick to activate this Geo-Fence or ASN rule for alerting and Windows Firewall sync.",
        [("BrowserGuardGrid", "ACTIVE")] = "Toggle to enable or pause this Browser Guard block rule without deleting it.",
        [("StrictHistoryGroupedGrid", "ATTEMPTS")] = "Total number of outbound connection attempts recorded for this executable.",
        [("StrictHistoryGroupedGrid", "DESTS")] = "Number of distinct remote IP:Port endpoints this executable tried to reach.",
        [("StrictHistoryGroupedGrid", "LAST TARGET")] = "Most recent remote IP address and port this program tried to connect to.",
        [("StrictHistoryTimelineGrid", "OUTCOME")] = "Whether this outbound attempt was blocked (new or explicit rule), prompted, or auto-allowed.",
        [("StrictHistoryTimelineGrid", "HITS")] = "Number of rapid identical retries to this exact destination coalesced within a 2-second burst.",
        [("StrictHistoryTimelineGrid", "SERVICE")] = "Well-known network service name inferred from the destination port (e.g., HTTPS, DNS, SSH)."
    };

    private static readonly Dictionary<string, string> Universal = new(StringComparer.OrdinalIgnoreCase)
    {
        ["#"] = "Sequential packet capture index number.",
        ["TIME"] = "Local clock timestamp when this event or query was recorded.",
        ["PROTO"] = "Network transport protocol (TCP, UDP, ICMP, DNS, TLS, HTTP).",
        ["DIR"] = "Traffic direction: OUT (leaving this PC) or IN (incoming to this PC).",
        ["PROGRAM"] = "Executable name of the Windows application.",
        ["PROCESS"] = "Running process name (and PID) responsible for this activity.",
        ["PROCESS NAME"] = "Executable name of the running Windows process.",
        ["PROCESS / TARGET"] = "Executable or domain target investigated by Spectra AI.",
        ["SERVICE / PARENT"] = "Windows Service hosting this socket (for svchost.exe) or parent launcher process.",
        ["PARENT"] = "Parent process that launched or spawned this process.",
        ["PARENTS"] = "Normal parent processes observed launching this program in the Sentinel baseline.",
        ["IN/s"] = "Live inbound download speed (bytes/KB/MB per second) measured via Windows ETW.",
        ["OUT/s"] = "Live outbound upload speed (bytes/KB/MB per second) measured via Windows ETW.",
        ["IN"] = "Cumulative downloaded data transferred during the selected time window.",
        ["OUT"] = "Cumulative uploaded data transferred during the selected time window.",
        ["TOTAL"] = "Combined download + upload bytes transferred.",
        ["PID"] = "Windows Process ID (PID) uniquely identifying the live process instance.",
        ["LOCAL"] = "Local IP address and port number on this PC.",
        ["REMOTE"] = "Remote server IP address and port number being contacted.",
        ["REMOTE ENDPOINT"] = "Remote IP address and destination port contacted by the process.",
        ["DESTINATION"] = "Target IP address and port of the connection or blocked packet.",
        ["SOURCE"] = "Originating IP/port or detection source that logged this entry.",
        ["HOST"] = "Reverse-DNS hostname or observed TLS SNI domain name for the remote IP.",
        ["HOST / SNI"] = "Domain name extracted from DNS query, HTTP Host header, or encrypted TLS SNI handshake.",
        ["HOSTNAME / DOMAIN"] = "Resolved hostname or domain contacted during the monitored session.",
        ["HOSTNAME / NAME"] = "Friendly name or mDNS/DNS hostname discovered for this LAN device.",
        ["DOMAIN"] = "Target domain name (FQDN) requested or matched.",
        ["DOMAIN / HOST"] = "Domain or hostname associated with this blocked or observed connection.",
        ["DOMAIN / REQUEST"] = "Domain name or request sent by this LAN/mobile/TV device.",
        ["NETWORK / ASN"] = "Network owner / Autonomous System (ISP, Cloud, CDN) & country for the remote IP.",
        ["GEO / ASN"] = "Country and Autonomous System (ISP/hosting provider) owning the remote IP.",
        ["COUNTRY / ASN"] = "Matched country code, hosting provider, or ASN for this connection hit.",
        ["STATE"] = "TCP socket state (ESTABLISHED = active, LISTEN = waiting, TIME_WAIT = closing).",
        ["SIGNER"] = "Authenticode digital signature status (Valid Publisher, Microsoft Windows, Unsigned, or Tampered).",
        ["PUBLISHER"] = "Cryptographically verified Authenticode code-signing publisher name.",
        ["PATH"] = "Full executable path on disk.",
        ["EXECUTABLE PATH"] = "Full file path on disk for this learned program.",
        ["EXECUTABLE / COMMAND LINE"] = "Full disk path and launch arguments of the captured process.",
        ["COMMAND / PATH"] = "Exact command line or executable launched automatically on Windows boot/logon.",
        ["DECISION"] = "Your current firewall decision for this executable (Allow, Block, Trusted Publisher, or NEW).",
        ["INTERNET PEERS"] = "Number of distinct public internet endpoints this program is currently talking to.",
        ["ESTABLISHED"] = "Count of active open TCP connections for this program.",
        ["LISTENING"] = "Count of open listening server ports waiting for incoming connections.",
        ["UDP"] = "Count of active UDP sockets bound by this program.",
        ["PROCS"] = "Number of running process instances sharing this executable path.",
        ["LAST ACTIVE"] = "Most recent timestamp when this program transferred network data.",
        ["LAST SEEN"] = "Most recent timestamp when this endpoint, device, or program was observed.",
        ["FIRST SEEN"] = "Earliest timestamp when this endpoint or program was first observed.",
        ["PORT"] = "TCP/UDP port number (e.g. 443 = HTTPS, 53 = DNS, 445 = SMB, 3389 = RDP).",
        ["LEN"] = "Total captured packet length in bytes.",
        ["FLAGS"] = "TCP control flags (SYN, ACK, FIN, RST, PSH) indicating handshake or teardown state.",
        ["INFO"] = "Decoded protocol summary (TLS SNI, DNS query/answer, HTTP method/URL, or TCP details).",
        ["NAME"] = "Display name of the startup item, service, scheduled task, or rule.",
        ["FIREWALL"] = "Current Windows Firewall status for this program (Allowed, Blocked, or Default).",
        ["LOCATION"] = "Windows persistence location (HKCU/HKLM Run key, Startup folder, Scheduled Task, or Service).",
        ["DATE"] = "Date and time when this Controlled Install or Uninstall session was recorded.",
        ["FILES"] = "Total files created or modified on disk during this monitored installation.",
        ["REG"] = "Total Windows Registry values/keys added or modified during this monitored installation.",
        ["SVC/DRV"] = "New Windows Services and kernel drivers (.sys) registered during this installation.",
        ["CHANGE"] = "Type of modification observed (Created, Modified, or Deleted).",
        ["SIZE"] = "File or folder size on disk.",
        ["SHA-256"] = "Cryptographic SHA-256 hash fingerprint of the binary for integrity and VirusTotal checks.",
        ["CATEGORY"] = "Classification grouping (e.g. Persistence, App Settings, Telemetry, Ads, System).",
        ["KEY PATH"] = "Full Windows Registry hive and subkey path.",
        ["VALUE"] = "Registry value name inside the key.",
        ["NEW DATA"] = "New Registry value data written by the installer.",
        ["OLD DATA"] = "Previous Registry value data before the installer changed it (used for clean rollback).",
        ["KIND"] = "Artifact category (File, Folder, Registry Key, Windows Service, Driver, Scheduled Task, Startup).",
        ["GUARDRAIL"] = "Automatic safety guardrail action applied (e.g. Auto-Disabled Startup or Sandbox Blocked).",
        ["LOCATION / START TYPE"] = "Registry/task location or Windows Service startup mode (Auto, Manual, Disabled).",
        ["TARGET / IMAGE PATH"] = "Executable or driver binary targeted by this persistence entry.",
        ["STATUS"] = "Current live status of this item, process, device, or rule.",
        ["SANDBOX"] = "Whether this network attempt was allowed or blocked by the Offline Install Sandbox.",
        ["VER"] = "Installed application version reported by Windows.",
        ["ACTION"] = "Action taken or configured (BLOCK, ALLOW, Freeze, Quarantine, or Logged).",
        ["DETAILS / REASON"] = "Plain-English explanation of why this leftover or alert was flagged.",
        ["ORIGINAL PATH"] = "Original location on disk before Spectra moved this file safely into the Backup Vault.",
        ["BACKUP VAULT PATH"] = "Protected backup copy inside Spectra's reversible Backup Vault (restorable in 1 click).",
        ["TRAFFIC"] = "Scope of network traffic matched by this firewall rule (All Traffic, specific ports, or IPs).",
        ["BLOCKS"] = "Number of blocked connection attempts recorded against this rule.",
        ["SINCE"] = "Date/time when this firewall rule was created.",
        ["EXECUTION LOCK"] = "Whether Image File Execution Options (IFEO) debugger lockout is actively preventing relaunch.",
        ["QUARANTINED AT"] = "Timestamp when this binary was isolated in the 5-Stage Quarantine Vault.",
        ["SUMMARY"] = "Overview of containment stages applied (Kill, Firewall Block, IFEO Lock, ACL, Vault Backup).",
        ["CALLER / APPLICATION"] = "Application whose packet was blocked by Windows Filtering Platform (WFP Event 5157).",
        ["SERVICE"] = "Known service or Windows subsystem associated with the destination port/process.",
        ["DEVICE TYPE"] = "Detected hardware category (Smart TV, Phone, Router, PC, Camera, IoT).",
        ["IP ADDRESS"] = "Local IPv4/IPv6 address of this device on your home network.",
        ["MAC / VENDOR"] = "Hardware MAC address and detected manufacturer (OUI vendor, e.g. Samsung, Apple, LG).",
        ["ASSIGNED GROUP"] = "Client DNS policy group assigned to this device (e.g. Smart TVs, Mobile, Default).",
        ["TOTAL QUERIES"] = "Total DNS queries observed from this LAN device.",
        ["DETAILS & GUIDANCE"] = "Plain-English status summary and next step if the device is not yet protected.",
        ["TYPE"] = "Record, rule, or item type (e.g. A, AAAA, HTTPS, Country, ASN, CIDR).",
        ["RESULT"] = "Final handling result (ok, cached, BLOCKED, FAILED, or refused).",
        ["DETAILS"] = "Additional answer data, matched rule, or error message.",
        ["CLIENT IP"] = "IP address of the local client or LAN device that triggered this event.",
        ["TITLE / ELEMENT"] = "Video title, channel/creator name, or page element picked with Zuignap.",
        ["URL / PATTERN"] = "URL, domain, video ID, or @CreatorHandle pattern matched by Browser Guard.",
        ["URL PATTERN"] = "Exact URL, wildcard, video ID, or @CreatorHandle blocked by Browser Guard.",
        ["RULE TITLE / DESCRIPTION"] = "Human-readable title or creator label saved with this Browser Guard rule.",
        ["DATE ADDED"] = "Timestamp when you added this Browser Guard rule (click column header to sort newest first!).",
        ["RESOURCE TYPE"] = "Type of blocked web resource (Video, Creator/Channel, Script, Subframe, Main Frame).",
        ["ACTIONS"] = "Quick inline action buttons for this row.",
        ["RECORDED AT"] = "Timestamp when this Browser Guard diagnostic session recording started.",
        ["DURATION"] = "Total length of the recorded YouTube/browser diagnostic session.",
        ["EXT VER"] = "Spectra Browser Guard extension version that recorded this session.",
        ["VIDEOS"] = "Number of distinct YouTube videos watched during the recorded session.",
        ["ADS SEEN"] = "Number of ad break transitions detected and handled during the session.",
        ["BOOKMARKS 🚩"] = "Manual timestamps flagged by clicking 'Flag Issue' during recording.",
        ["HEALTH / ANOMALIES"] = "Automated health summary flagging any detected pauses, stuck endings, or leaked ads.",
        ["EVENTS"] = "Total timeline events captured inside this diagnostic session.",
        ["SESSION ID"] = "Unique identifier for the saved Browser Guard session JSON file.",
        ["PHASE"] = "YouTube playback phase when this event happened (START, MIDDLE, or END).",
        ["VIDEO ID"] = "YouTube video identifier (the v=... ID from the URL).",
        ["EVENT TYPE"] = "Specific player or ad-shield event recorded at this timestamp.",
        ["VERDICT"] = "Final security assessment (Safe, Informational, Suspicious, or Malicious/High Risk).",
        ["RISK"] = "Numeric risk score (0–100) computed from cryptographic, behavioral, and AI evidence.",
        ["ENGINE"] = "Analysis engine used (Deterministic Gatekeeper, Local GGUF CPU/GPU, or Cloud).",
        ["CPU %"] = "Current percentage of total processor time consumed by this process.",
        ["RAM (MB)"] = "Physical system RAM (working set) currently held by this process in megabytes.",
        ["THR"] = "Number of active OS threads running inside this process.",
        ["DEDICATED VRAM"] = "Dedicated GPU video memory (MB) resident on your graphics card for this process.",
        ["GPU COMMIT"] = "Total GPU virtual memory committed by this process.",
        ["SHARED VRAM"] = "System RAM shared with the GPU when dedicated VRAM spills over.",
        ["OBS"] = "Number of clean behavioral observations recorded for this program in the Sentinel SQLite baseline.",
        ["TRUST"] = "Sentinel trust classification (Trusted, Learning, Needs Review, or Flagged).",
        ["PEAK MB"] = "Highest observed memory footprint (MB) recorded for this program.",
        ["REASONING / QUESTION"] = "Plain-English explanation of why Sentinel flagged or triaged this event.",
        ["CONFIDENCE"] = "Detection confidence level (Low, Medium, High, Critical) for this C2 beacon pattern.",
        ["PULSES"] = "Number of repeated periodic outbound connection pulses observed.",
        ["CADENCE & JITTER"] = "Average interval between callbacks and timing variance (low jitter = automated beacon).",
        ["TARGET LABEL"] = "Specific subdomain label analyzed for random DGA character entropy.",
        ["ENTROPY"] = "Shannon character entropy (bits) — random DGA malware names typically score > 3.5.",
        ["VOWELS"] = "Vowel ratio of the analyzed label — random strings often have very few vowels.",
        ["MAX CONS."] = "Longest consecutive consonant streak (e.g. 'xkqzv' = 5, typical of generated malware domains).",
        ["DNS ACTION"] = "Action taken by the DNS engine (Sinkholed, Alerted, or Whitelisted).",
        ["REASONS"] = "Specific heuristic signals that contributed to this DGA score.",
        ["TARGET"] = "Country ISO code (e.g. RU, KP), ASN (e.g. AS44477), or IP CIDR subnet.",
        ["DISPLAY NAME"] = "Friendly label for this Geo-Fence or ASN rule.",
        ["POLICY"] = "Enforcement mode: Alert Only (watch safely) or Block (syncs to Windows Firewall).",
        ["CIDRS"] = "Number of IP address ranges loaded for this Geo-Fence or ASN rule.",
        ["OUTCOME"] = "Whether the matching connection was Blocked or Alerted.",
        ["RULE"] = "Name of the Geo-Fence or ASN rule that matched this connection.",
        ["CACHED DOMAIN"] = "Domain name currently cached in Spectra's local RAM for instant 0 ms answers.",
        ["TTL LEFT"] = "Remaining Time-To-Live countdown before this cached DNS answer expires.",
        ["CACHED AT"] = "Local time when this DNS answer was stored in RAM.",
        ["BLOCKLIST"] = "Name of the subscribed blocklist.",
        ["UPDATED"] = "Last time this blocklist was downloaded from its source URL.",
        ["SOURCE URL"] = "Remote HTTPS URL where this blocklist is fetched from.",
        ["RULE / DOMAIN"] = "Custom domain, wildcard, or /regex/ rule."
    };

    public static void EnableGlobally()
    {
        if (_registered) return;
        _registered = true;

        EventManager.RegisterClassHandler(
            typeof(DataGrid),
            FrameworkElement.LoadedEvent,
            new RoutedEventHandler(OnAnyDataGridLoaded));
    }

    public static string? Lookup(string? gridName, string? headerText)
    {
        if (string.IsNullOrWhiteSpace(headerText)) return null;
        string clean = headerText.Trim();
        if (!string.IsNullOrWhiteSpace(gridName) && GridSpecific.TryGetValue((gridName, clean), out var specific))
            return specific;

        if (Universal.TryGetValue(clean, out var generic))
            return generic;

        // Handle dynamic/annotated headers like "DEDICATED (MB)" or "VRAM"
        if (clean.Contains("DEDICATED", StringComparison.OrdinalIgnoreCase)) return Universal["DEDICATED VRAM"];
        if (clean.Contains("SHARED", StringComparison.OrdinalIgnoreCase)) return Universal["SHARED VRAM"];
        if (clean.Contains("COMMIT", StringComparison.OrdinalIgnoreCase)) return Universal["GPU COMMIT"];
        if (clean.Contains("IP", StringComparison.OrdinalIgnoreCase) && clean.Contains("ADDR", StringComparison.OrdinalIgnoreCase)) return Universal["IP ADDRESS"];
        if (clean.Contains("PORT", StringComparison.OrdinalIgnoreCase)) return Universal["PORT"];
        if (clean.Contains("MAC", StringComparison.OrdinalIgnoreCase)) return Universal["MAC / VENDOR"];

        return null;
    }

    private static void OnAnyDataGridLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is not DataGrid grid) return;
        ApplyTo(grid);
    }

    public static void ApplyTo(DataGrid grid)
    {
        Style? baseHeaderStyle = Application.Current?.TryFindResource(typeof(DataGridColumnHeader)) as Style;
        string gridName = grid.Name ?? "";

        foreach (var col in grid.Columns)
        {
            // Respect any explicit HeaderStyle tooltip already defined in XAML (e.g. DnsGrid)
            if (col.HeaderStyle != null && HasToolTipSetter(col.HeaderStyle))
                continue;

            string? headerText = ExtractHeaderText(col.Header);
            string? tip = Lookup(gridName, headerText);
            if (string.IsNullOrWhiteSpace(tip)) continue;

            if (col.Header is FrameworkElement fe)
            {
                if (fe.ToolTip is null) fe.ToolTip = tip;
                continue;
            }

            var style = new Style(typeof(DataGridColumnHeader), col.HeaderStyle ?? baseHeaderStyle);
            style.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, tip));
            col.HeaderStyle = style;
        }
    }

    private static bool HasToolTipSetter(Style style)
    {
        for (Style? cur = style; cur != null; cur = cur.BasedOn)
        {
            foreach (var s in cur.Setters)
            {
                if (s is Setter setter && setter.Property == FrameworkElement.ToolTipProperty)
                    return true;
            }
        }
        return false;
    }

    private static string? ExtractHeaderText(object? header) => header switch
    {
        null => null,
        string s => s,
        TextBlock tb => tb.Text,
        ContentControl cc => ExtractHeaderText(cc.Content),
        System.Windows.Controls.Panel p => string.Join(" ", p.Children.OfType<object>().Select(ExtractHeaderText).Where(x => !string.IsNullOrWhiteSpace(x))),
        _ => header.ToString()
    };

    private sealed class GridHeaderComparer : IEqualityComparer<(string GridName, string Header)>
    {
        public bool Equals((string GridName, string Header) x, (string GridName, string Header) y) =>
            string.Equals(x.GridName, y.GridName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Header, y.Header, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string GridName, string Header) obj) =>
            HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.GridName),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Header));
    }
}
