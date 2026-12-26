using System.Text;

namespace SpectraNetworkManager.Core.Ai;

/// <summary>
/// Rich live context passed to <see cref="SpectraAiDeterministicAdvisor"/> and neural system prompt builders
/// so Spectra AI can answer natural questions accurately even when operating 100% offline (0 MB VRAM).
/// </summary>
public sealed record SpectraAiTargetContext(
    InvestigationReport? Report = null,
    string? SelectedExecutablePath = null,
    string? FileDescription = null,
    string? ProductName = null,
    string? CompanyName = null,
    string? FileVersion = null,
    string? FileSizeFormatted = null,
    string? FirewallDecision = null,
    int ActiveEstablishedCount = 0,
    int ActiveListeningCount = 0,
    int ActiveUdpCount = 0,
    IReadOnlyList<string>? SampleRemoteEndpoints = null,
    IReadOnlyList<string>? MatchingStartupEntries = null,
    int TotalTrackedPrograms = 0,
    int TotalEstablishedConnections = 0,
    int UnverifiedProgramsCount = 0,
    bool DnsSinkholeActive = false,
    bool StrictModeActive = false,
    string? EngineFallbackNotice = null);

/// <summary>
/// Multi-intent conversational security Q&amp;A engine for offline/0-VRAM operation.
/// Provides specific, varied answers using live PE metadata, socket telemetry, startup persistence,
/// Authenticode status, and a built-in Windows/driver component knowledge base.
/// </summary>
public static class SpectraAiDeterministicAdvisor
{
    private static readonly Dictionary<string, (string Title, string Purpose, string NetworkNote)> KnownProcessProfiles =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["ravcpl64.exe"] = (
                "Realtek HD Audio Control Panel",
                "Manages Realtek High Definition Audio motherboard sound hardware, jack plug-in detection, speaker/headset configuration, and audio effects.",
                "Normally operates locally with 0 internet traffic. It typically runs at Windows startup (`RTHDVCPL` Registry Run key) to detect headphone/microphone jack events."),
            ["rtkauduservice64.exe"] = (
                "Realtek Audio Universal Service",
                "Companion user-mode audio helper service for Realtek HD/UAD audio drivers on Windows 10/11.",
                "Operates locally for hardware audio routing and does not require outbound internet access."),
            ["svchost.exe"] = (
                "Windows Host Process for Services",
                "Core Microsoft Windows container (`C:\\Windows\\System32\\svchost.exe`) that hosts built-in OS services such as DHCP, DNS Client, Windows Time, and Windows Update.",
                "Legitimate instances always reside in `C:\\Windows\\System32` or `SysWOW64` and carry a valid Microsoft Windows Publisher signature."),
            ["lsass.exe"] = (
                "Local Security Authority Subsystem Service",
                "Critical Windows security kernel subsystem responsible for user authentication, password policies, Active Directory/NTLM tokens, and Windows security audit logs.",
                "Must always run from `C:\\Windows\\System32\\lsass.exe`. Never terminate or quarantine genuine `lsass.exe` or Windows will immediately reboot."),
            ["nvcontainer.exe"] = (
                "NVIDIA Container",
                "Hosts background NVIDIA GeForce driver tasks including ShadowPlay overlay, display hotkeys, and optional NVIDIA driver telemetry.",
                "Blocking outbound internet access for `nvcontainer.exe` stops background NVIDIA telemetry/update checks without harming 3D GPU or CUDA performance."),
            ["jhi_service.exe"] = (
                "Intel Dynamic Application Loader Host Interface",
                "Official Intel Management Engine (ME / DAL) host service allowing Windows drivers to communicate with Intel chipset security firmware.",
                "Listens locally and normally does not need external internet connectivity."),
            ["spoolsv.exe"] = (
                "Windows Print Spooler Service",
                "Manages local and network print queues, printer drivers, and PDF/XPS print jobs.",
                "Listens on local RPC/SMB pipes; if you never use network printers, blocking external internet traffic is safe."),
            ["wininit.exe"] = (
                "Windows Start-Up Application",
                "Core session-0 Windows boot manager that launches `services.exe` and `lsass.exe` during OS startup.",
                "Protected OS system binary (`System32`); never requires external internet access."),
            ["services.exe"] = (
                "Windows Service Control Manager (SCM)",
                "Starts, stops, and manages all Windows background services and device drivers.",
                "Protected OS system binary (`System32`)."),
            ["lockapp.exe"] = (
                "Windows Lock Screen Experience",
                "Renders the Windows 10/11 lock screen overlay, clock, and Windows Spotlight background images.",
                "May connect to Microsoft CDN servers solely to download new Spotlight lock-screen wallpapers."),
            ["dwm.exe"] = (
                "Desktop Window Manager",
                "Hardware-accelerated DirectX compositor that renders all Windows desktop frames, transparency, and VSync.",
                "Purely local graphics subsystem; never requires internet connectivity."),
            ["explorer.exe"] = (
                "Windows Explorer Shell",
                "Provides the Windows Desktop, Taskbar, Start Menu, and File Explorer folders.",
                "Occasionally contacts Microsoft SmartScreen or OneDrive shell extensions."),
            ["python.exe"] = (
                "Python Interpreter Runtime",
                "Executes Python scripts, AI/PyTorch training jobs, local automation tools, or package managers (`pip`).",
                "Security depends on which `.py` script is running — allow for trusted dev/AI scripts, block if unexpected.")
        };

    public static string AnswerQuestion(string question, SpectraAiTargetContext ctx)
    {
        string q = (question ?? string.Empty).Trim();
        string qLower = q.ToLowerInvariant();
        var sb = new StringBuilder();

        if (!string.IsNullOrWhiteSpace(ctx.EngineFallbackNotice))
        {
            sb.AppendLine(ctx.EngineFallbackNotice.Trim());
            sb.AppendLine();
        }

        // 1. Conversational Greetings / Help / Capabilities
        if (IsGreetingOrHelpIntent(qLower))
        {
            sb.Append(BuildGreetingAndHelpResponse(ctx));
            return sb.ToString().Trim();
        }

        // 2. General System Security Overview (or when no target is selected)
        if (ctx.Report == null && string.IsNullOrWhiteSpace(ctx.SelectedExecutablePath))
        {
            sb.Append(BuildGeneralSystemAssistantResponse(qLower, ctx));
            return sb.ToString().Trim();
        }

        if (IsSystemWideOverviewIntent(qLower))
        {
            sb.Append(BuildSystemPostureSummary(ctx));
            return sb.ToString().Trim();
        }

        var report = ctx.Report;
        string exePath = report?.Evidence?.ExecutablePath ?? ctx.SelectedExecutablePath ?? "Unknown path";
        string procName = !string.IsNullOrWhiteSpace(report?.ProcessName)
            ? report.ProcessName
            : Path.GetFileName(exePath);
        if (string.IsNullOrWhiteSpace(procName))
            procName = "Selected Target";

        string publisher = report?.Evidence?.Publisher
                           ?? (!string.IsNullOrWhiteSpace(ctx.CompanyName) ? ctx.CompanyName : "Unsigned / Unknown publisher");
        bool isSigned = report?.Evidence?.SignatureStatus == SignatureStatus.Valid;
        bool isSystem = report?.Evidence?.IsOsBinary == true;
        int risk = report?.RiskScore ?? 0;
        var verdict = report?.Verdict ?? ThreatVerdict.Unknown;
        string recommendation = report?.FormatActionRecommendation() ?? "Review telemetry before deciding";
        string findings = (report != null && report.KeyFindings.Count > 0)
            ? string.Join("; ", report.KeyFindings)
            : "Standard local process telemetry";

        KnownProcessProfiles.TryGetValue(procName, out var knownProfile);

        // 3. "Tell me more about the program" / Program Identity & Purpose
        if (IsAboutProgramIntent(qLower))
        {
            sb.AppendLine($"📖 **About `{procName}`**:");
            sb.AppendLine();

            if (!string.IsNullOrWhiteSpace(knownProfile.Title))
            {
                sb.AppendLine($"- **Identified Component:** {knownProfile.Title}");
                sb.AppendLine($"- **What It Does:** {knownProfile.Purpose}");
                sb.AppendLine($"- **Typical Network Behavior:** {knownProfile.NetworkNote}");
            }
            else if (!string.IsNullOrWhiteSpace(ctx.FileDescription) || !string.IsNullOrWhiteSpace(ctx.ProductName))
            {
                string desc = !string.IsNullOrWhiteSpace(ctx.FileDescription) ? ctx.FileDescription! : ctx.ProductName!;
                sb.AppendLine($"- **Program Description:** {desc}");
                if (!string.IsNullOrWhiteSpace(ctx.ProductName) && !string.Equals(ctx.ProductName, desc, StringComparison.OrdinalIgnoreCase))
                    sb.AppendLine($"- **Product Suite:** {ctx.ProductName}");
                if (!string.IsNullOrWhiteSpace(ctx.CompanyName))
                    sb.AppendLine($"- **Vendor / Company:** {ctx.CompanyName}");
            }
            else
            {
                string roleGuess = isSystem
                    ? "Built-in Windows operating system component."
                    : (exePath.Contains("Program Files", StringComparison.OrdinalIgnoreCase)
                        ? "Installed desktop application or hardware driver utility."
                        : "Standalone user-space executable.");
                sb.AppendLine($"- **Classification:** {roleGuess}");
            }

            if (!string.IsNullOrWhiteSpace(ctx.FileVersion))
                sb.AppendLine($"- **File Version:** `{ctx.FileVersion}`{(!string.IsNullOrWhiteSpace(ctx.FileSizeFormatted) ? $" ({ctx.FileSizeFormatted})" : "")}");
            sb.AppendLine($"- **Location on Disk:** `{exePath}`");
            sb.AppendLine($"- **Digital Signature:** {(isSigned ? $"Verified ({publisher})" : "Unsigned binary")}");
            sb.AppendLine($"- **Current Firewall Rule:** {ctx.FirewallDecision ?? "No permanent rule yet"}");
            sb.AppendLine($"- **Live Network Activity:** {ctx.ActiveEstablishedCount} established, {ctx.ActiveListeningCount} listening, {ctx.ActiveUdpCount} UDP socket(s)");
            if (ctx.MatchingStartupEntries is { Count: > 0 })
                sb.AppendLine($"- **Windows Startup:** Registered ({string.Join(", ", ctx.MatchingStartupEntries.Take(2))})");

            sb.AppendLine($"- **Spectra Verdict:** **{verdict}** (Risk: `{risk}/100`) — {recommendation}");
            return sb.ToString().Trim();
        }

        // 4. Startup & Persistence Intent
        if (IsStartupIntent(qLower))
        {
            sb.AppendLine($"🚀 **Startup & Persistence Status for `{procName}`**:");
            sb.AppendLine();
            if (ctx.MatchingStartupEntries is { Count: > 0 })
            {
                sb.AppendLine($"Yes — `{procName}` is configured to launch automatically with Windows:");
                foreach (var entry in ctx.MatchingStartupEntries.Take(5))
                {
                    sb.AppendLine($"- `{entry}`");
                }
            }
            else if (report != null && report.KeyFindings.Any(f => f.Contains("startup", StringComparison.OrdinalIgnoreCase)))
            {
                foreach (var f in report.KeyFindings.Where(f => f.Contains("startup", StringComparison.OrdinalIgnoreCase)))
                {
                    sb.AppendLine($"- {f}");
                }
            }
            else
            {
                sb.AppendLine($"No active Registry `Run` key or Startup folder autorun entry was matched directly to `{procName}`.");
            }

            sb.AppendLine();
            sb.AppendLine(isSigned && risk < 25
                ? "💡 Because this binary is digitally signed and rated low-risk, keeping its startup entry enabled is safe if you use its hardware/software features (you can toggle it anytime under **Programs → Startup**)."
                : "⚠️ If you do not recognize why this program runs at boot, you can safely disable its autorun entry under **Programs → Startup** without deleting files.");
            return sb.ToString().Trim();
        }

        // 5. File Path, Hash & Disk Forensics Intent
        if (IsPathOrHashIntent(qLower))
        {
            sb.AppendLine($"📁 **Disk & Binary Forensics for `{procName}`**:");
            sb.AppendLine();
            sb.AppendLine($"- **Full Path:** `{exePath}`");
            if (!string.IsNullOrWhiteSpace(ctx.FileSizeFormatted))
                sb.AppendLine($"- **File Size:** {ctx.FileSizeFormatted}");
            if (!string.IsNullOrWhiteSpace(ctx.FileVersion))
                sb.AppendLine($"- **PE Version:** `{ctx.FileVersion}`");
            sb.AppendLine($"- **SHA-256 Hash:** `{report?.Evidence?.Sha256 ?? "Click 🌐 VirusTotal above to compute/query SHA-256"}`");
            sb.AppendLine($"- **Protected OS Directory:** {(isSystem ? "Yes (Windows System directory)" : "No (Standard application path)")}");
            return sb.ToString().Trim();
        }

        // 6. Safety & Risk Score Intent
        if (IsSafetyIntent(qLower))
        {
            string assessment = verdict switch
            {
                ThreatVerdict.Safe => $"✅ **`{procName}` is assessed as SAFE** (Risk Score: `{risk}/100`).",
                ThreatVerdict.LowRisk => $"🟢 **`{procName}` is LOW RISK** (Risk Score: `{risk}/100`). Normal software behavior detected.",
                ThreatVerdict.Suspicious => $"⚠️ **`{procName}` is SUSPICIOUS** (Risk Score: `{risk}/100`). Unusual attributes or location detected.",
                ThreatVerdict.Malicious => $"🚨 **`{procName}` is flagged as MALICIOUS** (Risk Score: `{risk}/100`). Immediate containment recommended.",
                _ => $"ℹ️ **`{procName}` currently has an Unknown verdict** (Risk Score: `{risk}/100`)."
            };

            sb.AppendLine(assessment);
            sb.AppendLine();
            if (!string.IsNullOrWhiteSpace(knownProfile.Title))
                sb.AppendLine($"- **Known Identity:** {knownProfile.Title} — {knownProfile.Purpose}");
            sb.AppendLine($"- **Digital Signature:** {(isSigned ? $"Cryptographically verified (**{publisher}**)" : "⚠️ **Unsigned** — publisher identity cannot be verified cryptographically")}");
            sb.AppendLine($"- **Location:** `{exePath}`");
            sb.AppendLine($"- **Telemetry Findings:** {findings}");
            sb.AppendLine($"- **Recommended Action:** {recommendation}");
            return sb.ToString().Trim();
        }

        // 7. Live Network Connections, Ports & Traffic Intent
        if (IsNetworkIntent(qLower))
        {
            sb.AppendLine($"🌐 **Network & Socket Analysis for `{procName}`**:");
            sb.AppendLine();
            sb.AppendLine($"- **Live Sockets Now:** `{ctx.ActiveEstablishedCount}` established outbound/inbound, `{ctx.ActiveListeningCount}` listening port(s), `{ctx.ActiveUdpCount}` UDP endpoint(s)");
            sb.AppendLine($"- **Firewall Decision:** `{ctx.FirewallDecision ?? "No custom rule yet"}`");

            if (ctx.SampleRemoteEndpoints is { Count: > 0 })
            {
                sb.AppendLine($"- **Active Remote Endpoints:** {string.Join(", ", ctx.SampleRemoteEndpoints.Take(6))}");
            }
            else if (ctx.ActiveEstablishedCount == 0)
            {
                sb.AppendLine("- **Active Remote Endpoints:** None — this program is not currently talking to any external internet host.");
            }

            if (!string.IsNullOrWhiteSpace(knownProfile.NetworkNote))
            {
                sb.AppendLine();
                sb.AppendLine($"💡 **Expected Behavior:** {knownProfile.NetworkNote}");
            }
            else
            {
                sb.AppendLine();
                sb.AppendLine(risk > 50
                    ? "⚠️ Because this target carries elevated risk indicators, consider blocking outbound traffic unless you actively initiated this connection."
                    : $"Observed socket behavior aligns with standard operation for `{procName}` ({publisher}).");
            }
            return sb.ToString().Trim();
        }

        // 8. Blocking / Firewall / Quarantine Impact Intent
        if (IsBlockOrQuarantineIntent(qLower))
        {
            sb.AppendLine($"🚫 **Impact of Blocking `{procName}`**:");
            sb.AppendLine();
            if (procName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) ||
                procName.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) ||
                procName.Equals("services.exe", StringComparison.OrdinalIgnoreCase) ||
                procName.Equals("wininit.exe", StringComparison.OrdinalIgnoreCase))
            {
                sb.AppendLine("⚠️ **Caution — Core Windows System Process:**");
                sb.AppendLine($"- `{procName}` is a vital Windows operating system binary. **Do NOT use 5-Stage Quarantine** on genuine `System32\\{procName}`, and note that blocking `svchost.exe` outbound can stop Windows Update, DHCP/DNS resolution, or time sync.");
                return sb.ToString().Trim();
            }

            if (!string.IsNullOrWhiteSpace(knownProfile.NetworkNote))
            {
                sb.AppendLine($"- **Component Impact:** {knownProfile.NetworkNote}");
            }

            sb.AppendLine($"- **Block Outbound (Windows Firewall):** Drops external internet packets for `{procName}` while keeping all local offline features working normally.");
            sb.AppendLine("- **5-Stage Quarantine:** Terminates active processes, blocks relaunch via IFEO, disables matching startup/services, and locks network sockets (100% reversible from **Rules → Quarantine**).");
            return sb.ToString().Trim();
        }

        // 9. Publisher & Digital Signature Intent
        if (IsPublisherIntent(qLower))
        {
            sb.AppendLine($"🔍 **Publisher & Authenticode Certificate for `{procName}`**:");
            sb.AppendLine();
            sb.AppendLine($"- **Signer / Publisher:** {publisher}");
            if (!string.IsNullOrWhiteSpace(ctx.CompanyName) && !string.Equals(ctx.CompanyName, publisher, StringComparison.OrdinalIgnoreCase))
                sb.AppendLine($"- **PE Company Metadata:** {ctx.CompanyName}");
            sb.AppendLine($"- **Signature Verification:** {(isSigned ? "✅ Valid Authenticode chain (binary has not been tampered with since signing)" : "❌ Unsigned (no embedded or catalog Authenticode signature verified)")}");
            sb.AppendLine($"- **OS Component:** {(isSystem ? "Yes (Microsoft Windows OS / WHQL Hardware Publisher)" : "No (Third-party software)")}");
            sb.AppendLine($"- **Binary Path:** `{exePath}`");
            return sb.ToString().Trim();
        }

        // 10. Conversational Context-Aware Direct Fallback (never repeats a blind template without addressing the user's question)
        sb.AppendLine($"🔎 **Offline Telemetry Brief for `{procName}`** *(regarding: \"{Truncate(q, 70)}\")*:");
        sb.AppendLine();
        if (!string.IsNullOrWhiteSpace(knownProfile.Title))
        {
            sb.AppendLine($"- **Component:** {knownProfile.Title} — {knownProfile.Purpose}");
        }
        else if (!string.IsNullOrWhiteSpace(ctx.FileDescription))
        {
            sb.AppendLine($"- **Description:** {ctx.FileDescription}{(!string.IsNullOrWhiteSpace(ctx.ProductName) ? $" ({ctx.ProductName})" : "")}");
        }
        sb.AppendLine($"- **Verdict & Risk:** **{verdict}** (`{risk}/100`) — {recommendation}");
        sb.AppendLine($"- **Publisher & Path:** {publisher} • `{exePath}`");
        sb.AppendLine($"- **Live Sockets & Rule:** `{ctx.ActiveEstablishedCount}` established, `{ctx.ActiveListeningCount}` listening • Rule: `{ctx.FirewallDecision ?? "Unassigned"}`");
        sb.AppendLine();
        sb.AppendLine("💡 *Tip: For open-ended natural-language deep dives, ensure **SpectraGravity AI Core** is running (and Minimal Mode is not locked to `0 VRAM`), or click any quick chip below (`📖 About program`, `🔌 Connections`, `🚀 Startup`, `🛡️ Is this safe?`).*");
        return sb.ToString().Trim();
    }

    private static string BuildGreetingAndHelpResponse(SpectraAiTargetContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("👋 **Hello! Spectra AI Security Assistant here.**");
        sb.AppendLine();
        if (ctx.Report != null)
        {
            sb.AppendLine($"🎯 **Active Target:** `{ctx.Report.ProcessName}` (Verdict: **{ctx.Report.Verdict}**, Risk: `{ctx.Report.RiskScore}/100`)");
            sb.AppendLine();
            sb.AppendLine("You can ask me anything about this target, for example:");
            sb.AppendLine("- *\"Can you tell me more about this program?\"*");
            sb.AppendLine("- *\"What active connections or ports is it using?\"*");
            sb.AppendLine("- *\"Does it start automatically with Windows?\"*");
            sb.AppendLine("- *\"Is it safe, and what happens if I block it?\"*");
        }
        else
        {
            sb.AppendLine($"📊 **Live System Snapshot:** Tracking `{ctx.TotalTrackedPrograms}` programs and `{ctx.TotalEstablishedConnections}` active connections (`{ctx.UnverifiedProgramsCount}` unverified).");
            sb.AppendLine();
            sb.AppendLine("Select any process above and click **✨ Run Investigation** (or right-click any row in **Connections / Programs** → **Investigate with Spectra AI**), or ask me for a *\"system security overview\"*!");
        }
        return sb.ToString();
    }

    private static string BuildGeneralSystemAssistantResponse(string qLower, SpectraAiTargetContext ctx)
    {
        if (qLower.Contains("strict") || qLower.Contains("wifi") || qLower.Contains("public"))
        {
            return $"🛡️ **Strict Mode Posture:** Currently **{(ctx.StrictModeActive ? "ACTIVE" : "INACTIVE")}**.\n\n" +
                   "Enabling **Strict Mode** blocks all outbound/inbound traffic except explicitly Allowed programs — ideal for untrusted hotel/airport Wi-Fi.";
        }

        if (qLower.Contains("dns") || qLower.Contains("ad") || qLower.Contains("tracker") || qLower.Contains("sinkhole"))
        {
            return $"🌐 **DNS Sinkhole Status:** Currently **{(ctx.DnsSinkholeActive ? "ON (Filtering Active)" : "OFF")}**.\n\n" +
                   "The local DNS Sinkhole intercepts ad, tracker, telemetry, and DGA malware domains across your PC and optional LAN Smart TVs/phones before any TCP connection is established.";
        }

        return BuildSystemPostureSummary(ctx);
    }

    private static string BuildSystemPostureSummary(SpectraAiTargetContext ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("🛡️ **Live Spectra System Security Overview**:");
        sb.AppendLine();
        sb.AppendLine($"- **Tracked Programs:** `{ctx.TotalTrackedPrograms}` (`{ctx.UnverifiedProgramsCount}` marked `NEW` without a permanent rule)");
        sb.AppendLine($"- **Established Connections:** `{ctx.TotalEstablishedConnections}` active socket(s)");
        sb.AppendLine($"- **DNS Sinkhole Shield:** {(ctx.DnsSinkholeActive ? "🟢 ON" : "⚪ OFF")}");
        sb.AppendLine($"- **Strict Lockdown Mode:** {(ctx.StrictModeActive ? "🔒 ACTIVE" : "⚪ Standard Mode")}");
        sb.AppendLine();
        sb.AppendLine("Select any program in the **Target Process** dropdown above (or right-click any connection/program row) to inspect a specific executable.");
        return sb.ToString();
    }

    private static bool IsGreetingOrHelpIntent(string q) =>
        q is "hi" or "hello" or "hey" or "hallo" or "hoi" or "help" or "?" ||
        q.StartsWith("hello ", StringComparison.Ordinal) ||
        q.StartsWith("hello?", StringComparison.Ordinal) ||
        q.StartsWith("hello ?", StringComparison.Ordinal) ||
        q.StartsWith("hi ", StringComparison.Ordinal) ||
        q.StartsWith("hi?", StringComparison.Ordinal) ||
        q.StartsWith("hey ", StringComparison.Ordinal) ||
        q.Contains("who are you") ||
        q.Contains("what can you do") ||
        q.Contains("are you working") ||
        q.Contains("are you there");

    private static bool IsSystemWideOverviewIntent(string q) =>
        q.Contains("my computer") ||
        q.Contains("my system") ||
        q.Contains("system overview") ||
        q.Contains("system status") ||
        q.Contains("network summary") ||
        q.Contains("how many programs") ||
        q.Contains("unverified programs");

    private static bool IsAboutProgramIntent(string q) =>
        q.Contains("tell me more") ||
        q.Contains("about the program") ||
        q.Contains("about this program") ||
        q.Contains("about this app") ||
        q.Contains("what is this") ||
        q.Contains("what does this") ||
        q.Contains("what does it do") ||
        q.Contains("what is ") ||
        q.Contains("explain this program") ||
        q.Contains("more info") ||
        q.Contains("more details") ||
        q.Contains("purpose of");

    private static bool IsStartupIntent(string q) =>
        q.Contains("startup") ||
        q.Contains("start up") ||
        q.Contains("autorun") ||
        q.Contains("auto-start") ||
        q.Contains("autostart") ||
        q.Contains("boot") ||
        q.Contains("persistence") ||
        q.Contains("start with windows");

    private static bool IsPathOrHashIntent(string q) =>
        q.Contains("where is") ||
        q.Contains("file path") ||
        q.Contains("which folder") ||
        q.Contains("location") ||
        q.Contains("sha256") ||
        q.Contains("sha-256") ||
        q.Contains("hash") ||
        q.Contains("virustotal") ||
        q.Contains("file size");

    private static bool IsSafetyIntent(string q) =>
        q.Contains("safe") ||
        q.Contains("malicious") ||
        q.Contains("threat") ||
        q.Contains("virus") ||
        q.Contains("malware") ||
        q.Contains("trojan") ||
        q.Contains("danger") ||
        q.Contains("risk score") ||
        q.Contains("legitimate") ||
        q.Contains("trustworthy");

    private static bool IsNetworkIntent(string q) =>
        q.Contains("network") ||
        q.Contains("internet") ||
        q.Contains("connect") ||
        q.Contains("port") ||
        q.Contains("socket") ||
        q.Contains("traffic") ||
        q.Contains("bandwidth") ||
        q.Contains("talking to") ||
        q.Contains("ip address") ||
        q.Contains("remote");

    private static bool IsBlockOrQuarantineIntent(string q) =>
        q.Contains("block") ||
        q.Contains("break") ||
        q.Contains("firewall") ||
        q.Contains("quarantine") ||
        q.Contains("consequence") ||
        q.Contains("stop it") ||
        q.Contains("kill");

    private static bool IsPublisherIntent(string q) =>
        q.Contains("publisher") ||
        q.Contains("signer") ||
        q.Contains("cert") ||
        q.Contains("signature") ||
        q.Contains("signed") ||
        q.Contains("who made") ||
        q.Contains("developer") ||
        q.Contains("vendor");

    private static string Truncate(string value, int maxLen) =>
        value.Length <= maxLen ? value : value[..maxLen] + "...";
}
