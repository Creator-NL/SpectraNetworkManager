using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Serialization;
using SpectraNetworkManager.Core.ControlledInstall;

namespace SpectraNetworkManager.Core.ControlledUninstall;

public enum UninstallIsolationMode
{
    FullAirGapBlackout = 0,
    AppTreeFirewallCage = 1,
    ZeroExecutionBruteForce = 2,
    MonitorOnlyNoNetworkBlock = 3
}

public enum InstalledProgramSourceKind
{
    Win32Registry = 0,
    MsiPackage = 1,
    ControlledInstallRecord = 2,
    ManualFolderOrBinary = 3,
    RunningProcess = 4
}

public enum UninstallSweepItemKind
{
    File = 0,
    Directory = 1,
    Shortcut = 2,
    RegistryKey = 3,
    RegistryValue = 4,
    WindowsService = 5,
    KernelDriver = 6,
    ScheduledTask = 7,
    StartupEntry = 8
}

public sealed record ControlledUninstallGuardrails
{
    public UninstallIsolationMode IsolationMode { get; init; } = UninstallIsolationMode.FullAirGapBlackout;
    public int AirGapTimeoutMinutes { get; init; } = 5;
    public bool PreKillProcessesAndSockets { get; init; } = true;
    public bool TempAntiRespawnIfeoLock { get; init; } = true;
    public bool CreateSystemRestorePoint { get; init; }
    public bool BackupLeftoversToVault { get; init; } = true;
}

public sealed class InstalledProgramEntry
{
    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string DisplayVersion { get; set; } = string.Empty;
    public string InstallDate { get; set; } = string.Empty;
    public long EstimatedSizeKb { get; set; }
    public string RegistryKeyPath { get; set; } = string.Empty;
    public string InstallLocation { get; set; } = string.Empty;
    public string UninstallString { get; set; } = string.Empty;
    public string QuietUninstallString { get; set; } = string.Empty;
    public string DisplayIcon { get; set; } = string.Empty;
    public string PrimaryExecutablePath { get; set; } = string.Empty;
    public InstalledProgramSourceKind SourceKind { get; set; } = InstalledProgramSourceKind.Win32Registry;
    public string LinkedControlledInstallId { get; set; } = string.Empty;
    public int RunningProcessCount { get; set; }
    public int ActiveSocketCount { get; set; }
    public int ServiceCount { get; set; }
    public int DriverCount { get; set; }
    public int StartupCount { get; set; }
}

public sealed class UninstallSweepCandidate
{
    public UninstallSweepItemKind Kind { get; set; }
    public string TargetPath { get; set; } = string.Empty;
    public string ValueOrServiceName { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public string Reason { get; set; } = string.Empty;
    public bool IsHighConfidence { get; set; } = true;
    public bool Selected { get; set; } = true;
    public string Status { get; set; } = "Pending";
}

public sealed class UninstallFootprintPreview
{
    public InstalledProgramEntry Target { get; set; } = new();
    public DateTimeOffset ScannedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public List<InstallProcessRecord> RunningProcesses { get; set; } = [];
    public List<UninstallBlockedAttempt> ActiveConnections { get; set; } = [];
    public List<UninstallSweepCandidate> Candidates { get; set; } = [];

    [JsonIgnore]
    public int FileAndFolderCount => Candidates.Count(c =>
        c.Kind is UninstallSweepItemKind.File or UninstallSweepItemKind.Directory or UninstallSweepItemKind.Shortcut);

    [JsonIgnore]
    public int RegistryItemCount => Candidates.Count(c =>
        c.Kind is UninstallSweepItemKind.RegistryKey or UninstallSweepItemKind.RegistryValue);

    [JsonIgnore]
    public int PersistenceItemCount => Candidates.Count(c =>
        c.Kind is UninstallSweepItemKind.WindowsService
            or UninstallSweepItemKind.KernelDriver
            or UninstallSweepItemKind.ScheduledTask
            or UninstallSweepItemKind.StartupEntry);
}

public sealed record UninstallBlockedAttempt
{
    public DateTimeOffset ObservedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public int Pid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string Protocol { get; init; } = "TCP";
    public string RemoteEndpoint { get; init; } = string.Empty;
    public string HostnameOrDomain { get; init; } = string.Empty;
    public string WhoisOwner { get; init; } = string.Empty;
    public string EnforcementAction { get; init; } = "Blocked";
    public string Source { get; init; } = "WFP Firewall";
}

public sealed record UninstallBackupFileRecord
{
    public string OriginalPath { get; init; } = string.Empty;
    public string BackupPath { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTimeOffset ArchivedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

public sealed class ControlledUninstallManifest
{
    public string Id { get; set; } = "uninst-" + Guid.NewGuid().ToString("N")[..10];
    public string AppName { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string InstallLocation { get; set; } = string.Empty;
    public string RegistryUninstallKey { get; set; } = string.Empty;
    public string UninstallCommandUsed { get; set; } = string.Empty;
    public string LinkedControlledInstallId { get; set; } = string.Empty;
    public ControlledUninstallGuardrails Guardrails { get; set; } = new();
    public DateTimeOffset StartedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset CompletedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public bool VendorUninstallerRan { get; set; }
    public int? VendorUninstallerExitCode { get; set; }
    public bool EscalatedToBruteForce { get; set; }
    public bool RestorePointCreated { get; set; }
    public string RestorePointStatus { get; set; } = string.Empty;
    public string BackupVaultDirectory { get; set; } = string.Empty;
    public int PreKilledProcessCount { get; set; }
    public int PreTerminatedSocketCount { get; set; }
    public int FilesRemovedCount { get; set; }
    public int DirectoriesRemovedCount { get; set; }
    public int RegistryRemovedCount { get; set; }
    public int PersistenceRemovedCount { get; set; }
    public string SummaryNote { get; set; } = string.Empty;

    public List<UninstallBlockedAttempt> BlockedNetworkAttempts { get; set; } = [];
    public List<InstallProcessRecord> SpawnedProcesses { get; set; } = [];
    public List<InstallFileChange> ObservedFileChanges { get; set; } = [];
    public List<InstallRegistryChange> ObservedRegistryChanges { get; set; } = [];
    public List<UninstallSweepCandidate> LeftoverCandidates { get; set; } = [];
    public List<string> PendingRebootDeletions { get; set; } = [];
    public List<UninstallBackupFileRecord> BackedUpFiles { get; set; } = [];
    public List<string> SweepErrors { get; set; } = [];

    public ControlledUninstallSummary ToSummary() => new()
    {
        Id = Id,
        AppName = string.IsNullOrWhiteSpace(AppName) ? "Unknown Program" : AppName,
        AppVersion = AppVersion,
        Publisher = Publisher,
        InstallLocation = InstallLocation,
        IsolationMode = Guardrails.IsolationMode,
        EscalatedToBruteForce = EscalatedToBruteForce,
        StartedAtUtc = StartedAtUtc,
        CompletedAtUtc = CompletedAtUtc,
        BlockedAttemptCount = BlockedNetworkAttempts.Count,
        ProcessCount = SpawnedProcesses.Count,
        RemovedItemsCount = FilesRemovedCount + DirectoriesRemovedCount + RegistryRemovedCount + PersistenceRemovedCount,
        RemainingLeftoverCount = LeftoverCandidates.Count(c =>
            c.Status.Equals("Pending", StringComparison.OrdinalIgnoreCase) ||
            c.Status.StartsWith("Failed", StringComparison.OrdinalIgnoreCase)),
        PendingRebootCount = PendingRebootDeletions.Count,
        BackedUpFileCount = BackedUpFiles.Count
    };
}

public sealed record ControlledUninstallSummary
{
    public string Id { get; init; } = string.Empty;
    public string AppName { get; init; } = string.Empty;
    public string AppVersion { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public UninstallIsolationMode IsolationMode { get; init; }
    public bool EscalatedToBruteForce { get; init; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset CompletedAtUtc { get; init; }
    public int BlockedAttemptCount { get; init; }
    public int ProcessCount { get; init; }
    public int RemovedItemsCount { get; init; }
    public int RemainingLeftoverCount { get; init; }
    public int PendingRebootCount { get; init; }
    public int BackedUpFileCount { get; init; }
}

/// <summary>
/// Persisted crash-recovery state saved BEFORE enabling Full Air-Gap Blackout or Temp IFEO locks.
/// Guarantees Windows Firewall defaults and execution locks are always restored after crash, close, or --safe recovery.
/// </summary>
public sealed record AirGapRecoveryState
{
    public bool AirGapActive { get; init; }
    public DateTimeOffset ActivatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string TargetAppName { get; init; } = string.Empty;
    public int PreviousDomainDefault { get; init; } = 1;
    public int PreviousPrivateDefault { get; init; } = 1;
    public int PreviousPublicDefault { get; init; } = 1;
    public List<string> TempIfeoLockedExecutables { get; init; } = [];
}

/// <summary>
/// Parses Windows UninstallString / QuietUninstallString values cleanly into executable + arguments,
/// automatically normalizing MSI `/I{GUID}` repair strings into `/X{GUID}` uninstall commands.
/// </summary>
public static class UninstallCommandParser
{
    public static (string Executable, string Arguments, bool IsMsi) Parse(string? rawCommand)
    {
        if (string.IsNullOrWhiteSpace(rawCommand))
            return (string.Empty, string.Empty, false);

        string s = Environment.ExpandEnvironmentVariables(rawCommand.Trim());
        string exe;
        string args;

        if (s.StartsWith('"'))
        {
            int endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
            {
                exe = s[1..endQuote].Trim();
                args = s[(endQuote + 1)..].Trim();
            }
            else
            {
                exe = s.Trim('"');
                args = string.Empty;
            }
        }
        else
        {
            int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            int cmdIdx = s.IndexOf(".cmd", StringComparison.OrdinalIgnoreCase);
            int batIdx = s.IndexOf(".bat", StringComparison.OrdinalIgnoreCase);
            int msiIdx = s.IndexOf(".msi", StringComparison.OrdinalIgnoreCase);

            int bestIdx = -1;
            foreach (int idx in new[] { exeIdx, cmdIdx, batIdx, msiIdx })
            {
                if (idx > 0 && (bestIdx < 0 || idx < bestIdx))
                    bestIdx = idx;
            }

            if (bestIdx > 0)
            {
                int splitAt = bestIdx + 4;
                exe = s[..splitAt].Trim().Trim('"');
                args = splitAt < s.Length ? s[splitAt..].Trim() : string.Empty;
            }
            else
            {
                int space = s.IndexOf(' ');
                if (space > 0)
                {
                    exe = s[..space].Trim();
                    args = s[(space + 1)..].Trim();
                }
                else
                {
                    exe = s;
                    args = string.Empty;
                }
            }
        }

        string fileName = ControlledUninstallSafetyGuard.GetLeafName(exe);
        bool isMsi = fileName.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
                     fileName.Equals("msiexec", StringComparison.OrdinalIgnoreCase);

        if (isMsi)
        {
            if (!exe.Contains('\\'))
            {
                exe = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            }

            // Many MSI UninstallString entries store `MsiExec.exe /I{GUID}` instead of `/X{GUID}`
            if (args.Contains("/I{", StringComparison.OrdinalIgnoreCase))
            {
                args = args.Replace("/I{", "/X{", StringComparison.OrdinalIgnoreCase);
            }
            else if (args.Contains("/I {", StringComparison.OrdinalIgnoreCase))
            {
                args = args.Replace("/I {", "/X {", StringComparison.OrdinalIgnoreCase);
            }
            else if (args.Contains("-I{", StringComparison.OrdinalIgnoreCase))
            {
                args = args.Replace("-I{", "/X{", StringComparison.OrdinalIgnoreCase);
            }
        }

        return (exe, args, isMsi);
    }
}

/// <summary>
/// Strict OS safety guard for Controlled Uninstall &amp; Brute-Force Removal.
/// Builds on ControlledInstallSafetyGuard and adds service/driver/IFEO &amp; heuristic token safety rules
/// so Windows core services, system drivers, system binaries, and Spectra itself can NEVER be harmed.
/// </summary>
public static class ControlledUninstallSafetyGuard
{
    private static readonly HashSet<string> GenericBlockedTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "system", "system32", "common", "program", "programs",
        "software", "application", "applications", "update", "updater", "installer",
        "uninstall", "uninstaller", "setup", "runtime", "driver", "drivers", "service",
        "services", "helper", "client", "server", "app", "apps", "data", "temp", "cache",
        "files", "default", "public", "users", "local", "roaming", "desktop", "start",
        "menu", "spectra", "spectranetworkmanager", "spectragravity", "spectracommitmanager"
    };

    private static readonly HashSet<string> ProtectedServiceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "mpssvc", "bfe", "wscsvc", "windefend", "sense", "securityhealthservice",
        "dnscache", "dhcp", "lanmanserver", "lanmanworkstation", "netlogon", "nlaSvc",
        "nsi", "rpcss", "dcomlaunch", "lsm", "samss", "eventlog", "schedule",
        "plugplay", "power", "profsvc", "cryptsvc", "trustedinstaller", "wuauserv",
        "bits", "winmgmt", "vss", "swprv", "audiosrv", "audioendpointbuilder",
        "tcpip", "afd", "http", "ndis", "ntfs", "fltmgr", "volmgr", "disk",
        "SpectraNetworkManager.Engine"
    };

    public static bool IsSafeFileOrFolderToRemove(string? path, out string reason) =>
        ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(path, out reason);

    public static bool IsSafeRegistryKeyToRemove(string? keyPath, out string reason) =>
        ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(keyPath, out reason);

    public static bool IsSafeExecutableForTempIfeoLock(string? executablePath, string? excludedUninstallerPath, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            reason = "Empty executable path.";
            return false;
        }

        string fileName = GetLeafName(executablePath.Trim().Trim('"'));
        if (string.IsNullOrWhiteSpace(fileName) || !fileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Target is not an .exe binary.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(excludedUninstallerPath) &&
            fileName.Equals(GetLeafName(excludedUninstallerPath.Trim().Trim('"')), StringComparison.OrdinalIgnoreCase))
        {
            reason = "Active uninstaller executable is never locked.";
            return false;
        }

        if (ProtectedPrograms.IsProtected(executablePath) ||
            executablePath.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase))
        {
            reason = "Core Windows system executable is protected from IFEO lock.";
            return false;
        }

        string lower = fileName.ToLowerInvariant();
        if (lower is "msiexec.exe" or "cmd.exe" or "powershell.exe" or "pwsh.exe" or "conhost.exe"
            or "rundll32.exe" or "regsvr32.exe" or "svchost.exe" or "explorer.exe" or "taskhostw.exe"
            or "dllhost.exe" or "wscript.exe" or "cscript.exe" or "mshta.exe" or "mmc.exe"
            or "spectranetworkmanager.exe" or "spectranetworkmanager.engine.exe"
            or "spectranetworkmanager.browserhost.exe" or "spectragravity.app.exe"
            or "spectracommitmanager.app.exe")
        {
            reason = $"System or Spectra binary '{fileName}' is strictly protected from IFEO lock.";
            return false;
        }

        return true;
    }

    public static bool IsSafeServiceOrDriverToRemove(string? serviceName, string? imagePath, out string reason)
    {
        reason = string.Empty;
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            reason = "Empty service name.";
            return false;
        }

        if (ProtectedServiceNames.Contains(serviceName.Trim()) ||
            serviceName.Contains("SpectraNetworkManager", StringComparison.OrdinalIgnoreCase))
        {
            reason = $"Critical Windows or Spectra service '{serviceName}' is protected.";
            return false;
        }

        if (!string.IsNullOrWhiteSpace(imagePath))
        {
            string norm = Environment.ExpandEnvironmentVariables(imagePath.Trim().Trim('"'));
            if (norm.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) ||
                norm.StartsWith(@"C:\Windows\System32\svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                reason = "Core Windows system service/driver path is protected.";
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Extracts safe, specific heuristic search tokens (&gt;= 4 chars, non-generic) for discovering
    /// leftover AppData/ProgramData folders and HKLM/HKCU\Software Registry keys.
    /// </summary>
    public static IReadOnlyList<string> ExtractSafeSearchTokens(string? appName, string? publisher, string? installLocation)
    {
        var tokens = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return;
            string clean = raw.Trim().Trim('"', '\\', '/', '.', ',', '-', '_');
            if (clean.Length < 4) return;
            if (GenericBlockedTokens.Contains(clean)) return;
            if (seen.Add(clean)) tokens.Add(clean);
        }

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            string trimmed = installLocation.TrimEnd('\\', '/');
            string leaf = GetLeafName(trimmed);
            TryAdd(leaf);
        }

        TryAdd(appName);

        // Strip trailing version numbers like "MyBadApp 4.2.1 (x64)" -> "MyBadApp"
        if (!string.IsNullOrWhiteSpace(appName))
        {
            string stripped = System.Text.RegularExpressions.Regex.Replace(
                appName,
                @"\s+(v?\d+(\.\d+)*|\(x64\)|\(x86\)|64-bit|32-bit|setup|installer).*$",
                string.Empty,
                System.Text.RegularExpressions.RegexOptions.IgnoreCase).Trim();
            TryAdd(stripped);
        }

        // Only add Publisher as a secondary token when it isn't Microsoft/generic
        if (!string.IsNullOrWhiteSpace(publisher) &&
            !publisher.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) &&
            !publisher.Contains("Windows", StringComparison.OrdinalIgnoreCase))
        {
            TryAdd(publisher);
        }

        return tokens;
    }

    internal static string GetLeafName(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        string trimmed = path.Trim().TrimEnd('\\', '/');
        int sep = trimmed.LastIndexOfAny(['\\', '/']);
        return sep >= 0 && sep + 1 < trimmed.Length ? trimmed[(sep + 1)..] : trimmed;
    }
}

public static class ControlledUninstallReportExporter
{
    public static string BuildHtmlReport(ControlledUninstallManifest m)
    {
        ArgumentNullException.ThrowIfNull(m);
        static string H(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var sb = new StringBuilder(16384);
        sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"/>");
        sb.AppendLine($"<title>Controlled Uninstall Report — {H(m.AppName)}</title>");
        sb.AppendLine("<style>body{background:#0D1117;color:#E6EDF3;font-family:'Segoe UI',sans-serif;margin:24px;}h1,h2{color:#FF4D94;}h2{border-bottom:1px solid #2A3548;padding-bottom:6px;margin-top:26px;}table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px;}th,td{border:1px solid #253041;padding:7px 9px;text-align:left;vertical-align:top;word-break:break-word;}th{background:#151C28;color:#00E5FF;}tr:nth-child(even){background:#111722;}.kpi{display:inline-block;background:#151C28;border:1px solid #2A3548;border-radius:8px;padding:10px 16px;margin:0 10px 10px 0;}.kpi b{display:block;font-size:20px;color:#00E5FF;}.muted{color:#8B949E;}.danger{color:#FF4D94;font-weight:700;}</style></head><body>");
        sb.AppendLine($"<h1>🧹 Controlled Uninstall Forensic Report: {H(m.AppName)} {H(m.AppVersion)}</h1>");
        sb.AppendLine($"<p class=\"muted\">Publisher: <b>{H(m.Publisher)}</b> | Isolation: <b>{H(m.Guardrails.IsolationMode.ToString())}</b> | Brute-Force: <b>{(m.EscalatedToBruteForce ? "YES" : "No")}</b> | Started: {m.StartedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} | Completed: {m.CompletedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}</p>");

        sb.AppendLine("<div>");
        sb.AppendLine($"<div class=\"kpi\"><b class=\"danger\">{m.BlockedNetworkAttempts.Count}</b>Blocked Phone-Homes</div>");
        sb.AppendLine($"<div class=\"kpi\"><b>{m.FilesRemovedCount + m.DirectoriesRemovedCount}</b>Files/Folders Swept</div>");
        sb.AppendLine($"<div class=\"kpi\"><b>{m.RegistryRemovedCount}</b>Registry Items Swept</div>");
        sb.AppendLine($"<div class=\"kpi\"><b>{m.PersistenceRemovedCount}</b>Services/Drivers/Tasks Removed</div>");
        sb.AppendLine($"<div class=\"kpi\"><b>{m.PendingRebootDeletions.Count}</b>Pending Reboot Deletions</div>");
        sb.AppendLine($"<div class=\"kpi\"><b>{m.BackedUpFiles.Count}</b>Vault Backup Files</div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<h2>🚫 Blocked Phone-Home &amp; Network Attempts During Uninstall</h2>");
        if (m.BlockedNetworkAttempts.Count == 0)
        {
            sb.AppendLine("<p class=\"muted\">Zero outbound network contact attempts were observed during removal.</p>");
        }
        else
        {
            sb.AppendLine("<table><tr><th>Time</th><th>Process</th><th>Protocol</th><th>Remote Endpoint</th><th>Domain / Host</th><th>Action</th><th>Source</th></tr>");
            foreach (var n in m.BlockedNetworkAttempts)
            {
                sb.AppendLine($"<tr><td>{n.ObservedAtUtc.ToLocalTime():HH:mm:ss}</td><td>{H(n.ProcessName)} ({n.Pid})</td><td>{H(n.Protocol)}</td><td>{H(n.RemoteEndpoint)}</td><td>{H(n.HostnameOrDomain)}</td><td class=\"danger\">{H(n.EnforcementAction)}</td><td>{H(n.Source)}</td></tr>");
            }
            sb.AppendLine("</table>");
        }

        sb.AppendLine("<h2>🌳 Uninstaller &amp; Child Process Tree</h2>");
        sb.AppendLine("<table><tr><th>PID</th><th>Parent</th><th>Process</th><th>Executable</th><th>Command Line</th><th>Exit</th></tr>");
        foreach (var p in m.SpawnedProcesses)
        {
            sb.AppendLine($"<tr><td>{p.Pid}</td><td>{p.ParentPid?.ToString(CultureInfo.InvariantCulture) ?? "-"}</td><td>{H(p.ProcessName)}</td><td>{H(p.ExecutablePath)}</td><td>{H(p.CommandLine)}</td><td>{p.ExitCode?.ToString(CultureInfo.InvariantCulture) ?? "-"}</td></tr>");
        }
        sb.AppendLine("</table>");

        sb.AppendLine("<h2>🧹 Leftover &amp; Persistence Sweep Results</h2>");
        sb.AppendLine("<table><tr><th>Kind</th><th>Status</th><th>Target Path</th><th>Value / Service</th><th>Reason</th></tr>");
        foreach (var c in m.LeftoverCandidates)
        {
            sb.AppendLine($"<tr><td>{H(c.Kind.ToString())}</td><td>{H(c.Status)}</td><td>{H(c.TargetPath)}</td><td>{H(c.ValueOrServiceName)}</td><td>{H(c.Reason)}</td></tr>");
        }
        sb.AppendLine("</table>");

        if (m.PendingRebootDeletions.Count > 0)
        {
            sb.AppendLine("<h2>⏳ Scheduled for Deletion on Next Reboot</h2><ul>");
            foreach (string p in m.PendingRebootDeletions)
            {
                sb.AppendLine($"<li><code>{H(p)}</code></li>");
            }
            sb.AppendLine("</ul>");
        }

        sb.AppendLine("</body></html>");
        return sb.ToString();
    }
}
