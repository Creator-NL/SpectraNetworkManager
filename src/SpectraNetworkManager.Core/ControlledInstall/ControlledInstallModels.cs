using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core.ControlledInstall;

public enum ControlledInstallFirewallPolicy
{
    AskMode = 0,
    BlockInternet = 1,
    AllowInternet = 2
}

public sealed record ControlledInstallGuardrails
{
    public bool OfflineInstallSandbox { get; init; }
    public bool AutoDisableNewStartupItems { get; init; }
    public bool CreateSystemRestorePoint { get; init; }
    public ControlledInstallFirewallPolicy PostInstallFirewallPolicy { get; init; } = ControlledInstallFirewallPolicy.AskMode;
}

public enum InstallFileChangeKind
{
    Created = 0,
    Modified = 1,
    Deleted = 2
}

public sealed record InstallFileChange
{
    public string Path { get; init; } = string.Empty;
    public InstallFileChangeKind ChangeKind { get; init; }
    public long SizeBytes { get; init; }
    public bool IsExecutableOrDriver { get; init; }
    public string Sha256 { get; init; } = string.Empty;
    public string SignerSummary { get; init; } = string.Empty;
    public DateTimeOffset ObservedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

public enum InstallRegistryChangeKind
{
    KeyAdded = 0,
    ValueAdded = 1,
    ValueModified = 2,
    ValueDeleted = 3,
    KeyDeleted = 4
}

public enum InstallRegistryCategory
{
    Software = 0,
    Uninstall = 1,
    StartupPersistence = 2,
    ServiceOrDriver = 3,
    FileAssociationOrShell = 4,
    EnvironmentOrPath = 5,
    Other = 6
}

public sealed record InstallRegistryChange
{
    public string KeyPath { get; init; } = string.Empty;
    public string ValueName { get; init; } = string.Empty;
    public InstallRegistryChangeKind ChangeKind { get; init; }
    public string ValueKind { get; init; } = string.Empty;
    public string OldValue { get; init; } = string.Empty;
    public string NewValue { get; init; } = string.Empty;
    public InstallRegistryCategory Category { get; init; }
}

public enum InstallPersistenceKind
{
    WindowsService = 0,
    KernelDriver = 1,
    RegistryRun = 2,
    StartupFolder = 3,
    ScheduledTask = 4,
    AppxStartupTask = 5,
    Shortcut = 6
}

public sealed record InstallPersistenceChange
{
    public InstallPersistenceKind Kind { get; init; }
    public string Name { get; init; } = string.Empty;
    public string TargetPath { get; init; } = string.Empty;
    public string LocationOrStartType { get; init; } = string.Empty;
    public bool WasAutoDisabled { get; init; }
    public string StartupEntryId { get; init; } = string.Empty;
}

public sealed record InstallProcessRecord
{
    public int Pid { get; init; }
    public int? ParentPid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = string.Empty;
    public string CommandLine { get; init; } = string.Empty;
    public DateTimeOffset StartedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ExitedAtUtc { get; init; }
    public int? ExitCode { get; init; }
}

public sealed record InstallNetworkRecord
{
    public DateTimeOffset ObservedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public int Pid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string Protocol { get; init; } = "TCP";
    public string RemoteEndpoint { get; init; } = string.Empty;
    public string HostnameOrDomain { get; init; } = string.Empty;
    public string WhoisOwner { get; init; } = string.Empty;
    public bool WasBlocked { get; init; }
}

public sealed class ControlledInstallManifest
{
    public string Id { get; set; } = "inst-" + Guid.NewGuid().ToString("N")[..10];
    public string AppName { get; set; } = string.Empty;
    public string AppVersion { get; set; } = string.Empty;
    public string Publisher { get; set; } = string.Empty;
    public string InstallLocation { get; set; } = string.Empty;
    public string UninstallCommand { get; set; } = string.Empty;
    public string PrimaryExecutablePath { get; set; } = string.Empty;
    public string InstallerPath { get; set; } = string.Empty;
    public string InstallerArguments { get; set; } = string.Empty;
    public string InstallerSha256 { get; set; } = string.Empty;
    public string InstallerSigner { get; set; } = string.Empty;
    public DateTimeOffset StartedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset CompletedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public ControlledInstallGuardrails Guardrails { get; set; } = new();
    public bool RestorePointCreated { get; set; }
    public string RestorePointStatus { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;

    public List<InstallFileChange> Files { get; set; } = [];
    public List<InstallRegistryChange> RegistryChanges { get; set; } = [];
    public List<InstallPersistenceChange> PersistenceChanges { get; set; } = [];
    public List<InstallProcessRecord> Processes { get; set; } = [];
    public List<InstallNetworkRecord> NetworkEvents { get; set; } = [];

    [JsonIgnore]
    public long TotalBytesWritten => Files
        .Where(f => f.ChangeKind != InstallFileChangeKind.Deleted && f.SizeBytes > 0)
        .Sum(f => f.SizeBytes);

    [JsonIgnore]
    public int DroppedExecutableCount => Files
        .Count(f => f.ChangeKind != InstallFileChangeKind.Deleted && f.IsExecutableOrDriver);

    [JsonIgnore]
    public int KernelDriverCount => PersistenceChanges
        .Count(p => p.Kind == InstallPersistenceKind.KernelDriver);

    [JsonIgnore]
    public int ServiceCount => PersistenceChanges
        .Count(p => p.Kind == InstallPersistenceKind.WindowsService);

    [JsonIgnore]
    public int StartupCount => PersistenceChanges
        .Count(p => p.Kind is InstallPersistenceKind.RegistryRun
            or InstallPersistenceKind.StartupFolder
            or InstallPersistenceKind.ScheduledTask
            or InstallPersistenceKind.AppxStartupTask);

    public ControlledInstallSummary ToSummary() => new()
    {
        Id = Id,
        AppName = string.IsNullOrWhiteSpace(AppName) ? Path.GetFileNameWithoutExtension(InstallerPath) : AppName,
        AppVersion = AppVersion,
        Publisher = string.IsNullOrWhiteSpace(Publisher) ? InstallerSigner : Publisher,
        InstallLocation = InstallLocation,
        UninstallCommand = UninstallCommand,
        PrimaryExecutablePath = PrimaryExecutablePath,
        InstallerPath = InstallerPath,
        StartedAtUtc = StartedAtUtc,
        CompletedAtUtc = CompletedAtUtc,
        FileCount = Files.Count,
        TotalBytesWritten = TotalBytesWritten,
        DroppedExecutableCount = DroppedExecutableCount,
        RegistryChangeCount = RegistryChanges.Count,
        ServiceCount = ServiceCount,
        KernelDriverCount = KernelDriverCount,
        StartupCount = StartupCount,
        ProcessCount = Processes.Count,
        NetworkEventCount = NetworkEvents.Count,
        PostInstallFirewallPolicy = Guardrails.PostInstallFirewallPolicy,
        OfflineSandboxUsed = Guardrails.OfflineInstallSandbox
    };
}

public sealed record ControlledInstallSummary
{
    public string Id { get; init; } = string.Empty;
    public string AppName { get; init; } = string.Empty;
    public string AppVersion { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string UninstallCommand { get; init; } = string.Empty;
    public string PrimaryExecutablePath { get; init; } = string.Empty;
    public string InstallerPath { get; init; } = string.Empty;
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset CompletedAtUtc { get; init; }
    public int FileCount { get; init; }
    public long TotalBytesWritten { get; init; }
    public int DroppedExecutableCount { get; init; }
    public int RegistryChangeCount { get; init; }
    public int ServiceCount { get; init; }
    public int KernelDriverCount { get; init; }
    public int StartupCount { get; init; }
    public int ProcessCount { get; init; }
    public int NetworkEventCount { get; init; }
    public ControlledInstallFirewallPolicy PostInstallFirewallPolicy { get; init; }
    public bool OfflineSandboxUsed { get; init; }
}

public enum LeftoverKind
{
    File = 0,
    Directory = 1,
    RegistryKey = 2,
    RegistryValue = 3,
    Shortcut = 4
}

public sealed class LeftoverCandidate
{
    public LeftoverKind Kind { get; init; }
    public string TargetPath { get; init; } = string.Empty;
    public string ValueName { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public string Reason { get; init; } = string.Empty;
    public bool SelectedByDefault { get; set; } = true;
}

/// <summary>
/// Hard safety guard ensuring Controlled Uninstall / Leftover Sweeper can NEVER delete
/// core Windows folders, shared system roots, user document roots, or Spectra's own binaries.
/// </summary>
public static class ControlledInstallSafetyGuard
{
    private static readonly HashSet<string> CriticalRegistryPrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        @"HKLM\SYSTEM\CurrentControlSet\Control",
        @"HKLM\SYSTEM\CurrentControlSet\Enum",
        @"HKLM\SYSTEM\CurrentControlSet\Hardware Profiles",
        @"HKLM\SOFTWARE\Microsoft\Windows NT",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide",
        @"HKLM\SAM",
        @"HKLM\SECURITY",
        @"HKLM\BCD00000000"
    };

    public static bool IsExecutableOrDriverExtension(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string ext = Path.GetExtension(path);
        return ext.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".sys", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".ocx", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".scr", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".msi", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".ps1", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || ext.Equals(".cmd", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsSafeFileOrFolderToSweep(string? candidatePath, out string blockReason)
    {
        blockReason = string.Empty;
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            blockReason = "Empty path.";
            return false;
        }

        string norm = candidatePath.Trim().Replace('/', '\\').TrimEnd('\\');
        if (norm.Length <= 3 || (norm.Length == 2 && norm[1] == ':'))
        {
            blockReason = "Drive root is never eligible for cleanup.";
            return false;
        }

        // Protect C:\Windows and all core ProtectedPrograms folders
        if (ProtectedPrograms.IsProtected(norm + "\\probe.exe") ||
            norm.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase))
        {
            blockReason = "Protected Windows operating system path.";
            return false;
        }

        // Protect SpectraNetworkManager itself
        if (norm.Contains("SpectraNetworkManager", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains("SpectraGravity", StringComparison.OrdinalIgnoreCase) ||
            norm.Contains("SpectraCommitManager", StringComparison.OrdinalIgnoreCase))
        {
            blockReason = "Spectra security suite directory is protected.";
            return false;
        }

        // Never delete top-level shared OS / profile container directories themselves
        var rootContainers = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Program Files",
            @"C:\Program Files (x86)",
            @"C:\ProgramData",
            @"C:\Users",
            @"C:\Users\Public",
            @"C:\Users\Public\Desktop",
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms).TrimEnd('\\'),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments).TrimEnd('\\')
        };

        if (rootContainers.Contains(norm))
        {
            blockReason = "Top-level shared Windows container directory cannot be removed.";
            return false;
        }

        return true;
    }

    public static bool IsSafeRegistryKeyToSweep(string? keyPath, out string blockReason)
    {
        blockReason = string.Empty;
        if (string.IsNullOrWhiteSpace(keyPath))
        {
            blockReason = "Empty Registry key path.";
            return false;
        }

        string norm = keyPath.Trim().Replace('/', '\\').TrimEnd('\\');
        foreach (string prefix in CriticalRegistryPrefixes)
        {
            if (norm.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                blockReason = "Critical Windows Registry hive branch is protected.";
                return false;
            }
        }

        // Require at least Hive\Software\Vendor depth (>= 3 segments) unless under Uninstall or Run value
        string[] parts = norm.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
        {
            blockReason = "Top-level Registry hive branch cannot be deleted.";
            return false;
        }

        if (parts.Length == 3 &&
            parts[1].Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase) &&
            (parts[2].Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
             parts[2].Equals("Classes", StringComparison.OrdinalIgnoreCase) ||
             parts[2].Equals("Policies", StringComparison.OrdinalIgnoreCase) ||
             parts[2].Equals("WOW6432Node", StringComparison.OrdinalIgnoreCase)))
        {
            blockReason = "Shared Windows SOFTWARE branch cannot be deleted.";
            return false;
        }

        return true;
    }
}

public static class ControlledInstallReportExporter
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string ExportJson(ControlledInstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return JsonSerializer.Serialize(manifest, JsonOpts);
    }

    public static string ExportHtml(ControlledInstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        static string H(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        sb.AppendLine($"<title>Controlled Install Report — {H(manifest.AppName)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{background:#0b101d;color:#d7e3ff;font:14px/1.55 'Segoe UI',system-ui,sans-serif;margin:0;padding:28px}");
        sb.AppendLine(".wrap{max-width:1200px;margin:0 auto}");
        sb.AppendLine("h1{color:#22e8ff;margin:0 0 6px;font-size:24px} h2{color:#b47bff;margin:26px 0 10px;font-size:17px;border-bottom:1px solid #222e57;padding-bottom:6px}");
        sb.AppendLine(".meta,.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:14px 0}");
        sb.AppendLine(".card{background:#0f1426;border:1px solid #222e57;border-radius:6px;padding:12px 14px}");
        sb.AppendLine(".card b{display:block;color:#22e8ff;font-size:20px} .muted{color:#93a0c4;font-size:12px}");
        sb.AppendLine("table{width:100%;border-collapse:collapse;background:#0f1426;border:1px solid #222e57;font-size:12.5px}");
        sb.AppendLine("th{background:#151c36;color:#22e8ff;text-align:left;padding:8px 10px;border-bottom:1px solid #222e57}");
        sb.AppendLine("td{padding:6px 10px;border-bottom:1px solid #1b2548;font-family:Consolas,monospace;word-break:break-all}");
        sb.AppendLine(".warn{color:#ffb020;font-weight:600} .bad{color:#ff2bd6;font-weight:600}");
        sb.AppendLine("</style></head><body><div class=\"wrap\">");

        sb.AppendLine($"<h1>SpectraNetworkManager // Controlled Install Forensic Report</h1>");
        sb.AppendLine($"<div class=\"muted\">Application: <b>{H(manifest.AppName)}</b> {H(manifest.AppVersion)} &bull; Publisher: {H(manifest.Publisher)} &bull; Recorded: {manifest.CompletedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}</div>");

        sb.AppendLine("<div class=\"cards\">");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.Files.Count}</b><span class=\"muted\">Files Tracked ({FormatBytes(manifest.TotalBytesWritten)})</span></div>");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.DroppedExecutableCount}</b><span class=\"muted\">Executables / DLLs / Drivers</span></div>");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.RegistryChanges.Count}</b><span class=\"muted\">Registry Changes</span></div>");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.ServiceCount + manifest.KernelDriverCount}</b><span class=\"muted\">Services ({manifest.ServiceCount}) &amp; Drivers ({manifest.KernelDriverCount})</span></div>");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.StartupCount}</b><span class=\"muted\">Auto-Start Entries</span></div>");
        sb.AppendLine($"<div class=\"card\"><b>{manifest.Processes.Count} / {manifest.NetworkEvents.Count}</b><span class=\"muted\">Processes / Network Connections</span></div>");
        sb.AppendLine("</div>");

        sb.AppendLine($"<div class=\"card\"><div><b>Installer:</b> <code>{H(manifest.InstallerPath)}</code> {H(manifest.InstallerArguments)}</div>");
        sb.AppendLine($"<div><b>Installer SHA-256:</b> <code>{H(manifest.InstallerSha256)}</code> &bull; <b>Signer:</b> {H(manifest.InstallerSigner)}</div>");
        if (!string.IsNullOrWhiteSpace(manifest.InstallLocation))
            sb.AppendLine($"<div><b>Install Location:</b> <code>{H(manifest.InstallLocation)}</code></div>");
        if (!string.IsNullOrWhiteSpace(manifest.UninstallCommand))
            sb.AppendLine($"<div><b>Uninstall Command:</b> <code>{H(manifest.UninstallCommand)}</code></div>");
        sb.AppendLine("</div>");

        if (manifest.PersistenceChanges.Count > 0)
        {
            sb.AppendLine("<h2>Services, Kernel Drivers, Startup &amp; Shortcuts</h2><table><thead><tr><th>Kind</th><th>Name</th><th>Target Path</th><th>Details</th></tr></thead><tbody>");
            foreach (var p in manifest.PersistenceChanges)
            {
                string cls = p.Kind == InstallPersistenceKind.KernelDriver ? " class=\"bad\"" : (p.Kind == InstallPersistenceKind.WindowsService ? " class=\"warn\"" : "");
                sb.AppendLine($"<tr{cls}><td>{H(p.Kind.ToString())}</td><td>{H(p.Name)}</td><td>{H(p.TargetPath)}</td><td>{H(p.LocationOrStartType)}{(p.WasAutoDisabled ? " [AUTO-DISABLED]" : "")}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine("<h2>Files Written / Modified</h2><table><thead><tr><th>Change</th><th>Size</th><th>Signer / SHA-256</th><th>Path</th></tr></thead><tbody>");
        foreach (var f in manifest.Files.Take(1000))
        {
            string sig = string.IsNullOrWhiteSpace(f.SignerSummary) ? "" : $"{f.SignerSummary} ";
            string hash = string.IsNullOrWhiteSpace(f.Sha256) ? "" : $"[{f.Sha256[..Math.Min(16, f.Sha256.Length)]}...]";
            sb.AppendLine($"<tr><td>{H(f.ChangeKind.ToString())}</td><td>{H(FormatBytes(f.SizeBytes))}</td><td>{H(sig + hash)}</td><td>{H(f.Path)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<h2>Registry Changes</h2><table><thead><tr><th>Category</th><th>Change</th><th>Key</th><th>Value</th><th>Data</th></tr></thead><tbody>");
        foreach (var r in manifest.RegistryChanges.Take(1000))
        {
            sb.AppendLine($"<tr><td>{H(r.Category.ToString())}</td><td>{H(r.ChangeKind.ToString())}</td><td>{H(r.KeyPath)}</td><td>{H(r.ValueName)}</td><td>{H(r.NewValue)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");

        if (manifest.Processes.Count > 0)
        {
            sb.AppendLine("<h2>Installer Process Tree</h2><table><thead><tr><th>PID</th><th>Parent</th><th>Executable</th><th>Command Line</th></tr></thead><tbody>");
            foreach (var proc in manifest.Processes)
            {
                sb.AppendLine($"<tr><td>{proc.Pid}</td><td>{proc.ParentPid?.ToString(CultureInfo.InvariantCulture) ?? "-"}</td><td>{H(proc.ProcessName)}</td><td>{H(proc.CommandLine)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        if (manifest.NetworkEvents.Count > 0)
        {
            sb.AppendLine("<h2>Network &amp; DNS Connections During Install</h2><table><thead><tr><th>Process</th><th>Proto</th><th>Remote</th><th>Host / WHOIS</th></tr></thead><tbody>");
            foreach (var n in manifest.NetworkEvents)
            {
                sb.AppendLine($"<tr><td>{H(n.ProcessName)} ({n.Pid})</td><td>{H(n.Protocol)}</td><td>{H(n.RemoteEndpoint)}</td><td>{H(n.HostnameOrDomain)} {H(n.WhoisOwner)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine("</div></body></html>");
        return sb.ToString();
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes <= 0) return "0 B";
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double val = bytes;
        int idx = 0;
        while (val >= 1024 && idx < units.Length - 1)
        {
            val /= 1024;
            idx++;
        }
        return idx == 0
            ? string.Create(CultureInfo.InvariantCulture, $"{bytes} B")
            : string.Create(CultureInfo.InvariantCulture, $"{val:F1} {units[idx]}");
    }
}
