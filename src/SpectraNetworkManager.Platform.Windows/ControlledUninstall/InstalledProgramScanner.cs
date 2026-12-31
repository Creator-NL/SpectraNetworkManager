using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.ControlledInstall;
using SpectraNetworkManager.Core.ControlledUninstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledUninstall;

/// <summary>
/// Discovers all installed Windows applications across 64-bit &amp; 32-bit HKLM/HKCU Uninstall hives,
/// cross-links Controlled Install manifests, and builds a pre-uninstall forensic footprint preview
/// (running processes, active sockets, files/folders, AppData, services, .sys drivers, tasks, startup, shortcuts, Registry).
/// </summary>
[SupportedOSPlatform("windows6.1")]
public static class InstalledProgramScanner
{
    private static readonly (RegistryHive Hive, RegistryView View, string SubPath, string Prefix)[] UninstallHives =
    [
        (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.CurrentUser, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.CurrentUser, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", @"HKCU\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")
    ];

    public static List<InstalledProgramEntry> ScanInstalledPrograms(
        ControlledInstallStore? controlledInstallStore = null,
        IReadOnlyList<ConnectionView>? liveConnections = null,
        ProcessResolver? processResolver = null)
    {
        var results = new List<InstalledProgramEntry>();
        var seenKey = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Pre-index Controlled Install summaries so tracked installs get badged immediately
        var trackedSummaries = controlledInstallStore?.GetSummaries() ?? [];

        foreach (var (hive, view, subPath, prefix) in UninstallHives)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var uninstallRoot = baseKey.OpenSubKey(subPath, writable: false);
                if (uninstallRoot == null) continue;

                foreach (string subName in uninstallRoot.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = uninstallRoot.OpenSubKey(subName, writable: false);
                        if (appKey == null) continue;

                        string displayName = Convert.ToString(appKey.GetValue("DisplayName"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(displayName)) continue;

                        // Skip pure hidden system update patches (SystemComponent=1 with no UninstallString)
                        int sysComp = TryReadInt(appKey.GetValue("SystemComponent"));
                        string uninstallStr = Convert.ToString(appKey.GetValue("UninstallString"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        string quietUninstallStr = Convert.ToString(appKey.GetValue("QuietUninstallString"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        if (sysComp == 1 && string.IsNullOrWhiteSpace(uninstallStr) && string.IsNullOrWhiteSpace(quietUninstallStr))
                            continue;

                        string parentKeyName = Convert.ToString(appKey.GetValue("ParentKeyName"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        if (!string.IsNullOrWhiteSpace(parentKeyName) && string.IsNullOrWhiteSpace(uninstallStr))
                            continue;

                        string fullRegPath = $"{prefix}\\{subName}";
                        if (!seenKey.Add(fullRegPath)) continue;

                        string publisher = Convert.ToString(appKey.GetValue("Publisher"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        string version = Convert.ToString(appKey.GetValue("DisplayVersion"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        string installDate = Convert.ToString(appKey.GetValue("InstallDate"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                        long estSizeKb = TryReadLong(appKey.GetValue("EstimatedSize"));
                        string installLoc = NormalizeFolderPath(Convert.ToString(appKey.GetValue("InstallLocation"), CultureInfo.InvariantCulture));
                        string displayIcon = Convert.ToString(appKey.GetValue("DisplayIcon"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;

                        var (parsedExe, _, isMsi) = UninstallCommandParser.Parse(!string.IsNullOrWhiteSpace(uninstallStr) ? uninstallStr : quietUninstallStr);
                        string primaryExe = ExtractPrimaryExeHint(displayIcon, installLoc, parsedExe);

                        // Infer install directory from DisplayIcon or UninstallString when InstallLocation was left blank
                        if (string.IsNullOrWhiteSpace(installLoc))
                        {
                            installLoc = InferInstallLocationFromPaths(primaryExe, parsedExe);
                        }

                        var entry = new InstalledProgramEntry
                        {
                            Id = fullRegPath,
                            DisplayName = displayName,
                            Publisher = publisher,
                            DisplayVersion = version,
                            InstallDate = FormatInstallDate(installDate),
                            EstimatedSizeKb = estSizeKb,
                            RegistryKeyPath = fullRegPath,
                            InstallLocation = installLoc,
                            UninstallString = uninstallStr,
                            QuietUninstallString = quietUninstallStr,
                            DisplayIcon = displayIcon,
                            PrimaryExecutablePath = primaryExe,
                            SourceKind = isMsi ? InstalledProgramSourceKind.MsiPackage : InstalledProgramSourceKind.Win32Registry
                        };

                        // Cross-link to Controlled Install record if available
                        var linked = trackedSummaries.FirstOrDefault(ci =>
                            (!string.IsNullOrWhiteSpace(installLoc) &&
                             !string.IsNullOrWhiteSpace(ci.InstallLocation) &&
                             ci.InstallLocation.TrimEnd('\\').Equals(installLoc.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) ||
                            ci.AppName.Equals(displayName, StringComparison.OrdinalIgnoreCase));
                        if (linked != null)
                        {
                            entry.LinkedControlledInstallId = linked.Id;
                        }

                        results.Add(entry);
                    }
                    catch { }
                }
            }
            catch { }
        }

        // Also surface Controlled Install records whose Uninstall Registry key was missing or already removed
        foreach (var ci in trackedSummaries)
        {
            if (results.Any(r => r.LinkedControlledInstallId.Equals(ci.Id, StringComparison.OrdinalIgnoreCase)))
                continue;

            bool stillHasDir = !string.IsNullOrWhiteSpace(ci.InstallLocation) && Directory.Exists(ci.InstallLocation);
            bool stillHasExe = !string.IsNullOrWhiteSpace(ci.PrimaryExecutablePath) && File.Exists(ci.PrimaryExecutablePath);
            if (!stillHasDir && !stillHasExe) continue;

            results.Add(new InstalledProgramEntry
            {
                Id = ci.Id,
                DisplayName = ci.AppName,
                Publisher = ci.Publisher,
                DisplayVersion = ci.AppVersion,
                InstallDate = ci.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                EstimatedSizeKb = Math.Max(0, ci.TotalBytesWritten / 1024),
                InstallLocation = NormalizeFolderPath(ci.InstallLocation),
                UninstallString = ci.UninstallCommand,
                PrimaryExecutablePath = ci.PrimaryExecutablePath,
                SourceKind = InstalledProgramSourceKind.ControlledInstallRecord,
                LinkedControlledInstallId = ci.Id
            });
        }

        AnnotateLiveRuntimeSignals(results, liveConnections, processResolver);

        return results
            .OrderByDescending(x => x.RunningProcessCount > 0 ? 1 : 0)
            .ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static InstalledProgramEntry BuildManualTargetEntry(string pathOrBinary, int? runningPid = null)
    {
        string full = Path.GetFullPath(pathOrBinary.Trim().Trim('"'));
        bool isDir = Directory.Exists(full);
        string dir = isDir ? full.TrimEnd('\\') : (Path.GetDirectoryName(full) ?? string.Empty).TrimEnd('\\');
        string name = isDir
            ? Path.GetFileName(dir)
            : Path.GetFileNameWithoutExtension(full);

        string publisher = string.Empty;
        string version = string.Empty;
        if (!isDir && File.Exists(full))
        {
            var sig = NativeAuthenticodeVerifier.VerifyFile(full);
            if (!string.IsNullOrWhiteSpace(sig.Publisher)) publisher = sig.Publisher;
            try
            {
                var fvi = FileVersionInfo.GetVersionInfo(full);
                if (!string.IsNullOrWhiteSpace(fvi.ProductName)) name = fvi.ProductName.Trim();
                if (!string.IsNullOrWhiteSpace(fvi.CompanyName) && string.IsNullOrWhiteSpace(publisher)) publisher = fvi.CompanyName.Trim();
                version = fvi.ProductVersion?.Trim() ?? fvi.FileVersion?.Trim() ?? string.Empty;
            }
            catch { }
        }

        // Check if there is an obvious uninstaller binary sitting inside the folder
        string uninstCmd = string.Empty;
        if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
        {
            try
            {
                string? uninstExe = Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)
                    .FirstOrDefault(f =>
                    {
                        string fn = Path.GetFileName(f);
                        return fn.StartsWith("unins", StringComparison.OrdinalIgnoreCase) ||
                               fn.Contains("uninstall", StringComparison.OrdinalIgnoreCase);
                    });
                if (!string.IsNullOrEmpty(uninstExe))
                {
                    uninstCmd = $"\"{uninstExe}\"";
                }
            }
            catch { }
        }

        return new InstalledProgramEntry
        {
            Id = "manual-" + Guid.NewGuid().ToString("N")[..8],
            DisplayName = string.IsNullOrWhiteSpace(name) ? "Manual Target" : name,
            Publisher = publisher,
            DisplayVersion = version,
            InstallLocation = dir,
            UninstallString = uninstCmd,
            PrimaryExecutablePath = isDir ? string.Empty : full,
            SourceKind = runningPid.HasValue ? InstalledProgramSourceKind.RunningProcess : InstalledProgramSourceKind.ManualFolderOrBinary
        };
    }

    /// <summary>
    /// Scans the full pre-uninstall or post-uninstall footprint of a target application:
    /// running processes, active sockets, install directory, linked ControlledInstallManifest files,
    /// Windows Services, Ring-0 .sys drivers, Scheduled Tasks, Startup entries, shortcuts,
    /// AppData/ProgramData folders, and Registry keys.
    /// </summary>
    public static UninstallFootprintPreview ScanFootprint(
        InstalledProgramEntry target,
        ControlledInstallStore? controlledInstallStore = null,
        IReadOnlyList<ConnectionView>? liveConnections = null,
        ProcessResolver? processResolver = null)
    {
        ArgumentNullException.ThrowIfNull(target);

        var preview = new UninstallFootprintPreview
        {
            Target = target,
            ScannedAtUtc = DateTimeOffset.UtcNow
        };

        var seenCandidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var resolver = processResolver ?? new ProcessResolver();
        string installLoc = NormalizeFolderPath(target.InstallLocation);
        var safeTokens = ControlledUninstallSafetyGuard.ExtractSafeSearchTokens(target.DisplayName, target.Publisher, installLoc);

        void AddCandidate(UninstallSweepCandidate c)
        {
            string key = $"{c.Kind}|{c.TargetPath}|{c.ValueOrServiceName}";
            if (seenCandidates.Add(key))
            {
                preview.Candidates.Add(c);
            }
        }

        // 1. Running processes & active TCP/UDP sockets matching this app
        var runningPids = new HashSet<int>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                int pid = proc.Id;
                if (pid <= 4 || pid == Environment.ProcessId) continue;
                var info = resolver.Resolve(pid);
                string exePath = info.Path ?? string.Empty;
                if (IsPathOwnedByTarget(exePath, installLoc, target.PrimaryExecutablePath))
                {
                    runningPids.Add(pid);
                    preview.RunningProcesses.Add(new InstallProcessRecord
                    {
                        Pid = pid,
                        ParentPid = info.ParentPid,
                        ProcessName = info.Name ?? proc.ProcessName,
                        ExecutablePath = exePath,
                        CommandLine = info.CommandLine ?? string.Empty
                    });
                }
            }
            catch { }
            finally { proc.Dispose(); }
        }

        if (liveConnections != null && runningPids.Count > 0)
        {
            foreach (var v in liveConnections)
            {
                if (!runningPids.Contains(v.Connection.ProcessId)) continue;
                var rem = v.Connection.Remote;
                if (rem == null || System.Net.IPAddress.IsLoopback(rem.Address)) continue;
                preview.ActiveConnections.Add(new UninstallBlockedAttempt
                {
                    ObservedAtUtc = DateTimeOffset.UtcNow,
                    Pid = v.Connection.ProcessId,
                    ProcessName = v.Process.Name ?? $"PID {v.Connection.ProcessId}",
                    ExecutablePath = v.Process.Path ?? string.Empty,
                    Protocol = v.Connection.Protocol.ToString().ToUpperInvariant(),
                    RemoteEndpoint = $"{rem.Address}:{rem.Port}",
                    EnforcementAction = "Active Socket (Will Cut)",
                    Source = "Pre-Scan"
                });
            }
        }

        // 2. If a ControlledInstallManifest exists for this app, harvest its exact ground-truth footprint FIRST!
        ControlledInstallManifest? linkedManifest = !string.IsNullOrWhiteSpace(target.LinkedControlledInstallId)
            ? controlledInstallStore?.LoadManifest(target.LinkedControlledInstallId)
            : null;
        if (linkedManifest != null)
        {
            foreach (var f in linkedManifest.Files.Where(x => x.ChangeKind == InstallFileChangeKind.Created))
            {
                if (string.IsNullOrWhiteSpace(f.Path) || !File.Exists(f.Path)) continue;
                if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(f.Path, out _)) continue;
                long sz = 0;
                try { sz = new FileInfo(f.Path).Length; } catch { }
                AddCandidate(new UninstallSweepCandidate
                {
                    Kind = f.Path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? UninstallSweepItemKind.Shortcut : UninstallSweepItemKind.File,
                    TargetPath = f.Path,
                    SizeBytes = sz,
                    Reason = "Exact file recorded by Spectra Controlled Install",
                    IsHighConfidence = true,
                    Selected = true
                });
            }

            foreach (var r in linkedManifest.RegistryChanges.Where(x => x.ChangeKind == InstallRegistryChangeKind.KeyAdded))
            {
                if (!ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(r.KeyPath, out _)) continue;
                if (!RegistryKeyExists(r.KeyPath)) continue;
                AddCandidate(new UninstallSweepCandidate
                {
                    Kind = UninstallSweepItemKind.RegistryKey,
                    TargetPath = r.KeyPath,
                    Reason = $"Exact Registry key ({r.Category}) recorded by Controlled Install",
                    IsHighConfidence = true,
                    Selected = true
                });
            }
        }

        // 3. Install Directory & Primary Binary
        if (!string.IsNullOrWhiteSpace(installLoc) &&
            Directory.Exists(installLoc) &&
            ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(installLoc, out _))
        {
            long dirSize = EstimateDirectorySizeBounded(installLoc, maxFiles: 1500);
            AddCandidate(new UninstallSweepCandidate
            {
                Kind = UninstallSweepItemKind.Directory,
                TargetPath = installLoc,
                SizeBytes = dirSize,
                Reason = "Primary application install directory",
                IsHighConfidence = true,
                Selected = true
            });
        }
        else if (!string.IsNullOrWhiteSpace(target.PrimaryExecutablePath) &&
                 File.Exists(target.PrimaryExecutablePath) &&
                 ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(target.PrimaryExecutablePath, out _))
        {
            long sz = 0;
            try { sz = new FileInfo(target.PrimaryExecutablePath).Length; } catch { }
            AddCandidate(new UninstallSweepCandidate
            {
                Kind = UninstallSweepItemKind.File,
                TargetPath = target.PrimaryExecutablePath,
                SizeBytes = sz,
                Reason = "Target executable binary",
                IsHighConfidence = true,
                Selected = true
            });
        }

        // 4. Uninstall Registry Key itself
        if (!string.IsNullOrWhiteSpace(target.RegistryKeyPath) &&
            ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(target.RegistryKeyPath, out _) &&
            RegistryKeyExists(target.RegistryKeyPath))
        {
            AddCandidate(new UninstallSweepCandidate
            {
                Kind = UninstallSweepItemKind.RegistryKey,
                TargetPath = target.RegistryKeyPath,
                Reason = "Windows Add/Remove Programs Uninstall Registry entry",
                IsHighConfidence = true,
                Selected = true
            });
        }

        // 5. Windows Services & Ring-0 .sys Kernel Drivers pointing into InstallLocation (or exact linked service)
        ScanServicesAndDriversForTarget(installLoc, safeTokens, linkedManifest, AddCandidate);

        // 6. Startup entries & Scheduled Tasks via StartupManager
        ScanStartupAndTasksForTarget(installLoc, target.PrimaryExecutablePath, safeTokens, AddCandidate);

        // 7. Desktop & Start Menu shortcuts targeting InstallLocation or matching exact app name
        ScanShortcutsForTarget(installLoc, target.DisplayName, AddCandidate);

        // 8. AppData / LocalAppData / ProgramData candidate directories (exact token matches)
        ScanAppDataFoldersForTarget(safeTokens, installLoc, AddCandidate);

        // 9. HKLM / HKCU \Software\... candidate Registry keys
        ScanSoftwareRegistryKeysForTarget(safeTokens, AddCandidate);

        return preview;
    }

    private static void ScanServicesAndDriversForTarget(
        string installLoc,
        IReadOnlyList<string> safeTokens,
        ControlledInstallManifest? linkedManifest,
        Action<UninstallSweepCandidate> add)
    {
        var linkedServices = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (linkedManifest != null)
        {
            foreach (var p in linkedManifest.PersistenceChanges.Where(x =>
                         x.Kind is InstallPersistenceKind.WindowsService or InstallPersistenceKind.KernelDriver))
            {
                int paren = p.Name.IndexOf(" (", StringComparison.Ordinal);
                string svc = paren > 0 ? p.Name[..paren].Trim() : p.Name.Trim();
                if (!string.IsNullOrWhiteSpace(svc)) linkedServices.Add(svc);
            }
        }

        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var servicesRoot = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (servicesRoot == null) return;

            foreach (string svcName in servicesRoot.GetSubKeyNames())
            {
                try
                {
                    using var sk = servicesRoot.OpenSubKey(svcName, writable: false);
                    if (sk == null) continue;

                    string rawImage = Convert.ToString(sk.GetValue("ImagePath"), CultureInfo.InvariantCulture)?.Trim() ?? string.Empty;
                    string expandedImage = Environment.ExpandEnvironmentVariables(rawImage).Trim('"');
                    string displayName = Convert.ToString(sk.GetValue("DisplayName"), CultureInfo.InvariantCulture)?.Trim() ?? svcName;
                    int svcType = TryReadInt(sk.GetValue("Type"));
                    bool isDriver = (svcType & 0x03) != 0 || expandedImage.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);

                    bool exactLinked = linkedServices.Contains(svcName);
                    bool pathInInstallDir = !string.IsNullOrWhiteSpace(installLoc) &&
                                            expandedImage.Contains(installLoc, StringComparison.OrdinalIgnoreCase);
                    bool exactTokenMatch = !pathInInstallDir && !exactLinked &&
                                           safeTokens.Any(t => t.Length >= 5 &&
                                               (svcName.Equals(t, StringComparison.OrdinalIgnoreCase) ||
                                                displayName.Equals(t, StringComparison.OrdinalIgnoreCase)));

                    if (!exactLinked && !pathInInstallDir && !exactTokenMatch) continue;
                    if (!ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove(svcName, expandedImage, out _)) continue;

                    add(new UninstallSweepCandidate
                    {
                        Kind = isDriver ? UninstallSweepItemKind.KernelDriver : UninstallSweepItemKind.WindowsService,
                        TargetPath = $@"HKLM\SYSTEM\CurrentControlSet\Services\{svcName}",
                        ValueOrServiceName = svcName,
                        Reason = pathInInstallDir || exactLinked
                            ? $"{(isDriver ? "Kernel Driver (.sys)" : "Windows Service")} '{displayName}' -> {expandedImage}"
                            : $"Heuristic {(isDriver ? "Driver" : "Service")} match '{displayName}' -> {expandedImage} (verify)",
                        IsHighConfidence = pathInInstallDir || exactLinked,
                        Selected = pathInInstallDir || exactLinked
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static void ScanStartupAndTasksForTarget(
        string installLoc,
        string primaryExe,
        IReadOnlyList<string> safeTokens,
        Action<UninstallSweepCandidate> add)
    {
        try
        {
            var entries = StartupManager.GetAllEntries();
            foreach (var e in entries)
            {
                if (e.SourceKind == StartupSourceKind.WindowsService) continue; // handled in Services scan

                bool pathMatch = IsPathOwnedByTarget(e.ExecutablePath, installLoc, primaryExe) ||
                                 (!string.IsNullOrWhiteSpace(installLoc) &&
                                  e.RawCommand.Contains(installLoc, StringComparison.OrdinalIgnoreCase));
                bool nameMatch = !pathMatch && safeTokens.Any(t =>
                    t.Length >= 5 && e.Name.Equals(t, StringComparison.OrdinalIgnoreCase));

                if (!pathMatch && !nameMatch) continue;

                if (e.SourceKind == StartupSourceKind.ScheduledTask)
                {
                    add(new UninstallSweepCandidate
                    {
                        Kind = UninstallSweepItemKind.ScheduledTask,
                        TargetPath = e.LocationDisplay,
                        ValueOrServiceName = e.Name,
                        Reason = $"Scheduled Task launching {e.RawCommand}",
                        IsHighConfidence = pathMatch,
                        Selected = pathMatch
                    });
                }
                else
                {
                    add(new UninstallSweepCandidate
                    {
                        Kind = UninstallSweepItemKind.StartupEntry,
                        TargetPath = e.Id,
                        ValueOrServiceName = e.Name,
                        Reason = $"{e.LocationDisplay} -> {e.RawCommand}",
                        IsHighConfidence = pathMatch,
                        Selected = pathMatch
                    });
                }
            }
        }
        catch { }
    }

    private static void ScanShortcutsForTarget(string installLoc, string appName, Action<UninstallSweepCandidate> add)
    {
        string[] roots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs)),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms))
        ];

        string cleanApp = appName.Trim();
        if (cleanApp.Length < 4 && string.IsNullOrWhiteSpace(installLoc)) return;

        foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string lnk in Directory.EnumerateFiles(root, "*.lnk", SearchOption.AllDirectories))
                {
                    string fileName = Path.GetFileNameWithoutExtension(lnk);
                    bool matched = cleanApp.Length >= 4 &&
                                   (fileName.Equals(cleanApp, StringComparison.OrdinalIgnoreCase) ||
                                    fileName.StartsWith(cleanApp + " ", StringComparison.OrdinalIgnoreCase));

                    if (!matched && !string.IsNullOrWhiteSpace(installLoc))
                    {
                        string folderName = Path.GetFileName(installLoc.TrimEnd('\\'));
                        if (folderName.Length >= 4 && fileName.Equals(folderName, StringComparison.OrdinalIgnoreCase))
                            matched = true;
                    }

                    if (!matched) continue;
                    if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(lnk, out _)) continue;

                    add(new UninstallSweepCandidate
                    {
                        Kind = UninstallSweepItemKind.Shortcut,
                        TargetPath = lnk,
                        Reason = lnk.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase)
                            ? "Desktop shortcut"
                            : "Start Menu shortcut",
                        IsHighConfidence = true,
                        Selected = true
                    });
                }
            }
            catch { }
        }
    }

    private static void ScanAppDataFoldersForTarget(
        IReadOnlyList<string> safeTokens,
        string installLoc,
        Action<UninstallSweepCandidate> add)
    {
        if (safeTokens.Count == 0) return;

        string[] dataRoots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        ];

        string primaryToken = safeTokens[0];
        foreach (string root in dataRoots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string subDir in Directory.EnumerateDirectories(root))
                {
                    string leaf = Path.GetFileName(subDir);
                    if (string.IsNullOrWhiteSpace(leaf)) continue;
                    if (!string.IsNullOrWhiteSpace(installLoc) &&
                        subDir.TrimEnd('\\').Equals(installLoc.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                        continue;

                    bool exactPrimary = leaf.Equals(primaryToken, StringComparison.OrdinalIgnoreCase);
                    bool tokenHit = exactPrimary || safeTokens.Any(t => leaf.Equals(t, StringComparison.OrdinalIgnoreCase));
                    if (!tokenHit) continue;
                    if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(subDir, out _)) continue;

                    long sz = EstimateDirectorySizeBounded(subDir, maxFiles: 600);
                    add(new UninstallSweepCandidate
                    {
                        Kind = UninstallSweepItemKind.Directory,
                        TargetPath = subDir,
                        SizeBytes = sz,
                        Reason = exactPrimary
                            ? "Matching AppData / ProgramData config folder"
                            : "Heuristic Publisher/AppData folder match (verify before deleting)",
                        IsHighConfidence = exactPrimary,
                        Selected = exactPrimary
                    });
                }
            }
            catch { }
        }
    }

    private static void ScanSoftwareRegistryKeysForTarget(
        IReadOnlyList<string> safeTokens,
        Action<UninstallSweepCandidate> add)
    {
        if (safeTokens.Count == 0) return;
        string primaryToken = safeTokens[0];

        (RegistryHive Hive, RegistryView View, string SubPath, string Prefix)[] softwareRoots =
        [
            (RegistryHive.CurrentUser, RegistryView.Registry64, "SOFTWARE", @"HKCU\SOFTWARE"),
            (RegistryHive.LocalMachine, RegistryView.Registry64, "SOFTWARE", @"HKLM\SOFTWARE"),
            (RegistryHive.LocalMachine, RegistryView.Registry32, "SOFTWARE", @"HKLM\SOFTWARE\WOW6432Node")
        ];

        foreach (var (hive, view, subPath, prefix) in softwareRoots)
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var softKey = baseKey.OpenSubKey(subPath, writable: false);
                if (softKey == null) continue;

                foreach (string subName in softKey.GetSubKeyNames())
                {
                    bool exactPrimary = subName.Equals(primaryToken, StringComparison.OrdinalIgnoreCase);
                    bool tokenHit = exactPrimary || safeTokens.Any(t => subName.Equals(t, StringComparison.OrdinalIgnoreCase));
                    if (!tokenHit) continue;

                    string full = $"{prefix}\\{subName}";
                    if (!ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(full, out _)) continue;

                    add(new UninstallSweepCandidate
                    {
                        Kind = UninstallSweepItemKind.RegistryKey,
                        TargetPath = full,
                        Reason = exactPrimary
                            ? "Matching Software Registry settings key"
                            : "Heuristic Publisher/Software Registry key (verify before deleting)",
                        IsHighConfidence = exactPrimary,
                        Selected = exactPrimary
                    });
                }
            }
            catch { }
        }
    }

    private static void AnnotateLiveRuntimeSignals(
        List<InstalledProgramEntry> programs,
        IReadOnlyList<ConnectionView>? liveConnections,
        ProcessResolver? processResolver)
    {
        var resolver = processResolver ?? new ProcessResolver();
        var runningPaths = new List<(int Pid, string Path)>();
        foreach (var proc in Process.GetProcesses())
        {
            try
            {
                if (proc.Id <= 4) continue;
                var info = resolver.Resolve(proc.Id);
                if (!string.IsNullOrWhiteSpace(info.Path))
                {
                    runningPaths.Add((proc.Id, info.Path));
                }
            }
            catch { }
            finally { proc.Dispose(); }
        }

        var socketsByPid = new Dictionary<int, int>();
        if (liveConnections != null)
        {
            foreach (var c in liveConnections)
            {
                if (c.Connection.Remote == null || System.Net.IPAddress.IsLoopback(c.Connection.Remote.Address)) continue;
                socketsByPid[c.Connection.ProcessId] = socketsByPid.GetValueOrDefault(c.Connection.ProcessId) + 1;
            }
        }

        foreach (var app in programs)
        {
            if (string.IsNullOrWhiteSpace(app.InstallLocation) && string.IsNullOrWhiteSpace(app.PrimaryExecutablePath))
                continue;

            int procCount = 0;
            int sockCount = 0;
            foreach (var (pid, path) in runningPaths)
            {
                if (IsPathOwnedByTarget(path, app.InstallLocation, app.PrimaryExecutablePath))
                {
                    procCount++;
                    if (socketsByPid.TryGetValue(pid, out int sc)) sockCount += sc;
                }
            }

            app.RunningProcessCount = procCount;
            app.ActiveSocketCount = sockCount;
        }
    }

    public static bool IsPathOwnedByTarget(string? candidateExe, string? installLoc, string? primaryExe)
    {
        if (string.IsNullOrWhiteSpace(candidateExe)) return false;
        string norm = candidateExe.Trim().Trim('"');

        if (!string.IsNullOrWhiteSpace(primaryExe) &&
            norm.Equals(primaryExe.Trim().Trim('"'), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(installLoc))
        {
            string dir = installLoc.TrimEnd('\\') + "\\";
            if (dir.Length > 6 &&
                !dir.Equals(@"C:\Program Files\", StringComparison.OrdinalIgnoreCase) &&
                !dir.Equals(@"C:\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) &&
                !dir.StartsWith(@"C:\Windows\", StringComparison.OrdinalIgnoreCase) &&
                norm.StartsWith(dir, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string NormalizeFolderPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string cleaned = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"')).TrimEnd('\\', '/');
        if (cleaned.Length <= 3) return string.Empty;
        return cleaned;
    }

    private static string ExtractPrimaryExeHint(string displayIcon, string installLoc, string parsedUninstallExe)
    {
        if (!string.IsNullOrWhiteSpace(displayIcon))
        {
            string s = Environment.ExpandEnvironmentVariables(displayIcon.Trim().Trim('"'));
            int comma = s.LastIndexOf(',');
            if (comma > 0) s = s[..comma].Trim().Trim('"');
            if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(s))
                return s;
        }

        if (!string.IsNullOrWhiteSpace(installLoc) && Directory.Exists(installLoc))
        {
            try
            {
                string? exe = Directory.EnumerateFiles(installLoc, "*.exe", SearchOption.TopDirectoryOnly)
                    .FirstOrDefault(f => !Path.GetFileName(f).StartsWith("unins", StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrEmpty(exe)) return exe;
            }
            catch { }
        }

        if (!string.IsNullOrWhiteSpace(parsedUninstallExe) &&
            File.Exists(parsedUninstallExe) &&
            !Path.GetFileName(parsedUninstallExe).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
        {
            return parsedUninstallExe;
        }

        return string.Empty;
    }

    private static string InferInstallLocationFromPaths(string primaryExe, string uninstallExe)
    {
        foreach (string candidate in new[] { primaryExe, uninstallExe })
        {
            if (string.IsNullOrWhiteSpace(candidate)) continue;
            string fn = Path.GetFileName(candidate);
            if (fn.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase) ||
                fn.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase))
                continue;

            string? dir = Path.GetDirectoryName(candidate);
            if (string.IsNullOrWhiteSpace(dir)) continue;
            if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(dir, out _)) continue;
            if (dir.Contains(@"\Package Cache\", StringComparison.OrdinalIgnoreCase)) continue;
            if (Directory.Exists(dir)) return dir.TrimEnd('\\');
        }
        return string.Empty;
    }

    private static string FormatInstallDate(string raw)
    {
        if (raw.Length == 8 &&
            DateTime.TryParseExact(raw, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
        {
            return dt.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        }
        return raw;
    }

    private static long EstimateDirectorySizeBounded(string dir, int maxFiles)
    {
        long total = 0;
        int count = 0;
        try
        {
            foreach (string f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                try { total += new FileInfo(f).Length; } catch { }
                if (++count >= maxFiles) break;
            }
        }
        catch { }
        return total;
    }

    private static bool RegistryKeyExists(string fullPath)
    {
        int slash = fullPath.IndexOf('\\');
        if (slash <= 0) return false;
        string hiveStr = fullPath[..slash];
        string subPath = fullPath[(slash + 1)..];
        bool isWow32 = subPath.StartsWith(@"SOFTWARE\WOW6432Node\", StringComparison.OrdinalIgnoreCase);
        RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
            ? RegistryHive.LocalMachine
            : RegistryHive.CurrentUser;
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var k = baseKey.OpenSubKey(subPath, writable: false);
            if (k != null) return true;
            if (isWow32)
            {
                string trimmed = "SOFTWARE\\" + subPath[@"SOFTWARE\WOW6432Node\".Length..];
                using var base32 = RegistryKey.OpenBaseKey(hive, RegistryView.Registry32);
                using var k32 = base32.OpenSubKey(trimmed, writable: false);
                return k32 != null;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static int TryReadInt(object? val)
    {
        if (val == null) return 0;
        try { return Convert.ToInt32(val, CultureInfo.InvariantCulture); } catch { return 0; }
    }

    private static long TryReadLong(object? val)
    {
        if (val == null) return 0;
        try { return Convert.ToInt64(val, CultureInfo.InvariantCulture); } catch { return 0; }
    }
}
