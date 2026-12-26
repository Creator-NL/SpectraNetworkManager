using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SpectraNetworkManager.Core.ControlledInstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledInstall;

public sealed record SweepExecutionResult(
    int FilesDeleted,
    int DirectoriesDeleted,
    int RegistryItemsDeleted,
    IReadOnlyList<string> Errors);

/// <summary>
/// Runs an application's official uninstaller (if available) and scans its recorded
/// ControlledInstallManifest to detect &amp; safely clean up leftover files, directories,
/// shortcuts, and Registry entries left behind.
/// </summary>
[SupportedOSPlatform("windows6.1")]
public static class ControlledUninstallSweeper
{
    public static async Task<(bool Ran, string Message)> RunOfficialUninstallerAsync(
        ControlledInstallManifest manifest,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (string.IsNullOrWhiteSpace(manifest.UninstallCommand))
        {
            return (false, "No official UninstallString was registered by this installer. Scanning recorded install footprint directly for leftover cleanup.");
        }

        var (exe, args) = SplitCommandLine(manifest.UninstallCommand);
        if (string.IsNullOrWhiteSpace(exe))
        {
            return (false, $"Could not parse uninstall command: {manifest.UninstallCommand}");
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = true
            };
            using var proc = Process.Start(psi);
            if (proc == null)
                return (false, "Uninstaller process did not start.");

            await proc.WaitForExitAsync(ct).ConfigureAwait(false);
            // Give Windows / child uninstaller helpers 1.5s to release file handles
            await Task.Delay(1500, ct).ConfigureAwait(false);
            return (true, $"Official uninstaller exited (code {proc.ExitCode}). Scanning for leftover files and Registry entries...");
        }
        catch (Exception ex)
        {
            return (false, $"Official uninstaller launch note: {ex.Message}");
        }
    }

    public static List<LeftoverCandidate> ScanLeftovers(ControlledInstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var results = new List<LeftoverCandidate>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Check recorded Created files & Shortcuts still remaining on disk
        foreach (var f in manifest.Files.Where(x => x.ChangeKind == InstallFileChangeKind.Created))
        {
            if (string.IsNullOrWhiteSpace(f.Path) || !File.Exists(f.Path)) continue;
            if (!ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(f.Path, out _)) continue;
            if (!seenPaths.Add(f.Path)) continue;

            long size = 0;
            try { size = new FileInfo(f.Path).Length; } catch { }

            results.Add(new LeftoverCandidate
            {
                Kind = f.Path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? LeftoverKind.Shortcut : LeftoverKind.File,
                TargetPath = f.Path,
                SizeBytes = size,
                Reason = "Created during Controlled Install and left behind on disk",
                SelectedByDefault = true
            });
        }

        foreach (var p in manifest.PersistenceChanges.Where(x => x.Kind == InstallPersistenceKind.Shortcut))
        {
            if (string.IsNullOrWhiteSpace(p.TargetPath) || !File.Exists(p.TargetPath)) continue;
            if (!ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(p.TargetPath, out _)) continue;
            if (!seenPaths.Add(p.TargetPath)) continue;

            results.Add(new LeftoverCandidate
            {
                Kind = LeftoverKind.Shortcut,
                TargetPath = p.TargetPath,
                Reason = p.LocationOrStartType,
                SelectedByDefault = true
            });
        }

        // 2. Check InstallLocation directory if it still exists on disk
        if (!string.IsNullOrWhiteSpace(manifest.InstallLocation) &&
            Directory.Exists(manifest.InstallLocation) &&
            ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(manifest.InstallLocation, out _) &&
            seenPaths.Add(manifest.InstallLocation))
        {
            results.Add(new LeftoverCandidate
            {
                Kind = LeftoverKind.Directory,
                TargetPath = manifest.InstallLocation,
                Reason = "Application install directory still exists",
                SelectedByDefault = true
            });
        }

        // 3. Check newly added Registry keys & Run values that still exist
        var seenReg = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in manifest.RegistryChanges)
        {
            if (r.ChangeKind == InstallRegistryChangeKind.KeyAdded)
            {
                if (!ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(r.KeyPath, out _)) continue;
                if (!RegistryKeyExists(r.KeyPath)) continue;
                // Avoid listing child subkeys if parent key is already queued for tree removal
                if (seenReg.Any(parent => r.KeyPath.StartsWith(parent + "\\", StringComparison.OrdinalIgnoreCase)))
                    continue;
                if (seenReg.Add(r.KeyPath))
                {
                    results.Add(new LeftoverCandidate
                    {
                        Kind = LeftoverKind.RegistryKey,
                        TargetPath = r.KeyPath,
                        Reason = $"Registry key ({r.Category}) added during install still present",
                        SelectedByDefault = r.Category is InstallRegistryCategory.Software or InstallRegistryCategory.Uninstall
                    });
                }
            }
            else if (r.ChangeKind == InstallRegistryChangeKind.ValueAdded &&
                     r.Category == InstallRegistryCategory.StartupPersistence &&
                     !string.IsNullOrWhiteSpace(r.ValueName) &&
                     r.ValueName != "(Default)")
            {
                if (RegistryValueExists(r.KeyPath, r.ValueName))
                {
                    string id = $"{r.KeyPath}::{r.ValueName}";
                    if (seenReg.Add(id))
                    {
                        results.Add(new LeftoverCandidate
                        {
                            Kind = LeftoverKind.RegistryValue,
                            TargetPath = r.KeyPath,
                            ValueName = r.ValueName,
                            Reason = "Orphan auto-start Registry value added during install",
                            SelectedByDefault = true
                        });
                    }
                }
            }
        }

        return results;
    }

    public static SweepExecutionResult ExecuteSweep(IEnumerable<LeftoverCandidate> approvedItems)
    {
        ArgumentNullException.ThrowIfNull(approvedItems);

        int filesDeleted = 0;
        int dirsDeleted = 0;
        int regDeleted = 0;
        var errors = new List<string>();

        var list = approvedItems.ToList();

        // 1. Delete approved files & shortcuts first
        foreach (var item in list.Where(x => x.Kind is LeftoverKind.File or LeftoverKind.Shortcut))
        {
            if (!ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(item.TargetPath, out string reason))
            {
                errors.Add($"Skipped protected path '{item.TargetPath}': {reason}");
                continue;
            }
            try
            {
                if (File.Exists(item.TargetPath))
                {
                    File.SetAttributes(item.TargetPath, FileAttributes.Normal);
                    File.Delete(item.TargetPath);
                    filesDeleted++;
                }
            }
            catch (Exception ex)
            {
                errors.Add($"{item.TargetPath}: {ex.Message}");
            }
        }

        // 2. Delete approved directories (deepest first)
        foreach (var item in list.Where(x => x.Kind == LeftoverKind.Directory)
                                 .OrderByDescending(x => x.TargetPath.Length))
        {
            if (!ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(item.TargetPath, out string reason))
            {
                errors.Add($"Skipped protected directory '{item.TargetPath}': {reason}");
                continue;
            }
            try
            {
                if (Directory.Exists(item.TargetPath))
                {
                    Directory.Delete(item.TargetPath, recursive: true);
                    dirsDeleted++;
                }
            }
            catch (Exception ex)
            {
                errors.Add($"{item.TargetPath}: {ex.Message}");
            }
        }

        // 3. Delete approved Registry values & keys
        foreach (var item in list.Where(x => x.Kind == LeftoverKind.RegistryValue))
        {
            try
            {
                if (TryOpenParentKey(item.TargetPath, writable: true, out var baseKey, out var key, out _))
                {
                    using (baseKey)
                    using (key)
                    {
                        key?.DeleteValue(item.ValueName, throwOnMissingValue: false);
                        regDeleted++;
                    }
                }
            }
            catch (Exception ex)
            {
                errors.Add($"{item.TargetPath}\\{item.ValueName}: {ex.Message}");
            }
        }

        foreach (var item in list.Where(x => x.Kind == LeftoverKind.RegistryKey)
                                 .OrderByDescending(x => x.TargetPath.Length))
        {
            if (!ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(item.TargetPath, out string reason))
            {
                errors.Add($"Skipped protected Registry key '{item.TargetPath}': {reason}");
                continue;
            }
            try
            {
                int slash = item.TargetPath.IndexOf('\\');
                if (slash > 0)
                {
                    string hiveStr = item.TargetPath[..slash];
                    string subPath = item.TargetPath[(slash + 1)..];
                    RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
                        ? RegistryHive.LocalMachine
                        : RegistryHive.CurrentUser;
                    using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                    baseKey.DeleteSubKeyTree(subPath, throwOnMissingSubKey: false);
                    regDeleted++;
                }
            }
            catch (Exception ex)
            {
                errors.Add($"{item.TargetPath}: {ex.Message}");
            }
        }

        return new SweepExecutionResult(filesDeleted, dirsDeleted, regDeleted, errors);
    }

    private static bool RegistryKeyExists(string fullPath)
    {
        if (!TryOpenParentKey(fullPath, writable: false, out var baseKey, out var key, out _))
            return false;
        using (baseKey)
        using (key)
        {
            return key != null;
        }
    }

    private static bool RegistryValueExists(string fullPath, string valueName)
    {
        if (!TryOpenParentKey(fullPath, writable: false, out var baseKey, out var key, out _))
            return false;
        using (baseKey)
        using (key)
        {
            return key?.GetValue(valueName) != null;
        }
    }

    private static bool TryOpenParentKey(
        string fullPath,
        bool writable,
        out RegistryKey? baseKey,
        out RegistryKey? openedKey,
        out string subPath)
    {
        baseKey = null;
        openedKey = null;
        subPath = string.Empty;
        int slash = fullPath.IndexOf('\\');
        if (slash <= 0) return false;

        string hiveStr = fullPath[..slash];
        subPath = fullPath[(slash + 1)..];
        RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
            ? RegistryHive.LocalMachine
            : RegistryHive.CurrentUser;
        try
        {
            baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            openedKey = baseKey.OpenSubKey(subPath, writable);
            return openedKey != null;
        }
        catch
        {
            baseKey?.Dispose();
            baseKey = null;
            return false;
        }
    }

    private static (string Exe, string Args) SplitCommandLine(string raw)
    {
        string s = raw.Trim();
        if (s.StartsWith('"'))
        {
            int endQuote = s.IndexOf('"', 1);
            if (endQuote > 1)
            {
                return (s[1..endQuote], s[(endQuote + 1)..].Trim());
            }
        }

        // Handle unquoted msiexec.exe /I{GUID} or path with .exe
        int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx > 0)
        {
            int splitAt = exeIdx + 4;
            return (s[..splitAt].Trim(), s[splitAt..].Trim());
        }

        int space = s.IndexOf(' ');
        return space > 0 ? (s[..space], s[(space + 1)..].Trim()) : (s, string.Empty);
    }
}
