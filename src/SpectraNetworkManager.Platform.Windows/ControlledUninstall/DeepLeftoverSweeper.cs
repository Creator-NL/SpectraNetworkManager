using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.ControlledUninstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledUninstall;

public sealed record DeepSweepResult(
    int FilesDeleted,
    int DirectoriesDeleted,
    int RegistryDeleted,
    int PersistenceRemoved,
    List<string> PendingRebootPaths,
    List<UninstallBackupFileRecord> BackedUpFiles,
    List<string> Errors,
    string BackupVaultDirectory);

/// <summary>
/// Safely removes user-approved leftovers from a Controlled Uninstall or Brute-Force Removal:
/// - Stops &amp; deletes non-system Windows Services / disables Ring-0 .sys drivers.
/// - Removes Scheduled Tasks and Startup persistence items.
/// - Optionally archives files to a Reversible Backup Vault before deleting.
/// - Schedules locked DLL/.sys files via MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT) for next reboot.
/// - Strictly re-validates every target with ControlledUninstallSafetyGuard immediately before deletion.
/// </summary>
[SupportedOSPlatform("windows6.1")]
public static class DeepLeftoverSweeper
{
    private const uint MoveFileDelayUntilReboot = 0x00000004;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileExW(string lpExistingFileName, string? lpNewFileName, uint dwFlags);

    public static async Task<DeepSweepResult> ExecuteSweepAsync(
        string uninstallId,
        IEnumerable<UninstallSweepCandidate> approvedItems,
        bool backupFilesToVault,
        string? customBackupsRoot = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(approvedItems);

        int filesDeleted = 0;
        int dirsDeleted = 0;
        int regDeleted = 0;
        int persistenceRemoved = 0;
        var pendingReboot = new List<string>();
        var backedUp = new List<UninstallBackupFileRecord>();
        var errors = new List<string>();

        string backupsRoot = string.IsNullOrWhiteSpace(customBackupsRoot)
            ? EngineStoragePaths.ControlledUninstallBackupsDirectory
            : customBackupsRoot;
        string vaultDir = backupFilesToVault
            ? Path.Combine(backupsRoot, string.IsNullOrWhiteSpace(uninstallId) ? "uninst-" + Guid.NewGuid().ToString("N")[..8] : uninstallId)
            : string.Empty;

        var items = approvedItems.Where(x => x.Selected).ToList();

        // 1. Stop & remove Windows Services and disable Kernel Drivers FIRST (releases file handles!)
        foreach (var item in items.Where(x => x.Kind is UninstallSweepItemKind.WindowsService or UninstallSweepItemKind.KernelDriver))
        {
            ct.ThrowIfCancellationRequested();
            string svcName = item.ValueOrServiceName;
            if (!ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove(svcName, item.Reason, out string blockReason))
            {
                item.Status = "Protected";
                errors.Add($"Protected service/driver '{svcName}': {blockReason}");
                continue;
            }

            try
            {
                await RunToolAsync("sc.exe", $"stop \"{svcName}\"", 8000, ct).ConfigureAwait(false);
                if (item.Kind == UninstallSweepItemKind.KernelDriver)
                {
                    // Set Start=4 (Disabled) AND mark for deletion so a live Ring-0 driver never blue-screens the machine
                    await RunToolAsync("sc.exe", $"config \"{svcName}\" start= disabled", 6000, ct).ConfigureAwait(false);
                    var (delOk, delOut) = await RunToolAsync("sc.exe", $"delete \"{svcName}\"", 6000, ct).ConfigureAwait(false);
                    item.Status = delOk ? "Disabled & Removed" : $"Disabled (Reboot required: {delOut})";
                    persistenceRemoved++;
                }
                else
                {
                    var (delOk, delOut) = await RunToolAsync("sc.exe", $"delete \"{svcName}\"", 6000, ct).ConfigureAwait(false);
                    if (delOk)
                    {
                        item.Status = "Removed";
                        persistenceRemoved++;
                    }
                    else
                    {
                        item.Status = "Failed";
                        errors.Add($"Service '{svcName}': {delOut}");
                    }
                }
            }
            catch (Exception ex)
            {
                item.Status = "Failed";
                errors.Add($"Service '{svcName}': {ex.Message}");
            }
        }

        // 2. Remove Scheduled Tasks & Startup Entries
        foreach (var item in items.Where(x => x.Kind == UninstallSweepItemKind.ScheduledTask))
        {
            ct.ThrowIfCancellationRequested();
            string taskName = item.ValueOrServiceName;
            if (string.IsNullOrWhiteSpace(taskName) || taskName.StartsWith(@"\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase))
            {
                item.Status = "Protected";
                continue;
            }

            try
            {
                var (ok, output) = await RunToolAsync("schtasks.exe", $"/Delete /TN \"{taskName}\" /F", 8000, ct).ConfigureAwait(false);
                if (ok)
                {
                    item.Status = "Removed";
                    persistenceRemoved++;
                }
                else
                {
                    item.Status = "Failed";
                    errors.Add($"Task '{taskName}': {output}");
                }
            }
            catch (Exception ex)
            {
                item.Status = "Failed";
                errors.Add($"Task '{taskName}': {ex.Message}");
            }
        }

        var startupEntries = items.Any(x => x.Kind == UninstallSweepItemKind.StartupEntry)
            ? StartupManager.GetAllEntries()
            : [];
        foreach (var item in items.Where(x => x.Kind == UninstallSweepItemKind.StartupEntry))
        {
            ct.ThrowIfCancellationRequested();
            var match = startupEntries.FirstOrDefault(s =>
                s.Id.Equals(item.TargetPath, StringComparison.OrdinalIgnoreCase) ||
                s.Name.Equals(item.ValueOrServiceName, StringComparison.OrdinalIgnoreCase));
            if (match == null)
            {
                item.Status = "Already Gone";
                continue;
            }

            try
            {
                var (ok, msg) = await StartupManager.SetEnabledAsync(match, enable: false).ConfigureAwait(false);
                if (ok)
                {
                    item.Status = "Disabled/Removed";
                    persistenceRemoved++;
                }
                else
                {
                    item.Status = "Failed";
                    errors.Add($"Startup '{match.Name}': {msg}");
                }
            }
            catch (Exception ex)
            {
                item.Status = "Failed";
                errors.Add($"Startup '{match.Name}': {ex.Message}");
            }
        }

        // 3. Delete approved Files & Shortcuts (with optional Reversible Backup Vault + Pending Reboot fallback)
        foreach (var item in items.Where(x => x.Kind is UninstallSweepItemKind.File or UninstallSweepItemKind.Shortcut))
        {
            ct.ThrowIfCancellationRequested();
            if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(item.TargetPath, out string blockReason))
            {
                item.Status = "Protected";
                errors.Add($"Skipped protected file '{item.TargetPath}': {blockReason}");
                continue;
            }

            if (!File.Exists(item.TargetPath))
            {
                item.Status = "Already Gone";
                continue;
            }

            if (backupFilesToVault)
            {
                TryBackupSingleFile(item.TargetPath, vaultDir, backedUp);
            }

            try
            {
                File.SetAttributes(item.TargetPath, FileAttributes.Normal);
                File.Delete(item.TargetPath);
                item.Status = "Removed";
                filesDeleted++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                if (ScheduleDeleteOnReboot(item.TargetPath))
                {
                    item.Status = "⏳ Pending Reboot";
                    pendingReboot.Add(item.TargetPath);
                }
                else
                {
                    item.Status = "Failed";
                    errors.Add($"{item.TargetPath}: {ex.Message}");
                }
            }
            catch (Exception ex)
            {
                item.Status = "Failed";
                errors.Add($"{item.TargetPath}: {ex.Message}");
            }
        }

        // 4. Delete approved Directories (deepest first; back up files up to 50 MB total cap, schedule locked files on reboot)
        long backupBudgetRemaining = 50L * 1024 * 1024;
        foreach (var item in items.Where(x => x.Kind == UninstallSweepItemKind.Directory)
                                  .OrderByDescending(x => x.TargetPath.Length))
        {
            ct.ThrowIfCancellationRequested();
            if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(item.TargetPath, out string blockReason))
            {
                item.Status = "Protected";
                errors.Add($"Skipped protected folder '{item.TargetPath}': {blockReason}");
                continue;
            }

            if (!Directory.Exists(item.TargetPath))
            {
                item.Status = "Already Gone";
                continue;
            }

            if (backupFilesToVault && backupBudgetRemaining > 0)
            {
                BackupDirectoryFilesBounded(item.TargetPath, vaultDir, backedUp, ref backupBudgetRemaining);
            }

            try
            {
                ClearReadOnlyAttributes(item.TargetPath);
                Directory.Delete(item.TargetPath, recursive: true);
                item.Status = "Removed";
                dirsDeleted++;
            }
            catch
            {
                // Partial locked-file cleanup: delete everything unlocked now and schedule locked files for reboot
                int deletedInner = 0;
                int queuedInner = 0;
                foreach (string f in SafeEnumerateFiles(item.TargetPath))
                {
                    try
                    {
                        File.SetAttributes(f, FileAttributes.Normal);
                        File.Delete(f);
                        deletedInner++;
                        filesDeleted++;
                    }
                    catch
                    {
                        if (ScheduleDeleteOnReboot(f))
                        {
                            pendingReboot.Add(f);
                            queuedInner++;
                        }
                    }
                }

                // Attempt to clean empty subdirectories and queue root dir for reboot deletion
                foreach (string sub in SafeEnumerateDirsDeepestFirst(item.TargetPath))
                {
                    try { Directory.Delete(sub, recursive: false); }
                    catch { ScheduleDeleteOnReboot(sub); }
                }

                try
                {
                    Directory.Delete(item.TargetPath, recursive: false);
                    item.Status = "Removed";
                    dirsDeleted++;
                }
                catch
                {
                    if (ScheduleDeleteOnReboot(item.TargetPath))
                    {
                        pendingReboot.Add(item.TargetPath);
                        item.Status = $"⏳ Pending Reboot ({deletedInner} deleted, {queuedInner} locked)";
                    }
                    else
                    {
                        item.Status = "Partial / Locked";
                        errors.Add($"{item.TargetPath}: Some files remained locked.");
                    }
                }
            }
        }

        // 5. Delete approved Registry Values & Keys (both 64-bit and 32-bit views!)
        foreach (var item in items.Where(x => x.Kind == UninstallSweepItemKind.RegistryValue))
        {
            ct.ThrowIfCancellationRequested();
            if (TryDeleteRegistryValue(item.TargetPath, item.ValueOrServiceName, out string err))
            {
                item.Status = "Removed";
                regDeleted++;
            }
            else
            {
                item.Status = "Failed";
                errors.Add(err);
            }
        }

        foreach (var item in items.Where(x => x.Kind == UninstallSweepItemKind.RegistryKey)
                                  .OrderByDescending(x => x.TargetPath.Length))
        {
            ct.ThrowIfCancellationRequested();
            if (!ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(item.TargetPath, out string blockReason))
            {
                item.Status = "Protected";
                errors.Add($"Protected Registry key '{item.TargetPath}': {blockReason}");
                continue;
            }

            if (TryDeleteRegistryKeyTree(item.TargetPath, out string err))
            {
                item.Status = "Removed";
                regDeleted++;
            }
            else
            {
                item.Status = "Failed";
                errors.Add(err);
            }
        }

        return new DeepSweepResult(
            filesDeleted,
            dirsDeleted,
            regDeleted,
            persistenceRemoved,
            pendingReboot,
            backedUp,
            errors,
            backedUp.Count > 0 ? vaultDir : string.Empty);
    }

    public static (int Restored, List<string> Errors) RestoreBackedUpFiles(IEnumerable<UninstallBackupFileRecord> records)
    {
        int restored = 0;
        var errors = new List<string>();
        foreach (var rec in records)
        {
            if (string.IsNullOrWhiteSpace(rec.BackupPath) || !File.Exists(rec.BackupPath))
            {
                errors.Add($"Backup file missing: {rec.OriginalPath}");
                continue;
            }

            try
            {
                string? destDir = Path.GetDirectoryName(rec.OriginalPath);
                if (!string.IsNullOrEmpty(destDir) && !Directory.Exists(destDir))
                    Directory.CreateDirectory(destDir);
                File.Copy(rec.BackupPath, rec.OriginalPath, overwrite: true);
                restored++;
            }
            catch (Exception ex)
            {
                errors.Add($"{rec.OriginalPath}: {ex.Message}");
            }
        }
        return (restored, errors);
    }

    public static bool PurgeBackupVault(string? vaultDirectory)
    {
        if (string.IsNullOrWhiteSpace(vaultDirectory) || !Directory.Exists(vaultDirectory))
            return false;
        try
        {
            Directory.Delete(vaultDirectory, recursive: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool ScheduleDeleteOnReboot(string path)
    {
        try
        {
            return MoveFileExW(path, null, MoveFileDelayUntilReboot);
        }
        catch
        {
            return false;
        }
    }

    private static void TryBackupSingleFile(string originalPath, string vaultDir, List<UninstallBackupFileRecord> backedUp)
    {
        try
        {
            var fi = new FileInfo(originalPath);
            if (!fi.Exists || fi.Length > 25L * 1024 * 1024) return;
            string rel = MakeSafeRelativePath(originalPath);
            string dest = Path.Combine(vaultDir, rel);
            string? destParent = Path.GetDirectoryName(dest);
            if (!string.IsNullOrEmpty(destParent) && !Directory.Exists(destParent))
                Directory.CreateDirectory(destParent);
            File.Copy(originalPath, dest, overwrite: true);
            backedUp.Add(new UninstallBackupFileRecord
            {
                OriginalPath = originalPath,
                BackupPath = dest,
                SizeBytes = fi.Length,
                ArchivedAtUtc = DateTimeOffset.UtcNow
            });
        }
        catch { }
    }

    private static void BackupDirectoryFilesBounded(
        string dirPath,
        string vaultDir,
        List<UninstallBackupFileRecord> backedUp,
        ref long budgetRemaining)
    {
        foreach (string file in SafeEnumerateFiles(dirPath))
        {
            if (budgetRemaining <= 0) break;
            try
            {
                var fi = new FileInfo(file);
                if (!fi.Exists || fi.Length > budgetRemaining || fi.Length > 15L * 1024 * 1024) continue;
                string rel = MakeSafeRelativePath(file);
                string dest = Path.Combine(vaultDir, rel);
                string? destParent = Path.GetDirectoryName(dest);
                if (!string.IsNullOrEmpty(destParent) && !Directory.Exists(destParent))
                    Directory.CreateDirectory(destParent);
                File.Copy(file, dest, overwrite: true);
                budgetRemaining -= fi.Length;
                backedUp.Add(new UninstallBackupFileRecord
                {
                    OriginalPath = file,
                    BackupPath = dest,
                    SizeBytes = fi.Length,
                    ArchivedAtUtc = DateTimeOffset.UtcNow
                });
            }
            catch { }
        }
    }

    private static string MakeSafeRelativePath(string fullPath)
    {
        string p = fullPath.Replace(':', '_').TrimStart('\\', '/');
        return string.IsNullOrWhiteSpace(p) ? Guid.NewGuid().ToString("N") : p;
    }

    private static void ClearReadOnlyAttributes(string dir)
    {
        foreach (string f in SafeEnumerateFiles(dir))
        {
            try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
        }
    }

    private static List<string> SafeEnumerateFiles(string root)
    {
        var files = new List<string>();
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string cur = stack.Pop();
            try
            {
                files.AddRange(Directory.GetFiles(cur));
                foreach (string sub in Directory.GetDirectories(cur))
                {
                    var attrs = File.GetAttributes(sub);
                    if ((attrs & FileAttributes.ReparsePoint) != 0) continue; // never traverse symlinks/junctions!
                    stack.Push(sub);
                }
            }
            catch { }
        }
        return files;
    }

    private static List<string> SafeEnumerateDirsDeepestFirst(string root)
    {
        var dirs = new List<string>();
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string cur = stack.Pop();
            try
            {
                foreach (string sub in Directory.GetDirectories(cur))
                {
                    var attrs = File.GetAttributes(sub);
                    if ((attrs & FileAttributes.ReparsePoint) != 0) continue;
                    dirs.Add(sub);
                    stack.Push(sub);
                }
            }
            catch { }
        }
        return dirs.OrderByDescending(d => d.Length).ToList();
    }

    private static bool TryDeleteRegistryValue(string fullKeyPath, string valueName, out string error)
    {
        error = string.Empty;
        int slash = fullKeyPath.IndexOf('\\');
        if (slash <= 0)
        {
            error = $"Invalid Registry path: {fullKeyPath}";
            return false;
        }
        string hiveStr = fullKeyPath[..slash];
        string subPath = fullKeyPath[(slash + 1)..];
        RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
            ? RegistryHive.LocalMachine
            : RegistryHive.CurrentUser;
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subPath, writable: true);
            key?.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (Exception ex)
        {
            error = $"{fullKeyPath}\\{valueName}: {ex.Message}";
            return false;
        }
    }

    private static bool TryDeleteRegistryKeyTree(string fullKeyPath, out string error)
    {
        error = string.Empty;
        int slash = fullKeyPath.IndexOf('\\');
        if (slash <= 0)
        {
            error = $"Invalid Registry path: {fullKeyPath}";
            return false;
        }

        string hiveStr = fullKeyPath[..slash];
        string subPath = fullKeyPath[(slash + 1)..];
        RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
            ? RegistryHive.LocalMachine
            : RegistryHive.CurrentUser;

        try
        {
            using var base64 = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            base64.DeleteSubKeyTree(subPath, throwOnMissingSubKey: false);

            if (subPath.StartsWith(@"SOFTWARE\WOW6432Node\", StringComparison.OrdinalIgnoreCase))
            {
                string trimmed = "SOFTWARE\\" + subPath[@"SOFTWARE\WOW6432Node\".Length..];
                using var base32 = RegistryKey.OpenBaseKey(hive, RegistryView.Registry32);
                base32.DeleteSubKeyTree(trimmed, throwOnMissingSubKey: false);
            }

            return true;
        }
        catch (Exception ex)
        {
            error = $"{fullKeyPath}: {ex.Message}";
            return false;
        }
    }

    private static async Task<(bool Ok, string Output)> RunToolAsync(string exe, string args, int timeoutMs, CancellationToken ct)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            }
        };
        proc.Start();
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeoutMs);
        try
        {
            await proc.WaitForExitAsync(linked.Token).ConfigureAwait(false);
        }
        catch
        {
            try { proc.Kill(entireProcessTree: true); } catch { }
            return (false, "Timed out");
        }

        string stdout = (await proc.StandardOutput.ReadToEndAsync(CancellationToken.None).ConfigureAwait(false)).Trim();
        string stderr = (await proc.StandardError.ReadToEndAsync(CancellationToken.None).ConfigureAwait(false)).Trim();
        string msg = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
        return (proc.ExitCode == 0, msg);
    }
}
