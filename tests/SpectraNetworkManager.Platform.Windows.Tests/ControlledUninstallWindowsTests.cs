using System.Runtime.Versioning;
using SpectraNetworkManager.Core.ControlledUninstall;
using SpectraNetworkManager.Platform.Windows.ControlledUninstall;
using Xunit;

namespace SpectraNetworkManager.Platform.Windows.Tests;

[SupportedOSPlatform("windows6.1")]
public sealed class ControlledUninstallWindowsTests
{
    [Fact]
    public async Task DeepLeftoverSweeper_BacksUpDeletesAndRestoresFilesSafely()
    {
        string root = Path.Combine(Path.GetTempPath(), "snm-sweep-test-" + Guid.NewGuid().ToString("N")[..8]);
        string appDir = Path.Combine(root, "FakeBadApp");
        string backupsRoot = Path.Combine(root, "vault-backups");
        string fileA = Path.Combine(appDir, "payload.dat");
        string subDir = Path.Combine(appDir, "config");
        string fileB = Path.Combine(subDir, "settings.ini");

        try
        {
            Directory.CreateDirectory(subDir);
            File.WriteAllText(fileA, "bad-app-binary-placeholder");
            File.WriteAllText(fileB, "telemetry=enabled");

            var candidates = new List<UninstallSweepCandidate>
            {
                new()
                {
                    Kind = UninstallSweepItemKind.Directory,
                    TargetPath = appDir,
                    Reason = "Test app directory",
                    Selected = true
                },
                new()
                {
                    // Must be refused by ControlledUninstallSafetyGuard!
                    Kind = UninstallSweepItemKind.Directory,
                    TargetPath = @"C:\Windows",
                    Reason = "Protected OS directory",
                    Selected = true
                }
            };

            var res = await DeepLeftoverSweeper.ExecuteSweepAsync(
                "uninst-test01",
                candidates,
                backupFilesToVault: true,
                customBackupsRoot: backupsRoot);

            Assert.Equal(1, res.DirectoriesDeleted);
            Assert.False(Directory.Exists(appDir));
            Assert.Equal("Removed", candidates[0].Status);
            Assert.Equal("Protected", candidates[1].Status);
            Assert.Equal(2, res.BackedUpFiles.Count);
            Assert.False(string.IsNullOrWhiteSpace(res.BackupVaultDirectory));

            // Test 1-Click Reversible Restore from Backup Vault
            var (restored, restoreErrors) = DeepLeftoverSweeper.RestoreBackedUpFiles(res.BackedUpFiles);
            Assert.Equal(2, restored);
            Assert.Empty(restoreErrors);
            Assert.True(File.Exists(fileA));
            Assert.Equal("telemetry=enabled", File.ReadAllText(fileB));

            Assert.True(DeepLeftoverSweeper.PurgeBackupVault(res.BackupVaultDirectory));
            Assert.False(Directory.Exists(res.BackupVaultDirectory));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                try { Directory.Delete(root, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void InstalledProgramScanner_BuildManualTargetEntry_DetectsBundledUninstaller()
    {
        string root = Path.Combine(Path.GetTempPath(), "snm-manual-target-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            Directory.CreateDirectory(root);
            string mainExe = Path.Combine(root, "ShadyTool.exe");
            string uninstExe = Path.Combine(root, "unins000.exe");
            File.WriteAllText(mainExe, "stub");
            File.WriteAllText(uninstExe, "stub");

            var entry = InstalledProgramScanner.BuildManualTargetEntry(mainExe);
            Assert.Equal(root, entry.InstallLocation);
            Assert.Equal(mainExe, entry.PrimaryExecutablePath);
            Assert.Contains("unins000.exe", entry.UninstallString, StringComparison.OrdinalIgnoreCase);
            Assert.True(InstalledProgramScanner.IsPathOwnedByTarget(uninstExe, entry.InstallLocation, entry.PrimaryExecutablePath));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                try { Directory.Delete(root, recursive: true); } catch { }
            }
        }
    }
}
