using SpectraNetworkManager.Core.ControlledInstall;
using SpectraNetworkManager.Core.ControlledUninstall;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class ControlledUninstallTests
{
    [Fact]
    public void UninstallCommandParser_NormalizesMsiRepairToUninstallAndParsesQuotedPaths()
    {
        var (msiExe, msiArgs, isMsi) = UninstallCommandParser.Parse("MsiExec.exe /I{12345678-ABCD-EF01-2345-6789ABCDEF01} /qn");
        Assert.True(isMsi);
        Assert.EndsWith("msiexec.exe", msiExe, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("/X{12345678-ABCD-EF01-2345-6789ABCDEF01}", msiArgs, StringComparison.OrdinalIgnoreCase);

        var (exe, args, isMsi2) = UninstallCommandParser.Parse("\"C:\\Program Files\\Sketchy Tool\\unins000.exe\" /VERYSILENT /NORESTART");
        Assert.False(isMsi2);
        Assert.Equal(@"C:\Program Files\Sketchy Tool\unins000.exe", exe);
        Assert.Equal("/VERYSILENT /NORESTART", args);

        var (unquotedExe, unquotedArgs, _) = UninstallCommandParser.Parse(@"C:\Tools\BadApp\uninstall.exe --force");
        Assert.Equal(@"C:\Tools\BadApp\uninstall.exe", unquotedExe);
        Assert.Equal("--force", unquotedArgs);
    }

    [Fact]
    public void SafetyGuard_ProtectsCoreOsPathsServicesDriversIfeoAndRegistry()
    {
        Assert.False(ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(@"C:\Windows", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(@"C:\Program Files", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(@"C:\Program Files\SpectraNetworkManager", out _));
        Assert.True(ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(@"C:\Program Files\SketchyApp", out _));

        Assert.False(ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove("mpssvc", @"C:\Windows\System32\svchost.exe", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove("SpectraNetworkManager.Engine", @"C:\Program Files\SpectraNetworkManager\engine.exe", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove("CustomSvc", @"\SystemRoot\System32\drivers\ntfs.sys", out _));
        Assert.True(ControlledUninstallSafetyGuard.IsSafeServiceOrDriverToRemove("BadAppTelemetrySvc", @"C:\Program Files\BadApp\telemetry.exe", out _));

        Assert.False(ControlledUninstallSafetyGuard.IsSafeExecutableForTempIfeoLock(@"C:\Windows\System32\msiexec.exe", null, out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeExecutableForTempIfeoLock(@"C:\Program Files\BadApp\unins000.exe", @"C:\Program Files\BadApp\unins000.exe", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeExecutableForTempIfeoLock(@"C:\Program Files\SpectraNetworkManager\SpectraNetworkManager.exe", null, out _));
        Assert.True(ControlledUninstallSafetyGuard.IsSafeExecutableForTempIfeoLock(@"C:\Program Files\BadApp\BadAppWatchdog.exe", @"C:\Program Files\BadApp\unins000.exe", out _));

        Assert.False(ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(@"HKLM\SOFTWARE\Microsoft", out _));
        Assert.False(ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(@"HKLM\SYSTEM\CurrentControlSet\Control", out _));
        Assert.True(ControlledUninstallSafetyGuard.IsSafeRegistryKeyToRemove(@"HKCU\SOFTWARE\SketchyApp", out _));
    }

    [Fact]
    public void SafetyGuard_ExtractSafeSearchTokens_FiltersGenericTermsAndShortStrings()
    {
        var tokens = ControlledUninstallSafetyGuard.ExtractSafeSearchTokens(
            "SketchyCleaner 4.2.1 (x64)",
            "Microsoft",
            @"C:\Program Files\SketchyCleaner");

        Assert.Contains("SketchyCleaner", tokens, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("Microsoft", tokens, StringComparer.OrdinalIgnoreCase);

        var genericOnly = ControlledUninstallSafetyGuard.ExtractSafeSearchTokens("App", "Update", @"C:\Program Files\Setup");
        Assert.Empty(genericOnly);
    }

    [Fact]
    public void ControlledUninstallStore_RoundTripsManifestsAndAirGapRecoveryState()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "snm-cu-test-" + Guid.NewGuid().ToString("N")[..8]);
        try
        {
            var store = new ControlledUninstallStore(tempDir);
            var manifest = new ControlledUninstallManifest
            {
                AppName = "TelemetryBloat",
                AppVersion = "3.1",
                Publisher = "SketchyCorp",
                InstallLocation = @"C:\Program Files\TelemetryBloat",
                Guardrails = new ControlledUninstallGuardrails
                {
                    IsolationMode = UninstallIsolationMode.FullAirGapBlackout,
                    AirGapTimeoutMinutes = 5,
                    BackupLeftoversToVault = true
                },
                FilesRemovedCount = 12,
                RegistryRemovedCount = 4,
                BlockedNetworkAttempts =
                [
                    new UninstallBlockedAttempt
                    {
                        ProcessName = "unins000.tmp",
                        Protocol = "TCP",
                        RemoteEndpoint = "203.0.113.42:443",
                        HostnameOrDomain = "track.sketchycorp.example",
                        EnforcementAction = "Blocked (Air-Gap Blackout)"
                    }
                ],
                PendingRebootDeletions = [@"C:\Program Files\TelemetryBloat\hook.dll"]
            };

            store.Save(manifest);
            var loaded = store.Load(manifest.Id);
            Assert.NotNull(loaded);
            Assert.Equal("TelemetryBloat", loaded.AppName);
            Assert.Single(loaded.BlockedNetworkAttempts);
            Assert.Single(loaded.PendingRebootDeletions);

            var summaries = store.ListSummaries();
            Assert.Single(summaries);
            Assert.Equal(1, summaries[0].BlockedAttemptCount);
            Assert.Equal(16, summaries[0].RemovedItemsCount);

            string html = ControlledUninstallReportExporter.BuildHtmlReport(loaded);
            Assert.Contains("track.sketchycorp.example", html, StringComparison.Ordinal);
            Assert.Contains("TelemetryBloat", html, StringComparison.Ordinal);

            // Air-Gap crash recovery state round-trip
            var airGapState = new AirGapRecoveryState
            {
                AirGapActive = true,
                TargetAppName = "TelemetryBloat",
                PreviousDomainDefault = 1,
                PreviousPrivateDefault = 1,
                PreviousPublicDefault = 0,
                TempIfeoLockedExecutables = ["watchdog.exe"]
            };
            store.SaveAirGapState(airGapState);
            var loadedAirGap = store.LoadAirGapState();
            Assert.NotNull(loadedAirGap);
            Assert.True(loadedAirGap.AirGapActive);
            Assert.Equal(0, loadedAirGap.PreviousPublicDefault);
            Assert.Single(loadedAirGap.TempIfeoLockedExecutables);

            store.ClearAirGapState();
            Assert.Null(store.LoadAirGapState());
            Assert.True(store.Delete(manifest.Id));
            Assert.Empty(store.ListSummaries());
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }
}
