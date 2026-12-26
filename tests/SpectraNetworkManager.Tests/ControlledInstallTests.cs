using System;
using System.Collections.Generic;
using System.IO;
using SpectraNetworkManager.Core.ControlledInstall;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class ControlledInstallTests
{
    [Fact]
    public void SafetyGuard_BlocksSystemRootsDriveRootsAndSpectraPaths_AllowsAppSubfolders()
    {
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep("", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Windows", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Windows\System32\drivers\bad.sys", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Program Files", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Program Files (x86)", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\ProgramData", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Users\Public", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Program Files\SpectraNetworkManager\SpectraNetworkManager.exe", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Users\Test\AppData\Local\SpectraGravity\Models\test.gguf", out _));

        Assert.True(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Program Files\VendorExampleApp", out _));
        Assert.True(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Program Files\VendorExampleApp\app.exe", out _));
        Assert.True(ControlledInstallSafetyGuard.IsSafeFileOrFolderToSweep(@"C:\Users\Test\AppData\Roaming\VendorExampleApp\config.json", out _));

        // Registry guard
        Assert.False(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKLM\SOFTWARE", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKLM\SOFTWARE\Microsoft", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager", out _));
        Assert.False(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", out _));

        Assert.True(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKCU\Software\VendorExampleApp", out _));
        Assert.True(ControlledInstallSafetyGuard.IsSafeRegistryKeyToSweep(@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VendorExampleApp", out _));
    }

    [Fact]
    public void ControlledInstallStore_PersistsLoadsSummarizesAndExportsHtmlAndJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"spectra-ci-store-{Guid.NewGuid():N}");
        try
        {
            var store = new ControlledInstallStore(tempDir);
            var manifest = new ControlledInstallManifest
            {
                Id = "inst-demo12345",
                AppName = "DemoTool Pro",
                AppVersion = "3.4.1",
                Publisher = "Demo Software B.V.",
                InstallLocation = @"C:\Program Files\DemoTool",
                UninstallCommand = @"""C:\Program Files\DemoTool\unins000.exe""",
                PrimaryExecutablePath = @"C:\Program Files\DemoTool\DemoTool.exe",
                InstallerPath = @"C:\Users\Creator\Downloads\DemoTool-Setup.exe",
                InstallerSha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                InstallerSigner = "✔ Demo Software B.V.",
                Guardrails = new ControlledInstallGuardrails
                {
                    OfflineInstallSandbox = true,
                    AutoDisableNewStartupItems = true,
                    PostInstallFirewallPolicy = ControlledInstallFirewallPolicy.BlockInternet
                },
                Files = new List<InstallFileChange>
                {
                    new()
                    {
                        Path = @"C:\Program Files\DemoTool\DemoTool.exe",
                        ChangeKind = InstallFileChangeKind.Created,
                        SizeBytes = 4_200_000,
                        IsExecutableOrDriver = true,
                        SignerSummary = "✔ Demo Software B.V.",
                        Sha256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                    }
                },
                RegistryChanges = new List<InstallRegistryChange>
                {
                    new()
                    {
                        KeyPath = @"HKCU\Software\DemoTool",
                        ValueName = "InstallDir",
                        ChangeKind = InstallRegistryChangeKind.ValueAdded,
                        NewValue = @"C:\Program Files\DemoTool",
                        Category = InstallRegistryCategory.Software
                    }
                },
                PersistenceChanges = new List<InstallPersistenceChange>
                {
                    new()
                    {
                        Kind = InstallPersistenceKind.RegistryRun,
                        Name = "DemoToolUpdater",
                        TargetPath = @"C:\Program Files\DemoTool\updater.exe",
                        LocationOrStartType = @"HKCU\...\Run",
                        WasAutoDisabled = true
                    },
                    new()
                    {
                        Kind = InstallPersistenceKind.KernelDriver,
                        Name = "DemoDrv",
                        TargetPath = @"C:\Windows\System32\drivers\demodrv.sys",
                        LocationOrStartType = "System Start (1)"
                    }
                }
            };

            store.SaveManifest(manifest);

            var reloadedStore = new ControlledInstallStore(tempDir);
            var summary = Assert.Single(reloadedStore.GetSummaries());
            Assert.Equal("DemoTool Pro", summary.AppName);
            Assert.Equal(1, summary.FileCount);
            Assert.Equal(1, summary.DroppedExecutableCount);
            Assert.Equal(1, summary.KernelDriverCount);
            Assert.Equal(1, summary.StartupCount);
            Assert.True(summary.OfflineSandboxUsed);

            var loaded = reloadedStore.LoadManifest("inst-demo12345");
            Assert.NotNull(loaded);
            Assert.Equal(@"C:\Program Files\DemoTool\DemoTool.exe", loaded!.PrimaryExecutablePath);

            string html = ControlledInstallReportExporter.ExportHtml(loaded);
            Assert.Contains("DemoTool Pro", html, StringComparison.Ordinal);
            Assert.Contains("KernelDriver", html, StringComparison.Ordinal);
            Assert.Contains("[AUTO-DISABLED]", html, StringComparison.Ordinal);

            string json = ControlledInstallReportExporter.ExportJson(loaded);
            Assert.Contains("\"OfflineInstallSandbox\": true", json, StringComparison.Ordinal);

            Assert.True(reloadedStore.DeleteManifest("inst-demo12345"));
            Assert.Empty(reloadedStore.GetSummaries());
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
