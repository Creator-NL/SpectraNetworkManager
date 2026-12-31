using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Localization;

namespace SpectraNetworkManager.Tests;

public sealed class UxErgonomicsTests : IDisposable
{
    private readonly string _tempDir;

    public UxErgonomicsTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "SpectraNetworkManagerTests_Ux_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void AppSettingsStore_PersistsWindowGeometryAndDnsSidebarState()
    {
        string path = Path.Combine(_tempDir, "app-settings.json");
        var store = new AppSettingsStore(path);

        store.Save(store.Settings with
        {
            WindowLeft = 120,
            WindowTop = 80,
            WindowWidth = 1600,
            WindowHeight = 920,
            WindowMaximized = true,
            DnsSidebarCollapsed = true,
            WindowHeaderMode = "AutoHide"
        });

        var reloaded = new AppSettingsStore(path).Settings;
        Assert.Equal(120, reloaded.WindowLeft);
        Assert.Equal(80, reloaded.WindowTop);
        Assert.Equal(1600, reloaded.WindowWidth);
        Assert.Equal(920, reloaded.WindowHeight);
        Assert.True(reloaded.WindowMaximized);
        Assert.True(reloaded.DnsSidebarCollapsed);
        Assert.Equal("AutoHide", reloaded.WindowHeaderMode);
        Assert.Equal("Borderless", new AppSettings().WindowHeaderMode);
    }

    [Fact]
    public void LocalizationManager_TranslatesV27NavigationKeysInEnglishAndDutch()
    {
        string prev = LocalizationManager.CurrentLanguage;
        try
        {
            LocalizationManager.CurrentLanguage = "English";
            Assert.Equal("Controlled Install", LocalizationManager.T("TabControlledInstall"));
            Assert.Equal("Controlled Uninstall", LocalizationManager.T("TabControlledUninstall"));
            Assert.Equal("Tour", LocalizationManager.T("TourButton"));
            Assert.Contains("Keyboard Shortcuts", LocalizationManager.T("SettingsShortcutsButton"));

            LocalizationManager.CurrentLanguage = "Nederlands";
            Assert.Equal("Gecontroleerde Installatie", LocalizationManager.T("TabControlledInstall"));
            Assert.Equal("Gecontroleerde Deïnstallatie", LocalizationManager.T("TabControlledUninstall"));
            Assert.Equal("Rondleiding", LocalizationManager.T("TourButton"));
            Assert.Contains("Sneltoetsen", LocalizationManager.T("SettingsShortcutsButton"));
        }
        finally
        {
            LocalizationManager.CurrentLanguage = prev;
        }
    }
}
