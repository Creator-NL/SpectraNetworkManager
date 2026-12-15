using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using SpectraNetworkManager.Core.BrowserGuard;
using SpectraNetworkManager.Platform.Windows;
using SpectraNetworkManager.Platform.Windows.BrowserGuard;
using Xunit;

namespace SpectraNetworkManager.Platform.Windows.Tests;

public sealed class HostsAndBrowserGuardTests
{
    [Fact]
    public void HostsFileMonitor_GetsStatusWithoutThrowing()
    {
        var monitor = new HostsFileMonitor();
        var status = monitor.GetStatus();

        Assert.NotNull(status);
        Assert.NotNull(status.SuspiciousEntries);
        Assert.NotNull(status.ActiveEntries);
    }

    [Fact]
    public void BrowserDohGuard_ReturnsStatusValid()
    {
        var status = BrowserDohGuard.GetStatus();
        Assert.NotNull(status);
        Assert.NotNull(status.Details);
    }

    [Fact]
    public async Task BrowserExtensionHost_GetRules_EmitsVideoIdAndUrlWithoutPollutingDomain()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bgh-yt-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);
            mgr.Config.AutoApproveElementPickerBlocks = true;
            mgr.HandleElementPickerRequest(
                "https://www.youtube.com/watch?v=FqcEyssjtvI",
                "Picked Video",
                "www.youtube.com",
                out _);
            mgr.AddAiCosmeticRule("dailynews.example", "Hide Card", ".sponsored-card", false, "test");

            string respJson = await BrowserExtensionHost.ProcessNativeMessageAsync(
                "{\"type\":\"get_rules\"}",
                mgr,
                CancellationToken.None);

            using var doc = JsonDocument.Parse(respJson);
            var root = doc.RootElement;
            Assert.Equal("rules_update", root.GetProperty("type").GetString());

            var customRules = root.GetProperty("customRules").EnumerateArray().ToList();

            var ytRule = Assert.Single(customRules, r =>
                (r.GetProperty("pattern").GetString() ?? "").Contains("FqcEyssjtvI", StringComparison.Ordinal));
            Assert.Equal("*://*.youtube.com/watch*v=FqcEyssjtvI*", ytRule.GetProperty("url").GetString());
            Assert.Equal("FqcEyssjtvI", ytRule.GetProperty("videoId").GetString());
            Assert.Equal(string.Empty, ytRule.GetProperty("domain").GetString());

            var cosmeticRule = Assert.Single(customRules, r =>
                string.Equals(r.GetProperty("cssSelector").GetString(), ".sponsored-card", StringComparison.Ordinal));
            Assert.Equal("dailynews.example", cosmeticRule.GetProperty("domain").GetString());
            Assert.Equal(string.Empty, cosmeticRule.GetProperty("url").GetString());
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }
}
