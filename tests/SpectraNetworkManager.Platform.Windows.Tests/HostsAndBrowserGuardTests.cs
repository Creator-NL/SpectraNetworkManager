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
            Assert.True(root.GetProperty("autoSkipBlockedOnAutoplay").GetBoolean());

            // Toggle yt-autoskip-blocked via Native Messaging and verify persistence
            await BrowserExtensionHost.ProcessNativeMessageAsync(
                "{\"type\":\"toggle_rule\",\"id\":\"yt-autoskip-blocked\",\"enabled\":false}",
                mgr,
                CancellationToken.None);

            string respAfterToggle = await BrowserExtensionHost.ProcessNativeMessageAsync(
                "{\"type\":\"get_rules\"}",
                mgr,
                CancellationToken.None);
            using var doc2 = JsonDocument.Parse(respAfterToggle);
            Assert.False(doc2.RootElement.GetProperty("autoSkipBlockedOnAutoplay").GetBoolean());
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public async Task BrowserExtensionHost_SaveDiagnosticSession_PersistsAndAcknowledgesOverNativeMessaging()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bgh-sess-cfg-{Guid.NewGuid():N}.json");
        string tempSessDir = Path.Combine(Path.GetTempPath(), $"bgh-sess-dir-{Guid.NewGuid():N}");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);
            var store = new BrowserGuardSessionStore(tempSessDir);

            string payload = """
            {
              "type": "save_diagnostic_session",
              "session": {
                "sessionId": "20261224081500-ipc99",
                "extensionVersion": "2.6.5",
                "startedAtUtc": "2026-12-24T08:15:00Z",
                "endedAtUtc": "2026-12-24T08:16:00Z",
                "durationSeconds": 60,
                "events": [
                  { "elapsedMs": 50, "videoId": "q25B1smYk3M", "phase": "START", "eventType": "AD_DETECTED", "action": "preroll_ad_started" },
                  { "elapsedMs": 120, "videoId": "q25B1smYk3M", "phase": "START", "eventType": "ACTION_TAKEN", "action": "cancelPlayback(preroll)" }
                ]
              }
            }
            """;

            string ackJson = await BrowserExtensionHost.ProcessNativeMessageAsync(
                payload,
                mgr,
                CancellationToken.None,
                store);

            using var doc = JsonDocument.Parse(ackJson);
            Assert.Equal("save_diagnostic_session_ack", doc.RootElement.GetProperty("type").GetString());
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("20261224081500-ipc99", doc.RootElement.GetProperty("sessionId").GetString());
            Assert.Equal(2, doc.RootElement.GetProperty("eventCount").GetInt32());

            var saved = Assert.Single(store.LoadAllSessions());
            Assert.Equal("20261224081500-ipc99", saved.SessionId);
            Assert.Equal(1, saved.AdsDetected);
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
            if (Directory.Exists(tempSessDir)) Directory.Delete(tempSessDir, recursive: true);
        }
    }
}
