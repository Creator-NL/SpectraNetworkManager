using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.BrowserGuard;
using SpectraNetworkManager.Core.Devices;
using SpectraNetworkManager.Sinkhole;
using Xunit;

namespace SpectraNetworkManager.Tests;

public class TvMobileAndBrowserGuardTests
{
    [Fact]
    public void TvTelemetryCatalog_ReturnsValidDomainsPerVendor()
    {
        var samsung = TvTelemetryCatalog.GetDomainsForVendor("Samsung");
        Assert.NotEmpty(samsung);
        Assert.Contains(samsung, d => d.Contains("samsungacr.com"));

        var lg = TvTelemetryCatalog.GetDomainsForVendor("LG Electronics (webOS)");
        Assert.NotEmpty(lg);
        Assert.Contains(lg, d => d.Contains("smartshare.lgtvsdp.com"));

        var all = TvTelemetryCatalog.GetAllSmartTvAcrDomains();
        Assert.True(all.Count >= 20);
        Assert.Equal(all.Count, all.Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public void MobileTelemetryCatalog_ReturnsAdAndAttributionSdkDomains()
    {
        var mobile = MobileTelemetryCatalog.GetAllMobileTrackingDomains();
        Assert.NotEmpty(mobile);
        Assert.Contains(mobile, d => d.Contains("adjust.com"));
        Assert.Contains(mobile, d => d.Contains("appsflyer.com"));
        Assert.Contains(mobile, d => d.Contains("unityads.unity3d.com"));
    }

    [Fact]
    public void TvMobileManager_AssignDeviceAndApplyPresets()
    {
        var settings = new DnsSettings();
        TvMobileManager.EnsureDefaultGroups(settings);

        Assert.Contains(settings.ClientGroups, g => g.Name == TvMobileManager.SmartTvsGroupName);
        Assert.Contains(settings.ClientGroups, g => g.Name == TvMobileManager.MobileDevicesGroupName);

        bool assigned = TvMobileManager.AssignDeviceToGroup(
            settings,
            "192.168.1.55",
            TvMobileManager.SmartTvsGroupName,
            vendorHint: "Samsung",
            applyAcrPreset: true);

        Assert.True(assigned);
        var tvGroup = settings.ClientGroups.First(g => g.Name == TvMobileManager.SmartTvsGroupName);
        Assert.Contains("192.168.1.55", tvGroup.ClientRanges);
        Assert.Contains(tvGroup.CustomBlock, d => d.Contains("samsungacr.com"));
    }

    [Fact]
    public void DeviceProtectionEvaluator_CorrectlyClassifiesStates()
    {
        var tvIp = IPAddress.Parse("192.168.1.55");
        var routerIp = IPAddress.Parse("192.168.1.1");

        // 1. Direct protected (recent query seen)
        var direct = DeviceProtectionEvaluator.Evaluate(
            tvIp,
            routerIp,
            lastSeenQueryUtc: DateTime.UtcNow.AddMinutes(-5),
            totalQueries: 42,
            blockedQueries: 10,
            detectedDohAttempt: false);

        Assert.Equal(ProtectionLevel.DirectProtected, direct.Level);
        Assert.True(direct.IsActive);
        Assert.Contains("🟢", direct.BadgeText);

        // 2. Gateway routed (no direct query, gateway present)
        var gw = DeviceProtectionEvaluator.Evaluate(
            tvIp,
            routerIp,
            lastSeenQueryUtc: null,
            totalQueries: 0,
            blockedQueries: 0,
            detectedDohAttempt: false);

        Assert.Equal(ProtectionLevel.GatewayRouted, gw.Level);
        Assert.False(gw.IsActive);
        Assert.Contains("🟡", gw.BadgeText);

        // 3. DoH bypass attempt
        var doh = DeviceProtectionEvaluator.Evaluate(
            tvIp,
            routerIp,
            lastSeenQueryUtc: DateTime.UtcNow,
            totalQueries: 5,
            blockedQueries: 0,
            detectedDohAttempt: true);

        Assert.Equal(ProtectionLevel.DohBypassRisk, doh.Level);
        Assert.Contains("⚠️", doh.BadgeText);
    }

    [Fact]
    public void QrCodeSvgRenderer_GeneratesValidSvgAndMatrix()
    {
        string payload = "http://192.168.1.100:8765/?token=123456";
        string svg = QrCodeSvgRenderer.GenerateSvg(payload);

        Assert.NotEmpty(svg);
        Assert.Contains("<svg", svg);
        Assert.Contains("</svg>", svg);
        Assert.Contains("<rect", svg);

        var (matrix, size, margin) = QrCodeSvgRenderer.GenerateMatrix(payload);
        Assert.True(size >= 21);
        Assert.Equal(2, margin);
        // Finder pattern at top-left should have dark modules
        Assert.True(matrix[0, 0]);
        Assert.True(matrix[6, 6]);
    }

    [Fact]
    public void BrowserGuardManager_CreatesDefaultRulesAndExportsValidMv3Json()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-test-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);
            Assert.NotEmpty(mgr.Config.CustomRules);

            // Check built-in YouTube Shorts rule (disabled by default so Shorts are not blocked unless user opts in)
            var shorts = mgr.Config.CustomRules.FirstOrDefault(r => r.Id == "yt-shorts");
            Assert.NotNull(shorts);
            Assert.False(shorts.Enabled);
            Assert.Contains("youtube.com/shorts", shorts.Pattern);

            // Add custom rule
            mgr.AddRule("Block Custom Site", "*://*.badvideo.com/*", "Test", GuardAction.Block, "media");
            Assert.Contains(mgr.Config.CustomRules, r => r.Pattern == "*://*.badvideo.com/*");

            // Export to MV3 declarativeNetRequest JSON
            string json = mgr.ExportMv3DynamicRulesJson();
            Assert.NotEmpty(json);

            using var doc = JsonDocument.Parse(json);
            Assert.Equal(JsonValueKind.Array, doc.RootElement.ValueKind);
            Assert.True(doc.RootElement.GetArrayLength() >= 2);

            var firstRule = doc.RootElement[0];
            Assert.True(firstRule.TryGetProperty("id", out _));
            Assert.True(firstRule.TryGetProperty("action", out var actionProp));
            Assert.Equal("block", actionProp.GetProperty("type").GetString());
            Assert.True(firstRule.TryGetProperty("condition", out var condProp));
            Assert.True(condProp.TryGetProperty("urlFilter", out _));
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void LanProtectionPlanner_EnablesAndDisablesCorrectly()
    {
        var settings = new DnsSettings { ListenAddress = "127.0.0.1", RestrictClientsToLocalNetwork = false };
        LanProtectionPlanner.ApplyEnabled(settings);
        Assert.Equal("0.0.0.0", settings.ListenAddress);
        Assert.True(settings.RestrictClientsToLocalNetwork);

        LanProtectionPlanner.ApplyDisabled(settings);
        Assert.Equal("127.0.0.1", settings.ListenAddress);
    }

    [Fact]
    public void LanProtectionEvaluator_ReportsStatesAccurately()
    {
        // 1. Stopped
        var stopped = LanProtectionEvaluator.Evaluate(null, false, false, null, "192.168.1.10");
        Assert.Equal(LanProtectionLevel.Off, stopped.Level);

        // 2. Localhost only
        var local = LanProtectionEvaluator.Evaluate(new IPEndPoint(IPAddress.Loopback, 53), true, true, null, "192.168.1.10");
        Assert.Equal(LanProtectionLevel.Off, local.Level);

        // 3. Partial (firewall missing)
        var partial = LanProtectionEvaluator.Evaluate(new IPEndPoint(IPAddress.Any, 53), false, true, null, "192.168.1.10");
        Assert.Equal(LanProtectionLevel.Partial, partial.Level);

        // 4. Active with Public network warning
        var nets = new[] { new NetworkProfileInfo("Ethernet", NetworkCategoryKind.Public) };
        var active = LanProtectionEvaluator.Evaluate(new IPEndPoint(IPAddress.Any, 53), true, true, nets, "192.168.1.10");
        Assert.Equal(LanProtectionLevel.Active, active.Level);
        Assert.Contains(active.Warnings, w => w.Contains("Public"));
    }

    [Fact]
    public void DnsClientMatch_MatchesExactAndPort()
    {
        Assert.True(DnsClientMatch.IsSameClient("192.168.1.55", "192.168.1.55"));
        Assert.True(DnsClientMatch.IsSameClient("192.168.1.55:5353", "192.168.1.55"));
        Assert.False(DnsClientMatch.IsSameClient("192.168.1.5", "192.168.1.55"));
        Assert.False(DnsClientMatch.IsSameClient(null, "192.168.1.55"));
        Assert.False(DnsClientMatch.IsSameClient("192.168.1.55", null));
    }

    [Fact]
    public void OncePerRunGate_PassesOnceOnly()
    {
        var gate = new OncePerRunGate();
        Assert.True(gate.TryPass());
        Assert.False(gate.TryPass());
        Assert.False(gate.TryPass());
    }

    [Fact]
    public void ItemSyncPlanner_PlansAddAndRemovePreservingProtectedKey()
    {
        var current = new[] { 100, 200, 300 };
        var live = new[] { 200, 400 };
        int protectedKey = 100; // PID 100 is dead in live, but is protected because it's selected

        var (add, remove) = ItemSyncPlanner.Plan(current, live, protectedKey);

        Assert.Equal(new[] { 400 }, add);
        Assert.Equal(new[] { 300 }, remove); // 100 is NOT removed because it is protected
    }

    [Fact]
    public void DeviceCurfewRule_HandlesOvernightAndDaytimeWindowsAndEntertainmentDomains()
    {
        var overnight = new DeviceCurfewRule
        {
            DeviceIp = "192.168.178.40",
            DeviceName = "Kids-Phone",
            Enabled = true,
            StartTime = "22:00",
            EndTime = "07:00",
            BlockAllTraffic = false
        };

        Assert.True(overnight.IsActiveAt(new DateTime(2026, 11, 10, 23, 30, 0)));
        Assert.True(overnight.IsActiveAt(new DateTime(2026, 11, 11, 6, 45, 0)));
        Assert.False(overnight.IsActiveAt(new DateTime(2026, 11, 11, 14, 0, 0)));

        Assert.True(DeviceCurfewRule.IsEntertainmentDomain("www.tiktok.com"));
        Assert.True(DeviceCurfewRule.IsEntertainmentDomain("m.youtube.com"));
        Assert.False(DeviceCurfewRule.IsEntertainmentDomain("wikipedia.org"));

        var disabled = new DeviceCurfewRule
        {
            DeviceIp = "192.168.178.40",
            Enabled = false,
            StartTime = "00:00",
            EndTime = "23:59"
        };
        Assert.False(disabled.IsActiveAt(new DateTime(2026, 11, 10, 12, 0, 0)));
    }

    [Fact]
    public async Task AiAdInvestigator_SynthesizesSafeCssNetworkRulesAndScrollRepair()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"ai-guard-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);

            // 1. Offline heuristic synthesis: sponsored card with obfuscated hash class + adservice 3rd-party URL
            var adBundle = new AdDiagnosticBundle
            {
                PageUrl = "https://dailynews.example/article/42",
                Domain = "dailynews.example",
                PageTitle = "Daily News Article",
                ElementTag = "div",
                ElementClasses = new List<string> { "css-1x99a2", "sponsored-feed-card" },
                ElementHtmlSnippet = "<div class=\"css-1x99a2 sponsored-feed-card\"><a href=\"https://adservice.example/click?id=9\">Promo</a></div>",
                ScriptUrls = new List<string> { "https://adservice.example/native-ad.js", "https://dailynews.example/site.js" }
            };

            var res1 = await AdCountermeasureInvestigator.InvestigateAndApplyAsync(
                adBundle,
                mgr,
                new AppSettings { AiProviderPreference = "Local", OllamaEndpoint = "http://127.0.0.1:59999" });

            Assert.Equal(AdElementClassification.SponsoredFeed, res1.Classification);
            Assert.Contains("sponsored", res1.CssSelector, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("css-1x99a2", res1.CssSelector, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("adservice.example", res1.NetworkBlockDomain);
            Assert.False(res1.RestoreBodyScroll);

            // Verify persisted rules & MV3 DNR export safety (cosmetic rule must NEVER create a wildcard network block!)
            var cosmeticRule = Assert.Single(mgr.Config.CustomRules, r => r.Id == res1.CosmeticRuleId);
            Assert.Equal("AI", cosmeticRule.Source);
            Assert.Equal(string.Empty, cosmeticRule.Pattern);
            Assert.Equal("dailynews.example", cosmeticRule.Domain);
            Assert.Contains("AI-generated for dailynews.example", cosmeticRule.Description, StringComparison.OrdinalIgnoreCase);

            string mv3Json = mgr.ExportMv3DynamicRulesJson();
            Assert.Contains("||adservice.example/*", mv3Json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("dailynews.example", mv3Json, StringComparison.OrdinalIgnoreCase);

            // 2. Dual-AI safety gate: rejects dangerous wildcard CSS ("body *") & 1st-party domain poisoning from malicious/hallucinated reply
            var wallBundle = new AdDiagnosticBundle
            {
                PageUrl = "https://articles.example/story",
                Domain = "articles.example",
                ElementTag = "div",
                ElementId = "adblock-wall-modal",
                ElementClasses = new List<string> { "anti-adblock-overlay" },
                BodyOverflow = "hidden",
                ComputedPosition = "fixed",
                ComputedZIndex = "2147483647",
                FullscreenBackdropDetected = true,
                ScriptUrls = new List<string> { "https://cdn.blockadblock.example/wall.js" }
            };

            var res2 = await AdCountermeasureInvestigator.InvestigateAndApplyAsync(
                wallBundle,
                mgr,
                new AppSettings(),
                customLlmDelegate: (_, _, _) => Task.FromResult<string?>("""
                    ```json
                    {
                      "classification": "AntiAdblockOverlay",
                      "ruleTitle": "Neutralize Wall",
                      "cssSelector": "body *",
                      "networkBlockDomain": "articles.example",
                      "restoreBodyScroll": true,
                      "explanation": "Detected anti-adblock modal locking viewport scroll."
                    }
                    ```
                    """),
                customEngineLabel: "Mock Cloud Gemini");

            Assert.Equal(AdElementClassification.AntiAdblockOverlay, res2.Classification);
            Assert.Equal("#adblock-wall-modal", res2.CssSelector); // unsafe "body *" rejected in favor of safe semantic ID!
            Assert.Equal("cdn.blockadblock.example", res2.NetworkBlockDomain); // 1st-party "articles.example" rejected!
            Assert.True(res2.RestoreBodyScroll);
            Assert.Contains("Restored page scrolling", res2.LayoutRepairSummary, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("Mock Cloud Gemini", res2.EngineUsed);

            // 3. Valid complex :has() AI selector & third-party domain persistence check
            var res3 = await AdCountermeasureInvestigator.InvestigateAndApplyAsync(
                wallBundle,
                mgr,
                new AppSettings(),
                customLlmDelegate: (_, _, _) => Task.FromResult<string?>("""
                    {
                      "classification": "AntiAdblockOverlay",
                      "ruleTitle": "Block Wall + Tracker",
                      "cssSelector": "div[class*='anti-adblock']:has(button)",
                      "networkBlockDomain": "adtracker.example",
                      "restoreBodyScroll": true,
                      "explanation": "Anti-adblock modal triggered by adtracker.example."
                    }
                    """),
                customEngineLabel: "Mock Local Ollama");

            Assert.Equal("div[class*='anti-adblock']:has(button)", res3.CssSelector);
            Assert.Equal("adtracker.example", res3.NetworkBlockDomain);
            Assert.Equal(3, mgr.Config.RecentAdInvestigations.Count);
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardManager_StampsCreatedAtIsoAndParsesLegacyPickerDates()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-dates-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);

            mgr.AddRule("Custom Tracker", "*://*.tracker.example/*", "Manual block", GuardAction.Block, "script");
            var added = Assert.Single(mgr.Config.CustomRules, r => r.Pattern == "*://*.tracker.example/*");
            Assert.False(string.IsNullOrWhiteSpace(added.CreatedAtIso));
            Assert.True(BrowserGuardManager.TryParseRuleCreatedAt(added, out var parsedAdded));
            Assert.True(parsedAdded.Year >= 2024);

            // Auto-approve element picker stamps CreatedAtIso
            mgr.Config.AutoApproveElementPickerBlocks = true;
            bool autoApproved = mgr.HandleElementPickerRequest("https://www.youtube.com/watch?v=abc123XYZ99", "Picked Video", "youtube.com", out string pickedId);
            Assert.True(autoApproved);
            Assert.False(string.IsNullOrWhiteSpace(pickedId));
            var picked = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("abc123XYZ99"));
            Assert.False(string.IsNullOrWhiteSpace(picked.CreatedAtIso));
            Assert.True(BrowserGuardManager.TryParseRuleCreatedAt(picked, out _));

            // Pending -> Approve stamps CreatedAtIso
            mgr.Config.AutoApproveElementPickerBlocks = false;
            bool pendingResult = mgr.HandleElementPickerRequest("https://www.youtube.com/watch?v=def456UVW88", "Pending Video", "youtube.com", out _);
            Assert.False(pendingResult);
            var pendingReq = Assert.Single(mgr.Config.PendingBlockRequests);
            mgr.ApprovePendingRequest(pendingReq.Id);
            var approved = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("def456UVW88"));
            Assert.False(string.IsNullOrWhiteSpace(approved.CreatedAtIso));
            Assert.True(BrowserGuardManager.TryParseRuleCreatedAt(approved, out _));

            // Legacy rule with blank CreatedAtIso but timestamp inside Description
            var legacy = new BrowserGuardRule
            {
                Id = "legacy-1",
                Title = "Legacy Picked Rule",
                Pattern = "*://*.youtube.com/*legacy12345*",
                Description = "Blocked via Browser Guard Element Picker on 2026-11-18 14:22. Original URL: https://www.youtube.com/watch?v=legacy12345",
                CreatedAtIso = ""
            };
            Assert.True(BrowserGuardManager.TryParseRuleCreatedAt(legacy, out var legacyDate));
            Assert.Equal(2026, legacyDate.Year);
            Assert.Equal(11, legacyDate.Month);
            Assert.Equal(18, legacyDate.Day);
            Assert.Equal(14, legacyDate.Hour);
            Assert.Equal(22, legacyDate.Minute);
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardManager_FindAndRemoveDuplicates_KeepsBestRuleAndPreservesBuiltIns()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-dups-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);

            // Simulate legacy duplicate YouTube video rules (one generic title "video", two descriptive copies)
            mgr.Config.CustomRules.Add(new BrowserGuardRule
            {
                Id = "dup-1",
                Title = "video",
                Pattern = "*://*.youtube.com/*dQw4w9WgXcQ*",
                ResourceType = "all",
                Action = GuardAction.Block,
                Enabled = true,
                CreatedAtIso = "2026-11-18T10:00:00.0000000Z"
            });
            mgr.Config.CustomRules.Add(new BrowserGuardRule
            {
                Id = "dup-2",
                Title = "I Downloaded GTA 6! - YouTube",
                Pattern = "*://*.youtube.com/*dQw4w9WgXcQ*",
                ResourceType = "all",
                Action = GuardAction.Block,
                Enabled = true,
                CreatedAtIso = "2026-11-19T12:00:00.0000000Z"
            });
            mgr.Config.CustomRules.Add(new BrowserGuardRule
            {
                Id = "dup-3",
                Title = "I Downloaded GTA 6! - YouTube",
                Pattern = "*://*.youtube.com/*dQw4w9WgXcQ*",
                ResourceType = "all",
                Action = GuardAction.Block,
                Enabled = false,
                CreatedAtIso = "2026-11-19T12:05:00.0000000Z"
            });

            // Simulate custom duplicate matching a built-in rule
            var builtInShorts = Assert.Single(mgr.Config.CustomRules, r => r.Id == "yt-shorts");
            mgr.Config.CustomRules.Add(new BrowserGuardRule
            {
                Id = "custom-shorts-dup",
                Title = "Custom Shorts Copy",
                Pattern = builtInShorts.Pattern,
                ResourceType = builtInShorts.ResourceType,
                Action = builtInShorts.Action,
                Enabled = true,
                IsBuiltIn = false
            });

            var groups = mgr.FindDuplicateGroups();
            Assert.Equal(2, groups.Count);
            Assert.Equal(3, groups.Sum(g => g.Duplicates.Count));

            int removed = mgr.RemoveDuplicates();
            Assert.Equal(3, removed);
            Assert.Empty(mgr.FindDuplicateGroups());

            // Descriptive title kept for the YouTube video group
            var keptVideo = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("dQw4w9WgXcQ"));
            Assert.Equal("I Downloaded GTA 6! - YouTube", keptVideo.Title);
            Assert.True(keptVideo.Enabled);

            // Built-in yt-shorts rule preserved and custom copy removed
            Assert.Contains(mgr.Config.CustomRules, r => r.Id == "yt-shorts" && r.IsBuiltIn);
            Assert.DoesNotContain(mgr.Config.CustomRules, r => r.Id == "custom-shorts-dup");
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardManager_AddAndPicker_DeduplicatesExistingMatchingRule()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-dedup-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);
            mgr.Config.AutoApproveElementPickerBlocks = true;

            // First pick with generic title, then disable it, then pick again with descriptive title
            mgr.HandleElementPickerRequest("https://www.youtube.com/watch?v=zXy987WvU65", "video", "youtube.com", out string firstId);
            var first = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("zXy987WvU65"));
            first.Enabled = false;

            mgr.HandleElementPickerRequest("https://www.youtube.com/watch?v=zXy987WvU65&t=42s", "Better Video Title", "youtube.com", out string mergedId);
            var merged = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("zXy987WvU65"));
            Assert.Equal(firstId, mergedId);
            Assert.Equal("Better Video Title", merged.Title);
            Assert.True(merged.Enabled);

            // Adding the same custom URL pattern twice should merge rather than duplicate
            mgr.AddRule("Site A", "*://*.example-dup.com/*", "First", GuardAction.Block, "all");
            mgr.AddRule("Site A Updated", "*://*.example-dup.com/*", "Second", GuardAction.Block, "all");
            Assert.Single(mgr.Config.CustomRules, r => r.Pattern == "*://*.example-dup.com/*");
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardManager_PickerDoesNotPolluteDomainAndLoadHealsLegacyUrlRules()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-yt-domain-{Guid.NewGuid():N}.json");
        try
        {
            var mgr = new BrowserGuardManager(tempConfig);
            mgr.Config.AutoApproveElementPickerBlocks = true;

            // 1. Auto-approved YouTube picker rule must NOT populate Domain (which blocks whole youtube.com),
            //    and must clean up YouTube hover-preview player noise ("Tap to unmute...")
            mgr.HandleElementPickerRequest(
                "https://www.youtube.com/watch?v=FqcEyssjtvI",
                "\"PLEASE FORGIVE ME\" Video TitleTap to unmute2xInfoShoppingWatch laterShareCopy link",
                "www.youtube.com",
                out _);

            var picked = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("FqcEyssjtvI"));
            Assert.Equal("*://*.youtube.com/watch*v=FqcEyssjtvI*", picked.Pattern);
            Assert.Equal(string.Empty, picked.Domain);
            Assert.Equal("\"PLEASE FORGIVE ME\" Video Title", picked.Title);

            // 2. Pending -> Approve flow must also keep Domain empty on URL pattern rules
            mgr.Config.AutoApproveElementPickerBlocks = false;
            mgr.HandleElementPickerRequest(
                "https://www.youtube.com/watch?v=4XArvcVDIOo",
                "Another Video",
                "www.youtube.com",
                out _);
            var pending = Assert.Single(mgr.Config.PendingBlockRequests);
            mgr.ApprovePendingRequest(pending.Id);

            var approved = Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Contains("4XArvcVDIOo"));
            Assert.Equal(string.Empty, approved.Domain);

            // 3. Simulate a legacy saved config where a YouTube video rule had Domain = "www.youtube.com"
            //    alongside an AI cosmetic rule that genuinely requires Domain = "example.com"
            approved.Domain = "www.youtube.com";
            mgr.AddAiCosmeticRule("example.com", "Hide Ad", ".sponsored-ad", restoreBodyScroll: false, reasoningSummary: "test");
            mgr.Save();

            // Reloading must auto-heal the polluted YouTube URL rule while preserving the AI cosmetic rule's Domain
            var reloaded = new BrowserGuardManager(tempConfig);
            var healedVideo = Assert.Single(reloaded.Config.CustomRules, r => r.Pattern.Contains("4XArvcVDIOo"));
            Assert.Equal(string.Empty, healedVideo.Domain);

            var cosmetic = Assert.Single(reloaded.Config.CustomRules, r => r.CssSelector == ".sponsored-ad");
            Assert.Equal("example.com", cosmetic.Domain);
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardManager_ExtractsNormalizesAndMergesYouTubeCreatorRules()
    {
        string tempConfig = Path.Combine(Path.GetTempPath(), $"bg-yt-creator-{Guid.NewGuid():N}.json");
        try
        {
            Assert.True(BrowserGuardManager.TryExtractYouTubeCreator("https://www.youtube.com/@AsmonTV", out string label1, out string prefix1, out bool isChan1));
            Assert.Equal("@AsmonTV", label1);
            Assert.Equal("@AsmonTV", prefix1);
            Assert.False(isChan1);

            Assert.True(BrowserGuardManager.TryExtractYouTubeCreator("@AsmonTV", out string label2, out string prefix2, out bool isChan2));
            Assert.Equal("@AsmonTV", label2);
            Assert.Equal("@AsmonTV", prefix2);
            Assert.False(isChan2);

            Assert.True(BrowserGuardManager.TryExtractYouTubeCreator("https://www.youtube.com/channel/UC1234567890abcdef/videos", out string chanLabel, out string chanPrefix, out bool isChan3));
            Assert.Equal("UC1234567890abcdef", chanLabel);
            Assert.Equal("channel/UC1234567890abcdef", chanPrefix);
            Assert.True(isChan3);

            // Video watch URLs must NOT be misclassified as creator rules
            Assert.False(BrowserGuardManager.TryExtractYouTubeCreator("https://www.youtube.com/watch?v=FqcEyssjtvI", out _, out _, out _));

            Assert.Equal("*://*.youtube.com/@AsmonTV*", BrowserGuardManager.NormalizePattern("https://www.youtube.com/@AsmonTV/videos"));
            Assert.Equal("*://*.youtube.com/@AsmonTV*", BrowserGuardManager.NormalizePattern("@AsmonTV"));

            var mgr = new BrowserGuardManager(tempConfig);
            mgr.Config.AutoApproveElementPickerBlocks = true;

            bool ok = mgr.HandleElementPickerRequest(
                url: "https://www.youtube.com/@AsmonTV",
                title: "AsmonTV",
                domain: "www.youtube.com",
                out string ruleId,
                creatorHandle: "@asmontv",
                creatorChannelId: null,
                creatorName: "AsmonTV");

            Assert.True(ok);
            var rule = Assert.Single(mgr.Config.CustomRules, r => r.Id == ruleId);
            Assert.Equal("*://*.youtube.com/@AsmonTV*", rule.Pattern);
            Assert.Equal("creator", rule.ResourceType);
            Assert.Equal("@asmontv", rule.CreatorHandle);
            Assert.Equal("AsmonTV", rule.CreatorName);
            Assert.Equal(string.Empty, rule.Domain); // Must never block entire youtube.com
            Assert.Contains("Creator", rule.Title, StringComparison.OrdinalIgnoreCase);

            // Manual desktop "+ Add Block Rule" with bare @Handle deduplicates cleanly with Picker rule
            mgr.AddRule("", "@AsmonTV", "");
            Assert.Single(mgr.Config.CustomRules, r => r.Pattern.Equals("*://*.youtube.com/@AsmonTV*", StringComparison.OrdinalIgnoreCase));

            string dnrJson = mgr.ExportMv3DynamicRulesJson();
            Assert.Contains("||youtube.com/@AsmonTV*", dnrJson, StringComparison.Ordinal);
        }
        finally
        {
            if (File.Exists(tempConfig)) File.Delete(tempConfig);
        }
    }

    [Fact]
    public void BrowserGuardSessionStore_SavesLoadsFormatsAndDeletesDiagnosticSessions()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"bg-sessions-{Guid.NewGuid():N}");
        try
        {
            var store = new BrowserGuardSessionStore(tempDir);
            var session = new BrowserGuardDiagnosticSession
            {
                SessionId = "20261224080000-test01",
                ExtensionVersion = "2.6.5",
                BrowserUserAgent = "Mozilla/5.0 Firefox/162.0",
                StartedAtUtc = "2026-12-24T08:00:00Z",
                EndedAtUtc = "2026-12-24T08:01:30Z",
                DurationSeconds = 90,
                Events = new List<BrowserGuardSessionEvent>
                {
                    new() { ElapsedMs = 100, VideoId = "vidAlpha001", Phase = "START", EventType = "AD_DETECTED", Action = "preroll_ad_started" },
                    new() { ElapsedMs = 1900, VideoId = "vidAlpha001", Phase = "START", EventType = "ANOMALY_AUTO_DETECTED", Action = "ad_stuck_over_1500ms" },
                    new() { ElapsedMs = 5000, VideoId = "vidAlpha001", Phase = "MIDDLE", EventType = "USER_BOOKMARK", Action = "Marked issue here" }
                }
            };

            var saved = store.SaveSession(session);
            Assert.True(File.Exists(saved.FilePath));
            Assert.Equal(3, saved.EventCount);
            Assert.Equal(1, saved.AdsDetected);
            Assert.Equal(1, saved.AnomaliesDetected);
            Assert.Equal(1, saved.UserBookmarks);
            Assert.Single(saved.VideosWatched, "vidAlpha001");

            var loaded = store.LoadAllSessions();
            var item = Assert.Single(loaded);
            Assert.Equal("20261224080000-test01", item.SessionId);
            Assert.Contains("anomaly", item.HealthStatusDisplay, StringComparison.OrdinalIgnoreCase);

            string md = BrowserGuardSessionStore.FormatCompactMarkdownReport(item);
            Assert.Contains("Highlighted Bookmarks & Auto-Detected Anomalies", md, StringComparison.Ordinal);
            Assert.Contains("ad_stuck_over_1500ms", md, StringComparison.Ordinal);
            Assert.Contains("Marked issue here", md, StringComparison.Ordinal);

            string aiPrompt = BrowserGuardSessionStore.BuildSpectraAiPrompt(loaded);
            Assert.Contains("04-phase-start-handler.js", aiPrompt, StringComparison.Ordinal);

            Assert.True(store.DeleteSession(item.FileName));
            Assert.Empty(store.LoadAllSessions());
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }
}
