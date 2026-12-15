using System.Net;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Sinkhole;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class ThreatHuntingTests
{
    [Fact]
    public void DgaDetector_IdentifiesRandomDgaAndIgnoresNormalAndCdnDomains()
    {
        var dga1 = DgaDetector.Analyze("qxrtmzwklpvn.top");
        Assert.Equal(DgaVerdict.HighConfidenceDga, dga1.Verdict);
        Assert.True(dga1.Score >= 72, $"Expected >= 72, got {dga1.Score} ({dga1.ReasonSummary})");

        var dga2 = DgaDetector.Analyze("k8m2x9q4z7p3.xyz");
        Assert.Equal(DgaVerdict.HighConfidenceDga, dga2.Verdict);

        // Normal human-readable domains & major CDNs should stay Clean
        Assert.Equal(DgaVerdict.Clean, DgaDetector.Analyze("wikipedia.org").Verdict);
        Assert.Equal(DgaVerdict.Clean, DgaDetector.Analyze("github.com").Verdict);
        Assert.Equal(DgaVerdict.Clean, DgaDetector.Analyze("stackoverflow.com").Verdict);
        Assert.Equal(DgaVerdict.Clean, DgaDetector.Analyze("d111111abcdef8.cloudfront.net").Verdict);
        Assert.Equal(DgaVerdict.Clean, DgaDetector.Analyze("desktop-1a2b3c.local").Verdict);
    }

    [Fact]
    public void BeaconingDetector_FlagsLowJitterPeriodicCallbacksAndIgnoresLanOrChaoticTraffic()
    {
        var detector = new BeaconingDetector();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-10);
        var publicIp = IPAddress.Parse("198.51.100.42");
        var lanIp = IPAddress.Parse("192.168.178.20");

        // Regular ~60s C2 callback (+/- 1s jitter), 7 samples
        int[] offsets = [0, 60, 121, 180, 242, 301, 360];
        foreach (int sec in offsets)
        {
            detector.RecordPulse(t0.AddSeconds(sec), "beacon_agent.exe", @"C:\Temp\beacon_agent.exe", 4242, publicIp, 4444, "TCP");
            // Same cadence to LAN must be ignored
            detector.RecordPulse(t0.AddSeconds(sec), "lan_sync.exe", @"C:\Apps\lan_sync.exe", 1111, lanIp, 8080, "TCP");
        }

        // Chaotic interactive browsing intervals must not flag at 20% max jitter
        var browserIp = IPAddress.Parse("198.51.100.99");
        int[] chaotic = [0, 5, 55, 62, 190, 196];
        foreach (int sec in chaotic)
        {
            detector.RecordPulse(t0.AddSeconds(sec), "browser.exe", @"C:\Apps\browser.exe", 2222, browserIp, 443, "TCP", "example.com", isSignedOsOrTrusted: true);
        }

        var alerts = detector.EvaluateAll(minSamples: 5, maxJitterPercent: 20.0);
        var hit = Assert.Single(alerts);
        Assert.Equal("beacon_agent.exe", hit.ProcessName);
        Assert.True(hit.JitterPercent <= 5.0);
        Assert.True(hit.ConfidenceScore >= 70);
    }

    [Fact]
    public void IpIntelligenceAndGeoFence_ClassifyCountriesAsnsAndCsvImports()
    {
        var intel = new IpIntelligenceService();

        var kp = intel.Inspect(IPAddress.Parse("175.45.176.5"));
        Assert.Equal("KP", kp.CountryCode);

        var tor = intel.Inspect(IPAddress.Parse("185.220.100.5"));
        Assert.Equal("TOR", tor.CountryCode);

        var stark = intel.Inspect(IPAddress.Parse("45.135.232.10"));
        Assert.Equal("AS44477", stark.Asn);

        var rule = new GeoFenceRule
        {
            RuleType = "Country",
            TargetValue = "KP",
            DisplayName = "North Korea",
            Action = GeoFenceAction.Block,
            Enabled = true,
            EnforceFirewall = true
        };
        Assert.True(rule.Matches(IPAddress.Parse("175.45.176.5"), kp));
        Assert.NotEmpty(rule.ResolveCidrs(intel));

        // Test CSV GeoIP import
        string tempCsv = Path.Combine(Path.GetTempPath(), $"geoip_{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllText(tempCsv, "203.0.113.0/24,ZZ,TestLand,AS64512,Test ISP\n");
            int imported = intel.ImportGeoIpCsv(tempCsv);
            Assert.Equal(1, imported);

            var custom = intel.Inspect(IPAddress.Parse("203.0.113.77"));
            Assert.Equal("ZZ", custom.CountryCode);
            Assert.Equal("AS64512", custom.Asn);
        }
        finally
        {
            try { File.Delete(tempCsv); } catch { }
        }
    }

    [Fact]
    public void ThreatHuntingManager_EvaluatesDnsDgaAutoBlockAndGeoFencePrecedence()
    {
        string tempPath = Path.Combine(Path.GetTempPath(), $"hunt_{Guid.NewGuid():N}.json");
        try
        {
            var intel = new IpIntelligenceService();
            var manager = new ThreatHuntingManager(intel, new ThreatHuntingStore(tempPath));
            var clientIp = IPAddress.Parse("127.0.0.1");

            // Default: DgaDetectorEnabled=true, DgaAutoBlockEnabled=false -> flags without blocking
            manager.Settings.DgaDetectorEnabled = true;
            manager.Settings.DgaAutoBlockEnabled = false;
            var alertOnlyDecision = manager.EvaluateDnsDomain("qxrtmzwklpvn.top", clientIp, isExplicitlyAllowed: false);
            Assert.Null(alertOnlyDecision);
            Assert.Single(manager.GetRecentDgaFindings());

            // Enable Auto-Block -> blocks unwhitelisted high-DGA domain, honors whitelist
            manager.Settings.DgaAutoBlockEnabled = true;
            var blockedDecision = manager.EvaluateDnsDomain("zvkmxqptwnrl.biz", clientIp, isExplicitlyAllowed: false);
            Assert.NotNull(blockedDecision);
            Assert.Equal(FilterAction.Blocked, blockedDecision!.Action);

            manager.AllowDgaDomain("zvkmxqptwnrl.biz");
            Assert.Null(manager.EvaluateDnsDomain("zvkmxqptwnrl.biz", clientIp, isExplicitlyAllowed: false));

            // Geo-Fence Allow overrides Country Block
            manager.AddOrUpdateGeoRule(new GeoFenceRule { Id = "block-ru", RuleType = "Country", TargetValue = "RU", DisplayName = "Russia", Action = GeoFenceAction.Block, Enabled = true });
            var hit1 = manager.EvaluateEndpoint(IPAddress.Parse("5.8.10.20"), 443, "updater.exe", 555);
            Assert.NotNull(hit1);
            Assert.Equal("RU", hit1!.CountryCode);

            manager.AddOrUpdateGeoRule(new GeoFenceRule { Id = "allow-specific", RuleType = "CIDR", TargetValue = "5.8.10.20/32", DisplayName = "Explicit IP Exception", Action = GeoFenceAction.Allow, Enabled = true });
            var hit2 = manager.EvaluateEndpoint(IPAddress.Parse("5.8.10.20"), 443, "updater.exe", 555);
            Assert.Null(hit2);

            // End-to-end DnsServer hook honors explicit CustomAllow while blocking unallowed high-DGA domains
            var dnsSettings = new DnsSettings { CustomAllow = new List<string> { "k8m2x9q4z7p3.xyz" } };
            var filter = DomainFilter.Empty.WithOverrides(dnsSettings.CustomBlock, dnsSettings.CustomAllow);
            using var dns = new DnsServer(
                dnsSettings,
                () => filter,
                new FakeUpstream(),
                new DnsCache(16),
                new DnsActivity(),
                domainThreatHook: (dom, ip, isAllow) => manager.EvaluateDnsDomain(dom, ip, isAllow));

            Assert.Equal(FilterAction.Allowed, dns.DecideForClient(clientIp, "k8m2x9q4z7p3.xyz").Action);
            Assert.Equal(FilterAction.Blocked, dns.DecideForClient(clientIp, "qxrtmzwklpvn.top").Action);
            Assert.Equal(FilterAction.None, dns.DecideForClient(clientIp, "wikipedia.org").Action);
        }
        finally
        {
            try { File.Delete(tempPath); } catch { }
        }
    }
}
