using System.Net;
using System.Text;
using SpectraNetworkManager.Core;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class ProcessAndIpIntelligenceTests
{
    [Fact]
    public void ExecutableHashCache_ComputesAndCachesSha256_AndInvalidatesOnChange()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraHashTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            string cachePath = Path.Combine(tempDir, "hash-cache.json");
            string sampleExe = Path.Combine(tempDir, "sample.exe");
            File.WriteAllBytes(sampleExe, Encoding.UTF8.GetBytes("spectra-test-binary-v1"));

            var cache = new ExecutableHashCache(cachePath);
            string? hash1 = cache.GetSha256(sampleExe);
            Assert.NotNull(hash1);
            Assert.Equal(64, hash1!.Length);

            // Second lookup hits cache and matches
            string? hash2 = cache.GetSha256(sampleExe);
            Assert.Equal(hash1, hash2);

            // Modify file content & timestamp -> hash must update
            File.WriteAllBytes(sampleExe, Encoding.UTF8.GetBytes("spectra-test-binary-v2-modified-length"));
            File.SetLastWriteTimeUtc(sampleExe, DateTime.UtcNow.AddMinutes(1));

            string? hash3 = cache.GetSha256(sampleExe);
            Assert.NotNull(hash3);
            Assert.NotEqual(hash1, hash3);

            string vtUrl = ExecutableHashCache.GetVirusTotalUrl(hash3!);
            Assert.Equal($"https://www.virustotal.com/gui/file/{hash3}", vtUrl);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void IpIntelligenceService_ClassifiesLanLoopbackAndKnownAsns()
    {
        var svc = new IpIntelligenceService();

        var loopback = svc.Analyze(IPAddress.Loopback);
        Assert.Equal("LOCAL", loopback.CountryCode);
        Assert.False(loopback.IsPublicRoutable);

        var lan = svc.Analyze(IPAddress.Parse("192.168.1.50"));
        Assert.Equal("LAN", lan.CountryCode);
        Assert.False(lan.IsPublicRoutable);

        var cgnat = svc.Analyze(IPAddress.Parse("100.100.10.5"));
        Assert.Equal("VPN", cgnat.CountryCode);
        Assert.False(cgnat.IsPublicRoutable);

        var cf = svc.Analyze(IPAddress.Parse("1.1.1.1"));
        Assert.Equal("AS13335", cf.Asn);
        Assert.Contains("Cloudflare", cf.Organization);
        Assert.True(cf.IsPublicRoutable);

        var quad9 = svc.Analyze(IPAddress.Parse("9.9.9.9"));
        Assert.Equal("CH", quad9.CountryCode);
        Assert.Equal("AS19281", quad9.Asn);
        Assert.True(quad9.IsPublicRoutable);

        var google = svc.Analyze(IPAddress.Parse("8.8.8.8"));
        Assert.Equal("AS15169", google.Asn);
        Assert.True(google.IsPublicRoutable);

        Assert.Equal("https://www.abuseipdb.com/check/1.1.1.1", IpIntelligenceService.GetAbuseIpDbUrl(IPAddress.Parse("1.1.1.1")));
        Assert.Equal("https://www.shodan.io/host/8.8.8.8", IpIntelligenceService.GetShodanUrl(IPAddress.Parse("8.8.8.8")));
    }

    [Fact]
    public void ProcessInfo_ClassifyIdentity_SeparatesMicrosoftSystemTrustedUnsignedAndTampered()
    {
        string sysPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "svchost.exe");
        string userPath = @"C:\Users\Test\AppData\Local\Temp\svchost.exe";

        var validMicrosoftOsSig = new SignatureInfo(SignatureStatus.Valid, "Microsoft Windows", IsOsBinary: true);
        var validMicrosoftNonOsSig = new SignatureInfo(SignatureStatus.Valid, "Microsoft Corporation", IsOsBinary: false);
        var validThirdPartySig = new SignatureInfo(SignatureStatus.Valid, "Mozilla Corporation", IsOsBinary: false);
        var unsignedSig = new SignatureInfo(SignatureStatus.NotSigned, null, IsOsBinary: false);
        var tamperedSig = new SignatureInfo(SignatureStatus.Tampered, "Bad Actor", IsOsBinary: false);

        // Signed Microsoft OS binary -> VerifiedSystemBinary
        Assert.Equal(IdentityVerificationLevel.VerifiedSystemBinary, ProcessInfo.ClassifyIdentity(sysPath, validMicrosoftOsSig));

        // Signed non-OS publisher -> VerifiedPublisherBinary
        Assert.Equal(IdentityVerificationLevel.VerifiedPublisherBinary, ProcessInfo.ClassifyIdentity(userPath, validMicrosoftNonOsSig));
        Assert.Equal(IdentityVerificationLevel.VerifiedPublisherBinary, ProcessInfo.ClassifyIdentity(userPath, validThirdPartySig));

        // Unsigned -> UnsignedOrUnverified
        Assert.Equal(IdentityVerificationLevel.UnsignedOrUnverified, ProcessInfo.ClassifyIdentity(userPath, unsignedSig));

        // Tampered -> TamperedOrUntrusted
        Assert.Equal(IdentityVerificationLevel.TamperedOrUntrusted, ProcessInfo.ClassifyIdentity(userPath, tamperedSig));
    }

    [Fact]
    public async Task ReverseDnsCache_FaultedLookupAfterTimeout_DoesNotTriggerUnobservedTaskException()
    {
        const string faultSentinel = "simulated-rdns-timeout-fault-sentinel";
        var unobservedHits = new List<Exception>();

        void OnUnobserved(object? sender, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception.Flatten().InnerExceptions.Any(ex => ex.Message.Contains(faultSentinel, StringComparison.Ordinal)))
            {
                lock (unobservedHits)
                    unobservedHits.Add(e.Exception);
                e.SetObserved();
            }
        }

        TaskScheduler.UnobservedTaskException += OnUnobserved;
        try
        {
            var resolvedTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
            var lookupCompletedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            async Task RunFaultingScenarioAsync()
            {
                var cache = new ReverseDnsCache(
                    lookup: async (ip, ct) =>
                    {
                        await Task.Delay(80);
                        lookupCompletedTcs.TrySetResult();
                        throw new InvalidOperationException(faultSentinel);
                    },
                    timeout: TimeSpan.FromMilliseconds(15));

                cache.Resolved += (_, name) => resolvedTcs.TrySetResult(name);

                Assert.Null(cache.Request(IPAddress.Parse("8.8.4.4")));
                string? result = await resolvedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Null(result);

                await lookupCompletedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
                await Task.Delay(40);
            }

            await RunFaultingScenarioAsync();

            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
            }

            lock (unobservedHits)
                Assert.Empty(unobservedHits);
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= OnUnobserved;
        }
    }

    [Fact]
    public void IpWhoisLookupService_ParsesRdapJson_ExtractsOrgNetNameCidrAndRir()
    {
        const string sampleRdap = """
        {
          "handle": "NET-140-82-112-0-1",
          "startAddress": "140.82.112.0",
          "endAddress": "140.82.127.255",
          "name": "GITHU",
          "country": "US",
          "port43": "whois.arin.net",
          "cidr0_cidrs": [ { "v4prefix": "140.82.112.0", "length": 20 } ],
          "remarks": [ { "description": [ "GitHub Edge Network" ] } ],
          "entities": [
            {
              "roles": [ "registrant" ],
              "vcardArray": [
                "vcard",
                [
                  [ "version", {}, "text", "4.0" ],
                  [ "fn", {}, "text", "GitHub, Inc." ]
                ]
              ]
            }
          ]
        }
        """;

        var parsed = IpWhoisLookupService.ParseRdapJson("140.82.121.4", sampleRdap);
        Assert.NotNull(parsed);
        Assert.Equal("GitHub, Inc.", parsed!.Organization);
        Assert.Equal("GITHU", parsed.NetworkName);
        Assert.Equal("US", parsed.CountryCode);
        Assert.Equal("140.82.112.0/20", parsed.CidrOrRange);
        Assert.Equal("ARIN", parsed.Registry);
        Assert.True(parsed.IsLiveRdap);

        string summary = parsed.FormatCompactSummary();
        Assert.Contains("GitHub, Inc.", summary);
        Assert.Contains("140.82.112.0/20", summary);
        Assert.Contains("ARIN", summary);
    }

    [Fact]
    public async Task IpWhoisLookupService_LookupAsync_CachesLiveResultAndFallsBackOfflineOnError()
    {
        int calls = 0;
        var svc = new IpWhoisLookupService(
            rdapFetcher: (ip, _) =>
            {
                calls++;
                if (ip.Equals(IPAddress.Parse("198.51.100.10")))
                {
                    return Task.FromResult<string?>("""
                    {
                      "name": "TEST-NET-2",
                      "country": "NL",
                      "port43": "whois.ripe.net",
                      "cidr0_cidrs": [ { "v4prefix": "198.51.100.0", "length": 24 } ],
                      "entities": [
                        { "roles": [ "registrant" ], "vcardArray": [ "vcard", [ [ "org", {}, "text", "Example Hosting B.V." ] ] ] }
                      ]
                    }
                    """);
                }
                throw new HttpRequestException("offline");
            },
            timeout: TimeSpan.FromSeconds(1));

        var local = await svc.LookupAsync(IPAddress.Loopback);
        Assert.True(local.IsPrivateOrLocal);
        Assert.Equal(0, calls);

        var live1 = await svc.LookupAsync(IPAddress.Parse("198.51.100.10"));
        var live2 = await svc.LookupAsync(IPAddress.Parse("198.51.100.10"));
        Assert.Equal("Example Hosting B.V.", live1.Organization);
        Assert.Equal("RIPE", live1.Registry);
        Assert.Equal(live1.Organization, live2.Organization);
        Assert.Equal(1, calls);

        var intel = new IpIntelligenceService();
        var fallback = await svc.LookupAsync(IPAddress.Parse("1.1.1.1"), intel, "one.one.one.one");
        Assert.False(fallback.IsPrivateOrLocal);
        Assert.Contains("Cloudflare", fallback.Organization, StringComparison.OrdinalIgnoreCase);
    }
}
