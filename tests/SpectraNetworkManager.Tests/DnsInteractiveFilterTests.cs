using System.Buffers.Binary;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Tests;

public sealed class DnsInteractiveFilterTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public DnsInteractiveFilterTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "SpectraNetworkManagerTests_DnsInteractive_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "dns-history.db");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void DnsActivity_RecentByFilter_PreservesRareFailuresPastMainRingEviction()
    {
        var activity = new DnsActivity();
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-10);

        activity.Add(new DnsLogEntry(t0.AddSeconds(1), "::1", "fail1.example", "A", DnsOutcome.Failed, "upstream timeout", 3001));
        activity.Add(new DnsLogEntry(t0.AddSeconds(2), "::1", "refused1.example", "A", DnsOutcome.Refused, "rate limit exceeded", 0));
        activity.Add(new DnsLogEntry(t0.AddSeconds(3), "::1", "blocked1.example", "A", DnsOutcome.Blocked, "StevenBlack list", 0));
        activity.Add(new DnsLogEntry(t0.AddSeconds(4), "::1", "fail2.example", "AAAA", DnsOutcome.Failed, "SERVFAIL", 42));
        activity.Add(new DnsLogEntry(t0.AddSeconds(5), "::1", "cached1.example", "A", DnsOutcome.Cached, "cached", 0));

        // Push 6,000 forwarded entries — completely evicts the 5,000-entry main ring.
        for (int i = 0; i < 6000; i++)
        {
            activity.Add(new DnsLogEntry(t0.AddSeconds(10 + i), "::1", $"ok{i}.example", "A", DnsOutcome.Forwarded, "93.184.216.34", 12));
        }

        // Main recent ring no longer contains the early failures, but RecentByFilter still has ALL of them!
        Assert.DoesNotContain(activity.Recent(500), e => e.Outcome is DnsOutcome.Failed or DnsOutcome.Refused);

        var failed = activity.RecentByFilter(DnsOutcomeFilter.Failed);
        Assert.Equal(3, failed.Count);
        Assert.Equal("fail2.example", failed[0].Domain);
        Assert.Equal("refused1.example", failed[1].Domain);
        Assert.Equal("fail1.example", failed[2].Domain);

        var blocked = activity.RecentByFilter(DnsOutcomeFilter.Blocked);
        Assert.Single(blocked);
        Assert.Equal("blocked1.example", blocked[0].Domain);

        var cached = activity.RecentByFilter(DnsOutcomeFilter.Cached);
        Assert.Single(cached);
        Assert.Equal("cached1.example", cached[0].Domain);

        var stats = activity.Snapshot();
        Assert.Equal(3, stats.Failed);
        Assert.Equal(6005, stats.Total);

        activity.Reset();
        Assert.Empty(activity.RecentByFilter(DnsOutcomeFilter.Failed));
        Assert.Empty(activity.RecentByFilter(DnsOutcomeFilter.Blocked));
        Assert.Equal(0, activity.Snapshot().Total);
    }

    [Fact]
    public async Task DnsHistoryDatabase_GetRecentByOutcomesAsync_FiltersExactOutcomes()
    {
        using var db = new DnsHistoryDatabase(_dbPath);
        var now = DateTimeOffset.UtcNow;

        db.Enqueue(new DnsLogEntry(now.AddSeconds(-5), "::1", "timeout.example", "A", DnsOutcome.Failed, "all upstreams timed out", 3000));
        db.Enqueue(new DnsLogEntry(now.AddSeconds(-4), "::1", "ok.example", "A", DnsOutcome.Forwarded, "1.2.3.4", 14));
        db.Enqueue(new DnsLogEntry(now.AddSeconds(-3), "::1", "ads.example", "A", DnsOutcome.Blocked, "custom block", 0));
        db.Enqueue(new DnsLogEntry(now.AddSeconds(-2), "192.168.1.50", "policy.example", "AAAA", DnsOutcome.Refused, "client access policy", 0));
        db.Enqueue(new DnsLogEntry(now.AddSeconds(-1), "::1", "fast.example", "A", DnsOutcome.Cached, "cached", 0));
        db.Flush();

        var failedAndRefused = await db.GetRecentByOutcomesAsync(new[] { DnsOutcome.Failed, DnsOutcome.Refused }, limit: 50);
        Assert.Equal(2, failedAndRefused.Count);
        Assert.Equal("policy.example", failedAndRefused[0].Domain);
        Assert.Equal(DnsOutcome.Refused, failedAndRefused[0].Outcome);
        Assert.Equal("timeout.example", failedAndRefused[1].Domain);
        Assert.Equal(DnsOutcome.Failed, failedAndRefused[1].Outcome);

        var blocked = await db.GetRecentByOutcomesAsync(new[] { DnsOutcome.Blocked }, limit: 50);
        Assert.Single(blocked);
        Assert.Equal("ads.example", blocked[0].Domain);

        var empty = await db.GetRecentByOutcomesAsync(Array.Empty<DnsOutcome>(), limit: 50);
        Assert.Empty(empty);
    }

    [Fact]
    public void DnsCache_SnapshotEntries_ReturnsLiveFormattedEntriesAndExcludesExpired()
    {
        var cache = new DnsCache(100);
        var now = DateTimeOffset.UtcNow;

        PutSample(cache, "alpha.example", DnsType.A, ttl: 120, now: now.AddSeconds(-10));
        PutSample(cache, "beta.example", DnsType.AAAA, ttl: 15, now: now.AddSeconds(-20)); // already expired!
        PutSample(cache, "gamma.example", DnsType.HTTPS, ttl: 300, now: now.AddSeconds(-2));

        var snapshot = cache.SnapshotEntries(now, max: 50);
        Assert.Equal(2, snapshot.Count);

        // Ordered newest-stored first
        Assert.Equal("gamma.example", snapshot[0].Domain);
        Assert.Equal("HTTPS", snapshot[0].RecordType);
        Assert.InRange(snapshot[0].RemainingSeconds, 290, 300);

        Assert.Equal("alpha.example", snapshot[1].Domain);
        Assert.Equal("A", snapshot[1].RecordType);
        Assert.InRange(snapshot[1].RemainingSeconds, 105, 115);
    }

    private static void PutSample(DnsCache cache, string domain, ushort qtype, uint ttl, DateTimeOffset now)
    {
        byte[] wireName = DnsWire.EncodeWireName(domain);
        var rawQuery = new byte[12 + wireName.Length + 4];
        BinaryPrimitives.WriteUInt16BigEndian(rawQuery.AsSpan(0), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(rawQuery.AsSpan(2), 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(rawQuery.AsSpan(4), 1);
        Buffer.BlockCopy(wireName, 0, rawQuery, 12, wireName.Length);
        BinaryPrimitives.WriteUInt16BigEndian(rawQuery.AsSpan(12 + wireName.Length), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(rawQuery.AsSpan(14 + wireName.Length), DnsQuestion.ClassIn);

        Assert.True(DnsQuery.TryParse(rawQuery, out var query, out _));
        byte[] rdata = qtype switch
        {
            DnsType.A => new byte[] { 93, 184, 216, 34 },
            DnsType.AAAA => new byte[16],
            _ => new byte[] { 0, 1, 0 }
        };
        byte[] response = DnsWire.BuildResponse(query!, DnsRcode.NoError, new[] { (qtype, rdata) }, ttl);
        cache.Put(DnsCache.Key(query!.Question), response, now);
    }
}
