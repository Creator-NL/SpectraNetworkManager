using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Tests;

public sealed class StrictOutboundHistoryStoreTests
{
    private static BlockEvent MakeOutbound(
        long recordId,
        DateTimeOffset timeUtc,
        string appPath,
        string dstIp,
        int dstPort,
        int proto = 6,
        int pid = 4242) =>
        new(
            RecordId: recordId,
            Time: timeUtc,
            ProcessId: pid,
            Application: appPath,
            Inbound: false,
            SourceAddress: "192.168.1.50",
            SourcePort: 54000,
            DestinationAddress: dstIp,
            DestinationPort: dstPort,
            ProtocolNumber: proto,
            IsPacketDrop: false);

    [Fact]
    public void CoalescesRapidIdenticalBurst_AndKeepsDistinctEndpointsSeparate()
    {
        var store = new StrictOutboundHistoryStore(persistencePath: null, maxEntries: 100, burstWindow: TimeSpan.FromSeconds(2));
        var t0 = new DateTimeOffset(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

        Assert.True(store.RecordBlockEvent(MakeOutbound(101, t0, @"C:\Apps\firefox.exe", "1.1.1.1", 443), StrictAttemptOutcome.BlockedUndecided));
        Assert.True(store.RecordBlockEvent(MakeOutbound(102, t0.AddMilliseconds(900), @"C:\Apps\firefox.exe", "1.1.1.1", 443), StrictAttemptOutcome.BlockedUndecided));
        Assert.True(store.RecordBlockEvent(MakeOutbound(103, t0.AddMilliseconds(1500), @"C:\Apps\firefox.exe", "8.8.8.8", 443), StrictAttemptOutcome.BlockedUndecided));

        // Duplicate EventRecordId must be ignored
        Assert.False(store.RecordBlockEvent(MakeOutbound(102, t0.AddMilliseconds(900), @"C:\Apps\firefox.exe", "1.1.1.1", 443), StrictAttemptOutcome.BlockedUndecided));

        var timeline = store.SnapshotEvents();
        Assert.Equal(2, timeline.Count);

        var coalesced = timeline.Single(e => e.DestinationAddress == "1.1.1.1");
        Assert.Equal(2, coalesced.HitCount);
        Assert.Equal("HTTPS", coalesced.ServiceName);
        Assert.Equal(t0, coalesced.FirstSeenUtc);
        Assert.Equal(t0.AddMilliseconds(900), coalesced.LastSeenUtc);

        var grouped = store.BuildProgramSummaries();
        var firefox = Assert.Single(grouped);
        Assert.Equal("firefox.exe", firefox.ProgramName);
        Assert.Equal(3, firefox.TotalAttempts);
        Assert.Equal(2, firefox.UniqueEndpointCount);
        Assert.Equal("8.8.8.8:443", firefox.LastDestinationDisplay);
    }

    [Fact]
    public void IgnoresInboundAndPacketDropsAndSystemEvents()
    {
        var store = new StrictOutboundHistoryStore();
        var now = DateTimeOffset.UtcNow;

        var inbound = new BlockEvent(1, now, 100, @"C:\Apps\foo.exe", Inbound: true, "1.1.1.1", 443, "192.168.1.5", 50000, 6, false);
        var drop = new BlockEvent(2, now, 100, @"C:\Apps\foo.exe", Inbound: false, "192.168.1.5", 50000, "1.1.1.1", 443, 6, IsPacketDrop: true);
        var sys = MakeOutbound(3, now, "System", "1.1.1.1", 443);

        Assert.False(store.RecordBlockEvent(inbound, StrictAttemptOutcome.BlockedUndecided));
        Assert.False(store.RecordBlockEvent(drop, StrictAttemptOutcome.BlockedUndecided));
        Assert.False(store.RecordBlockEvent(sys, StrictAttemptOutcome.BlockedUndecided));
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public void PersistsAndReloadsAtomically_AndDeduplicatesBackfill()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraStrictHistoryTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string filePath = Path.Combine(tempDir, "strict-outbound-history.json");

        try
        {
            var t0 = new DateTimeOffset(2026, 12, 31, 13, 0, 0, TimeSpan.Zero);
            var writer = new StrictOutboundHistoryStore(filePath, maxEntries: 100);
            writer.RecordBlockEvent(MakeOutbound(500, t0, @"C:\Apps\tool.exe", "2606:4700:4700::1111", 443), StrictAttemptOutcome.BlockedByRule);
            writer.RecordAskPrompt(@"C:\Apps\other.exe", "other.exe", "9.9.9.9", 53, 17, 777, t0.AddSeconds(10));

            Assert.True(File.Exists(filePath));

            var reader = new StrictOutboundHistoryStore(filePath, maxEntries: 100);
            Assert.Equal(2, reader.Count);

            // Re-importing same RecordId 500 must be deduplicated, while 501 is accepted
            int added = reader.ImportBackfillEvents(new[]
            {
                (MakeOutbound(500, t0, @"C:\Apps\tool.exe", "2606:4700:4700::1111", 443), StrictAttemptOutcome.BlockedByRule),
                (MakeOutbound(501, t0.AddSeconds(30), @"C:\Apps\tool.exe", "1.0.0.1", 80), StrictAttemptOutcome.AutoAllowed)
            });

            Assert.Equal(1, added);
            Assert.Equal(3, reader.Count);

            var ipv6Event = reader.SnapshotEvents().Single(e => e.DestinationAddress.Contains(':'));
            Assert.Equal("[2606:4700:4700::1111]:443", ipv6Event.DestinationDisplay);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void EnforcesMaxCapacityRingBuffer_AndExportsValidCsv()
    {
        var store = new StrictOutboundHistoryStore(persistencePath: null, maxEntries: 50, burstWindow: TimeSpan.FromMilliseconds(10));
        var t0 = new DateTimeOffset(2026, 12, 31, 14, 0, 0, TimeSpan.Zero);

        for (int i = 0; i < 65; i++)
        {
            store.RecordBlockEvent(
                MakeOutbound(1000 + i, t0.AddSeconds(i), @"C:\Apps\app,with""quote.exe", $"10.0.0.{i % 250}", 443),
                StrictAttemptOutcome.BlockedUndecided);
        }

        Assert.Equal(50, store.Count);

        string timelineCsv = StrictOutboundHistoryStore.ExportTimelineCsv(store.SnapshotEvents());
        Assert.Contains("LastSeenLocal,FirstSeenLocal,Hits,Program", timelineCsv);
        Assert.Contains("\"app,with\"\"quote.exe\"", timelineCsv);

        string groupedCsv = StrictOutboundHistoryStore.ExportGroupedCsv(store.BuildProgramSummaries());
        Assert.Contains("LastSeenLocal,FirstSeenLocal,Program,ExecutablePath,TotalAttempts,UniqueEndpoints", groupedCsv);
        Assert.Contains("\"app,with\"\"quote.exe\"", groupedCsv);
    }
}
