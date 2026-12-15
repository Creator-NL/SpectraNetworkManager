using SpectraNetworkManager.Core;
using Xunit;

namespace SpectraNetworkManager.Tests;

public class NetworkHistoryDatabaseTests : IDisposable
{
    private readonly string _tempDbFile;

    public NetworkHistoryDatabaseTests()
    {
        _tempDbFile = Path.Combine(Path.GetTempPath(), $"spectranetworkmanager-test-netdb-{Guid.NewGuid():N}.db");
    }

    public void Dispose()
    {
        try
        {
            if (File.Exists(_tempDbFile)) File.Delete(_tempDbFile);
        }
        catch { }
    }

    [Fact]
    public async Task NetworkHistory_RecordsConnections_AndUpdatesLastSeen()
    {
        await using var db = new NetworkHistoryDatabase(_tempDbFile);

        var t1 = DateTimeOffset.UtcNow.AddMinutes(-5);
        var t2 = DateTimeOffset.UtcNow;

        db.RecordConnection(@"C:\App\test.exe", "93.184.216.34", 443, "TCP", t1);
        db.RecordConnection(@"C:\App\test.exe", "93.184.216.34", 443, "TCP", t2);

        // Allow batch flush
        await db.DisposeAsync();

        await using var dbReader = new NetworkHistoryDatabase(_tempDbFile);
        var recent = await dbReader.GetRecentConnectionsAsync(10);

        Assert.Single(recent);
        Assert.Equal(@"C:\App\test.exe", recent[0].Program);
        Assert.Equal("93.184.216.34", recent[0].Remote);
        Assert.Equal(443, recent[0].Port);
        Assert.Equal("TCP", recent[0].Proto);
        Assert.Equal(t2.ToUnixTimeSeconds(), recent[0].LastSeen.ToUnixTimeSeconds());
    }

    [Fact]
    public async Task NetworkHistory_AggregatesBandwidth_AndReturnsTopTalkers()
    {
        await using var db = new NetworkHistoryDatabase(_tempDbFile);

        var min = DateTimeOffset.UtcNow;
        db.RecordBandwidth(min, @"C:\App\heavy.exe", 1000, 500);
        db.RecordBandwidth(min, @"C:\App\heavy.exe", 2000, 1500);
        db.RecordBandwidth(min, @"C:\App\light.exe", 100, 50);

        await db.DisposeAsync();

        await using var dbReader = new NetworkHistoryDatabase(_tempDbFile);
        var top = await dbReader.GetTopTalkersAsync(TimeSpan.FromHours(1));

        Assert.Equal(2, top.Count);
        Assert.Equal(@"C:\App\heavy.exe", top[0].Program);
        Assert.Equal(3000, top[0].TotalBytesIn);
        Assert.Equal(2000, top[0].TotalBytesOut);

        Assert.Equal(@"C:\App\light.exe", top[1].Program);
        Assert.Equal(100, top[1].TotalBytesIn);
        Assert.Equal(50, top[1].TotalBytesOut);
    }

    [Fact]
    public async Task NetworkHistory_Pruning_RemovesOlderEntries()
    {
        await using var db = new NetworkHistoryDatabase(_tempDbFile);

        var oldTime = DateTimeOffset.UtcNow.AddDays(-35);
        var newTime = DateTimeOffset.UtcNow;

        db.RecordConnection(@"C:\App\old.exe", "1.1.1.1", 53, "UDP", oldTime);
        db.RecordConnection(@"C:\App\new.exe", "8.8.8.8", 53, "UDP", newTime);

        await db.DisposeAsync();

        await using var dbReader = new NetworkHistoryDatabase(_tempDbFile);
        await dbReader.PruneOlderThanDaysAsync(30);

        var remaining = await dbReader.GetRecentConnectionsAsync(10);
        Assert.Single(remaining);
        Assert.Equal(@"C:\App\new.exe", remaining[0].Program);
    }

    [Fact]
    public async Task NetworkHistory_RejectsAndPurgesSyntheticPidNames_WhileKeepingRealPrograms()
    {
        await using (var seedDb = new NetworkHistoryDatabase(_tempDbFile))
        {
            var now = DateTimeOffset.UtcNow;
            seedDb.RecordBandwidth(now, @"D:\Roberts Space Industries\RSI Launcher\RSI Launcher.exe", 125_000_000, 850_000);
            seedDb.RecordBandwidth(now, "System", 5_700, 170_000);
            seedDb.RecordBandwidth(now, "(pid 11352)", 99_000_000, 3_000);
            seedDb.RecordBandwidth(now, "(none / closing)", 500, 500);
            seedDb.RecordBandwidth(now, "(unknown)", 200, 200);
            seedDb.RecordConnection("(pid 9368)", "34.153.8.15", 443, "TCP", now);
        }

        // Simulate legacy polluted row already stored in SQLite before upgrade
        await using (var rawConn = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={_tempDbFile}"))
        {
            await rawConn.OpenAsync();
            await using var cmd = rawConn.CreateCommand();
            long nowMin = (DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 60) * 60;
            cmd.CommandText = "INSERT INTO bandwidth_minute (minute, program, bytes_in, bytes_out) VALUES (@m, '(pid 5512)', 62900000, 7800);";
            cmd.Parameters.AddWithValue("@m", nowMin);
            await cmd.ExecuteNonQueryAsync();
        }

        // Re-opening NetworkHistoryDatabase should purge legacy "(pid ...)" rows and keep real apps + System
        await using var reopened = new NetworkHistoryDatabase(_tempDbFile);
        var top = await reopened.GetTopTalkersAsync(TimeSpan.FromHours(1));
        var recentConns = await reopened.GetRecentConnectionsAsync(20);

        Assert.Equal(2, top.Count);
        Assert.Equal(@"D:\Roberts Space Industries\RSI Launcher\RSI Launcher.exe", top[0].Program);
        Assert.Equal("System", top[1].Program);
        Assert.DoesNotContain(top, t => t.Program.Contains("pid", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(recentConns);
    }
}
