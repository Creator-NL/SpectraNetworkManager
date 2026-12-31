using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Tests;

public sealed class SessionAllowManagerTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _recoveryPath;

    public SessionAllowManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "SpectraNetworkManagerTests_SessionAllow_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _recoveryPath = Path.Combine(_tempDir, "session-allows.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    [Fact]
    public void UntilProcessExits_StaysActiveWhileRunningAndExpiresAfterExitGrace()
    {
        var mgr = new SessionAllowManager(_recoveryPath);
        string firefox = @"C:\Program Files\Mozilla Firefox\firefox.exe";
        var t0 = DateTimeOffset.Parse("2026-12-29T20:00:00Z");

        mgr.Grant(firefox, "firefox.exe", duration: null, firewallRuleCreated: true, isCurrentlyRunning: true, nowUtc: t0);
        Assert.Equal(1, mgr.Count);
        Assert.True(File.Exists(_recoveryPath));

        // Still running 30 minutes later -> stays active
        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { firefox };
        Assert.Empty(mgr.EvaluateExpirations(running, t0.AddMinutes(30)));
        Assert.NotNull(mgr.TryGetActive(firefox, t0.AddMinutes(30)));

        // Program closes at t0+30m01s -> inside 2s grace window, NOT yet expired
        var emptyRunning = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Assert.Empty(mgr.EvaluateExpirations(emptyRunning, t0.AddMinutes(30).AddSeconds(1)));
        Assert.Equal(1, mgr.Count);

        // Past 2s exit grace -> automatically expired and recovery sidecar cleaned up
        var expired = mgr.EvaluateExpirations(emptyRunning, t0.AddMinutes(30).AddSeconds(3));
        Assert.Single(expired);
        Assert.Equal(firefox, expired[0].Entry.Path);
        Assert.Equal("program closed", expired[0].Reason);
        Assert.Equal(0, mgr.Count);
        Assert.False(File.Exists(_recoveryPath));
    }

    [Fact]
    public void TimedAllow_SurvivesAppExitAndExpiresExactlyOnCountdown()
    {
        var mgr = new SessionAllowManager(_recoveryPath);
        string uploader = @"C:\Tools\uploader.exe";
        var t0 = DateTimeOffset.Parse("2026-12-29T20:00:00Z");

        var entry = mgr.Grant(uploader, "uploader.exe", TimeSpan.FromMinutes(15), firewallRuleCreated: true, isCurrentlyRunning: false, nowUtc: t0);
        Assert.True(entry.IsTimed);
        Assert.Contains("15m", entry.FormatModeLabel(t0));

        // Even with 0 running processes, timed allow stays active until countdown reaches 0
        var empty = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Assert.Empty(mgr.EvaluateExpirations(empty, t0.AddMinutes(14).AddSeconds(59)));
        Assert.NotNull(mgr.TryGetActive(uploader, t0.AddMinutes(14).AddSeconds(59)));

        // At 15 minutes -> expires cleanly
        var expired = mgr.EvaluateExpirations(empty, t0.AddMinutes(15));
        Assert.Single(expired);
        Assert.Equal("timed allow expired", expired[0].Reason);
        Assert.Null(mgr.TryGetActive(uploader, t0.AddMinutes(15)));
    }

    [Fact]
    public void CrashRecoverySidecar_ReturnsOrphanedPathsAndDeletesFile()
    {
        var mgr1 = new SessionAllowManager(_recoveryPath);
        string app = @"C:\Apps\demo.exe";
        mgr1.Grant(app, "demo.exe", TimeSpan.FromHours(1), firewallRuleCreated: true);

        // Simulate app crash / fresh startup reading the recovery sidecar
        var mgr2 = new SessionAllowManager(_recoveryPath);
        var orphans = mgr2.TakeOrphanedRecoveryPaths();
        Assert.Single(orphans);
        Assert.Equal(app, orphans[0]);
        Assert.False(File.Exists(_recoveryPath));
        Assert.Empty(mgr2.TakeOrphanedRecoveryPaths());
    }

    [Fact]
    public void ProgramStanding_RecognizesSessionAllowAsDecided()
    {
        var mgr = new SessionAllowManager();
        var entry = mgr.Grant(@"C:\Apps\firefox.exe", "firefox.exe", duration: null, firewallRuleCreated: true);

        var standing = new ProgramStanding(Rule: null, Signature: null, PublisherTrusted: false, SessionAllow: entry);
        Assert.True(standing.IsSessionAllowed);
        Assert.True(standing.IsDecided);
        Assert.Equal("⏱ Allowed (this session)", entry.FormatVerdict(DateTimeOffset.UtcNow));
    }
}
