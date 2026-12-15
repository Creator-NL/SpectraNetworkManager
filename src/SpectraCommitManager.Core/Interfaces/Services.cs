using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Interfaces;

public interface ICommitSystemReader
{
    CommitSystemSummary Read();
}

public interface IProcessTreeProvider
{
    /// <param name="processNames">Names without ".exe" (case-insensitive). Null/empty = all running processes.</param>
    IReadOnlyList<ProcessWorkerNode> Snapshot(IReadOnlyCollection<string>? processNames = null);

    /// <summary>Re-reads a single process identity and live private commit MB for pre/post action checks.</summary>
    bool TryReadProcessSnapshot(int processId, out ProcessWorkerNode? node);
}

public interface ICommitScanner
{
    Task<CommitXRayReport> ScanAsync(
        int processId,
        bool includeZeroPageScan = false,
        ulong maxZeroScanBytes = 64UL * 1024 * 1024,
        CancellationToken cancellationToken = default);
}

public interface IWorkerRecycler
{
    Task<CommitActionResult> RecycleHelperAsync(
        ProcessWorkerNode target,
        bool dryRun,
        bool userConfirmed,
        CancellationToken cancellationToken = default);
}

public interface IUserActivityMonitor
{
    TimeSpan GetUserIdleDuration();
    bool IsFullscreenOrGameActive();
    IReadOnlyCollection<string> GetActiveAudioProcessNames();
}

public interface ICommitDietLauncher
{
    CommitActionResult LaunchUnderDiet(string executablePath, AppProfile profile, IReadOnlyCollection<string> enabledFlags, ulong jobCeilingMb, bool dryRun);
    Task<CommitActionResult> GracefulRestartUnderDietAsync(ProcessWorkerNode rootProcess, AppProfile profile, IReadOnlyCollection<string> enabledFlags, ulong jobCeilingMb, bool dryRun, CancellationToken cancellationToken = default);
}

public interface IActionLogger
{
    void Append(CommitActionResult result);
    IReadOnlyList<CommitActionResult> ReadRecent(int maxCount = 200);
}
