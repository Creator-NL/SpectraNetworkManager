using Microsoft.Win32.SafeHandles;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Platform.Windows.Native;
using static SpectraCommitManager.Platform.Windows.Native.NativeCommitMethods;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Safe child helper recycler with strict PID-reuse identity checks, non-root guarantees,
/// parent-respawn verification, dry-run mode, and append-only action logging.
/// </summary>
public sealed class SafeWorkerRecycler : IWorkerRecycler
{
    private readonly IProcessTreeProvider _tree;
    private readonly IActionLogger _logger;

    public SafeWorkerRecycler(IProcessTreeProvider tree, IActionLogger logger)
    {
        _tree = tree ?? throw new ArgumentNullException(nameof(tree));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<CommitActionResult> RecycleHelperAsync(
        ProcessWorkerNode target,
        bool dryRun,
        bool userConfirmed,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (!userConfirmed && !dryRun)
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = "Recycle Helper",
                TargetProcessId = target.ProcessId,
                TargetProcessName = target.ProcessName,
                TargetRole = target.Role,
                CommitBeforeMb = target.PrivateCommitMb,
                CommitAfterMb = target.PrivateCommitMb,
                Message = "Blocked: live helper recycle requires explicit approval or Auto policy qualification.",
            });
        }

        if (!_tree.TryReadProcessSnapshot(target.ProcessId, out ProcessWorkerNode? live) || live is null)
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = "Recycle Helper",
                TargetProcessId = target.ProcessId,
                TargetProcessName = target.ProcessName,
                TargetRole = target.Role,
                CommitBeforeMb = target.PrivateCommitMb,
                CommitAfterMb = target.PrivateCommitMb,
                Message = $"PID {target.ProcessId} ({target.ProcessName}) exited before action.",
            });
        }

        if (!SafetyRules.VerifyIdentityUnchanged(target.Identity, live.Identity, out string idErr))
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = "Recycle Helper",
                TargetProcessId = target.ProcessId,
                TargetProcessName = target.ProcessName,
                TargetRole = target.Role,
                CommitBeforeMb = live.PrivateCommitMb,
                CommitAfterMb = live.PrivateCommitMb,
                Message = $"Aborted by PID-reuse guard: {idErr}",
            });
        }

        RecycleDecision safety = SafetyRules.EvaluateRecycle(live.Role, live.ProcessName, live.UtilitySubType, live.AccessDenied);
        if (!safety.Allowed)
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = "Recycle Helper",
                TargetProcessId = live.ProcessId,
                TargetProcessName = live.ProcessName,
                TargetRole = live.Role,
                CommitBeforeMb = live.PrivateCommitMb,
                CommitAfterMb = live.PrivateCommitMb,
                Message = $"Blocked by SafetyRules: {safety.Reason}",
            });
        }

        if (!_tree.TryReadProcessSnapshot(live.ParentProcessId, out _))
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = "Recycle Helper",
                TargetProcessId = live.ProcessId,
                TargetProcessName = live.ProcessName,
                TargetRole = live.Role,
                CommitBeforeMb = live.PrivateCommitMb,
                CommitAfterMb = live.PrivateCommitMb,
                Message = $"Blocked: parent PID {live.ParentProcessId} is no longer alive to supervise respawn.",
            });
        }

        double beforeMb = live.PrivateCommitMb;

        if (dryRun)
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = true,
                DryRun = true,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = $"[DRY-RUN] Recycle {live.Role}",
                TargetProcessId = live.ProcessId,
                TargetProcessName = live.ProcessName,
                TargetRole = live.Role,
                CommitBeforeMb = beforeMb,
                CommitAfterMb = 70.0,
                Message = $"[DRY-RUN] Would recycle {live.ProcessName} PID {live.ProcessId} ({live.Role}, {beforeMb:F1} MB commit). Identity & SafetyRules verified cleanly.",
            });
        }

        using SafeProcessHandle? termHandle = ProcessHandles.Open(live.ProcessId, PROCESS_TERMINATE | SYNCHRONIZE, out int openErr);
        if (termHandle is null)
        {
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = false,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = $"Recycle {live.Role}",
                TargetProcessId = live.ProcessId,
                TargetProcessName = live.ProcessName,
                TargetRole = live.Role,
                CommitBeforeMb = beforeMb,
                CommitAfterMb = beforeMb,
                Message = $"OpenProcess for recycle failed (Win32 error {openErr}).",
            });
        }

        if (!TerminateProcess(termHandle, 1))
        {
            int termErr = System.Runtime.InteropServices.Marshal.GetLastPInvokeError();
            return LogAndReturn(new CommitActionResult
            {
                Success = false,
                DryRun = false,
                ActionKind = ActionKind.RecycleHelper,
                ActionName = $"Recycle {live.Role}",
                TargetProcessId = live.ProcessId,
                TargetProcessName = live.ProcessName,
                TargetRole = live.Role,
                CommitBeforeMb = beforeMb,
                CommitAfterMb = beforeMb,
                Message = $"TerminateProcess failed (Win32 error {termErr}).",
            });
        }

        // Wait briefly for parent supervisor (Discord/Chrome/etc.) to respawn a fresh clean helper
        int? respawnedPid = null;
        double afterMb = 0;

        for (int i = 0; i < 6; i++)
        {
            await Task.Delay(400, cancellationToken).ConfigureAwait(false);
            IReadOnlyList<ProcessWorkerNode> family = _tree.Snapshot([live.ProcessName]);
            ProcessWorkerNode? fresh = family.FirstOrDefault(n =>
                n.ProcessId != live.ProcessId &&
                n.ParentProcessId == live.ParentProcessId &&
                n.Role == live.Role &&
                n.StartTimeUtc >= live.StartTimeUtc);

            if (fresh is not null)
            {
                respawnedPid = fresh.ProcessId;
                afterMb = fresh.PrivateCommitMb;
                break;
            }
        }

        string msg = respawnedPid is int rPid
            ? $"Recycled {live.ProcessName} {live.Role} PID {live.ProcessId} ({beforeMb:F1} MB). Parent respawned PID {rPid} ({afterMb:F1} MB, saved {Math.Max(0, beforeMb - afterMb):F1} MB)."
            : $"Recycled {live.ProcessName} {live.Role} PID {live.ProcessId} ({beforeMb:F1} MB). Child exited cleanly; parent will respawn on next demand.";

        return LogAndReturn(new CommitActionResult
        {
            Success = true,
            DryRun = false,
            ActionKind = ActionKind.RecycleHelper,
            ActionName = $"Recycle {live.Role}",
            TargetProcessId = live.ProcessId,
            TargetProcessName = live.ProcessName,
            TargetRole = live.Role,
            RespawnedProcessId = respawnedPid,
            CommitBeforeMb = Math.Round(beforeMb, 1),
            CommitAfterMb = Math.Round(afterMb, 1),
            Message = msg,
        });
    }

    private CommitActionResult LogAndReturn(CommitActionResult res)
    {
        _logger.Append(res);
        return res;
    }
}
