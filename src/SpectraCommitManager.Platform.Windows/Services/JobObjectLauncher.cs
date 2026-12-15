using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Platform.Windows.Native;
using static SpectraCommitManager.Platform.Windows.Native.NativeCommitMethods;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Commit Diet Launcher: launches applications with user-selected Chromium/V8 memory flags
/// and optional Windows Job Object per-process commit ceilings, plus graceful restart support.
/// Note: NEVER sets KILL_ON_JOB_CLOSE so closing SpectraCommitManager leaves launched apps alive.
/// </summary>
public sealed class JobObjectLauncher : ICommitDietLauncher, IDisposable
{
    private readonly IActionLogger _logger;
    private readonly List<SafeJobObjectHandle> _activeJobs = new();
    private readonly object _jobLock = new();

    public JobObjectLauncher(IActionLogger logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public void Dispose()
    {
        lock (_jobLock)
        {
            foreach (SafeJobObjectHandle h in _activeJobs)
            {
                h.Dispose();
            }
            _activeJobs.Clear();
        }
    }

    public unsafe CommitActionResult LaunchUnderDiet(
        string executablePath,
        AppProfile profile,
        IReadOnlyCollection<string> enabledFlags,
        ulong jobCeilingMb,
        bool dryRun)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(enabledFlags);

        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return LogResult(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "Launch Under Diet",
                TargetProcessName = profile.DisplayName,
                Message = $"Executable path not found: '{executablePath}'.",
            });
        }

        string exeName = SafetyRules.NormalizeName(Path.GetFileName(executablePath));
        if (SafetyRules.IsProtectedName(exeName) || SafetyRules.IsAntiCheat(exeName))
        {
            return LogResult(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "Launch Under Diet",
                TargetProcessName = exeName,
                Message = $"Blocked by SafetyRules: '{exeName}' is protected/excluded.",
            });
        }

        string args = string.Join(" ", enabledFlags.Where(f => !string.IsNullOrWhiteSpace(f)));
        if (dryRun)
        {
            return LogResult(new CommitActionResult
            {
                Success = true,
                DryRun = true,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "[DRY-RUN] Launch Under Diet",
                TargetProcessName = exeName,
                Message = $"[DRY-RUN] Would launch '{executablePath}' with flags [{args}] and Job per-process cap {(jobCeilingMb > 0 ? $"{jobCeilingMb} MB" : "None")}.",
            });
        }

        Process? proc = null;
        try
        {
            proc = Process.Start(new ProcessStartInfo
            {
                FileName = executablePath,
                Arguments = args,
                UseShellExecute = true,
            });

            if (proc is null)
            {
                return LogResult(new CommitActionResult
                {
                    Success = false,
                    DryRun = false,
                    ActionKind = ActionKind.LaunchWithDiet,
                    ActionName = "Launch Under Diet",
                    TargetProcessName = exeName,
                    Message = $"Failed to start '{executablePath}'.",
                });
            }

            string jobNote = "no Job cap";
            if (jobCeilingMb > 0)
            {
                nint hJobRaw = CreateJobObject(0, null);
                if (hJobRaw != 0)
                {
                    var jobHandle = new SafeJobObjectHandle(hJobRaw);
                    var limit = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                    limit.ProcessMemoryLimit = (nuint)(jobCeilingMb * 1024UL * 1024UL);

                    if (SetInformationJobObject(jobHandle, JobObjectExtendedLimitInformation, &limit, (uint)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)))
                    {
                        using SafeProcessHandle? procHandle = ProcessHandles.Open(proc.Id, PROCESS_SET_QUOTA | PROCESS_TERMINATE | SYNCHRONIZE, out int err);
                        if (procHandle is not null && AssignProcessToJobObject(jobHandle, procHandle))
                        {
                            lock (_jobLock) { _activeJobs.Add(jobHandle); }
                            jobNote = $"Job per-process limit {jobCeilingMb} MB attached";
                        }
                        else
                        {
                            jobHandle.Dispose();
                            jobNote = $"Job attach skipped (Win32 {err})";
                        }
                    }
                    else
                    {
                        jobHandle.Dispose();
                    }
                }
            }

            return LogResult(new CommitActionResult
            {
                Success = true,
                DryRun = false,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "Launch Under Diet",
                TargetProcessId = proc.Id,
                TargetProcessName = exeName,
                RespawnedProcessId = proc.Id,
                Message = $"Launched '{exeName}' (PID {proc.Id}) with flags [{args}] ({jobNote}).",
            });
        }
        catch (Exception ex)
        {
            return LogResult(new CommitActionResult
            {
                Success = false,
                DryRun = false,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "Launch Under Diet",
                TargetProcessName = exeName,
                Message = $"Launch failed: {ex.Message}",
            });
        }
        finally
        {
            proc?.Dispose();
        }
    }

    public async Task<CommitActionResult> GracefulRestartUnderDietAsync(
        ProcessWorkerNode rootProcess,
        AppProfile profile,
        IReadOnlyCollection<string> enabledFlags,
        ulong jobCeilingMb,
        bool dryRun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rootProcess);
        ArgumentNullException.ThrowIfNull(profile);

        if (SafetyRules.IsProtectedName(rootProcess.ProcessName) || SafetyRules.IsAntiCheat(rootProcess.ProcessName))
        {
            return LogResult(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.GracefulRestart,
                ActionName = "Graceful Restart",
                TargetProcessId = rootProcess.ProcessId,
                TargetProcessName = rootProcess.ProcessName,
                Message = $"Blocked by SafetyRules: '{rootProcess.ProcessName}' cannot be restarted.",
            });
        }

        if (string.IsNullOrWhiteSpace(rootProcess.ExecutablePath) || !File.Exists(rootProcess.ExecutablePath))
        {
            return LogResult(new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.GracefulRestart,
                ActionName = "Graceful Restart",
                TargetProcessId = rootProcess.ProcessId,
                TargetProcessName = rootProcess.ProcessName,
                Message = "Cannot restart cleanly: original executable path is unknown.",
            });
        }

        if (dryRun)
        {
            return LogResult(new CommitActionResult
            {
                Success = true,
                DryRun = true,
                ActionKind = ActionKind.GracefulRestart,
                ActionName = "[DRY-RUN] Graceful Restart",
                TargetProcessId = rootProcess.ProcessId,
                TargetProcessName = rootProcess.ProcessName,
                CommitBeforeMb = rootProcess.PrivateCommitMb,
                Message = $"[DRY-RUN] Would send WM_CLOSE (CloseMainWindow) to '{rootProcess.ProcessName}' PID {rootProcess.ProcessId} and relaunch under diet.",
            });
        }

        try
        {
            using Process proc = Process.GetProcessById(rootProcess.ProcessId);
            if (!proc.CloseMainWindow())
            {
                return LogResult(new CommitActionResult
                {
                    Success = false,
                    DryRun = false,
                    ActionKind = ActionKind.GracefulRestart,
                    ActionName = "Graceful Restart",
                    TargetProcessId = rootProcess.ProcessId,
                    TargetProcessName = rootProcess.ProcessName,
                    Message = $"{rootProcess.ProcessName} has no responsive main window to close gracefully (never force-killed to protect unsaved state).",
                });
            }

            // Wait up to 6 seconds for graceful exit (never Kill!)
            using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            waitCts.CancelAfter(TimeSpan.FromSeconds(6));
            try
            {
                await proc.WaitForExitAsync(waitCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return LogResult(new CommitActionResult
                {
                    Success = false,
                    DryRun = false,
                    ActionKind = ActionKind.GracefulRestart,
                    ActionName = "Graceful Restart",
                    TargetProcessId = rootProcess.ProcessId,
                    TargetProcessName = rootProcess.ProcessName,
                    Message = $"{rootProcess.ProcessName} did not exit within 6s (aborted relaunch to preserve open state/calls).",
                });
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            // Already exited cleanly, proceed with launch
        }

        CommitActionResult launched = LaunchUnderDiet(rootProcess.ExecutablePath, profile, enabledFlags, jobCeilingMb, dryRun: false);
        return launched with
        {
            ActionKind = ActionKind.GracefulRestart,
            ActionName = "Graceful Restart Under Diet",
            TargetProcessId = rootProcess.ProcessId,
            CommitBeforeMb = rootProcess.PrivateCommitMb,
        };
    }

    private CommitActionResult LogResult(CommitActionResult result)
    {
        _logger.Append(result);
        return result;
    }
}
