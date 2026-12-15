using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Platform.Windows;

public enum TrafficDirectionMode
{
    Upload,
    Download
}

/// <summary>
/// Pure token-bucket + duty-cycle state calculator for per-application inbound download shaping.
/// Separated from Win32 handles so pacing math can be deterministically unit-tested.
/// </summary>
public sealed class DownloadTokenBucket
{
    public long TargetBitsPerSec { get; private set; }
    public double TargetBytesPerSec => TargetBitsPerSec / 8.0;
    public double BurstCapacityBytes { get; private set; }
    public double MaxDebtBytes { get; private set; }
    public double AvailableTokensBytes { get; private set; }

    public DownloadTokenBucket(long targetBitsPerSec)
    {
        UpdateRate(targetBitsPerSec);
        AvailableTokensBytes = BurstCapacityBytes * 0.5;
    }

    public void UpdateRate(long targetBitsPerSec)
    {
        TargetBitsPerSec = Math.Max(8_000L, targetBitsPerSec);
        double bytesPerSec = TargetBitsPerSec / 8.0;
        BurstCapacityBytes = Math.Max(8_192.0, bytesPerSec * 0.12);
        MaxDebtBytes = -Math.Max(16_384.0, bytesPerSec * 0.25);
        AvailableTokensBytes = Math.Clamp(AvailableTokensBytes, MaxDebtBytes, BurstCapacityBytes);
    }

    /// <summary>
    /// Advances the bucket by <paramref name="elapsedSeconds"/> and consumes <paramref name="receivedBytesDelta"/>.
    /// Returns true when the application has exceeded its download byte budget and active receiver PIDs should micro-pause.
    /// </summary>
    public bool Step(double elapsedSeconds, long receivedBytesDelta)
    {
        double dt = Math.Clamp(elapsedSeconds, 0.001, 1.0);
        AvailableTokensBytes = Math.Min(BurstCapacityBytes, AvailableTokensBytes + (TargetBytesPerSec * dt));
        if (receivedBytesDelta > 0)
        {
            AvailableTokensBytes = Math.Max(MaxDebtBytes, AvailableTokensBytes - receivedBytesDelta);
        }
        return AvailableTokensBytes < 0;
    }
}

/// <summary>
/// User-mode ETW-driven TCP Receive-Window Download Rate Limiter.
/// Monitors real-time per-PID inbound bytes from <see cref="EtwBandwidthMonitor"/> and applies short
/// duty-cycle micro-pauses (max 120 ms pause / min 30 ms awake pulse) ONLY to actively downloading worker PIDs.
/// Filling the socket's kernel receive buffer causes Windows tcpip.sys to shrink the advertised TCP Receive Window (rwnd),
/// smoothly throttling remote senders via standard RFC 793 TCP flow control with zero kernel drivers and zero packet drops.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DownloadRateLimiter : IDisposable
{
    private const uint ProcessSuspendResume = 0x0800;
    private const int TickIntervalMs = 40;
    private static readonly double MaxContinuousPauseSeconds = 0.120;
    private static readonly double MinAwakePulseSeconds = 0.030;

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtResumeProcess(IntPtr processHandle);

    private static readonly HashSet<string> AntiCheatProtectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "EasyAntiCheat.exe",
        "EasyAntiCheat_EOS.exe",
        "BEService.exe",
        "BEDaisy.exe",
        "vgk.exe",
        "vgc.exe"
    };

    private readonly Func<double, IReadOnlyList<LiveProcessReceiveSnapshot>> _receiverProvider;
    private readonly Func<int, bool>? _isSuspendedExternally;
    private readonly ConcurrentDictionary<string, RuleState> _rules = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, PidTrackingState> _pidStates = new();
    private readonly object _lifecycleLock = new();
    private CancellationTokenSource? _loopCts;
    private Task? _loopTask;
    private bool _disposed;

    public DownloadRateLimiter(
        EtwBandwidthMonitor etwMonitor,
        Func<int, bool>? isSuspendedExternally = null)
        : this(windowSec => etwMonitor.GetActiveReceivers(windowSec), isSuspendedExternally)
    {
        ArgumentNullException.ThrowIfNull(etwMonitor);
    }

    public DownloadRateLimiter(
        Func<double, IReadOnlyList<LiveProcessReceiveSnapshot>> receiverProvider,
        Func<int, bool>? isSuspendedExternally = null)
    {
        _receiverProvider = receiverProvider ?? throw new ArgumentNullException(nameof(receiverProvider));
        _isSuspendedExternally = isSuspendedExternally;
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
    }

    public int ActiveLimitCount => _rules.Count;

    public static bool CanThrottleDownload(string? exePath, out string reason)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            reason = "Executable path is empty.";
            return false;
        }

        string fileName = Path.GetFileName(exePath);
        if (AntiCheatProtectedNames.Contains(fileName))
        {
            reason = $"'{fileName}' is an anti-cheat security service and cannot be user-mode paced.";
            return false;
        }

        if (ProtectedPrograms.IsExecutionLockoutProtected(exePath, out string protReason))
        {
            reason = $"'{fileName}' is a protected Windows or Spectra system binary and cannot be download-paced ({protReason})";
            return false;
        }

        reason = "";
        return true;
    }

    public void SetDownloadLimit(string exePath, long bitsPerSec)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return;
        string normalized = NormalizeExeKey(exePath);

        if (bitsPerSec <= 0)
        {
            RemoveDownloadLimit(exePath);
            return;
        }

        if (!CanThrottleDownload(exePath, out _))
            return;

        _rules.AddOrUpdate(
            normalized,
            key => new RuleState(key, Path.GetFileName(exePath), bitsPerSec),
            (_, existing) =>
            {
                existing.Bucket.UpdateRate(bitsPerSec);
                return existing;
            });

        EnsureLoopRunning();
    }

    public void RemoveDownloadLimit(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return;
        string normalized = NormalizeExeKey(exePath);
        _rules.TryRemove(normalized, out _);

        foreach (var kvp in _pidStates)
        {
            if (string.Equals(kvp.Value.MatchedRuleKey, normalized, StringComparison.OrdinalIgnoreCase))
            {
                ResumePidIfPausedByUs(kvp.Key, kvp.Value);
                _pidStates.TryRemove(kvp.Key, out _);
            }
        }

        StopLoopIfIdle();
    }

    public void ClearAllLimits()
    {
        _rules.Clear();
        ResumeAllPausedProcesses();
        StopLoopIfIdle();
    }

    public void LoadSavedDownloadLimits(IEnumerable<QosLimitEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        foreach (var entry in entries)
        {
            if (entry.DownloadThrottleRateBitsPerSec > 0 && CanThrottleDownload(entry.ExePath, out _))
            {
                SetDownloadLimit(entry.ExePath, entry.DownloadThrottleRateBitsPerSec);
            }
        }
    }

    private void EnsureLoopRunning()
    {
        lock (_lifecycleLock)
        {
            if (_disposed || _rules.IsEmpty) return;
            if (_loopTask is { IsCompleted: false }) return;

            _loopCts?.Cancel();
            _loopCts?.Dispose();
            _loopCts = new CancellationTokenSource();
            var ct = _loopCts.Token;
            _loopTask = Task.Run(() => PacerLoopAsync(ct), CancellationToken.None);
        }
    }

    private void StopLoopIfIdle()
    {
        if (!_rules.IsEmpty) return;
        lock (_lifecycleLock)
        {
            if (!_rules.IsEmpty) return;
            _loopCts?.Cancel();
        }
    }

    private async Task PacerLoopAsync(CancellationToken ct)
    {
        long lastTick = Stopwatch.GetTimestamp();
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(TickIntervalMs));

        try
        {
            while (!ct.IsCancellationRequested && !_rules.IsEmpty)
            {
                if (!await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
                    break;

                long nowTick = Stopwatch.GetTimestamp();
                double dtSec = Math.Clamp((double)(nowTick - lastTick) / Stopwatch.Frequency, 0.005, 0.500);
                lastTick = nowTick;

                PacerStep(nowTick, dtSec);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown when all limits are removed or disposed
        }
        catch
        {
            // Never crash application background loop
        }
        finally
        {
            ResumeAllPausedProcesses();
        }
    }

    private void PacerStep(long nowTick, double dtSec)
    {
        var snapshots = _receiverProvider(3.0);
        long activeBurstWindowTicks = (long)(0.65 * Stopwatch.Frequency);

        // Group active receiver PIDs per configured rule
        var perRuleSnaps = new Dictionary<string, List<LiveProcessReceiveSnapshot>>(StringComparer.OrdinalIgnoreCase);

        foreach (var snap in snapshots)
        {
            if (snap.Pid <= 4 || snap.Pid == Environment.ProcessId)
                continue;

            var matchedRule = FindMatchingRule(snap);
            if (matchedRule is null)
                continue;

            if (!perRuleSnaps.TryGetValue(matchedRule.ExeKey, out var list))
            {
                list = new List<LiveProcessReceiveSnapshot>(2);
                perRuleSnaps[matchedRule.ExeKey] = list;
            }
            list.Add(snap);
        }

        var seenPidsThisTick = new HashSet<int>();

        foreach (var kvp in _rules)
        {
            var rule = kvp.Value;
            long ruleDeltaBytes = 0;

            if (perRuleSnaps.TryGetValue(rule.ExeKey, out var ruleSnaps))
            {
                foreach (var snap in ruleSnaps)
                {
                    seenPidsThisTick.Add(snap.Pid);
                    var pState = _pidStates.GetOrAdd(snap.Pid, _ => new PidTrackingState
                    {
                        Pid = snap.Pid,
                        MatchedRuleKey = rule.ExeKey,
                        LastTotalRecvBytes = snap.TotalBytesReceived,
                        StartTimeUtc = snap.StartTimeUtc,
                        StateChangedTick = nowTick
                    });

                    // Guard against PID reuse
                    if (pState.StartTimeUtc.HasValue && snap.StartTimeUtc.HasValue && pState.StartTimeUtc.Value != snap.StartTimeUtc.Value)
                    {
                        pState.PausedByUs = false;
                        pState.StartTimeUtc = snap.StartTimeUtc;
                        pState.LastTotalRecvBytes = snap.TotalBytesReceived;
                        pState.StateChangedTick = nowTick;
                    }

                    long delta = snap.TotalBytesReceived - pState.LastTotalRecvBytes;
                    if (delta > 0)
                    {
                        ruleDeltaBytes += delta;
                        pState.LastTotalRecvBytes = snap.TotalBytesReceived;
                    }
                    else if (delta < 0)
                    {
                        pState.LastTotalRecvBytes = snap.TotalBytesReceived;
                    }
                }
            }

            bool overBudget = rule.Bucket.Step(dtSec, ruleDeltaBytes);

            if (ruleSnaps is null)
                continue;

            foreach (var snap in ruleSnaps)
            {
                if (!_pidStates.TryGetValue(snap.Pid, out var pState))
                    continue;

                if (_isSuspendedExternally?.Invoke(snap.Pid) == true)
                {
                    pState.PausedByUs = false;
                    continue;
                }

                bool recentlyReceiving = (nowTick - snap.LastActivityStopwatchTicks) <= activeBurstWindowTicks;
                double stateElapsedSec = (double)(nowTick - pState.StateChangedTick) / Stopwatch.Frequency;

                if (pState.PausedByUs)
                {
                    // Resume immediately if back under budget, or if mandatory duty-cycle awake pulse is due
                    if (!overBudget || !recentlyReceiving || stateElapsedSec >= MaxContinuousPauseSeconds)
                    {
                        ResumePidIfPausedByUs(snap.Pid, pState);
                        pState.StateChangedTick = nowTick;
                    }
                }
                else
                {
                    // Pause only actively receiving worker PIDs that have completed their minimum awake pulse
                    if (overBudget && recentlyReceiving && stateElapsedSec >= MinAwakePulseSeconds)
                    {
                        if (TryPausePid(snap.Pid, pState))
                        {
                            pState.StateChangedTick = nowTick;
                        }
                    }
                }
            }
        }

        // Resume and clean up any previously tracked PIDs that stopped receiving or exited
        foreach (var kvp in _pidStates)
        {
            if (!seenPidsThisTick.Contains(kvp.Key))
            {
                ResumePidIfPausedByUs(kvp.Key, kvp.Value);
                if (!kvp.Value.PausedByUs)
                {
                    _pidStates.TryRemove(kvp.Key, out _);
                }
            }
        }
    }

    private RuleState? FindMatchingRule(LiveProcessReceiveSnapshot snap)
    {
        if (!string.IsNullOrWhiteSpace(snap.ResolvedPath))
        {
            string norm = NormalizeExeKey(snap.ResolvedPath);
            if (_rules.TryGetValue(norm, out var exact))
                return exact;

            if (!CanThrottleDownload(snap.ResolvedPath, out _))
                return null;
        }

        string? fileName = !string.IsNullOrWhiteSpace(snap.ResolvedPath)
            ? Path.GetFileName(snap.ResolvedPath)
            : snap.ResolvedName;

        if (!string.IsNullOrWhiteSpace(fileName))
        {
            foreach (var rule in _rules.Values)
            {
                if (string.Equals(rule.ExeFileName, fileName, StringComparison.OrdinalIgnoreCase))
                    return rule;
            }
        }

        return null;
    }

    private static bool TryPausePid(int pid, PidTrackingState state)
    {
        if (state.PausedByUs || pid <= 4 || pid == Environment.ProcessId)
            return false;

        IntPtr handle = NativeMethods.OpenProcess(ProcessSuspendResume | NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return false;

        try
        {
            if (state.StartTimeUtc.HasValue &&
                NativeMethods.GetProcessTimes(handle, out long creation, out _, out _, out _) &&
                creation > 0)
            {
                var actualStart = DateTimeOffset.FromFileTime(creation).ToUniversalTime();
                if (actualStart != state.StartTimeUtc.Value)
                    return false;
            }

            int status = NtSuspendProcess(handle);
            if (status >= 0)
            {
                state.PausedByUs = true;
                return true;
            }
        }
        catch
        {
            // Ignore transient process exit
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }

        return false;
    }

    private static void ResumePidIfPausedByUs(int pid, PidTrackingState state)
    {
        if (!state.PausedByUs)
            return;

        state.PausedByUs = false;
        if (pid <= 4 || pid == Environment.ProcessId)
            return;

        IntPtr handle = NativeMethods.OpenProcess(ProcessSuspendResume | NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero)
            return;

        try
        {
            if (state.StartTimeUtc.HasValue &&
                NativeMethods.GetProcessTimes(handle, out long creation, out _, out _, out _) &&
                creation > 0)
            {
                var actualStart = DateTimeOffset.FromFileTime(creation).ToUniversalTime();
                if (actualStart != state.StartTimeUtc.Value)
                    return;
            }

            _ = NtResumeProcess(handle);
        }
        catch
        {
            // Process exited cleanly
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public void ResumeAllPausedProcesses()
    {
        foreach (var kvp in _pidStates)
        {
            ResumePidIfPausedByUs(kvp.Key, kvp.Value);
        }
        _pidStates.Clear();
    }

    private static string NormalizeExeKey(string exePath) => exePath.Trim();

    private void OnProcessExit(object? sender, EventArgs e)
    {
        ResumeAllPausedProcesses();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;

        lock (_lifecycleLock)
        {
            _loopCts?.Cancel();
            _loopCts?.Dispose();
            _loopCts = null;
        }

        ResumeAllPausedProcesses();
    }

    private sealed class RuleState(string exeKey, string exeFileName, long bitsPerSec)
    {
        public string ExeKey { get; } = exeKey;
        public string ExeFileName { get; } = exeFileName;
        public DownloadTokenBucket Bucket { get; } = new(bitsPerSec);
    }

    private sealed class PidTrackingState
    {
        public int Pid;
        public string MatchedRuleKey = "";
        public long LastTotalRecvBytes;
        public DateTimeOffset? StartTimeUtc;
        public bool PausedByUs;
        public long StateChangedTick;
    }
}
