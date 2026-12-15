using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace SpectraNetworkManager.Platform.Windows;

public sealed record ProcessBandwidthSample(
    int Pid,
    long BytesReceivedPerSec,
    long BytesSentPerSec,
    long TotalBytesReceived,
    long TotalBytesSent,
    string? ResolvedPath = null,
    string? ResolvedName = null);

public sealed record LiveProcessReceiveSnapshot(
    int Pid,
    long TotalBytesReceived,
    string? ResolvedPath,
    string? ResolvedName,
    DateTimeOffset? StartTimeUtc,
    long LastActivityStopwatchTicks);

/// <summary>
/// Monitors per-process network bandwidth (bytes sent/received) using ETW (Event Tracing for Windows).
/// Requires Administrator/LocalSystem privileges. Safely cleans up stale sessions on startup and disposal.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwBandwidthMonitor : IDisposable
{
    public const string SessionName = "SpectraNetworkManager-Network-ETW";

    private TraceEventSession? _session;
    private Task? _processingTask;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<int, PidCounters> _counters = new();
    private bool _disposed;

    public bool IsRunning => _session != null && !_disposed;
    public bool IsElevated { get; }

    public EtwBandwidthMonitor()
    {
        IsElevated = IsAdministrator();
    }

    public bool TryStart()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_session != null) return true;
        if (!IsElevated) return false;

        try
        {
            // Clean up any stale sessions left over from previous crashes
            try
            {
                var existing = TraceEventSession.GetActiveSession(SessionName);
                existing?.Stop(true);
            }
            catch { }

            var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create)
            {
                StopOnDispose = true
            };

            session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);

            session.Source.Kernel.TcpIpSend += data => RecordSend(data.ProcessID, data.size);
            session.Source.Kernel.TcpIpRecv += data => RecordRecv(data.ProcessID, data.size);
            session.Source.Kernel.UdpIpSend += data => RecordSend(data.ProcessID, data.size);
            session.Source.Kernel.UdpIpRecv += data => RecordRecv(data.ProcessID, data.size);

            session.Source.Kernel.TcpIpSendIPV6 += data => RecordSend(data.ProcessID, data.size);
            session.Source.Kernel.TcpIpRecvIPV6 += data => RecordRecv(data.ProcessID, data.size);
            session.Source.Kernel.UdpIpSendIPV6 += data => RecordSend(data.ProcessID, data.size);
            session.Source.Kernel.UdpIpRecvIPV6 += data => RecordRecv(data.ProcessID, data.size);

            _session = session;
            _processingTask = Task.Run(() =>
            {
                try { session.Source.Process(); } catch { }
            });

            return true;
        }
        catch (Exception)
        {
            _session?.Dispose();
            _session = null;
            return false;
        }
    }

    private void RecordSend(int pid, int bytes)
    {
        if (pid <= 0 || bytes <= 0) return;
        var c = _counters.GetOrAdd(pid, static p => CreateCounters(p));
        EnsureIdentityFresh(pid, c);
        Interlocked.Add(ref c.SentCurrentInterval, bytes);
        Interlocked.Add(ref c.TotalSent, bytes);
        Volatile.Write(ref c.LastActivityTicks, Stopwatch.GetTimestamp());
    }

    private void RecordRecv(int pid, int bytes)
    {
        if (pid <= 0 || bytes <= 0) return;
        var c = _counters.GetOrAdd(pid, static p => CreateCounters(p));
        EnsureIdentityFresh(pid, c);
        Interlocked.Add(ref c.RecvCurrentInterval, bytes);
        Interlocked.Add(ref c.TotalRecv, bytes);
        long nowTicks = Stopwatch.GetTimestamp();
        Volatile.Write(ref c.LastActivityTicks, nowTicks);
        Volatile.Write(ref c.LastRecvTicks, nowTicks);
    }

    private static PidCounters CreateCounters(int pid)
    {
        var c = new PidCounters();
        long nowTicks = Stopwatch.GetTimestamp();
        c.LastIdentityCheckTicks = nowTicks;
        c.LastActivityTicks = nowTicks;
        var (path, name, startUtc) = ProcessResolver.TryQuickResolveLivePid(pid);
        c.ResolvedPath = path;
        c.ResolvedName = name;
        c.StartTimeUtc = startUtc;
        return c;
    }

    private static void EnsureIdentityFresh(int pid, PidCounters c)
    {
        long nowTicks = Stopwatch.GetTimestamp();
        long prevCheck = Volatile.Read(ref c.LastIdentityCheckTicks);
        // Re-verify every ~3 seconds to catch PID reuse or initially unresolvable PIDs without syscall overhead per packet
        long minInterval = Stopwatch.Frequency * 3;
        if (c.ResolvedPath is not null && (nowTicks - prevCheck) < minInterval)
            return;
        if (c.ResolvedPath is null && (nowTicks - prevCheck) < (Stopwatch.Frequency / 2))
            return;

        if (Interlocked.CompareExchange(ref c.LastIdentityCheckTicks, nowTicks, prevCheck) != prevCheck)
            return;

        var (path, name, startUtc) = ProcessResolver.TryQuickResolveLivePid(pid);
        if (path is not null || name is not null)
        {
            // If Windows reused this PID for a newer process instance, reset cumulative counters cleanly
            if (c.StartTimeUtc.HasValue && startUtc.HasValue && c.StartTimeUtc.Value != startUtc.Value)
            {
                Interlocked.Exchange(ref c.SentCurrentInterval, 0);
                Interlocked.Exchange(ref c.RecvCurrentInterval, 0);
                Interlocked.Exchange(ref c.TotalSent, 0);
                Interlocked.Exchange(ref c.TotalRecv, 0);
            }
            c.ResolvedPath = path ?? c.ResolvedPath;
            c.ResolvedName = name ?? c.ResolvedName;
            if (startUtc.HasValue) c.StartTimeUtc = startUtc;
        }
    }

    /// <summary>
    /// Captures a snapshot of bandwidth rates (per-second rates computed from interval delta).
    /// </summary>
    public IReadOnlyDictionary<int, ProcessBandwidthSample> HarvestInterval(double intervalSeconds)
    {
        var result = new Dictionary<int, ProcessBandwidthSample>(_counters.Count);
        if (intervalSeconds <= 0) intervalSeconds = 1.0;
        long nowTicks = Stopwatch.GetTimestamp();
        long staleIdleThreshold = Stopwatch.Frequency * 90;

        foreach (var kvp in _counters)
        {
            int pid = kvp.Key;
            var c = kvp.Value;

            long sent = Interlocked.Exchange(ref c.SentCurrentInterval, 0);
            long recv = Interlocked.Exchange(ref c.RecvCurrentInterval, 0);
            long totalSent = Interlocked.Read(ref c.TotalSent);
            long totalRecv = Interlocked.Read(ref c.TotalRecv);

            if (sent == 0 && recv == 0 && (nowTicks - Volatile.Read(ref c.LastActivityTicks)) > staleIdleThreshold)
            {
                _counters.TryRemove(pid, out _);
                continue;
            }

            long sentRate = (long)(sent / intervalSeconds);
            long recvRate = (long)(recv / intervalSeconds);

            result[pid] = new ProcessBandwidthSample(
                pid,
                recvRate,
                sentRate,
                totalRecv,
                totalSent,
                c.ResolvedPath,
                c.ResolvedName);
        }

        return result;
    }

    /// <summary>
    /// Lock-free snapshot of recently active receiver PIDs for real-time download rate pacing.
    /// </summary>
    public IReadOnlyList<LiveProcessReceiveSnapshot> GetActiveReceivers(double recentWindowSeconds = 5.0)
    {
        var list = new List<LiveProcessReceiveSnapshot>();
        long nowTicks = Stopwatch.GetTimestamp();
        long maxAgeTicks = (long)(Math.Max(0.5, recentWindowSeconds) * Stopwatch.Frequency);

        foreach (var kvp in _counters)
        {
            var c = kvp.Value;
            long lastRecv = Volatile.Read(ref c.LastRecvTicks);
            if (lastRecv <= 0 || (nowTicks - lastRecv) > maxAgeTicks)
                continue;

            list.Add(new LiveProcessReceiveSnapshot(
                kvp.Key,
                Interlocked.Read(ref c.TotalRecv),
                c.ResolvedPath,
                c.ResolvedName,
                c.StartTimeUtc,
                lastRecv));
        }

        return list;
    }

    private static bool IsAdministrator()
    {
        if (!OperatingSystem.IsWindows()) return false;
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();

        try
        {
            _session?.Stop(true);
            _session?.Dispose();
        }
        catch { }

        _counters.Clear();
        _cts.Dispose();
    }

    private sealed class PidCounters
    {
        public long SentCurrentInterval;
        public long RecvCurrentInterval;
        public long TotalSent;
        public long TotalRecv;
        public long LastActivityTicks;
        public long LastRecvTicks;
        public long LastIdentityCheckTicks;
        public string? ResolvedPath;
        public string? ResolvedName;
        public DateTimeOffset? StartTimeUtc;
    }
}
