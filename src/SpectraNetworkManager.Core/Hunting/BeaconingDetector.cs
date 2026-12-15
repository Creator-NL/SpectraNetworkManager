using System.Collections.Concurrent;
using System.Net;

namespace SpectraNetworkManager.Core.Hunting;

public sealed record BeaconingAlert(
    string Id,
    string ProcessName,
    string? ProcessPath,
    int ProcessId,
    string RemoteIp,
    int RemotePort,
    string Protocol,
    string? HostOrSni,
    int SampleCount,
    double MeanIntervalSeconds,
    double StdDevSeconds,
    double JitterPercent,
    double ConfidenceScore,
    string ConfidenceBadge,
    string IntervalSummary,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    string Details);

/// <summary>
/// Detects covert periodic command-and-control (C2) beaconing patterns across outbound connections and packet flows
/// using inter-arrival interval distribution and jitter (coefficient of variation) analysis.
/// </summary>
public sealed class BeaconingDetector
{
    private sealed class FlowBucket
    {
        public readonly object Sync = new();
        public required string Id { get; init; }
        public required string ProcessName { get; set; }
        public string? ProcessPath { get; set; }
        public int ProcessId { get; set; }
        public required string RemoteIp { get; init; }
        public int RemotePort { get; init; }
        public required string Protocol { get; set; }
        public string? HostOrSni { get; set; }
        public bool IsSignedOsOrTrusted { get; set; }
        public readonly List<DateTimeOffset> Timestamps = new();
    }

    private const int MaxFlowsTracked = 2000;
    private const int MaxSamplesPerFlow = 64;
    private const double MinPulseGapSeconds = 2.0;

    private readonly ConcurrentDictionary<string, FlowBucket> _flows = new(StringComparer.OrdinalIgnoreCase);

    public int TrackedFlowCount => _flows.Count;

    public static string BuildFlowId(string? processPath, string processName, string remoteIp, int remotePort)
    {
        string procKey = !string.IsNullOrWhiteSpace(processPath) ? processPath.Trim() : (processName ?? "unknown").Trim();
        return $"{procKey}|{remoteIp}:{remotePort}";
    }

    /// <summary>
    /// Records an outbound connection/packet pulse for public internet endpoints, collapsing simultaneous socket bursts.
    /// </summary>
    public void RecordPulse(
        DateTimeOffset timestampUtc,
        string processName,
        string? processPath,
        int pid,
        IPAddress? remoteIp,
        int remotePort,
        string protocol,
        string? hostOrSni = null,
        bool isSignedOsOrTrusted = false)
    {
        if (remoteIp is null || remotePort <= 0) return;
        if (!IpIntelligenceService.IsPublicInternetIp(remoteIp)) return;

        var cleanIp = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;
        string ipText = cleanIp.ToString();
        string flowId = BuildFlowId(processPath, processName, ipText, remotePort);

        if (!_flows.TryGetValue(flowId, out var bucket))
        {
            if (_flows.Count >= MaxFlowsTracked)
                PruneOldestFlows();

            bucket = _flows.GetOrAdd(flowId, static (key, state) => new FlowBucket
            {
                Id = key,
                ProcessName = state.processName,
                ProcessPath = state.processPath,
                ProcessId = state.pid,
                RemoteIp = state.ipText,
                RemotePort = state.remotePort,
                Protocol = state.protocol,
                HostOrSni = state.hostOrSni,
                IsSignedOsOrTrusted = state.isSignedOsOrTrusted
            }, (processName, processPath, pid, ipText, remotePort, protocol, hostOrSni, isSignedOsOrTrusted));
        }

        lock (bucket.Sync)
        {
            if (!string.IsNullOrWhiteSpace(processName)) bucket.ProcessName = processName;
            if (!string.IsNullOrWhiteSpace(processPath)) bucket.ProcessPath = processPath;
            if (pid > 0) bucket.ProcessId = pid;
            if (!string.IsNullOrWhiteSpace(hostOrSni)) bucket.HostOrSni = hostOrSni;
            if (isSignedOsOrTrusted) bucket.IsSignedOsOrTrusted = true;

            if (bucket.Timestamps.Count > 0)
            {
                var last = bucket.Timestamps[^1];
                if ((timestampUtc - last).TotalSeconds < MinPulseGapSeconds)
                    return;
            }

            bucket.Timestamps.Add(timestampUtc);
            if (bucket.Timestamps.Count > MaxSamplesPerFlow)
            {
                bucket.Timestamps.RemoveAt(0);
            }
        }
    }

    public IReadOnlyList<BeaconingAlert> EvaluateAll(
        int minSamples = 5,
        double maxJitterPercent = 22.0,
        ISet<string>? suppressedIds = null)
    {
        var results = new List<BeaconingAlert>();
        int minCount = Math.Clamp(minSamples, 4, 30);

        foreach (var bucket in _flows.Values)
        {
            if (suppressedIds != null && suppressedIds.Contains(bucket.Id))
                continue;

            List<DateTimeOffset> copy;
            string procName;
            string? procPath;
            int pid;
            string proto;
            string? host;
            bool trusted;

            lock (bucket.Sync)
            {
                if (bucket.Timestamps.Count < minCount) continue;
                copy = new List<DateTimeOffset>(bucket.Timestamps);
                procName = bucket.ProcessName;
                procPath = bucket.ProcessPath;
                pid = bucket.ProcessId;
                proto = bucket.Protocol;
                host = bucket.HostOrSni;
                trusted = bucket.IsSignedOsOrTrusted;
            }

            var alert = AnalyzeTimestamps(
                bucket.Id, procName, procPath, pid, bucket.RemoteIp, bucket.RemotePort, proto, host, trusted,
                copy, minCount, maxJitterPercent);
            if (alert != null)
            {
                results.Add(alert);
            }
        }

        results.Sort(static (a, b) => b.ConfidenceScore.CompareTo(a.ConfidenceScore));
        return results;
    }

    /// <summary>
    /// Evaluates a sequence of connection timestamps for periodic callback regularity and jitter.
    /// </summary>
    public static BeaconingAlert? AnalyzeTimestamps(
        string id,
        string processName,
        string? processPath,
        int pid,
        string remoteIp,
        int remotePort,
        string protocol,
        string? hostOrSni,
        bool isSignedOsOrTrusted,
        IReadOnlyList<DateTimeOffset> sortedUtc,
        int minSamples = 5,
        double maxJitterPercent = 22.0)
    {
        ArgumentNullException.ThrowIfNull(sortedUtc);
        if (sortedUtc.Count < minSamples) return null;

        var intervals = new List<double>(sortedUtc.Count - 1);
        for (int i = 1; i < sortedUtc.Count; i++)
        {
            double dt = (sortedUtc[i] - sortedUtc[i - 1]).TotalSeconds;
            if (dt >= MinPulseGapSeconds && dt <= 3600.0)
                intervals.Add(dt);
        }

        if (intervals.Count < minSamples - 1) return null;

        // Trim one largest gap outlier when sample set is sufficient to tolerate a missed network cycle
        if (intervals.Count >= 6)
        {
            int maxIdx = 0;
            for (int i = 1; i < intervals.Count; i++)
            {
                if (intervals[i] > intervals[maxIdx]) maxIdx = i;
            }
            intervals.RemoveAt(maxIdx);
        }

        double mean = intervals.Average();
        if (mean < 3.0) return null;

        double variance = 0;
        foreach (double dt in intervals)
        {
            double diff = dt - mean;
            variance += diff * diff;
        }
        double stdDev = Math.Sqrt(variance / intervals.Count);
        double jitterPct = (stdDev / mean) * 100.0;

        if (jitterPct > maxJitterPercent) return null;

        double score = 0;
        if (jitterPct <= 4.0) score += 52;
        else if (jitterPct <= 10.0) score += 42;
        else if (jitterPct <= 18.0) score += 32;
        else score += 22;

        if (sortedUtc.Count >= 14) score += 26;
        else if (sortedUtc.Count >= 8) score += 18;
        else score += 10;

        if (string.IsNullOrWhiteSpace(hostOrSni))
            score += 12; // Direct IP C2 without DNS/SNI host

        if (!isSignedOsOrTrusted)
            score += 10; // Unsigned / unverified binary performing periodic beaconing

        score = Math.Clamp(Math.Round(score, 1), 0, 100);
        if (score < 40) return null;

        string badge = score >= 80
            ? "🔴 CRITICAL BEACON"
            : score >= 60
                ? "🟠 SUSPICIOUS PULSE"
                : "🟡 PERIODIC ACTIVITY";

        string meanFormatted = mean >= 60.0 ? $"{mean / 60.0:F1}m" : $"{mean:F1}s";
        string intervalSummary = $"Every {meanFormatted} (±{jitterPct:F1}% jitter)";
        string details = string.IsNullOrWhiteSpace(hostOrSni)
            ? $"Direct raw-IP periodic callbacks to {remoteIp}:{remotePort} ({sortedUtc.Count} pulses, σ={stdDev:F2}s)."
            : $"Periodic callbacks to {hostOrSni} ({remoteIp}:{remotePort}) across {sortedUtc.Count} pulses (σ={stdDev:F2}s).";

        return new BeaconingAlert(
            id,
            processName,
            processPath,
            pid,
            remoteIp,
            remotePort,
            protocol,
            hostOrSni,
            sortedUtc.Count,
            Math.Round(mean, 2),
            Math.Round(stdDev, 2),
            Math.Round(jitterPct, 1),
            score,
            badge,
            intervalSummary,
            sortedUtc[0],
            sortedUtc[^1],
            details);
    }

    public void Clear() => _flows.Clear();

    private void PruneOldestFlows()
    {
        var stale = _flows.Values
            .OrderBy(f =>
            {
                lock (f.Sync) return f.Timestamps.Count > 0 ? f.Timestamps[^1] : DateTimeOffset.MinValue;
            })
            .Take(400)
            .Select(f => f.Id)
            .ToList();

        foreach (var id in stale)
            _flows.TryRemove(id, out _);
    }
}
