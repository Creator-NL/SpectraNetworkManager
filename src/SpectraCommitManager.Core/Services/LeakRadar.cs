using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

public sealed record CommitSamplePoint(
    DateTime TimestampUtc,
    double PrivateCommitMb,
    double WorkingSetMb,
    double CpuSeconds);

internal sealed class ProcessSampleHistory
{
    public required int ProcessId { get; init; }
    public required DateTime StartTimeUtc { get; init; }
    public required string ProcessName { get; set; }
    public required WorkerRole Role { get; set; }
    public List<CommitSamplePoint> Points { get; } = new();
    public int ConsecutiveGrowthCount { get; set; }
}

/// <summary>
/// Pure-logic time-series analyzer that detects sustained private commit growth across all processes,
/// distinguishes active spikes from dormant memory leaks, and tracks 5m / 15m / session deltas.
/// </summary>
public sealed class LeakRadar
{
    private readonly record struct SeriesKey(int Pid, DateTime StartTimeUtc);

    private readonly object _lock = new();
    private readonly Dictionary<SeriesKey, ProcessSampleHistory> _series = new();

    public IReadOnlyList<ProcessWorkerNode> Ingest(
        IReadOnlyList<ProcessWorkerNode> nodes,
        DateTime utcNow,
        int capacityPerProcess = 360)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        int cap = Math.Clamp(capacityPerProcess, 10, 3600);

        lock (_lock)
        {
            var liveKeys = new HashSet<SeriesKey>();
            var enriched = new List<ProcessWorkerNode>(nodes.Count);

            foreach (ProcessWorkerNode node in nodes)
            {
                var key = new SeriesKey(node.ProcessId, node.StartTimeUtc);
                liveKeys.Add(key);

                if (!_series.TryGetValue(key, out ProcessSampleHistory? hist))
                {
                    hist = new ProcessSampleHistory
                    {
                        ProcessId = node.ProcessId,
                        StartTimeUtc = node.StartTimeUtc,
                        ProcessName = node.ProcessName,
                        Role = node.Role,
                    };
                    _series[key] = hist;
                }
                else
                {
                    hist.ProcessName = node.ProcessName;
                    hist.Role = node.Role;
                }

                if (hist.Points.Count > 0)
                {
                    double prev = hist.Points[^1].PrivateCommitMb;
                    if (node.PrivateCommitMb > prev + 0.5)
                        hist.ConsecutiveGrowthCount++;
                    else if (node.PrivateCommitMb < prev - 2.0)
                        hist.ConsecutiveGrowthCount = 0;
                }

                hist.Points.Add(new CommitSamplePoint(utcNow, node.PrivateCommitMb, node.WorkingSetMb, node.CpuSeconds));
                while (hist.Points.Count > cap)
                {
                    hist.Points.RemoveAt(0);
                }

                double delta5m = ComputeDelta(hist.Points, utcNow, TimeSpan.FromMinutes(5));
                double delta15m = ComputeDelta(hist.Points, utcNow, TimeSpan.FromMinutes(15));
                double deltaSession = node.PrivateCommitMb - hist.Points[0].PrivateCommitMb;
                double slope = EstimateLeakMbPerHour(hist.Points);

                enriched.Add(node with
                {
                    CommitDelta5mMb = Math.Round(delta5m, 1),
                    CommitDelta15mMb = Math.Round(delta15m, 1),
                    CommitDeltaSessionMb = Math.Round(deltaSession, 1),
                    LeakMbPerHour = Math.Round(slope, 1),
                });
            }

            // Prune exited processes cleanly (also prevents stale entries across PID reuse because StartTimeUtc differs)
            var stale = _series.Keys.Where(k => !liveKeys.Contains(k)).ToList();
            foreach (SeriesKey k in stale)
            {
                _series.Remove(k);
            }

            return enriched;
        }
    }

    public IReadOnlyList<CommitLeakAlert> EvaluateAlerts(CommitSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var snoozed = new HashSet<string>(
            settings.SnoozedProcessNames.Select(SafetyRules.NormalizeName),
            StringComparer.OrdinalIgnoreCase);

        lock (_lock)
        {
            var alerts = new List<CommitLeakAlert>();
            foreach (ProcessSampleHistory hist in _series.Values)
            {
                if (hist.Points.Count < 3) continue;
                if (snoozed.Contains(SafetyRules.NormalizeName(hist.ProcessName))) continue;
                if (SafetyRules.IsProtectedName(hist.ProcessName) || SafetyRules.IsAntiCheat(hist.ProcessName)) continue;

                CommitSamplePoint first = hist.Points[0];
                CommitSamplePoint latest = hist.Points[^1];
                TimeSpan elapsed = latest.TimestampUtc - first.TimestampUtc;
                if (elapsed.TotalSeconds < 20) continue;

                double deltaSession = latest.PrivateCommitMb - first.PrivateCommitMb;
                double delta5m = ComputeDelta(hist.Points, latest.TimestampUtc, TimeSpan.FromMinutes(5));
                double delta15m = ComputeDelta(hist.Points, latest.TimestampUtc, TimeSpan.FromMinutes(15));
                double rateMbPerHour = EstimateLeakMbPerHour(hist.Points);
                double cpuPct = ComputeAverageCpuPercent(hist.Points);
                double coldNotResident = Math.Max(0, latest.PrivateCommitMb - latest.WorkingSetMb);

                bool sustainedGrowth = hist.ConsecutiveGrowthCount >= Math.Max(2, settings.MinSustainedGrowthIntervals)
                                       && deltaSession >= settings.LeakAlertMinDeltaMb
                                       && rateMbPerHour >= settings.LeakAlertMinRateMbPerHour;

                bool dormantColdBloat = coldNotResident >= Math.Max(250.0, settings.LeakAlertMinDeltaMb * 3.0)
                                        && latest.WorkingSetMb < latest.PrivateCommitMb * 0.45
                                        && deltaSession > 10.0;

                if (!sustainedGrowth && !dormantColdBloat) continue;

                bool lowCpu = cpuPct <= Math.Max(0.5, settings.MaxIdleCpuPercent);
                AlertSeverity severity = (rateMbPerHour >= settings.LeakAlertMinRateMbPerHour * 2.5 || coldNotResident >= 700.0)
                    ? AlertSeverity.Critical
                    : (sustainedGrowth && lowCpu ? AlertSeverity.Warning : AlertSeverity.Info);

                string reason = dormantColdBloat
                    ? $"Dormant commit bloat: {latest.PrivateCommitMb:F0} MB commit vs {latest.WorkingSetMb:F0} MB resident (+{deltaSession:F1} MB/session, CPU ~{cpuPct:F1}%)."
                    : $"Sustained commit growth +{deltaSession:F1} MB ({rateMbPerHour:F0} MB/hr over {hist.ConsecutiveGrowthCount} samples, CPU ~{cpuPct:F1}%).";

                alerts.Add(new CommitLeakAlert
                {
                    ProcessId = hist.ProcessId,
                    StartTimeUtc = hist.StartTimeUtc,
                    ProcessName = hist.ProcessName,
                    Role = hist.Role,
                    Severity = severity,
                    CurrentCommitMb = Math.Round(latest.PrivateCommitMb, 1),
                    WorkingSetMb = Math.Round(latest.WorkingSetMb, 1),
                    Delta5mMb = Math.Round(delta5m, 1),
                    Delta15mMb = Math.Round(delta15m, 1),
                    DeltaSinceStartMb = Math.Round(deltaSession, 1),
                    EstimatedLeakMbPerHour = Math.Round(rateMbPerHour, 1),
                    ConsecutiveGrowthIntervals = hist.ConsecutiveGrowthCount,
                    Reason = reason,
                });
            }

            alerts.Sort(static (a, b) =>
            {
                int sev = b.Severity.CompareTo(a.Severity);
                return sev != 0 ? sev : b.EstimatedLeakMbPerHour.CompareTo(a.EstimatedLeakMbPerHour);
            });
            return alerts;
        }
    }

    public static double EstimateLeakMbPerHour(IReadOnlyList<CommitSamplePoint> points)
    {
        if (points is null || points.Count < 2) return 0;

        DateTime t0 = points[0].TimestampUtc;
        double sumX = 0, sumY = 0, sumXX = 0, sumXY = 0;
        int n = points.Count;

        for (int i = 0; i < n; i++)
        {
            double xHours = (points[i].TimestampUtc - t0).TotalHours;
            double yMb = points[i].PrivateCommitMb;
            sumX += xHours;
            sumY += yMb;
            sumXX += xHours * xHours;
            sumXY += xHours * yMb;
        }

        double denom = n * sumXX - sumX * sumX;
        if (denom <= 1e-12) return 0;
        return (n * sumXY - sumX * sumY) / denom;
    }

    private static double ComputeDelta(List<CommitSamplePoint> points, DateTime utcNow, TimeSpan window)
    {
        if (points.Count < 2) return 0;
        DateTime cutoff = utcNow - window;
        CommitSamplePoint baseline = points[0];
        for (int i = points.Count - 1; i >= 0; i--)
        {
            baseline = points[i];
            if (points[i].TimestampUtc <= cutoff) break;
        }
        return points[^1].PrivateCommitMb - baseline.PrivateCommitMb;
    }

    private static double ComputeAverageCpuPercent(List<CommitSamplePoint> points)
    {
        if (points.Count < 2) return 0;
        double wallSec = (points[^1].TimestampUtc - points[0].TimestampUtc).TotalSeconds;
        if (wallSec <= 0.5) return 0;
        double cpuDelta = Math.Max(0, points[^1].CpuSeconds - points[0].CpuSeconds);
        return Math.Clamp((cpuDelta / wallSec) * 100.0 / Math.Max(1, Environment.ProcessorCount), 0, 100);
    }
}
