using System.Globalization;
using System.Text.Json;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Core.Services;

/// <summary>
/// Lightweight high-severity alert item exported for cross-tool surfacing (e.g. SpectraNetworkManager SysMon/Alerts).
/// </summary>
public sealed record CommitLiveAlertItem(
    string AlertKey,
    DateTimeOffset TimestampUtc,
    string Severity,
    int ProcessId,
    string ProcessName,
    string Summary);

/// <summary>
/// Atomic live status snapshot exchanged locally under <see cref="CommitStoragePaths.BaseDirectory"/>.
/// </summary>
public sealed record CommitLiveStatusSnapshot
{
    public DateTimeOffset UpdatedUtc { get; init; }
    public double SystemCommitPercent { get; init; }
    public double AvailableCommitGb { get; init; }
    public bool CriticalCommitPressure { get; init; }
    public IReadOnlyList<CommitLiveAlertItem> ImportantAlerts { get; init; } = Array.Empty<CommitLiveAlertItem>();
}

/// <summary>
/// Publishes and reads high-signal commit pressure, leak radar, and auto-recycle alerts
/// without requiring cross-process UI coupling.
/// </summary>
public sealed class CommitLiveAlertBridge
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = false,
    };

    private readonly string _path;
    private string _lastPublishedFingerprint = string.Empty;
    private DateTimeOffset _lastWriteUtc = DateTimeOffset.MinValue;
    private bool _hadAlertsLastWrite;

    public CommitLiveAlertBridge(string? path = null)
    {
        _path = path ?? Path.Combine(CommitStoragePaths.BaseDirectory, "live-alerts.json");
    }

    public static string DefaultSnapshotPath => Path.Combine(CommitStoragePaths.BaseDirectory, "live-alerts.json");

    public static IReadOnlyList<CommitLiveAlertItem> BuildImportantAlerts(
        CommitSystemSummary summary,
        IReadOnlyList<CommitLeakAlert> leakAlerts,
        IReadOnlyList<CommitActionResult> executedAutoActions,
        DateTimeOffset nowUtc)
    {
        ArgumentNullException.ThrowIfNull(summary);
        ArgumentNullException.ThrowIfNull(leakAlerts);
        ArgumentNullException.ThrowIfNull(executedAutoActions);

        var items = new List<CommitLiveAlertItem>();

        if (summary.CommitUsedPercent >= 90.0)
        {
            double headroomGb = summary.CommitHeadroomBytes / (1024.0 * 1024.0 * 1024.0);
            items.Add(new CommitLiveAlertItem(
                "sys-commit-critical",
                nowUtc,
                "Critical",
                0,
                "System",
                string.Format(CultureInfo.InvariantCulture,
                    "System virtual commit critical at {0:F1}% ({1:F1} GB headroom remaining).",
                    summary.CommitUsedPercent, headroomGb)));
        }
        else if (summary.CommitUsedPercent >= 85.0)
        {
            double headroomGb = summary.CommitHeadroomBytes / (1024.0 * 1024.0 * 1024.0);
            items.Add(new CommitLiveAlertItem(
                "sys-commit-high",
                nowUtc,
                "Warning",
                0,
                "System",
                string.Format(CultureInfo.InvariantCulture,
                    "System virtual commit elevated at {0:F1}% ({1:F1} GB headroom remaining).",
                    summary.CommitUsedPercent, headroomGb)));
        }

        foreach (CommitLeakAlert alert in leakAlerts.Take(5))
        {
            string sev = alert.Severity == AlertSeverity.Critical ? "Critical" : "Warning";
            items.Add(new CommitLiveAlertItem(
                $"leak:{alert.ProcessName.ToLowerInvariant()}:{alert.ProcessId}:{sev}",
                nowUtc,
                sev,
                alert.ProcessId,
                alert.ProcessName,
                string.Format(CultureInfo.InvariantCulture,
                    "{0} ({1}, PID {2}) commit grew +{3:F0} MB (~{4:F0} MB/h, total {5:F0} MB).",
                    alert.ProcessName, alert.Role, alert.ProcessId, alert.DeltaSinceStartMb,
                    alert.EstimatedLeakMbPerHour, alert.CurrentCommitMb)));
        }

        foreach (CommitActionResult act in executedAutoActions)
        {
            if (!act.Success || act.DryRun) continue;
            items.Add(new CommitLiveAlertItem(
                $"auto:{act.TargetProcessName.ToLowerInvariant()}:{act.TargetProcessId}:{act.ActionId}",
                nowUtc,
                "Info",
                act.TargetProcessId,
                act.TargetProcessName,
                act.Message));
        }

        return items;
    }

    public void PublishIfNeeded(
        CommitSystemSummary summary,
        IReadOnlyList<CommitLeakAlert> leakAlerts,
        IReadOnlyList<CommitActionResult> executedAutoActions,
        DateTimeOffset nowUtc)
    {
        IReadOnlyList<CommitLiveAlertItem> items = BuildImportantAlerts(summary, leakAlerts, executedAutoActions, nowUtc);
        bool hasAlerts = items.Count > 0;
        string fingerprint = string.Join("|", items.Select(i => i.AlertKey));

        // Skip redundant writes when nothing changed and last publish was recent.
        if (!hasAlerts && !_hadAlertsLastWrite && _lastWriteUtc != DateTimeOffset.MinValue)
        {
            return;
        }

        if (string.Equals(fingerprint, _lastPublishedFingerprint, StringComparison.Ordinal) &&
            (nowUtc - _lastWriteUtc).TotalSeconds < 30.0)
        {
            return;
        }

        var snapshot = new CommitLiveStatusSnapshot
        {
            UpdatedUtc = nowUtc,
            SystemCommitPercent = Math.Round(summary.CommitUsedPercent, 1),
            AvailableCommitGb = Math.Round(summary.CommitHeadroomBytes / (1024.0 * 1024.0 * 1024.0), 2),
            CriticalCommitPressure = summary.CommitUsedPercent >= 90.0,
            ImportantAlerts = items,
        };

        try
        {
            string? dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string temp = _path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(snapshot, JsonOpts));
            File.Move(temp, _path, overwrite: true);
            _lastPublishedFingerprint = fingerprint;
            _lastWriteUtc = nowUtc;
            _hadAlertsLastWrite = hasAlerts;
        }
        catch (IOException)
        {
            // Ignore transient file contention while readers inspect the snapshot.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort bridge only.
        }
    }

    public static CommitLiveStatusSnapshot? TryReadFreshSnapshot(
        DateTimeOffset nowUtc,
        TimeSpan maxAge,
        string? path = null)
    {
        string target = path ?? DefaultSnapshotPath;
        if (!File.Exists(target)) return null;

        try
        {
            string json = File.ReadAllText(target);
            CommitLiveStatusSnapshot? snapshot = JsonSerializer.Deserialize<CommitLiveStatusSnapshot>(json, JsonOpts);
            if (snapshot is null) return null;
            if (nowUtc - snapshot.UpdatedUtc > maxAge) return null;
            return snapshot;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }
}
