using System.Globalization;
using System.Text;
using System.Windows.Data;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Desktop.ViewModels;

namespace SpectraCommitManager.Desktop.Converters;

/// <summary>Formats rich multi-line hover tooltips for all desktop DataGrid row models.</summary>
public sealed class RowTooltipConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture) => value switch
    {
        FamilySummaryRow fam => FormatFamilyTooltip(fam),
        ProcessRowVm proc => FormatProcessTooltip(proc),
        MemoryRegionItem reg => FormatRegionTooltip(reg),
        CommitLeakAlert alert => FormatAlertTooltip(alert),
        ProposedPolicyAction prop => FormatProposalTooltip(prop),
        EditableProfileVm prof => FormatProfileTooltip(prof),
        CommitActionResult act => FormatActionTooltip(act),
        _ => null,
    };

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        System.Windows.Data.Binding.DoNothing;

    private static string FormatFamilyTooltip(FamilySummaryRow fam)
    {
        string exe = string.IsNullOrWhiteSpace(fam.PrimaryExecutablePath) ? "(Protected / Not accessible)" : fam.PrimaryExecutablePath;
        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}  [{1}]  •  {2}\n" +
            "Policy: {3}  |  Processes: {4}  |  Recyclable Helpers: {5}\n" +
            "Private Commit: {6:F1} MB  |  RAM Working Set: {7:F1} MB  |  ~Cold: {8:F1} MB\n" +
            "Learned Baseline: {9}\n" +
            "Executable: {10}\n\n" +
            "Tip: Double-click row to filter & open in Processes & Tree.",
            fam.ProfileName,
            fam.ProfileId,
            fam.StatusBadge,
            fam.PolicyMode,
            fam.ProcessCount,
            fam.RecyclableHelpers,
            fam.TotalPrivateCommitMb,
            fam.TotalWorkingSetMb,
            fam.TotalColdApproxMb,
            fam.BaselineSummary,
            exe);
    }

    private static string FormatProcessTooltip(ProcessRowVm proc)
    {
        ProcessWorkerNode n = proc.Node;
        string parentState = n.ParentIsAlive ? "alive" : "exited/root";
        string exe = string.IsNullOrWhiteSpace(n.ExecutablePath) ? "(Access denied or kernel process)" : n.ExecutablePath;
        string cmd = string.IsNullOrWhiteSpace(n.CommandLine) ? "(Not available)" : Truncate(n.CommandLine, 240);

        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}  (PID {1}  |  PPID {2} [{3}])\n" +
            "Role: {4}  |  Profile: {5}  |  Safety: {6}\n" +
            "Commit: {7:F1} MB  |  RAM WS: {8:F1} MB  |  ~Cold: {9:F1} MB  |  CPU: {10:F1}s\n" +
            "Growth: 5m {11:+#0.0;-#0.0;0.0} MB  |  15m {12:+#0.0;-#0.0;0.0} MB  |  Session {13:+#0.0;-#0.0;0.0} MB  |  Leak: {14}\n" +
            "Policy Reason: {15}\n" +
            "Executable: {16}\n" +
            "Command Line: {17}\n\n" +
            "Tip: Double-click row to run Commit X-Ray for PID {1}.",
            n.ProcessName,
            n.ProcessId,
            n.ParentProcessId,
            parentState,
            proc.RoleDisplay,
            string.IsNullOrEmpty(n.ProfileId) ? "generic-default" : n.ProfileId,
            proc.EligibilityBadge,
            n.PrivateCommitMb,
            n.WorkingSetMb,
            n.NotResidentApproxMb,
            n.CpuSeconds,
            n.CommitDelta5mMb,
            n.CommitDelta15mMb,
            n.CommitDeltaSessionMb,
            proc.LeakRateDisplay,
            n.RecycleNote,
            exe,
            cmd);
    }

    private static string FormatRegionTooltip(MemoryRegionItem reg)
    {
        ulong endAddr = reg.BaseAddress + reg.SizeBytes;
        double hotPct = reg.SizeBytes > 0 ? (reg.ResidentBytes * 100.0 / reg.SizeBytes) : 0.0;
        string zeroNote = reg.ZeroPageRatio is double z
            ? string.Format(CultureInfo.InvariantCulture, "{0:P1} all-zero (0x00) dormant resident pages", z)
            : "Not scanned (enable Opt-In Zero-Page Scan above to measure)";

        return string.Format(
            CultureInfo.InvariantCulture,
            "Region 0x{0:X12} – 0x{1:X12} ({2:F2} MB)\n" +
            "Type: {3}  |  Protection: {4}\n" +
            "Hot RAM: {5:N0} bytes ({6:F2} MB, {7:F1}%)\n" +
            "Not-Resident: {8:N0} bytes ({9:F2} MB — compressed/pagefile or untouched demand-zero)\n" +
            "Zero-Page Ratio: {10}",
            reg.BaseAddress,
            endAddr,
            reg.SizeMb,
            reg.Kind,
            reg.Protection,
            reg.ResidentBytes,
            reg.ResidentBytes / 1048576.0,
            hotPct,
            reg.NotResidentBytes,
            reg.NotResidentBytes / 1048576.0,
            zeroNote);
    }

    private static string FormatAlertTooltip(CommitLeakAlert alert) => string.Format(
        CultureInfo.InvariantCulture,
        "[{0}] {1} (PID {2}, {3})\n" +
        "Commit: {4:F1} MB  |  RAM WS: {5:F1} MB\n" +
        "5m Δ: {6:+#0.0;-#0.0;0.0} MB  |  15m Δ: {7:+#0.0;-#0.0;0.0} MB  |  Session Δ: {8:+#0.0;-#0.0;0.0} MB\n" +
        "Est. Rate: +{9:F0} MB/hr  |  Sustained Growth Samples: {10}\n" +
        "Reason: {11}",
        alert.Severity,
        alert.ProcessName,
        alert.ProcessId,
        alert.Role,
        alert.CurrentCommitMb,
        alert.WorkingSetMb,
        alert.Delta5mMb,
        alert.Delta15mMb,
        alert.DeltaSinceStartMb,
        alert.EstimatedLeakMbPerHour,
        alert.ConsecutiveGrowthIntervals,
        alert.Reason);

    private static string FormatProposalTooltip(ProposedPolicyAction prop) => string.Format(
        CultureInfo.InvariantCulture,
        "{0} (PID {1}, {2})  •  Profile: {3}\n" +
        "Action: {4}  |  Commit: {5:F1} MB  |  RAM WS: {6:F1} MB\n" +
        "Eligible for Auto: {7}  |  Requires Confirmation: {8}\n" +
        "Reason: {9}",
        prop.Target.ProcessName,
        prop.Target.ProcessId,
        prop.Target.Role,
        prop.ProfileId,
        prop.ActionKind,
        prop.Target.PrivateCommitMb,
        prop.Target.WorkingSetMb,
        prop.EligibleForAuto ? "Yes" : "No",
        prop.RequiresConfirmation ? "Yes" : "No",
        prop.Reason);

    private static string FormatProfileTooltip(EditableProfileVm prof)
    {
        string procs = string.IsNullOrWhiteSpace(prof.ProcessNamesCsv) ? "(Catch-all for unmatched processes)" : prof.ProcessNamesCsv;
        string flags = string.IsNullOrWhiteSpace(prof.DietFlagsJoined) ? "(None)" : prof.DietFlagsJoined;
        string baseline = string.IsNullOrWhiteSpace(prof.BaselineDetail) ? prof.BaselineSummary : prof.BaselineDetail;
        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}  [{1}]  ({2})\n" +
            "Processes: {3}\n" +
            "Policy: {4}  |  Threshold: {5:F0} MB  |  Idle >= {6}m  |  Cooldown: {7}m  |  Daily Cap: {8}\n" +
            "Auto GPU Helper: {9}  |  Auto Utility Helper: {10}  |  Job Cap: {11} MB\n" +
            "Diet Flags: {12}\n" +
            "Learned Baseline: {13}",
            prof.DisplayName,
            prof.Id,
            prof.StatusDisplay,
            procs,
            prof.Mode,
            prof.HelperRecycleThresholdMb,
            prof.MinIdleMinutes,
            prof.CooldownMinutes,
            prof.DailyActionCap,
            prof.AllowAutoGpuHelper ? "Allowed" : "No",
            prof.AllowAutoUtilityHelper ? "Allowed" : "No",
            prof.JobCommitCeilingMb,
            flags,
            baseline);
    }

    private static string FormatActionTooltip(CommitActionResult act)
    {
        var sb = new StringBuilder();
        sb.AppendFormat(
            CultureInfo.InvariantCulture,
            "[{0}] {1} — {2} ({3})\n",
            act.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            act.ActionName,
            act.Success ? "SUCCESS" : "FAILED / BLOCKED",
            act.DryRun ? "DRY-RUN" : "LIVE");
        sb.AppendFormat(
            CultureInfo.InvariantCulture,
            "Target: {0} (PID {1}, {2})",
            act.TargetProcessName,
            act.TargetProcessId,
            act.TargetRole);
        if (act.RespawnedProcessId is int respawnPid)
        {
            sb.AppendFormat(CultureInfo.InvariantCulture, "  ->  Respawned PID {0}", respawnPid);
        }
        sb.AppendLine();
        sb.AppendFormat(
            CultureInfo.InvariantCulture,
            "Commit: {0:F1} MB -> {1:F1} MB (Saved {2:F1} MB)\n",
            act.CommitBeforeMb,
            act.CommitAfterMb,
            act.SavedMb);
        sb.Append("Message: ").Append(act.Message);
        return sb.ToString();
    }

    private static string Truncate(string text, int maxLength) =>
        text.Length <= maxLength ? text : text[..maxLength] + "...";
}
