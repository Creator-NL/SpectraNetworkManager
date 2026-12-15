using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Built-in M11 self-test runner and zero-secret diagnostics bundle exporter (zip)
/// used by both Probe CLI and Desktop App.
/// </summary>
public sealed class CommitDiagnosticsService
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly ICommitSystemReader _system;
    private readonly IProcessTreeProvider _tree;
    private readonly ICommitScanner _scanner;
    private readonly IUserActivityMonitor _activity;
    private readonly IActionLogger _logger;

    public CommitDiagnosticsService(
        ICommitSystemReader system,
        IProcessTreeProvider tree,
        ICommitScanner scanner,
        IUserActivityMonitor activity,
        IActionLogger logger)
    {
        _system = system ?? throw new ArgumentNullException(nameof(system));
        _tree = tree ?? throw new ArgumentNullException(nameof(tree));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _activity = activity ?? throw new ArgumentNullException(nameof(activity));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task<IReadOnlyList<SelfTestCheckResult>> RunSelfTestAsync(CancellationToken ct = default)
    {
        var results = new List<SelfTestCheckResult>();

        // 1. System summary
        try
        {
            CommitSystemSummary sys = _system.Read();
            bool ok = sys.CommitLimitBytes > 0 && sys.PhysicalTotalBytes > 0 && sys.PageSizeBytes >= 4096;
            results.Add(new SelfTestCheckResult(
                "System Summary (GetPerformanceInfo)",
                ok,
                $"Commit {sys.CommitTotalBytes / 1073741824.0:F2}/{sys.CommitLimitBytes / 1073741824.0:F2} GB ({sys.CommitUsedPercent:F1}%), PageSize={sys.PageSizeBytes}B"));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("System Summary (GetPerformanceInfo)", false, ex.Message));
        }

        // 2. Toolhelp32 + Process count sanity
        IReadOnlyList<ProcessWorkerNode> allNodes = Array.Empty<ProcessWorkerNode>();
        try
        {
            allNodes = _tree.Snapshot();
            int osCount = Process.GetProcesses().Length;
            int diff = Math.Abs(allNodes.Count - osCount);
            int minExpected = osCount >= 10 ? 10 : Math.Max(1, osCount - 1);
            bool ok = allNodes.Count >= minExpected && diff <= Math.Max(15, osCount / 5);
            results.Add(new SelfTestCheckResult(
                "Toolhelp32 All-Process Inventory",
                ok,
                $"Enumerated {allNodes.Count} nodes vs OS GetProcesses()={osCount} (diff={diff})."));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Toolhelp32 All-Process Inventory", false, ex.Message));
        }

        // 3. Own process identity + cmdline readability
        try
        {
            int selfPid = Environment.ProcessId;
            bool found = _tree.TryReadProcessSnapshot(selfPid, out ProcessWorkerNode? selfNode) && selfNode is not null;
            bool ok = found && selfNode!.StartTimeUtc > new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc)
                            && !string.IsNullOrWhiteSpace(selfNode.ExecutablePath);
            results.Add(new SelfTestCheckResult(
                "Own Process Identity & NtQuery Cmdline",
                ok,
                found
                    ? $"PID {selfPid}, Path={Path.GetFileName(selfNode!.ExecutablePath)}, Role={selfNode.Role}, Private={selfNode.PrivateCommitMb:F1} MB"
                    : "Current PID not returned by TryReadProcessSnapshot."));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Own Process Identity & NtQuery Cmdline", false, ex.Message));
        }

        // 4. Safety rules refusal checks
        bool safetyOk = !SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, "lsass").Allowed
                        && !SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, "SpectraCommitManager").Allowed
                        && !SafetyRules.EvaluateRecycle(WorkerRole.Utility, "Discord", "audio.mojom.AudioService").Allowed
                        && !SafetyRules.EvaluateRecycle(WorkerRole.Utility, "EasyAntiCheat").Allowed
                        && SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, "Discord").Allowed;
        results.Add(new SelfTestCheckResult(
            "SafetyRules Protected / Audio / AntiCheat Guard",
            safetyOk,
            safetyOk ? "OS, Spectra hosts, audio utility, and anti-cheat all refused cleanly." : "Safety rule mismatch."));

        // 5. Commit X-Ray on own process
        try
        {
            CommitXRayReport xray = await _scanner.ScanAsync(Environment.ProcessId, includeZeroPageScan: false, cancellationToken: ct).ConfigureAwait(false);
            bool ok = xray.Succeeded && xray.TotalPrivateCommitBytes > 0 && xray.HotResidentPrivateBytes > 0 && xray.TopRegions.Count > 0;
            results.Add(new SelfTestCheckResult(
                "Commit X-Ray (VirtualQueryEx + QueryWorkingSetEx)",
                ok,
                $"Private={xray.TotalPrivateCommitBytes / 1048576.0:F1} MB, Hot={xray.HotResidentPrivateBytes / 1048576.0:F1} MB, Regions={xray.PrivateRegionCount}, Time={xray.ScanDurationMs:F0}ms"));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Commit X-Ray", false, ex.Message));
        }

        // 6. Opt-in Resident Zero-Page Scan
        try
        {
            CommitXRayReport zeroReport = await _scanner.ScanAsync(
                Environment.ProcessId,
                includeZeroPageScan: true,
                maxZeroScanBytes: 4UL * 1024 * 1024,
                cancellationToken: ct).ConfigureAwait(false);
            bool ok = zeroReport.ZeroPageScanExecuted && zeroReport.EstimatedZeroWastedBytes.HasValue;
            results.Add(new SelfTestCheckResult(
                "Opt-In Resident Zero-Page Scan (4 MB cap)",
                ok,
                $"ZeroWasted={(zeroReport.EstimatedZeroWastedBytes ?? 0) / 1048576.0:F2} MB, Capped={zeroReport.ZeroPageScanCapped}, Time={zeroReport.ScanDurationMs:F0}ms"));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Opt-In Resident Zero-Page Scan", false, ex.Message));
        }

        // 7. Native Handle Leak Check across 3 iterations
        try
        {
            int selfPid = Environment.ProcessId;
            GC.Collect();
            GC.WaitForPendingFinalizers();
            int handlesBefore = Process.GetCurrentProcess().HandleCount;

            for (int i = 0; i < 3; i++)
            {
                _ = _tree.Snapshot(["svchost"]);
                _ = await _scanner.ScanAsync(selfPid, false, cancellationToken: ct).ConfigureAwait(false);
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
            int handlesAfter = Process.GetCurrentProcess().HandleCount;
            int delta = handlesAfter - handlesBefore;
            bool ok = delta <= 25; // Allow CLR worker pool jitter while catching raw handle leaks immediately
            results.Add(new SelfTestCheckResult(
                "Handle Leak Check (3x Snapshot + X-Ray)",
                ok,
                $"Handles before={handlesBefore}, after={handlesAfter} (delta={delta:+#;-#;0})."));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Handle Leak Check", false, ex.Message));
        }

        // 8. User Activity / Audio / Fullscreen Detection
        try
        {
            TimeSpan idle = _activity.GetUserIdleDuration();
            bool fs = _activity.IsFullscreenOrGameActive();
            IReadOnlyCollection<string> audio = _activity.GetActiveAudioProcessNames();
            results.Add(new SelfTestCheckResult(
                "Idle, Fullscreen & Core Audio Session Monitors",
                true,
                $"Idle={idle.TotalSeconds:F1}s, Fullscreen={fs}, ActiveAudioApps=[{string.Join(", ", audio)}]"));
        }
        catch (Exception ex)
        {
            results.Add(new SelfTestCheckResult("Idle, Fullscreen & Core Audio Session Monitors", false, ex.Message));
        }

        return results;
    }

    public Task<string> ExportDiagnosticBundleAsync(
        string? outputZipPath = null,
        LeakRadar? radar = null,
        CommitSettings? settings = null,
        CancellationToken ct = default) =>
        ExportDiagnosticBundleAsync(outputZipPath, radar, settings, profiles: null, observations: null, ct);

    public async Task<string> ExportDiagnosticBundleAsync(
        string? outputZipPath,
        LeakRadar? radar,
        CommitSettings? settings,
        ProfileCatalog? profiles,
        ProfileObservationStore? observations,
        CancellationToken ct = default)
    {
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string zipPath = string.IsNullOrWhiteSpace(outputZipPath)
            ? Path.Combine(CommitStoragePaths.ReportsDirectory, $"spectra-commit-bundle-{stamp}.zip")
            : outputZipPath;

        string stageDir = Path.Combine(Path.GetTempPath(), $"scm-bundle-{Guid.NewGuid():N}");
        Directory.CreateDirectory(stageDir);

        try
        {
            CommitSystemSummary sys = _system.Read();
            IReadOnlyList<ProcessWorkerNode> nodes = _tree.Snapshot().OrderByDescending(n => n.PrivateCommitMb).ToList();
            IReadOnlyList<SelfTestCheckResult> selfTest = await RunSelfTestAsync(ct).ConfigureAwait(false);

            File.WriteAllText(Path.Combine(stageDir, "system-summary.json"), JsonSerializer.Serialize(sys, JsonOpts));

            var csv = new StringBuilder();
            csv.AppendLine("PID,ParentPID,Name,Role,UtilitySubType,ProfileId,PrivateCommitMB,WorkingSetMB,NotResidentApproxMB,StartTimeUtc,RecycleAllowed,RecycleNote");
            foreach (ProcessWorkerNode n in nodes)
            {
                csv.AppendLine(string.Format(
                    CultureInfo.InvariantCulture,
                    "{0},{1},\"{2}\",{3},\"{4}\",\"{5}\",{6:F2},{7:F2},{8:F2},{9:O},{10},\"{11}\"",
                    n.ProcessId, n.ParentProcessId, EscapeCsv(n.ProcessName), n.Role, EscapeCsv(n.UtilitySubType),
                    EscapeCsv(n.ProfileId), n.PrivateCommitMb, n.WorkingSetMb, n.NotResidentApproxMb,
                    n.StartTimeUtc, !n.IsProtectedFromRecycle, EscapeCsv(n.RecycleNote)));
            }
            File.WriteAllText(Path.Combine(stageDir, "process-snapshot.csv"), csv.ToString());

            // Top 5 heavy non-protected processes X-Ray
            var xrayMd = new StringBuilder();
            xrayMd.AppendLine(CultureInfo.InvariantCulture, $"# Top 5 Commit Consumers X-Ray ({DateTime.Now:yyyy-MM-dd HH:mm:ss})");
            foreach (ProcessWorkerNode top in nodes.Where(n => n.ProcessId > 4 && !n.IsSystemProtected && !n.IsAntiCheat).Take(5))
            {
                CommitXRayReport r = await _scanner.ScanAsync(top.ProcessId, false, cancellationToken: ct).ConfigureAwait(false);
                xrayMd.AppendLine();
                xrayMd.AppendLine(CultureInfo.InvariantCulture, $"## {top.ProcessName} (PID {top.ProcessId}, {top.Role}, CmdLen={top.CommandLine.Length})");
                if (!r.Succeeded && r.TotalPrivateCommitBytes == 0)
                {
                    xrayMd.AppendLine(CultureInfo.InvariantCulture, $"- X-Ray unavailable: {r.ErrorMessage}");
                    continue;
                }
                xrayMd.AppendLine(CultureInfo.InvariantCulture, $"- Private Commit: {r.TotalPrivateCommitBytes / 1048576.0:F1} MB (Hot RAM: {r.HotResidentPrivateBytes / 1048576.0:F1} MB, Not-resident: {r.NotResidentPrivateBytes / 1048576.0:F1} MB)");
                xrayMd.AppendLine(CultureInfo.InvariantCulture, $"- Mapped: {r.MappedCommitBytes / 1048576.0:F1} MB | Image: {r.ImageCommitBytes / 1048576.0:F1} MB | Regions: {r.PrivateRegionCount}");
                foreach (MemoryRegionItem reg in r.TopRegions.Take(5))
                {
                    xrayMd.AppendLine(CultureInfo.InvariantCulture, $"  - `0x{reg.BaseAddress:X12}` {reg.SizeMb:F1} MB `{reg.Protection}` Hot={reg.ResidentBytes / 1048576.0:F1} MB Cold={reg.NotResidentBytes / 1048576.0:F1} MB");
                }
            }
            File.WriteAllText(Path.Combine(stageDir, "xray-top5.md"), xrayMd.ToString());

            var stSb = new StringBuilder();
            foreach (SelfTestCheckResult c in selfTest)
            {
                stSb.AppendLine(CultureInfo.InvariantCulture, $"[{(c.Passed ? "PASS" : "FAIL")}] {c.Name} :: {c.Detail}");
            }
            File.WriteAllText(Path.Combine(stageDir, "selftest.txt"), stSb.ToString());

            if (radar is not null && settings is not null)
            {
                File.WriteAllText(Path.Combine(stageDir, "leak-alerts.json"), JsonSerializer.Serialize(radar.EvaluateAlerts(settings), JsonOpts));
            }

            if (settings is not null)
            {
                File.WriteAllText(Path.Combine(stageDir, "settings.json"), JsonSerializer.Serialize(settings, JsonOpts));
            }

            File.WriteAllText(Path.Combine(stageDir, "recent-actions.json"), JsonSerializer.Serialize(_logger.ReadRecent(200), JsonOpts));

            if (profiles is not null)
            {
                File.WriteAllText(Path.Combine(stageDir, "profiles.json"), JsonSerializer.Serialize(profiles.Profiles, JsonOpts));
            }
            else if (File.Exists(CommitStoragePaths.ProfilesPath))
            {
                File.Copy(CommitStoragePaths.ProfilesPath, Path.Combine(stageDir, "profiles.json"), overwrite: true);
            }

            if (observations is not null)
            {
                observations.FlushIfDirty(force: true);
                var obsList = observations.SnapshotAll().Values
                    .OrderBy(o => o.ProfileId, StringComparer.OrdinalIgnoreCase)
                    .ToList();
                File.WriteAllText(Path.Combine(stageDir, "observations.json"), JsonSerializer.Serialize(obsList, JsonOpts));
            }
            else if (File.Exists(CommitStoragePaths.ObservationsPath))
            {
                File.Copy(CommitStoragePaths.ObservationsPath, Path.Combine(stageDir, "observations.json"), overwrite: true);
            }

            string? outDir = Path.GetDirectoryName(zipPath);
            if (!string.IsNullOrEmpty(outDir)) Directory.CreateDirectory(outDir);
            if (File.Exists(zipPath)) File.Delete(zipPath);

            ZipFile.CreateFromDirectory(stageDir, zipPath, CompressionLevel.Optimal, includeBaseDirectory: false);
            return zipPath;
        }
        finally
        {
            try { Directory.Delete(stageDir, recursive: true); } catch { }
        }
    }

    private static string EscapeCsv(string? val) => (val ?? string.Empty).Replace("\"", "\"\"");
}
