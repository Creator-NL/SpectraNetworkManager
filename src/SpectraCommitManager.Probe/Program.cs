// SpectraCommitManager.Probe - Read-only CLI measurement, self-test, and diagnostics bundler.
// Commands:
//   probe snapshot [--name all|discord[,chrome]] [--top 5]
//   probe watch [--name all|discord[,chrome]] [--minutes 15] [--interval 10]
//   probe selftest
//   probe bundle [--out path.zip]

using System.Globalization;
using System.Security.Principal;
using System.Text;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Core.Settings;
using SpectraCommitManager.Platform.Windows.Services;

CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;

string mode = "snapshot";
string names = "all";
int minutes = 15;
int intervalSec = 10;
int topN = 5;
string? outZip = null;

for (int i = 0; i < args.Length; i++)
{
    switch (args[i].ToLowerInvariant())
    {
        case "snapshot":
        case "watch":
        case "selftest":
        case "bundle":
            mode = args[i].ToLowerInvariant();
            break;
        case "--name" when i + 1 < args.Length:
            names = args[++i];
            break;
        case "--minutes" when i + 1 < args.Length:
            minutes = Math.Max(1, int.Parse(args[++i], CultureInfo.InvariantCulture));
            break;
        case "--interval" when i + 1 < args.Length:
            intervalSec = Math.Max(1, int.Parse(args[++i], CultureInfo.InvariantCulture));
            break;
        case "--top" when i + 1 < args.Length:
            topN = Math.Clamp(int.Parse(args[++i], CultureInfo.InvariantCulture), 1, 50);
            break;
        case "--out" when i + 1 < args.Length:
            outZip = args[++i];
            break;
        default:
            Console.WriteLine("Usage: probe [snapshot|watch|selftest|bundle] [--name all|discord[,chrome]] [--minutes N] [--interval SEC] [--top N] [--out FILE]");
            return 1;
    }
}

string[]? filter = string.Equals(names, "all", StringComparison.OrdinalIgnoreCase)
    ? null
    : names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

using (WindowsIdentity id = WindowsIdentity.GetCurrent())
{
    if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
    {
        Console.WriteLine("NOTE: running without elevation. Some protected/elevated process command lines & X-Ray scans may be inaccessible.");
    }
}

var settingsStore = new CommitSettingsStore();
var catalog = new ProfileCatalog();
var system = new WindowsCommitSystemReader();
var tree = new ProcessTreeAnalyzer(catalog);
var scanner = new WindowsCommitScanner();
var activity = new WindowsUserActivityMonitor();
var actionLogger = new JsonlActionLogger();
var diag = new CommitDiagnosticsService(system, tree, scanner, activity, actionLogger);

static string Gb(ulong bytes) => (bytes / 1073741824.0).ToString("F2", CultureInfo.InvariantCulture) + " GB";
static string Mb(ulong bytes) => (bytes / 1048576.0).ToString("F1", CultureInfo.InvariantCulture) + " MB";

if (mode == "selftest")
{
    Console.WriteLine("=== SpectraCommitManager Self-Test ===");
    IReadOnlyList<SelfTestCheckResult> checks = await diag.RunSelfTestAsync(cts.Token);
    int failed = 0;
    foreach (SelfTestCheckResult c in checks)
    {
        if (!c.Passed) failed++;
        Console.WriteLine(string.Format(CultureInfo.InvariantCulture, "[{0}] {1,-48} | {2}", c.Passed ? "PASS" : "FAIL", c.Name, c.Detail));
    }
    Console.WriteLine();
    Console.WriteLine(string.Format(CultureInfo.InvariantCulture, "Summary: {0} passed, {1} failed.", checks.Count - failed, failed));
    return failed == 0 ? 0 : 1;
}

if (mode == "bundle")
{
    Console.WriteLine("Generating diagnostics bundle (.zip)...");
    var radar = new LeakRadar();
    radar.Ingest(tree.Snapshot(filter), DateTime.UtcNow);
    string zip = await diag.ExportDiagnosticBundleAsync(outZip, radar, settingsStore.Settings, cts.Token);
    Console.WriteLine($"Bundle written to: {zip}");
    return 0;
}

string outDir = Path.Combine(Environment.CurrentDirectory, "reports");
Directory.CreateDirectory(outDir);
string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
var report = new StringBuilder();

void Line(string text = "")
{
    Console.WriteLine(text);
    report.AppendLine(text);
}

CommitSystemSummary sys = system.Read();
Line($"# SpectraCommitManager Probe ({mode}) - {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
Line($"Target Filter  : {(filter is null ? "ALL PROCESSES" : string.Join(", ", filter))}");
Line($"System Commit  : {Gb(sys.CommitTotalBytes)} / {Gb(sys.CommitLimitBytes)} ({sys.CommitUsedPercent:F1}%), Peak {Gb(sys.CommitPeakBytes)}, Headroom {Gb(sys.CommitHeadroomBytes)}");
Line($"Physical RAM   : {Gb(sys.PhysicalUsedBytes)} / {Gb(sys.PhysicalTotalBytes)}, MemCompression {Mb(sys.MemCompressionWorkingSetBytes)}");
Line();

if (mode == "snapshot")
{
    var nodes = tree.Snapshot(filter).OrderByDescending(n => n.PrivateCommitMb).ToList();
    Line($"Captured {nodes.Count} processes (top 40 by Private Commit):");
    Line("| PID | PPID | Name | Role | SubType | Private MB | WS MB | ~Cold MB | Policy |");
    Line("|---|---|---|---|---|---|---|---|---|");
    foreach (ProcessWorkerNode n in nodes.Take(40))
    {
        Line(string.Format(
            CultureInfo.InvariantCulture,
            "| {0} | {1} | {2} | {3} | {4} | {5:F1} | {6:F1} | {7:F1} | {8} |",
            n.ProcessId, n.ParentProcessId, n.ProcessName, n.Role,
            string.IsNullOrEmpty(n.UtilitySubType) ? "-" : n.UtilitySubType,
            n.PrivateCommitMb, n.WorkingSetMb, n.NotResidentApproxMb, n.RecycleNote));
    }

    Line();
    Line($"## Commit X-Ray (Top {topN} non-protected processes)");
    foreach (ProcessWorkerNode n in nodes.Where(x => x.ProcessId > 4 && !x.IsSystemProtected && !x.IsAntiCheat).Take(topN))
    {
        if (cts.IsCancellationRequested) break;
        CommitXRayReport r = await scanner.ScanAsync(n.ProcessId, includeZeroPageScan: false, cancellationToken: cts.Token);
        Line();
        Line($"### {n.ProcessName} PID {n.ProcessId} ({n.Role})");
        if (!r.Succeeded && r.TotalPrivateCommitBytes == 0)
        {
            Line($"X-Ray unavailable: {r.ErrorMessage}");
            continue;
        }
        Line(string.Format(
            CultureInfo.InvariantCulture,
            "Private={0} (Hot RAM={1}, Not-resident={2}), Mapped={3}, Image={4}, Regions={5}, Elapsed={6:F0}ms",
            Mb(r.TotalPrivateCommitBytes), Mb(r.HotResidentPrivateBytes), Mb(r.NotResidentPrivateBytes),
            Mb(r.MappedCommitBytes), Mb(r.ImageCommitBytes), r.PrivateRegionCount, r.ScanDurationMs));
        foreach (MemoryRegionItem reg in r.TopRegions.Take(5))
        {
            Line(string.Format(
                CultureInfo.InvariantCulture,
                "  0x{0:X12} {1,8:F1} MB  {2,-24}  Hot={3,7}  Cold={4,7}",
                reg.BaseAddress, reg.SizeMb, reg.Protection, Mb(reg.ResidentBytes), Mb(reg.NotResidentBytes)));
        }
    }

    string mdPath = Path.Combine(outDir, $"snapshot-{stamp}.md");
    await File.WriteAllTextAsync(mdPath, report.ToString(), cts.Token);
    Console.WriteLine();
    Console.WriteLine($"Snapshot report written to: {mdPath}");
    return 0;
}

// mode == "watch"
string csvPath = Path.Combine(outDir, $"watch-{stamp}.csv");
var csv = new StringBuilder();
csv.AppendLine("TimestampUtc,PID,Name,Role,PrivateCommitMB,WorkingSetMB,Delta15mMB,LeakMBPerHour");

var radarWatch = new LeakRadar();
DateTime endUtc = DateTime.UtcNow.AddMinutes(minutes);
int ticks = 0;

Console.WriteLine($"Watching {(filter is null ? "ALL processes" : string.Join(", ", filter))} for {minutes} min (interval {intervalSec}s)... Ctrl+C to stop early.");
while (DateTime.UtcNow < endUtc && !cts.IsCancellationRequested)
{
    ticks++;
    DateTime now = DateTime.UtcNow;
    IReadOnlyList<ProcessWorkerNode> sample = radarWatch.Ingest(tree.Snapshot(filter), now, settingsStore.Settings.RingBufferCapacity);

    foreach (ProcessWorkerNode n in sample.OrderByDescending(x => x.PrivateCommitMb).Take(25))
    {
        csv.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "{0:O},{1},\"{2}\",{3},{4:F2},{5:F2},{6:F2},{7:F1}",
            now, n.ProcessId, n.ProcessName, n.Role, n.PrivateCommitMb, n.WorkingSetMb, n.CommitDelta15mMb, n.LeakMbPerHour));
    }

    IReadOnlyList<CommitLeakAlert> alerts = radarWatch.EvaluateAlerts(settingsStore.Settings);
    CommitSystemSummary curSys = system.Read();
    Console.WriteLine(string.Format(
        CultureInfo.InvariantCulture,
        "[{0:HH:mm:ss}] Tick #{1}: SysCommit={2:F1}% ({3}) | Procs={4} | LeakAlerts={5}",
        DateTime.Now, ticks, curSys.CommitUsedPercent, Gb(curSys.CommitTotalBytes), sample.Count, alerts.Count));

    try
    {
        await Task.Delay(TimeSpan.FromSeconds(intervalSec), cts.Token);
    }
    catch (OperationCanceledException)
    {
        break;
    }
}

await File.WriteAllTextAsync(csvPath, csv.ToString(), CancellationToken.None);
IReadOnlyList<CommitLeakAlert> finalAlerts = radarWatch.EvaluateAlerts(settingsStore.Settings);
Line();
Line($"## Watch Summary ({ticks} ticks)");
if (finalAlerts.Count == 0)
{
    Line("No sustained commit leaks flagged.");
}
else
{
    foreach (CommitLeakAlert a in finalAlerts)
    {
        Line(string.Format(CultureInfo.InvariantCulture, "- [{0}] {1} (PID {2}, {3}): {4}", a.Severity, a.ProcessName, a.ProcessId, a.Role, a.Reason));
    }
}

string watchMdPath = Path.Combine(outDir, $"watch-summary-{stamp}.md");
await File.WriteAllTextAsync(watchMdPath, report.ToString(), CancellationToken.None);
Console.WriteLine($"Watch CSV: {csvPath}");
Console.WriteLine($"Watch Summary: {watchMdPath}");
return 0;
