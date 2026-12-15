using System.Globalization;
using System.Text;
using System.Text.Json;
using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

public sealed record SpectraGravityLocalStatus(
    bool IsOnline,
    bool IsLoaded = false,
    bool IsStandby = false,
    string StandbyModel = "",
    string ModelName = "",
    int AvailableModelCount = 0);

public sealed record CommitAiAdviceResult(
    bool IsAiGenerated,
    string EngineUsed,
    string DiagnosisText);

/// <summary>
/// Loopback-only advisor connecting to Biohazard Corp's local SpectraGravity AI Core (http://127.0.0.1:8080)
/// with deterministic offline fallback. Zero external internet calls, zero API keys.
/// </summary>
public sealed class CommitAiAdvisor
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(45) };

    public string EndpointUrl { get; }

    public CommitAiAdvisor(string endpointUrl = "http://127.0.0.1:8080")
    {
        EndpointUrl = string.IsNullOrWhiteSpace(endpointUrl)
            ? "http://127.0.0.1:8080"
            : endpointUrl.Trim().TrimEnd('/');
    }

    public async Task<SpectraGravityLocalStatus> GetStatusAsync(CancellationToken ct = default)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(1400));

            using var resp = await Http.GetAsync(new Uri($"{EndpointUrl}/api/spectra/status"), cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return new SpectraGravityLocalStatus(false);

            string json = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;

            bool isLoaded = root.TryGetProperty("isLoaded", out JsonElement il) && il.ValueKind == JsonValueKind.True;
            bool isStandby = root.TryGetProperty("isStandby", out JsonElement ist) && ist.ValueKind == JsonValueKind.True;
            string standby = NormalizeModelName(root.TryGetProperty("standbyModel", out JsonElement sm) ? sm.GetString() : null);
            string model = NormalizeModelName(root.TryGetProperty("modelName", out JsonElement mn) ? mn.GetString() : null);

            int availableCount = 0;
            if (!isLoaded && !isStandby && string.IsNullOrEmpty(model) && string.IsNullOrEmpty(standby))
            {
                availableCount = await TryGetAvailableModelCountAsync(cts.Token).ConfigureAwait(false);
            }

            return new SpectraGravityLocalStatus(true, isLoaded, isStandby, standby, model, availableCount);
        }
        catch
        {
            return new SpectraGravityLocalStatus(false);
        }
    }

    private async Task<int> TryGetAvailableModelCountAsync(CancellationToken ct)
    {
        try
        {
            using var resp = await Http.GetAsync(new Uri($"{EndpointUrl}/api/spectra/models"), ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return 0;

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("models", out JsonElement arr) && arr.ValueKind == JsonValueKind.Array)
            {
                return arr.GetArrayLength();
            }
        }
        catch
        {
            // Optional metadata check; ignore failures.
        }

        return 0;
    }

    /// <summary>Treats SpectraGravity's sentinel strings ("None", "Offline") as an empty model name.</summary>
    public static string NormalizeModelName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string trimmed = raw.Trim();
        return string.Equals(trimmed, "None", StringComparison.OrdinalIgnoreCase) ||
               string.Equals(trimmed, "Offline", StringComparison.OrdinalIgnoreCase)
            ? string.Empty
            : trimmed;
    }

    public Task<CommitAiAdviceResult> AnalyzeProcessCommitAsync(
        ProcessWorkerNode node,
        CommitXRayReport? xRay,
        CommitSystemSummary sys,
        IReadOnlyList<CommitLeakAlert> alerts,
        CancellationToken ct = default) =>
        AnalyzeProcessCommitAsync(node, xRay, sys, alerts, observation: null, ct);

    public async Task<CommitAiAdviceResult> AnalyzeProcessCommitAsync(
        ProcessWorkerNode node,
        CommitXRayReport? xRay,
        CommitSystemSummary sys,
        IReadOnlyList<CommitLeakAlert> alerts,
        ProfileObservation? observation,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(sys);
        ArgumentNullException.ThrowIfNull(alerts);

        CommitAiAdviceResult fallback = BuildDeterministicDiagnosis(node, xRay, sys, alerts, observation);

        string sysPrompt = """
You are Spectra AI inside SpectraCommitManager, a Windows virtual memory engineer.
Remember: Virtual Commit is a virtual-memory promise (RAM + pagefile). External tools never force-decommit memory (`VirtualFreeEx`).
Give a crisp 3-bullet answer:
1. Cause: what the Commit vs Working Set vs Hot/Cold X-Ray breakdown indicates.
2. Urgency: whether system Commit Headroom makes this safe accounting or real pressure.
3. Safe Fix: whether manual GPU/utility helper recycle, Commit Diet V8 flags, or in-app settings apply.
""";

        string sanitizedName = SanitizeAscii(node.ProcessName, 64);
        string sanitizedSub = SanitizeAscii(node.UtilitySubType, 64);
        var userSb = new StringBuilder();
        userSb.AppendLine(CultureInfo.InvariantCulture, $"Process: {sanitizedName} (PID {node.ProcessId}, PPID {node.ParentProcessId})");
        userSb.AppendLine(CultureInfo.InvariantCulture, $"Role: {node.Role}, SubType: {sanitizedSub}, Protected={node.IsProtectedFromRecycle}, ManualOnly={node.IsManualOnlyRecycle}");
        userSb.AppendLine(CultureInfo.InvariantCulture, $"Private Commit: {node.PrivateCommitMb:F1} MB | Working Set: {node.WorkingSetMb:F1} MB | Delta15m: {node.CommitDelta15mMb:F1} MB | LeakRate: {node.LeakMbPerHour:F0} MB/hr");
        userSb.AppendLine(CultureInfo.InvariantCulture, $"System Commit: {sys.CommitTotalBytes / 1073741824.0:F2}/{sys.CommitLimitBytes / 1073741824.0:F2} GB ({sys.CommitUsedPercent:F1}%), Headroom: {sys.CommitHeadroomBytes / 1073741824.0:F2} GB");

        if (observation is { TickSampleCount: > 0 })
        {
            userSb.AppendLine(CultureInfo.InvariantCulture,
                $"Learned App Baseline ({observation.TickSampleCount} ticks): Helper mean={observation.HelperCommitMeanMb:F1} MB (stddev={observation.HelperStdDevMb:F1} MB), Helper peak={observation.HelperPeakMb:F1} MB, Root peak={observation.RootPeakMb:F1} MB");
        }

        if (xRay is not null && xRay.Succeeded)
        {
            userSb.AppendLine(CultureInfo.InvariantCulture, $"X-Ray: Hot RAM={xRay.HotResidentPrivateBytes / 1048576.0:F1} MB, Not-Resident={xRay.NotResidentPrivateBytes / 1048576.0:F1} MB, Mapped={xRay.MappedCommitBytes / 1048576.0:F1} MB, Regions={xRay.PrivateRegionCount}");
            if (xRay.ZeroPageScanExecuted)
                userSb.AppendLine(CultureInfo.InvariantCulture, $"Zero-Pages Wasted (resident cap): {(xRay.EstimatedZeroWastedBytes ?? 0) / 1048576.0:F2} MB");
            foreach (MemoryRegionItem reg in xRay.TopRegions.Take(5))
            {
                userSb.AppendLine(CultureInfo.InvariantCulture, $"  Region {reg.SizeMb:F1} MB {reg.Protection}: Hot={reg.ResidentBytes / 1048576.0:F1} MB, Cold={reg.NotResidentBytes / 1048576.0:F1} MB");
            }
        }

        CommitLeakAlert? matchingAlert = alerts.FirstOrDefault(a => a.ProcessId == node.ProcessId);
        if (matchingAlert is not null)
        {
            userSb.AppendLine(CultureInfo.InvariantCulture, $"Leak Radar Alert [{matchingAlert.Severity}]: {matchingAlert.Reason}");
        }

        return await QuerySpectraGravityChatAsync(sysPrompt, userSb.ToString(), fallback, ct).ConfigureAwait(false);
    }

    public async Task<CommitAiAdviceResult> AnalyzeProfileBaselineAsync(
        AppProfile profile,
        ProfileObservation? observation,
        ProfileRecommendation recommendation,
        CommitSystemSummary sys,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(recommendation);
        ArgumentNullException.ThrowIfNull(sys);

        CommitAiAdviceResult fallback = BuildDeterministicProfileAdvice(profile, observation, recommendation, sys);

        string sysPrompt = """
You are Spectra AI inside SpectraCommitManager, tuning a per-app Windows virtual commit profile from collected Observe telemetry.
Give a crisp 3-bullet recommendation:
1. Baseline Verdict: interpret steady helper mean/stddev vs peak & cold ratio.
2. Recommended Settings: state concrete MIN COMMIT MB threshold and PolicyMode (Observe vs ProposeNotify vs Auto, or Ignore if no recyclable helpers).
3. Diet / Safety Note: mention whether Chromium/V8 Diet flags apply or why root/audio guards protect this app.
""";

        var userSb = new StringBuilder();
        userSb.AppendLine(CultureInfo.InvariantCulture, $"App Profile: {SanitizeAscii(profile.DisplayName, 64)} [{SanitizeAscii(profile.Id, 64)}]");
        userSb.AppendLine(CultureInfo.InvariantCulture, $"Current Policy: Mode={profile.Mode}, MinCommit={profile.HelperRecycleThresholdMb:F0} MB, Idle={profile.MinIdleMinutes}m, Cooldown={profile.CooldownMinutes}m, Cap={profile.DailyActionCap}, ChromiumBased={profile.IsChromiumBased}");
        userSb.AppendLine(CultureInfo.InvariantCulture, $"System Commit: {sys.CommitTotalBytes / 1073741824.0:F2}/{sys.CommitLimitBytes / 1073741824.0:F2} GB ({sys.CommitUsedPercent:F1}%)");
        if (observation is not null && observation.TickSampleCount > 0)
        {
            userSb.AppendLine(CultureInfo.InvariantCulture, $"Observed: {observation.TickSampleCount} ticks, {observation.HelperSampleCount} helper samples, MaxHelpers={observation.MaxRecyclableHelpers}, Roles=[{string.Join(", ", observation.ObservedRoles)}]");
            userSb.AppendLine(CultureInfo.InvariantCulture, $"Helper Stats: Mean={observation.HelperCommitMeanMb:F1} MB, StdDev={observation.HelperStdDevMb:F1} MB, Peak={observation.HelperPeakMb:F1} MB, ColdAvg={observation.HelperColdMeanMb:F1} MB, ExtremeSpikes={observation.ExtremeSpikeCount}, LeakAlerts={observation.LeakAlertCount}");
            userSb.AppendLine(CultureInfo.InvariantCulture, $"Family Stats: Mean={observation.FamilyCommitMeanMb:F1} MB (StdDev={observation.FamilyStdDevMb:F1} MB), Root Peak={observation.RootPeakMb:F1} MB, Family Peak={observation.FamilyPeakMb:F1} MB");
        }
        else
        {
            userSb.AppendLine("Observed: No baseline telemetry collected yet.");
        }
        userSb.AppendLine(CultureInfo.InvariantCulture, $"Statistical Baseline Recommendation: {recommendation.Reasoning}");

        return await QuerySpectraGravityChatAsync(sysPrompt, userSb.ToString(), fallback, ct).ConfigureAwait(false);
    }

    private async Task<CommitAiAdviceResult> QuerySpectraGravityChatAsync(
        string sysPrompt,
        string userPrompt,
        CommitAiAdviceResult fallback,
        CancellationToken ct)
    {
        SpectraGravityLocalStatus status = await GetStatusAsync(ct).ConfigureAwait(false);
        if (!status.IsOnline)
        {
            return fallback;
        }

        try
        {
            var payload = new
            {
                messages = new[]
                {
                    new { role = "system", content = sysPrompt },
                    new { role = "user", content = userPrompt },
                },
                temperature = 0.2,
                maxTokens = 512,
                stream = false,
                jsonFormat = false,
            };

            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await Http.PostAsync(new Uri($"{EndpointUrl}/api/spectra/chat"), content, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return fallback;

            string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            string? reply = null;
            if (doc.RootElement.TryGetProperty("content", out JsonElement cp))
                reply = cp.GetString();
            else if (doc.RootElement.TryGetProperty("message", out JsonElement mp) && mp.TryGetProperty("content", out JsonElement ncp))
                reply = ncp.GetString();

            if (!string.IsNullOrWhiteSpace(reply) &&
                !reply.StartsWith("[SpectraGravity] No AI model", StringComparison.OrdinalIgnoreCase))
            {
                string responseModel = doc.RootElement.TryGetProperty("model", out JsonElement rm) ? NormalizeModelName(rm.GetString()) : string.Empty;
                string modelLabel = !string.IsNullOrWhiteSpace(responseModel)
                    ? responseModel
                    : (!string.IsNullOrWhiteSpace(status.ModelName) ? status.ModelName : status.StandbyModel);
                return new CommitAiAdviceResult(
                    true,
                    $"SpectraGravity AI Core ({(string.IsNullOrWhiteSpace(modelLabel) ? "Local LLM" : modelLabel)})",
                    reply.Trim());
            }
        }
        catch
        {
            // Seamless fallback when SpectraGravity times out or is restarting
        }

        return fallback;
    }

    public static CommitAiAdviceResult BuildDeterministicProfileAdvice(
        AppProfile profile,
        ProfileObservation? observation,
        ProfileRecommendation recommendation,
        CommitSystemSummary sys)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentNullException.ThrowIfNull(recommendation);
        ArgumentNullException.ThrowIfNull(sys);

        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"🤖 Offline Profile Tuning Advice for {profile.DisplayName} [{profile.Id}]:");
        sb.AppendLine(CultureInfo.InvariantCulture, $"1. Baseline Verdict: {recommendation.Reasoning}");

        if (recommendation.RecommendedThresholdMb is double recMb)
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"2. Recommended Settings: Set MIN COMMIT MB = {recMb:F0} MB (currently {profile.HelperRecycleThresholdMb:F0} MB) and Policy Mode = {recommendation.SuggestedMode}.");
        }
        else
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"2. Recommended Settings: Keep Policy Mode = {recommendation.SuggestedMode} (no recyclable Chromium/Gecko helpers detected).");
        }

        string dietNote = profile.IsChromiumBased
            ? "Chromium/Electron Diet flags (--js-flags=--max-old-space-size=512, --disable-gpu-shader-disk-cache) apply cleanly if you want lower long-run commit."
            : (observation is not null && observation.ObservedRoles.Any(r => r is "Renderer" or "GpuHelper" or "Utility")
                ? "Gecko/multi-process helpers respect RootHost and audio-session protection; Renderer tabs stay manual-only."
                : "Native Win32/.NET process tree (never auto-killed); ProposeNotify acts as a safe commit monitor (X-Ray Inspect or Graceful Close) while Observe tracks baselines silently.");
        sb.AppendLine(CultureInfo.InvariantCulture, $"3. Safety & Diet Note: System commit is {sys.CommitUsedPercent:F1}%. {dietNote}");

        return new CommitAiAdviceResult(false, "Deterministic Profile Advisor (SpectraGravity Offline)", sb.ToString().TrimEnd());
    }

    public static CommitAiAdviceResult BuildDeterministicDiagnosis(
        ProcessWorkerNode node,
        CommitXRayReport? xRay,
        CommitSystemSummary sys,
        IReadOnlyList<CommitLeakAlert> alerts,
        ProfileObservation? observation = null)
    {
        ArgumentNullException.ThrowIfNull(node);
        ArgumentNullException.ThrowIfNull(sys);
        ArgumentNullException.ThrowIfNull(alerts);

        var sb = new StringBuilder();
        double coldRatio = node.PrivateCommitMb > 1.0 ? node.NotResidentApproxMb / node.PrivateCommitMb : 0;

        sb.AppendLine(CultureInfo.InvariantCulture, $"🤖 Offline Commit Diagnosis for {node.ProcessName} (PID {node.ProcessId}, {node.Role}):");

        if (xRay is not null && xRay.Succeeded)
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"1. Cause: {xRay.TotalPrivateCommitBytes / 1048576.0:F1} MB Private Commit = {xRay.HotResidentPrivateBytes / 1048576.0:F1} MB Hot RAM + {xRay.NotResidentPrivateBytes / 1048576.0:F1} MB paged/trimmed/never-touched across {xRay.PrivateRegionCount} private regions.");
        }
        else if (coldRatio >= 0.5 && node.PrivateCommitMb >= 250)
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"1. Cause: {node.PrivateCommitMb:F0} MB commit vs {node.WorkingSetMb:F0} MB resident indicates ~{node.NotResidentApproxMb:F0} MB of dormant/trimmed heap or untouched virtual reservations left behind after working-set trims.");
        }
        else
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"1. Cause: Holding {node.PrivateCommitMb:F0} MB Private Commit and {node.WorkingSetMb:F0} MB Working Set (15m delta: {node.CommitDelta15mMb:+#0.0;-#0.0;0.0} MB, leak slope: {node.LeakMbPerHour:F0} MB/hr).");
        }

        if (sys.HasHealthyHeadroom)
            sb.AppendLine(CultureInfo.InvariantCulture, $"2. Urgency: LOW — OS Commit is {sys.CommitUsedPercent:F1}% ({sys.CommitHeadroomBytes / 1073741824.0:F1} GB headroom). Virtual commit is accounting only unless pushing near limit.");
        else
            sb.AppendLine(CultureInfo.InvariantCulture, $"2. Urgency: HIGH — OS Commit is at {sys.CommitUsedPercent:F1}% ({sys.CommitHeadroomBytes / 1073741824.0:F1} GB left); trimming dormant bloat matters now.");

        RecycleDecision dec = SafetyRules.EvaluateRecycle(node.Role, node.ProcessName, node.UtilitySubType, node.AccessDenied);
        if (!dec.Allowed)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"3. Safe Fix: Protected ({dec.Reason}). To lower commit permanently without terminating it, launch the app family with Commit Diet V8 flags or disable Hardware Acceleration inside app settings.");
        }
        else if (dec.ManualOnly)
        {
            sb.AppendLine("3. Safe Fix: Renderer worker — safe for manual recycle when a single tab/view leaks commit (reloads that view cleanly), or cap renderer heap via Commit Diet Launcher (--js-flags=--max-old-space-size=512).");
        }
        else
        {
            sb.AppendLine("3. Safe Fix: Crash-recoverable helper — parent supervisor respawns a clean ~70 MB worker if recycled. Enable Propose-and-Notify or Auto policy with audio/game guards on.");
        }

        if (observation is { TickSampleCount: >= ProfileObservationStore.MinTicksForRecommendation, HelperSampleCount: > 0 })
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"4. Learned Baseline: Across {observation.TickSampleCount} ticks, helpers average {observation.HelperCommitMeanMb:F0} MB (peak {observation.HelperPeakMb:F0} MB).");
        }
        else if (observation is { TickSampleCount: >= ProfileObservationStore.MinTicksForRecommendation })
        {
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"4. Learned Baseline: Across {observation.TickSampleCount} ticks, native family peak is {observation.FamilyPeakMb:F0} MB (root peak {observation.RootPeakMb:F0} MB).");
        }

        return new CommitAiAdviceResult(false, "Deterministic Commit Advisor (SpectraGravity Offline)", sb.ToString().TrimEnd());
    }

    public static string? FindSpectraGravityExecutablePath() =>
        FindSpectraGravityExecutablePath(AppContext.BaseDirectory);

    public static string? FindSpectraGravityExecutablePath(string baseDirectory)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(baseDirectory))
        {
            candidates.Add(Path.Combine(baseDirectory, "SpectraGravity.App.exe"));
            candidates.Add(Path.Combine(baseDirectory, "SpectraGravity", "SpectraGravity.App.exe"));

            string devRelease = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "SpectraGravity.App", "bin", "Release", "net8.0-windows", "SpectraGravity.App.exe"));
            string devDebug = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "SpectraGravity.App", "bin", "Debug", "net8.0-windows", "SpectraGravity.App.exe"));
            candidates.Add(devRelease);
            candidates.Add(devDebug);
        }

        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SpectraNetworkManager", "SpectraGravity.App.exe"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SpectraGravity", "SpectraGravity.App.exe"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity", "SpectraGravity.App.exe"));

        return candidates.FirstOrDefault(File.Exists);
    }

    public static bool TryLaunchSpectraGravityApp(out string message)
    {
        string? exe = FindSpectraGravityExecutablePath();
        if (string.IsNullOrWhiteSpace(exe))
        {
            message = "SpectraGravity.App.exe was not found next to SpectraCommitManager or in Program Files / LocalAppData.";
            return false;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = exe,
                WorkingDirectory = Path.GetDirectoryName(exe) ?? string.Empty,
                UseShellExecute = true,
            })?.Dispose();
            message = exe;
            return true;
        }
        catch (Exception ex)
        {
            message = ex.Message;
            return false;
        }
    }

    private static string SanitizeAscii(string? raw, int maxLen)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var sb = new StringBuilder(Math.Min(raw.Length, maxLen));
        foreach (char c in raw)
        {
            if (char.IsControl(c)) continue;
            sb.Append(c);
            if (sb.Length >= maxLen) break;
        }
        return sb.ToString().Trim();
    }
}
