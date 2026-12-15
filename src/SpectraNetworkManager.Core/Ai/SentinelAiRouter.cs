using System.Diagnostics;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Core.Ai;

public sealed record FastSentinelTriageResult(
    bool EscalateToBigBrother,
    int RiskScore,
    ThreatVerdict Verdict,
    bool NeedUserQuestion,
    string QuestionForUser,
    string Reason,
    bool IsAiGenerated,
    string ModelUsed);

public sealed record TieredModelResolution(
    string FastModel,
    bool FastModelAvailable,
    string DeepModel,
    bool DeepModelAvailable,
    bool ServiceOnline,
    string? LoadedServerModel);

public sealed record SentinelAiInspectionOutcome(
    SentinelTier HighestTier,
    FastSentinelTriageResult? FastTriage,
    InvestigationReport? DeepReport,
    string? QuestionForUser,
    string? FastModelUsed,
    string? DeepModelUsed);

public interface ISentinelAiBackend
{
    Task<SpectraGravityStatus> GetStatusAsync(CancellationToken ct = default);
    Task<IReadOnlyList<string>> GetAvailableModelsAsync(CancellationToken ct = default);
    Task<bool> ConfigureSleepAsync(bool enabled, int timeoutMinutes, CancellationToken ct = default);
    Task<bool> UnloadModelAsync(CancellationToken ct = default);
    Task<string?> GenerateChatCompletionAsync(string systemPrompt, string userPrompt, string? modelOverride, CancellationToken ct = default);
}

public sealed class SpectraGravityAiBackend : ISentinelAiBackend, IDisposable
{
    private readonly OllamaClient _ollama;
    private readonly HttpClient _http;
    private bool _disposed;

    public SpectraGravityAiBackend(OllamaClient ollama)
    {
        _ollama = ollama ?? throw new ArgumentNullException(nameof(ollama));
        _http = new HttpClient
        {
            BaseAddress = new Uri(_ollama.EndpointUrl.TrimEnd('/') + "/"),
            Timeout = TimeSpan.FromSeconds(30)
        };
    }

    public Task<SpectraGravityStatus> GetStatusAsync(CancellationToken ct = default) =>
        _ollama.GetStatusAsync(ct);

    public Task<IReadOnlyList<string>> GetAvailableModelsAsync(CancellationToken ct = default) =>
        _ollama.GetAvailableModelsAsync(ct);

    public Task<bool> ConfigureSleepAsync(bool enabled, int timeoutMinutes, CancellationToken ct = default) =>
        _ollama.ConfigureDynamicVramAsync(enabled, timeoutMinutes, ct);

    public async Task<bool> UnloadModelAsync(CancellationToken ct = default)
    {
        try
        {
            using var content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");
            using var resp = await _http.PostAsync("api/spectra/models/unload", content, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public Task<string?> GenerateChatCompletionAsync(string systemPrompt, string userPrompt, string? modelOverride, CancellationToken ct = default) =>
        _ollama.GenerateChatCompletionAsync(systemPrompt, userPrompt, modelOverride, ct);

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _http.Dispose();
    }
}

/// <summary>
/// Coordinates multi-model local AI inspection (1B Fast Sentinel -> 14B Big Brother)
/// with strict serialization around GPU VRAM swaps and automatic idle Sleep unload.
/// </summary>
public sealed class SentinelAiRouter : IDisposable
{
    private readonly ISentinelAiBackend _backend;
    private readonly Func<IReadOnlyList<string>> _diskModelDiscovery;
    private readonly SemaphoreSlim _modelGate = new(1, 1);
    private DateTimeOffset _lastInferenceUtc = DateTimeOffset.MinValue;
    private string? _lastActiveModel;
    private bool _modelPutToSleep;
    private bool _sleepSyncedOnline;
    private bool _disposed;

    public SentinelAiRouter(
        ISentinelAiBackend backend,
        Func<IReadOnlyList<string>>? diskModelDiscovery = null)
    {
        _backend = backend ?? throw new ArgumentNullException(nameof(backend));
        _diskModelDiscovery = diskModelDiscovery ?? (() => OllamaClient.DiscoverDiskGgufModels().Select(m => m.Name).ToArray());
    }

    /// <summary>
    /// Fires in real time whenever Sentinel wakes a GPU model, finishes 1B/14B thinking, or changes VRAM sleep state.
    /// </summary>
    public event Action<SentinelConsoleEntry>? ConsoleTraceEmitted;

    public DateTimeOffset LastInferenceUtc => _lastInferenceUtc;
    public bool IsModelSleeping => _modelPutToSleep || _lastInferenceUtc == DateTimeOffset.MinValue;

    /// <summary>
    /// Returns the remaining time before Sentinel unloads its last active model due to idle sleep,
    /// or null when already sleeping / disabled.
    /// </summary>
    public TimeSpan? GetRemainingIdleTime(DateTimeOffset nowUtc, int sleepTimeoutMinutes)
    {
        if (sleepTimeoutMinutes <= 0 || _modelPutToSleep || _lastInferenceUtc == DateTimeOffset.MinValue)
            return null;

        var remaining = TimeSpan.FromMinutes(sleepTimeoutMinutes) - (nowUtc - _lastInferenceUtc);
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    public async Task<SpectraGravityStatus?> TryGetServerStatusAsync(CancellationToken ct = default)
    {
        try
        {
            return await _backend.GetStatusAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    public async Task<TieredModelResolution> ResolveModelsAsync(
        string preferredFastModel,
        string preferredDeepModel,
        CancellationToken ct = default)
    {
        var allNames = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        SpectraGravityStatus? status = null;
        try
        {
            status = await _backend.GetStatusAsync(ct).ConfigureAwait(false);
            var serverModels = await _backend.GetAvailableModelsAsync(ct).ConfigureAwait(false);
            foreach (var m in serverModels)
            {
                if (!string.IsNullOrWhiteSpace(m) && seen.Add(m))
                    allNames.Add(m);
            }
        }
        catch { }

        try
        {
            foreach (var d in _diskModelDiscovery())
            {
                if (!string.IsNullOrWhiteSpace(d) && seen.Add(d))
                    allNames.Add(d);
            }
        }
        catch { }

        bool hasPrefFast = !string.IsNullOrWhiteSpace(preferredFastModel) &&
                           allNames.Any(m => m.Equals(preferredFastModel, StringComparison.OrdinalIgnoreCase));
        string? autoFast = hasPrefFast
            ? allNames.First(m => m.Equals(preferredFastModel, StringComparison.OrdinalIgnoreCase))
            : allNames.FirstOrDefault(IsFastSmallModelName);

        bool hasPrefDeep = !string.IsNullOrWhiteSpace(preferredDeepModel) &&
                           allNames.Any(m => m.Equals(preferredDeepModel, StringComparison.OrdinalIgnoreCase));
        string? autoDeep = hasPrefDeep
            ? allNames.First(m => m.Equals(preferredDeepModel, StringComparison.OrdinalIgnoreCase))
            : allNames.FirstOrDefault(m => !IsFastSmallModelName(m));

        // Never pick the exact same model twice unless no fast SLM exists
        if (!string.IsNullOrWhiteSpace(autoFast) &&
            !string.IsNullOrWhiteSpace(autoDeep) &&
            autoFast.Equals(autoDeep, StringComparison.OrdinalIgnoreCase) &&
            !IsFastSmallModelName(autoFast))
        {
            autoFast = null;
        }

        return new TieredModelResolution(
            FastModel: autoFast ?? preferredFastModel,
            FastModelAvailable: !string.IsNullOrWhiteSpace(autoFast),
            DeepModel: autoDeep ?? preferredDeepModel,
            DeepModelAvailable: !string.IsNullOrWhiteSpace(autoDeep),
            ServiceOnline: status?.IsOnline ?? false,
            LoadedServerModel: status is { IsLoaded: true } ? status.ModelName : null);
    }

    public async Task<SentinelAiInspectionOutcome> InspectWithMultiModelAsync(
        VerifiedProcessEvidence evidence,
        SentinelSettings settings,
        int deterministicFloor,
        IReadOnlyList<string> baselineDriftReasons,
        ProcessMemoryAnomalySnapshot? memory,
        string language = "English",
        string persona = "Balanced",
        string? customPersona = null,
        bool restrictToSmallModelOnly = false,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        ArgumentNullException.ThrowIfNull(settings);

        await _modelGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var resolution = await ResolveModelsAsync(settings.FastTriageModel, settings.DeepSpecialistModel, ct).ConfigureAwait(false);
            string memorySummary = memory?.FormatSummary() ?? "No abnormal virtual memory regions scanned.";

            FastSentinelTriageResult? fastResult = null;
            string? fastModelUsed = null;
            bool shouldEscalateToDeep = false;

            // If deterministic scoring already requires 14B Big Brother escalation and 14B is available,
            // go straight to 14B instead of loading 1B first only to immediately swap VRAM to 14B.
            // When restrictToSmallModelOnly (Minimal Mode 1B Only) is active, NEVER pre-escalate to 14B.
            bool preEscalatedByFloor = !restrictToSmallModelOnly &&
                                       deterministicFloor >= settings.FastTriageEscalationThreshold &&
                                       resolution.DeepModelAvailable;

            // Step 1: Run fast 1B Gatekeeper model if enabled (or explicitly allowed via 1B-only mode) & installed & service online & not pre-escalated
            bool fastStepAllowed = settings.MultiModelEscalationEnabled || restrictToSmallModelOnly;
            if (!preEscalatedByFloor && fastStepAllowed && resolution.FastModelAvailable && resolution.ServiceOnline)
            {
                string fastSys = PromptSanitizer.BuildFastSentinelSystemPrompt(language);
                string fastUsr = PromptSanitizer.BuildFastSentinelUserPrompt(evidence, baselineDriftReasons, memorySummary, language, deterministicFloor);

                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.AiWake,
                    Tier = SentinelTier.FastSlm1B,
                    ProcessName = evidence.ProcessName,
                    Pid = evidence.Pid,
                    ModelName = resolution.FastModel,
                    DeterministicFloor = deterministicFloor,
                    Headline = $"Waking 1B Gatekeeper ({resolution.FastModel}) for {evidence.ProcessName} (PID {evidence.Pid})",
                    ThoughtProcess = BuildWakeReasonText(evidence, baselineDriftReasons, memorySummary, deterministicFloor, settings.FastTriageEscalationThreshold, "1B triage required before baseline/escalation"),
                    RawPrompt = TruncateForConsole(fastUsr)
                });

                var swFast = Stopwatch.StartNew();
                string? rawFast = await _backend.GenerateChatCompletionAsync(fastSys, fastUsr, resolution.FastModel, ct).ConfigureAwait(false);
                swFast.Stop();

                if (!string.IsNullOrWhiteSpace(rawFast))
                {
                    fastResult = ParseFastSentinelTriage(rawFast, deterministicFloor, resolution.FastModel);
                    fastResult = ReconcileVerifiedEvidenceContradictions(fastResult, evidence, deterministicFloor, baselineDriftReasons, memory);
                    fastModelUsed = resolution.FastModel;
                    _lastInferenceUtc = DateTimeOffset.UtcNow;
                    _lastActiveModel = resolution.FastModel;
                    _modelPutToSleep = false;

                    shouldEscalateToDeep =
                        fastResult.EscalateToBigBrother ||
                        fastResult.NeedUserQuestion ||
                        fastResult.RiskScore >= settings.FastTriageEscalationThreshold ||
                        deterministicFloor >= settings.FastTriageEscalationThreshold;

                    EmitTrace(new SentinelConsoleEntry
                    {
                        Category = SentinelConsoleCategory.AiThinking1B,
                        Tier = SentinelTier.FastSlm1B,
                        ProcessName = evidence.ProcessName,
                        Pid = evidence.Pid,
                        ModelName = resolution.FastModel,
                        ElapsedSeconds = swFast.Elapsed.TotalSeconds,
                        DeterministicFloor = deterministicFloor,
                        FinalRiskScore = fastResult.RiskScore,
                        Headline = $"1B Gatekeeper completed in {swFast.Elapsed.TotalSeconds:F1}s -> Risk {fastResult.RiskScore}/100 ({fastResult.Verdict})",
                        ThoughtProcess = BuildFastThoughtProcess(fastResult, shouldEscalateToDeep, deterministicFloor),
                        RawPrompt = TruncateForConsole(fastUsr),
                        RawResponse = TruncateForConsole(rawFast)
                    });
                }
                else
                {
                    shouldEscalateToDeep = deterministicFloor >= settings.FastTriageEscalationThreshold;
                    EmitTrace(new SentinelConsoleEntry
                    {
                        Category = SentinelConsoleCategory.WarningOrError,
                        Tier = SentinelTier.DeterministicGatekeeper,
                        ProcessName = evidence.ProcessName,
                        Pid = evidence.Pid,
                        ModelName = resolution.FastModel,
                        ElapsedSeconds = swFast.Elapsed.TotalSeconds,
                        DeterministicFloor = deterministicFloor,
                        Headline = $"1B Gatekeeper returned no response after {swFast.Elapsed.TotalSeconds:F1}s (deterministic floor {deterministicFloor})",
                        ThoughtProcess = $"Escalating to 14B: {(shouldEscalateToDeep ? "Yes (floor >= threshold)" : "No (falling back to deterministic rule engine)")}."
                    });
                }
            }
            else
            {
                // Pre-escalated by deterministic floor, or 1B unavailable -> escalate on deterministic threshold
                // unless Minimal Mode (1B Only) strictly forbids loading the 14B model.
                shouldEscalateToDeep = !restrictToSmallModelOnly && deterministicFloor >= settings.FastTriageEscalationThreshold;
                if (restrictToSmallModelOnly && resolution.ServiceOnline && !resolution.FastModelAvailable)
                {
                    EmitTrace(new SentinelConsoleEntry
                    {
                        Category = SentinelConsoleCategory.FastPathSkip,
                        Tier = SentinelTier.DeterministicGatekeeper,
                        ProcessName = evidence.ProcessName,
                        Pid = evidence.Pid,
                        DeterministicFloor = deterministicFloor,
                        Headline = $"⚡ 1B Only Mode Skip (No 1B Model): {evidence.ProcessName} (PID {evidence.Pid})",
                        ThoughtProcess = "Minimal Mode (1B Small Model Only) is active, but no small (0.5B–4B) GGUF model was found; 14B Big Brother load blocked to protect GPU VRAM."
                    });
                }
            }

            // Step 2: Escalate to 14B Big Brother when required (blocked when restrictToSmallModelOnly is active)
            if (shouldEscalateToDeep && !restrictToSmallModelOnly && resolution.DeepModelAvailable && resolution.ServiceOnline)
            {
                // Enrich flags cleanly with baseline drift + memory summary so Big Brother sees full host context
                var augmentedFlags = new List<string>(evidence.SecurityFlags);
                if (memory is { IsSuspiciousMemory: true } && !augmentedFlags.Contains("UnbackedPrivateRwxMemory", StringComparer.OrdinalIgnoreCase))
                {
                    augmentedFlags.Add("UnbackedPrivateRwxMemory");
                }
                if (memory is { ScanSucceeded: true })
                {
                    string memTag = $"MemXray:{PromptSanitizer.Sanitize(memorySummary, 96)}";
                    if (!augmentedFlags.Contains(memTag, StringComparer.OrdinalIgnoreCase))
                        augmentedFlags.Add(memTag);
                }
                foreach (var d in baselineDriftReasons.Take(3))
                {
                    string tag = $"Drift:{PromptSanitizer.Sanitize(d, 72)}";
                    if (!augmentedFlags.Contains(tag, StringComparer.OrdinalIgnoreCase))
                        augmentedFlags.Add(tag);
                }

                var enrichedEvidence = evidence with { SecurityFlags = augmentedFlags };
                string sysPrompt = PromptSanitizer.BuildSystemPrompt(language, persona, customPersona);
                string usrPrompt = PromptSanitizer.BuildInvestigationUserPrompt(enrichedEvidence, language);

                string escWhy = preEscalatedByFloor
                    ? $"Pre-escalated directly to 14B (deterministic floor {deterministicFloor} >= {settings.FastTriageEscalationThreshold}; skipped 1B VRAM load)"
                    : fastResult is not null
                        ? $"1B escalated to 14B (1B Risk={fastResult.RiskScore}, EscalateFlag={fastResult.EscalateToBigBrother}, NeedQ={fastResult.NeedUserQuestion}, Reason: {fastResult.Reason})"
                        : $"Deterministic escalation (floor {deterministicFloor} >= {settings.FastTriageEscalationThreshold})";

                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.AiWake,
                    Tier = SentinelTier.DeepSpecialist14B,
                    ProcessName = evidence.ProcessName,
                    Pid = evidence.Pid,
                    ModelName = resolution.DeepModel,
                    DeterministicFloor = deterministicFloor,
                    Headline = $"Waking 14B Big Brother ({resolution.DeepModel}) for {evidence.ProcessName} (PID {evidence.Pid})",
                    ThoughtProcess = BuildWakeReasonText(enrichedEvidence, baselineDriftReasons, memorySummary, deterministicFloor, settings.FastTriageEscalationThreshold, escWhy),
                    RawPrompt = TruncateForConsole(usrPrompt)
                });

                var swDeep = Stopwatch.StartNew();
                string? rawDeep = await _backend.GenerateChatCompletionAsync(sysPrompt, usrPrompt, resolution.DeepModel, ct).ConfigureAwait(false);
                swDeep.Stop();

                if (!string.IsNullOrWhiteSpace(rawDeep))
                {
                    _lastInferenceUtc = DateTimeOffset.UtcNow;
                    _lastActiveModel = resolution.DeepModel;
                    _modelPutToSleep = false;

                    var deepReport = InvestigationValidator.ValidateAndNormalize(
                        rawDeep,
                        enrichedEvidence,
                        resolution.DeepModel,
                        language);

                    string? q = !string.IsNullOrWhiteSpace(fastResult?.QuestionForUser)
                        ? fastResult.QuestionForUser
                        : (deepReport.RiskScore >= settings.AskUserRiskThreshold ? deepReport.ExecutiveSummary : null);

                    EmitTrace(new SentinelConsoleEntry
                    {
                        Category = SentinelConsoleCategory.AiThinking14B,
                        Tier = SentinelTier.DeepSpecialist14B,
                        ProcessName = evidence.ProcessName,
                        Pid = evidence.Pid,
                        ModelName = resolution.DeepModel,
                        ElapsedSeconds = swDeep.Elapsed.TotalSeconds,
                        DeterministicFloor = deterministicFloor,
                        FinalRiskScore = deepReport.RiskScore,
                        Headline = $"14B Big Brother completed in {swDeep.Elapsed.TotalSeconds:F1}s -> Risk {deepReport.RiskScore}/100 ({deepReport.Verdict})",
                        ThoughtProcess = BuildDeepThoughtProcess(deepReport),
                        RawPrompt = TruncateForConsole(usrPrompt),
                        RawResponse = TruncateForConsole(rawDeep)
                    });

                    return new SentinelAiInspectionOutcome(
                        HighestTier: SentinelTier.DeepSpecialist14B,
                        FastTriage: fastResult,
                        DeepReport: deepReport,
                        QuestionForUser: q,
                        FastModelUsed: fastModelUsed,
                        DeepModelUsed: resolution.DeepModel);
                }

                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.WarningOrError,
                    Tier = SentinelTier.DeterministicGatekeeper,
                    ProcessName = evidence.ProcessName,
                    Pid = evidence.Pid,
                    ModelName = resolution.DeepModel,
                    ElapsedSeconds = swDeep.Elapsed.TotalSeconds,
                    DeterministicFloor = deterministicFloor,
                    Headline = $"14B Big Brother returned no response after {swDeep.Elapsed.TotalSeconds:F1}s",
                    ThoughtProcess = "SpectraGravity returned empty/offline output; falling back to 1B/deterministic judgment."
                });
            }

            if (shouldEscalateToDeep && restrictToSmallModelOnly && fastResult is not null)
            {
                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.FastPathSkip,
                    Tier = SentinelTier.FastSlm1B,
                    ProcessName = evidence.ProcessName,
                    Pid = evidence.Pid,
                    ModelName = fastModelUsed,
                    DeterministicFloor = deterministicFloor,
                    FinalRiskScore = fastResult.RiskScore,
                    Headline = $"⚡ 1B Only Mode Cap (14B Blocked): {evidence.ProcessName} (PID {evidence.Pid})",
                    ThoughtProcess = $"1B Gatekeeper ({fastModelUsed}) requested/triggered escalation (Risk={fastResult.RiskScore}, Floor={deterministicFloor}), but Minimal Mode (1B Only) blocked loading {resolution.DeepModel} to protect GPU VRAM."
                });
            }

            if (fastResult is not null)
            {
                return new SentinelAiInspectionOutcome(
                    HighestTier: SentinelTier.FastSlm1B,
                    FastTriage: fastResult,
                    DeepReport: null,
                    QuestionForUser: fastResult.NeedUserQuestion ? fastResult.QuestionForUser : null,
                    FastModelUsed: fastModelUsed,
                    DeepModelUsed: null);
            }

            // Deterministic offline fallback
            var fallback = DeterministicAnalysisEngine.Analyze(evidence, language, isFallback: true);
            return new SentinelAiInspectionOutcome(
                HighestTier: SentinelTier.DeterministicGatekeeper,
                FastTriage: null,
                DeepReport: fallback,
                QuestionForUser: null,
                FastModelUsed: null,
                DeepModelUsed: null);
        }
        finally
        {
            _modelGate.Release();
        }
    }

    public async Task<bool> CheckIdleSleepAsync(int sleepTimeoutMinutes, DateTimeOffset nowUtc, CancellationToken ct = default)
    {
        if (sleepTimeoutMinutes <= 0)
            return false;

        // Avoid logging misleading mid-swap unload/idle traces while 1B -> 14B inference owns the model gate.
        if (_modelGate.CurrentCount == 0)
            return false;

        SpectraGravityStatus? status = null;
        try
        {
            status = await _backend.GetStatusAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            status = null;
        }

        if (status is { IsOnline: true })
        {
            if (!_sleepSyncedOnline)
            {
                bool synced = await SyncServerSleepSettingAsync(sleepTimeoutMinutes, ct).ConfigureAwait(false);
                if (synced) _sleepSyncedOnline = true;
            }

            if (!status.IsLoaded)
            {
                if (_lastActiveModel is not null && !_modelPutToSleep)
                {
                    string prevModel = _lastActiveModel;
                    _modelPutToSleep = true;
                    _lastActiveModel = null;
                    EmitTrace(new SentinelConsoleEntry
                    {
                        Category = SentinelConsoleCategory.ModelLifecycle,
                        Tier = SentinelTier.DeterministicGatekeeper,
                        ProcessName = "SpectraGravity",
                        ModelName = prevModel,
                        Headline = $"Dynamic VRAM unloaded {prevModel} -> GPU now idle (0 MB Sentinel VRAM)",
                        ThoughtProcess = "Confirmed via /api/spectra/status that the GPU model is unloaded and resting in zero-VRAM sleep."
                    });
                }
                return false;
            }
        }
        else
        {
            _sleepSyncedOnline = false;
        }

        if (_modelPutToSleep || _lastInferenceUtc == DateTimeOffset.MinValue)
            return false;

        if (nowUtc - _lastInferenceUtc < TimeSpan.FromMinutes(sleepTimeoutMinutes))
            return false;

        if (!await _modelGate.WaitAsync(100, ct).ConfigureAwait(false))
            return false;

        try
        {
            if (_modelPutToSleep || nowUtc - _lastInferenceUtc < TimeSpan.FromMinutes(sleepTimeoutMinutes))
                return false;

            string? prevModel = _lastActiveModel;
            bool unloaded = await _backend.UnloadModelAsync(ct).ConfigureAwait(false);
            if (unloaded)
            {
                _modelPutToSleep = true;
                _lastActiveModel = null;
                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.ModelLifecycle,
                    Tier = SentinelTier.DeterministicGatekeeper,
                    ProcessName = "SpectraGravity",
                    ModelName = prevModel,
                    Headline = $"Idle sleep reached ({sleepTimeoutMinutes}m) -> Unloaded {prevModel ?? "active model"} from VRAM",
                    ThoughtProcess = $"No Sentinel GPU escalation occurred for {sleepTimeoutMinutes} minute(s). Freed dedicated VRAM cleanly."
                });
            }
            else
            {
                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.WarningOrError,
                    Tier = SentinelTier.DeterministicGatekeeper,
                    ProcessName = "SpectraGravity",
                    ModelName = prevModel,
                    Headline = $"Attempted idle unload of {prevModel ?? "model"} after {sleepTimeoutMinutes}m, but server reported unload not completed",
                    ThoughtProcess = "Check SpectraGravity AI Hub if a manual model lock or concurrent chat request held the model."
                });
            }
            return unloaded;
        }
        finally
        {
            _modelGate.Release();
        }
    }

    public async Task<bool> ForceSleepNowAsync(CancellationToken ct = default)
    {
        await _modelGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? prevModel = _lastActiveModel;
            bool unloaded = await _backend.UnloadModelAsync(ct).ConfigureAwait(false);
            if (unloaded)
            {
                _modelPutToSleep = true;
                _lastActiveModel = null;
                EmitTrace(new SentinelConsoleEntry
                {
                    Category = SentinelConsoleCategory.ModelLifecycle,
                    Tier = SentinelTier.DeterministicGatekeeper,
                    ProcessName = "SpectraGravity",
                    ModelName = prevModel,
                    Headline = $"Manual GPU sleep requested -> Unloaded {prevModel ?? "active model"} from VRAM",
                    ThoughtProcess = "User or lifecycle command requested immediate Dynamic VRAM unload."
                });
            }
            return unloaded;
        }
        finally
        {
            _modelGate.Release();
        }
    }

    public async Task<bool> SyncServerSleepSettingAsync(int sleepTimeoutMinutes, CancellationToken ct = default)
    {
        bool ok = await _backend.ConfigureSleepAsync(sleepTimeoutMinutes > 0, Math.Max(0, sleepTimeoutMinutes), ct).ConfigureAwait(false);
        if (ok)
        {
            _sleepSyncedOnline = true;
            EmitTrace(new SentinelConsoleEntry
            {
                Category = SentinelConsoleCategory.ModelLifecycle,
                Tier = SentinelTier.DeterministicGatekeeper,
                ProcessName = "SpectraGravity",
                Headline = sleepTimeoutMinutes > 0
                    ? $"Synced Dynamic VRAM auto-sleep = {sleepTimeoutMinutes} minute(s)"
                    : "Synced Dynamic VRAM auto-sleep = Disabled",
                ThoughtProcess = "SpectraGravity and Sentinel share the synchronized idle VRAM timeout."
            });
        }
        return ok;
    }

    public string? LastActiveModel => _lastActiveModel;

    public static FastSentinelTriageResult ParseFastSentinelTriage(
        string rawResponse,
        int deterministicFloor,
        string modelUsed)
    {
        bool escalate = deterministicFloor >= 45;
        int score = deterministicFloor;
        ThreatVerdict verdict = deterministicFloor >= 75 ? ThreatVerdict.Malicious :
                                deterministicFloor >= 45 ? ThreatVerdict.Suspicious : ThreatVerdict.LowRisk;
        bool needQuestion = deterministicFloor >= 45;
        string question = string.Empty;
        string reason = "Deterministic fallback evaluation.";

        try
        {
            string json = ExtractJsonBlock(rawResponse);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            bool? parsedEscalate = null;
            if (root.TryGetProperty("escalate_to_big_brother", out var escProp) &&
                escProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                parsedEscalate = escProp.GetBoolean();
                escalate = escalate || parsedEscalate.Value;
            }

            int? parsedRisk = null;
            if (root.TryGetProperty("risk_score", out var riskProp) && riskProp.TryGetInt32(out int pr))
            {
                parsedRisk = Math.Clamp(pr, 0, 100);
                // Enforce prompt-injection floor: AI cannot score below deterministic floor!
                score = Math.Max(deterministicFloor, parsedRisk.Value);
            }

            ThreatVerdict? parsedVerdict = null;
            if (root.TryGetProperty("verdict", out var vProp) && vProp.ValueKind == JsonValueKind.String)
            {
                if (Enum.TryParse<ThreatVerdict>(vProp.GetString(), true, out var pv))
                {
                    parsedVerdict = pv;
                    verdict = pv;
                }
            }

            bool? parsedNeedQ = null;
            if (root.TryGetProperty("need_user_question", out var nqProp) &&
                nqProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                parsedNeedQ = nqProp.GetBoolean();
                needQuestion = needQuestion || parsedNeedQ.Value;
            }

            // Reconcile contradictory 1B JSON (e.g. explicitly verdict="Safe" and escalate=false,
            // while hallucinating a midpoint risk_score like 50 on a benign process) so benign checks don't wake 14B unnecessarily.
            if (deterministicFloor < 45 &&
                parsedEscalate == false &&
                parsedNeedQ != true &&
                parsedVerdict is ThreatVerdict.Safe or ThreatVerdict.LowRisk &&
                score >= 45)
            {
                int alignedMax = parsedVerdict == ThreatVerdict.Safe ? 20 : 35;
                score = Math.Max(deterministicFloor, alignedMax);
            }

            // Re-enforce severity floor on verdict
            if (deterministicFloor >= 85)
                verdict = ThreatVerdict.Malicious;
            else if (deterministicFloor >= 60 && verdict is ThreatVerdict.Safe or ThreatVerdict.LowRisk)
                verdict = ThreatVerdict.Suspicious;

            if (root.TryGetProperty("question_for_user", out var qProp) && qProp.ValueKind == JsonValueKind.String)
            {
                question = PromptSanitizer.Sanitize(qProp.GetString(), 220);
            }

            // Do not wake 14B on an empty need_user_question=true when 1B itself rated Safe/Low risk with escalate=false.
            if (needQuestion &&
                deterministicFloor < 45 &&
                score < 45 &&
                parsedEscalate == false &&
                string.IsNullOrWhiteSpace(question))
            {
                needQuestion = false;
            }

            if (root.TryGetProperty("reason", out var rProp) && rProp.ValueKind == JsonValueKind.String)
            {
                string sanitized = PromptSanitizer.Sanitize(rProp.GetString(), 220);
                if (!string.IsNullOrWhiteSpace(sanitized))
                    reason = sanitized;
            }

            return new FastSentinelTriageResult(
                EscalateToBigBrother: escalate,
                RiskScore: score,
                Verdict: verdict,
                NeedUserQuestion: needQuestion,
                QuestionForUser: question,
                Reason: reason,
                IsAiGenerated: true,
                ModelUsed: modelUsed);
        }
        catch
        {
            bool looksAlarming = rawResponse.Contains("Malicious", StringComparison.OrdinalIgnoreCase) ||
                                 rawResponse.Contains("Suspicious", StringComparison.OrdinalIgnoreCase);
            bool fallbackEscalate = deterministicFloor >= 30 || looksAlarming;

            return new FastSentinelTriageResult(
                EscalateToBigBrother: fallbackEscalate,
                RiskScore: Math.Max(deterministicFloor, fallbackEscalate ? 50 : 20),
                Verdict: verdict,
                NeedUserQuestion: fallbackEscalate,
                QuestionForUser: string.Empty,
                Reason: fallbackEscalate
                    ? "Fast Sentinel returned malformed JSON; escalating to 14B Big Brother."
                    : "Fast Sentinel returned malformed JSON on low-risk process; kept local without 14B swap.",
                IsAiGenerated: false,
                ModelUsed: modelUsed);
        }
    }

    /// <summary>
    /// Guards against 1B SLM hallucinations that contradict verified C# facts (e.g., claiming
    /// "unverified binary in transient user paths" or "tampered signature / spoofing" on a
    /// cryptographically Valid-signed binary inside Program Files / Windows with low floor and zero drift).
    /// </summary>
    public static FastSentinelTriageResult ReconcileVerifiedEvidenceContradictions(
        FastSentinelTriageResult fast,
        VerifiedProcessEvidence evidence,
        int deterministicFloor,
        IReadOnlyList<string>? baselineDriftReasons = null,
        ProcessMemoryAnomalySnapshot? memory = null)
    {
        ArgumentNullException.ThrowIfNull(fast);
        ArgumentNullException.ThrowIfNull(evidence);

        if (deterministicFloor >= 30 ||
            evidence.SignatureStatus != SignatureStatus.Valid ||
            !GatekeeperSentinelEngine.IsStandardInstallDirectory(evidence.ExecutablePath) ||
            (baselineDriftReasons is { Count: > 0 }) ||
            (memory?.IsSuspiciousMemory ?? false))
        {
            return fast;
        }

        // Only reconcile when the process has no severe threat flags (beyond informational or routine beaconing)
        foreach (var flag in evidence.SecurityFlags)
        {
            if (GatekeeperSentinelEngine.IsInformationalContextFlag(flag) ||
                flag.Equals("PeriodicC2Beaconing", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            return fast;
        }

        string r = fast.Reason ?? string.Empty;
        bool contradictsVerifiedFacts =
            r.Contains("unverified", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("unsigned", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("transient user path", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("tampered signature", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("spoofing", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("destructive command", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("abnormal parent-child", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("risky cli", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("high drift", StringComparison.OrdinalIgnoreCase) ||
            r.Contains("genuine suspicion", StringComparison.OrdinalIgnoreCase);

        if (!contradictsVerifiedFacts)
            return fast;

        return fast with
        {
            EscalateToBigBrother = false,
            RiskScore = Math.Max(deterministicFloor, 20),
            Verdict = ThreatVerdict.LowRisk,
            NeedUserQuestion = false,
            QuestionForUser = string.Empty,
            Reason = $"Verified publisher binary ({evidence.Publisher ?? "Valid"}) in standard directory ({deterministicFloor}/100 floor); suppressed 1B rubric contradiction."
        };
    }

    public static bool IsFastSmallModelName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string lower = name.ToLowerInvariant();
        if (System.Text.RegularExpressions.Regex.IsMatch(
                lower,
                @"(?:^|[^0-9.])(?:0\.[568]|1(?:\.[0-9]+)?|2(?:\.[0-9]+)?|3(?:\.[0-9]+)?|4)b(?:$|[^a-z0-9])"))
        {
            return true;
        }

        return System.Text.RegularExpressions.Regex.IsMatch(
            lower,
            @"(?:^|[^a-z])(?:mini|tiny|nano)(?:$|[^a-z]|llama)");
    }

    private static string ExtractJsonBlock(string raw)
    {
        string trimmed = (raw ?? string.Empty).Trim();
        int firstBrace = trimmed.IndexOf('{');
        int lastBrace = trimmed.LastIndexOf('}');
        return (firstBrace >= 0 && lastBrace > firstBrace)
            ? trimmed[firstBrace..(lastBrace + 1)]
            : "{}";
    }

    private void EmitTrace(SentinelConsoleEntry entry)
    {
        try { ConsoleTraceEmitted?.Invoke(entry); }
        catch { }
    }

    private static string BuildWakeReasonText(
        VerifiedProcessEvidence evidence,
        IReadOnlyList<string> baselineDriftReasons,
        string memorySummary,
        int deterministicFloor,
        int escalationThreshold,
        string whyTier)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Trigger Reason : {whyTier}");
        sb.AppendLine($"Det Floor/Gate : {deterministicFloor}/100 (14B threshold >= {escalationThreshold}) | Signature: {evidence.SignatureStatus} ({evidence.Publisher ?? "Unverified"})");
        sb.AppendLine($"Path           : {(!string.IsNullOrWhiteSpace(evidence.ExecutablePath) ? evidence.ExecutablePath : "(unknown)")}");
        if (!string.IsNullOrWhiteSpace(evidence.ParentProcessName))
            sb.AppendLine($"Parent Process : {evidence.ParentProcessName}");
        sb.AppendLine($"Security Flags : {(evidence.SecurityFlags.Count > 0 ? string.Join(", ", evidence.SecurityFlags) : "None")}");
        if (evidence.ActiveConnections.Count > 0)
            sb.AppendLine($"Target / Conn  : {string.Join(" | ", evidence.ActiveConnections.Take(2))}");
        if (baselineDriftReasons.Count > 0)
            sb.AppendLine($"Baseline Drift : {string.Join("; ", baselineDriftReasons.Take(4))}");
        sb.Append($"Memory X-Ray   : {memorySummary}");
        return sb.ToString();
    }

    private static string BuildFastThoughtProcess(FastSentinelTriageResult fast, bool escalating, int floor)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Verdict={fast.Verdict} | Risk={fast.RiskScore}/100 (Floor={floor}) | EscalateTo14B={escalating}");
        sb.Append($"Reasoning: {fast.Reason}");
        if (!string.IsNullOrWhiteSpace(fast.QuestionForUser))
            sb.Append($"\nQuestionForUser: {fast.QuestionForUser}");
        return sb.ToString();
    }

    private static string BuildDeepThoughtProcess(InvestigationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Verdict={report.Verdict} | Risk={report.RiskScore}/100 | Recommendation={report.Recommendation}");
        sb.AppendLine($"Summary: {report.ExecutiveSummary}");
        if (report.KeyFindings.Count > 0)
        {
            sb.AppendLine("Key Findings:");
            foreach (var f in report.KeyFindings.Take(5))
                sb.AppendLine($"  • {f}");
        }
        if (report.IdentifiedCapabilities.Count > 0)
            sb.AppendLine($"Capabilities: {string.Join(", ", report.IdentifiedCapabilities.Take(6))}");
        if (report.Uncertainties.Count > 0)
            sb.Append($"Uncertainties: {string.Join("; ", report.Uncertainties.Take(3))}");
        return sb.ToString().TrimEnd();
    }

    private static string? TruncateForConsole(string? text, int maxLen = 1800)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string trimmed = text.Trim();
        return trimmed.Length <= maxLen ? trimmed : trimmed[..maxLen] + $"\n... (truncated, {trimmed.Length} chars total)";
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _modelGate.Dispose();
        if (_backend is IDisposable disp)
            disp.Dispose();
    }
}
