using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core.Hunting;

public enum SentinelProtectionMode
{
    MonitorOnly = 0,
    Learning = 1,
    AssistedGuardian = 2,
    Autonomous = 3,
    Off = 4,
    AskMode = 5
}

public enum SentinelTriggerKind
{
    ProcessStart = 0,
    NetworkConnection = 1,
    StartupPersistence = 2,
    DgaDns = 3,
    C2Beaconing = 4,
    GeoFenceHit = 5,
    MemoryAnomaly = 6,
    ManualAudit = 7
}

public enum SentinelTier
{
    DeterministicGatekeeper = 0,
    BaselineFastPath = 1,
    FastSlm1B = 2,
    DeepSpecialist14B = 3
}

public enum SentinelActionKind
{
    AllowAndLearn = 0,
    ObserveOnly = 1,
    AskUserQuestion = 2,
    NetworkIsolate = 3,
    SuspendFirstAndAsk = 4,
    QuarantineAndFreeze = 5,
    BlockedBySafetyShield = 6
}

public enum BaselineTrustState
{
    Neutral = 0,
    UserTrusted = 1,
    UserFlagged = 2
}

public sealed record SentinelSettings
{
    public SentinelProtectionMode Mode { get; init; } = SentinelProtectionMode.Off;
    public bool AutoStartOnLaunch { get; init; }
    public bool MonitorBackgroundProcessStarts { get; init; } = true;
    public bool MonitorStartupChanges { get; init; } = true;
    public bool MonitorCommitMemoryAnomalies { get; init; } = true;
    public bool MultiModelEscalationEnabled { get; init; } = true;
    public string FastTriageModel { get; init; } = "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf";
    public string DeepSpecialistModel { get; init; } = "Qwen2.5-14B-Instruct-Q6_K.gguf";
    public int SleepTimeoutMinutes { get; init; } = 5;
    public int FastTriageEscalationThreshold { get; init; } = 45;
    public int AskUserRiskThreshold { get; init; } = 45;
    public int SuspendFirstRiskThreshold { get; init; } = 70;
    public int QuarantineCriticalRiskThreshold { get; init; } = 85;
    public int LearningRecommendedHours { get; init; } = 168;
    public int LearningRecommendedPrograms { get; init; } = 60;
    public bool ForceBypassLearningWarning { get; init; }
    public int CircuitBreakerMaxActions { get; init; } = 3;
    public int CircuitBreakerWindowSeconds { get; init; } = 30;
}

public sealed class SentinelSettingsStore
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _file;

    public SentinelSettingsStore(string? file = null)
    {
        _file = file ?? EngineStoragePaths.SentinelSettingsPath;
        Settings = Load();
    }

    public SentinelSettings Settings { get; private set; }

    public void Save(SentinelSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var dir = Path.GetDirectoryName(_file);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        string payload = JsonSerializer.Serialize(settings, Json);
        string temp = $"{_file}.{Environment.ProcessId}.tmp";
        try
        {
            if (File.Exists(_file))
            {
                var attrs = File.GetAttributes(_file);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(_file, attrs & ~FileAttributes.ReadOnly);
            }

            File.WriteAllText(temp, payload);
            File.Move(temp, _file, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            File.WriteAllText(_file, payload);
        }
        Settings = settings;
    }

    private SentinelSettings Load()
    {
        if (!File.Exists(_file)) return new SentinelSettings();
        try
        {
            return JsonSerializer.Deserialize<SentinelSettings>(File.ReadAllText(_file), Json) ?? new SentinelSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return new SentinelSettings();
        }
    }
}

/// <summary>
/// Virtual-memory and CommitManager anomaly snapshot for a process, fusing native VirtualQueryEx
/// RWX/private-executable detection with live SpectraCommitManager observation history.
/// </summary>
public sealed record ProcessMemoryAnomalySnapshot
{
    public int Pid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public bool ScanSucceeded { get; init; }
    public string? ErrorMessage { get; init; }
    public double PrivateCommitMb { get; init; }
    public double HotResidentPrivateMb { get; init; }
    public double MappedCommitMb { get; init; }
    public double ImageCommitMb { get; init; }
    public int PrivateRegionCount { get; init; }
    public int PrivateExecutableRegionCount { get; init; }
    public int PrivateRwxRegionCount { get; init; }
    public double PrivateRwxMb { get; init; }
    public bool HasUnbackedPrivateExecutableMemory { get; init; }
    public bool IsKnownJitProcess { get; init; }
    public bool CommitManagerLeakAlertActive { get; init; }
    public double CommitManagerLeakMbPerHour { get; init; }
    public string? CommitManagerNote { get; init; }

    /// <summary>
    /// True only when unbacked private executable/RWX memory appears in a non-JIT process.
    /// CommitManager leak advisories are surfaced via <see cref="CommitManagerLeakAlertActive"/> and
    /// <see cref="FormatSummary"/> without falsely classifying routine RAM bloat as RWX injection.
    /// </summary>
    public bool IsSuspiciousMemory =>
        HasUnbackedPrivateExecutableMemory && !IsKnownJitProcess;

    public string FormatSummary()
    {
        if (!ScanSucceeded && !CommitManagerLeakAlertActive)
            return ErrorMessage ?? "Memory X-Ray unavailable";

        var parts = new List<string>
        {
            $"Private Commit {PrivateCommitMb:F1} MB (Image {ImageCommitMb:F1} MB)"
        };

        if (PrivateRwxRegionCount > 0)
        {
            parts.Add(IsKnownJitProcess
                ? $"RWX JIT regions: {PrivateRwxRegionCount} ({PrivateRwxMb:F1} MB, expected JIT)"
                : $"UNBACKED RWX regions: {PrivateRwxRegionCount} ({PrivateRwxMb:F1} MB)");
        }
        else if (PrivateExecutableRegionCount > 0)
        {
            parts.Add($"Private RX regions: {PrivateExecutableRegionCount}");
        }

        if (CommitManagerLeakAlertActive)
            parts.Add($"CommitManager Leak Alert ({CommitManagerLeakMbPerHour:F0} MB/h)");
        else if (!string.IsNullOrWhiteSpace(CommitManagerNote))
            parts.Add(CommitManagerNote);

        return string.Join(" | ", parts);
    }
}

public sealed record SentinelTriggerEvent
{
    public DateTimeOffset ObservedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public SentinelTriggerKind TriggerKind { get; init; }
    public int Pid { get; init; }
    public int? ParentPid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string? ParentName { get; init; }
    public string? ExecutablePath { get; init; }
    public string? ParentPath { get; init; }
    public string? CommandLine { get; init; }
    public string? ParentCommandLine { get; init; }
    public bool IsBackgroundSession { get; init; }
    public bool HasVisibleWindow { get; init; } = true;
    public string? RemoteEndpoint { get; init; }
    public string? DomainOrSni { get; init; }
    public int DeterministicFloorScore { get; init; }
    public string? ExtraSummary { get; init; }
}

public sealed record BehaviorBaselineRecord
{
    public string ProgramKey { get; init; } = string.Empty;
    public string ProcessName { get; init; } = string.Empty;
    public string? ExecutablePath { get; init; }
    public string? LatestSha256 { get; init; }
    public IReadOnlyList<string> KnownSha256Hashes { get; init; } = Array.Empty<string>();
    public SignatureStatus SignatureStatus { get; init; }
    public string? Publisher { get; init; }
    public bool IsOsBinary { get; init; }
    public IReadOnlyList<string> KnownParentNames { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> KnownCommandPatterns { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> KnownDestinations { get; init; } = Array.Empty<string>();
    public double AveragePrivateCommitMb { get; init; }
    public double PeakPrivateCommitMb { get; init; }
    public bool SawExpectedRwxJit { get; init; }
    public long ObservationCount { get; init; }
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
    public BaselineTrustState TrustState { get; init; } = BaselineTrustState.Neutral;
}

public sealed record BaselineDriftEvaluation
{
    public bool HasPriorBaseline { get; init; }
    public bool MatchesBaseline { get; init; }
    public bool IsHashChanged { get; init; }
    public bool IsNewParent { get; init; }
    public bool IsNewDestination { get; init; }
    public bool IsNewCommandPattern { get; init; }
    public bool IsCommitSpike { get; init; }
    public bool IsTrustOverrideAllowed { get; init; }
    public bool IsUserFlagged { get; init; }
    public int DriftRiskDelta { get; init; }
    public IReadOnlyList<string> DriftReasons { get; init; } = Array.Empty<string>();
}

public sealed record BaselineReadinessStatus
{
    public int LearnedProgramCount { get; init; }
    public int SeasonedProgramCount { get; init; }
    public int UserTrustedCount { get; init; }
    public int UserFlaggedCount { get; init; }
    public long TotalObservations { get; init; }
    public double ObservationHours { get; init; }
    public double ReadinessPercent { get; init; }
    public bool IsBaselineMature { get; init; }
    public string SummaryMessage { get; init; } = string.Empty;
}

public sealed record SentinelDecisionRecord
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset ObservedAtUtc { get; init; }
    public DateTimeOffset DecidedAtUtc { get; init; }
    public bool WasDelayedEvaluation { get; init; }
    public SentinelProtectionMode ModeAtDecision { get; init; }
    public SentinelTriggerKind TriggerKind { get; init; }
    public SentinelTier HighestTierUsed { get; init; }
    public SentinelActionKind ActionTaken { get; init; }
    public int Pid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string? ExecutablePath { get; init; }
    public string? CommandLine { get; init; }
    public string? ParentName { get; init; }
    public string? Sha256 { get; init; }
    public SignatureStatus SignatureStatus { get; init; }
    public string? Publisher { get; init; }
    public string? RemoteEndpoint { get; init; }
    public string? DomainOrSni { get; init; }
    public int DeterministicRiskScore { get; init; }
    public int? FastAiRiskScore { get; init; }
    public int FinalRiskScore { get; init; }
    public string? FastAiModelUsed { get; init; }
    public string? DeepAiModelUsed { get; init; }
    public string Summary { get; init; } = string.Empty;
    public string Reasoning { get; init; } = string.Empty;
    public string? QuestionForUser { get; init; }
    public IReadOnlyList<string> EvidenceFlags { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> BaselineDriftReasons { get; init; } = Array.Empty<string>();
    public ProcessMemoryAnomalySnapshot? MemorySnapshot { get; init; }
    public bool IsContainmentReversible { get; init; }
    public bool IsUndone { get; init; }
    public bool IsReviewed { get; init; }
    public string? ContainmentRefId { get; init; }

    public string TimeDisplay => DecidedAtUtc.ToLocalTime().ToString("HH:mm:ss");

    /// <summary>
    /// True when this decision represents an unreviewed/active alert needing human attention in Learned Knowledge
    /// (clean Learn Mode AllowAndLearn records under risk 55 are excluded).
    /// </summary>
    public bool IsActionableReviewAlert =>
        !IsReviewed &&
        !IsUndone &&
        (FinalRiskScore >= 55 ||
         ActionTaken is SentinelActionKind.ObserveOnly
             or SentinelActionKind.AskUserQuestion
             or SentinelActionKind.NetworkIsolate
             or SentinelActionKind.SuspendFirstAndAsk
             or SentinelActionKind.QuarantineAndFreeze
             or SentinelActionKind.BlockedBySafetyShield);
    public string DelayedBadge => WasDelayedEvaluation
        ? $"Delayed +{(DecidedAtUtc - ObservedAtUtc).TotalSeconds:F1}s"
        : "Real-Time";

    public string ActionBadge => ActionTaken switch
    {
        SentinelActionKind.AllowAndLearn => "Learned / OK",
        SentinelActionKind.ObserveOnly => "Observed",
        SentinelActionKind.AskUserQuestion => "Asked User",
        SentinelActionKind.NetworkIsolate => "Net Isolated",
        SentinelActionKind.SuspendFirstAndAsk => "SUSPENDED + Prompt",
        SentinelActionKind.QuarantineAndFreeze => "FROZEN & QUARANTINED",
        SentinelActionKind.BlockedBySafetyShield => "OS Shield Protected",
        _ => ActionTaken.ToString()
    };

    public string ModelChainDisplay =>
        !string.IsNullOrWhiteSpace(DeepAiModelUsed) && !string.IsNullOrWhiteSpace(FastAiModelUsed)
            ? $"1B→14B ({FastAiModelUsed} → {DeepAiModelUsed})"
            : !string.IsNullOrWhiteSpace(DeepAiModelUsed)
                ? $"14B ({DeepAiModelUsed})"
                : !string.IsNullOrWhiteSpace(FastAiModelUsed)
                    ? $"1B ({FastAiModelUsed})"
                    : "Deterministic + Baseline";

    /// <summary>
    /// Synthesizes a plain-English forensic trace explaining what the process is, who launched it,
    /// and what its command-line / network telemetry indicates (e.g. NSIS temporary updater/uninstaller).
    /// </summary>
    public string DescribeActivityTrace()
    {
        string parent = !string.IsNullOrWhiteSpace(ParentName) ? ParentName : "unknown parent";
        string cmd = CommandLine?.Trim() ?? string.Empty;
        string path = ExecutablePath?.Trim() ?? string.Empty;

        int nsisTargetIdx = cmd.IndexOf("_?=", StringComparison.OrdinalIgnoreCase);
        if (nsisTargetIdx >= 0 ||
            (path.Contains(@"\Temp\nsu", StringComparison.OrdinalIgnoreCase) &&
             ProcessName.Contains("uninstaller", StringComparison.OrdinalIgnoreCase)))
        {
            string targetAppDir = nsisTargetIdx >= 0
                ? cmd[(nsisTargetIdx + 3)..].Trim().Trim('"')
                : "application installation folder";
            return $"Temporary NSIS updater/uninstaller spawned by '{parent}' to update '{targetAppDir}' in-place. " +
                   "NSIS extracts 'old-uninstaller.exe' into a temporary '%TEMP%\\nsu*.tmp' folder during an app update and automatically deletes that folder once the update finishes.";
        }

        if (cmd.Contains("--updated", StringComparison.OrdinalIgnoreCase) ||
            path.Contains(@"-updater\pending\", StringComparison.OrdinalIgnoreCase) ||
            cmd.Contains("/VERYSILENT", StringComparison.OrdinalIgnoreCase))
        {
            return $"Application installer or auto-update package launched by '{parent}' ({(string.IsNullOrWhiteSpace(cmd) ? path : cmd)}).";
        }

        if (TriggerKind is SentinelTriggerKind.DgaDns or SentinelTriggerKind.C2Beaconing or SentinelTriggerKind.GeoFenceHit)
        {
            string target = !string.IsNullOrWhiteSpace(DomainOrSni)
                ? DomainOrSni
                : (!string.IsNullOrWhiteSpace(RemoteEndpoint) ? RemoteEndpoint : "(target not recorded in legacy entry)");
            return $"Network hunter trigger ({TriggerKind}) targeting '{target}' (spawned by '{parent}').";
        }

        if (!string.IsNullOrWhiteSpace(cmd))
        {
            return $"Launched by '{parent}' with command line: {cmd}";
        }

        if (!string.IsNullOrWhiteSpace(ParentName))
        {
            return $"Launched by parent process '{parent}'.";
        }

        return Summary;
    }
}

public sealed record SentinelStatusSnapshot
{
    public SentinelProtectionMode Mode { get; init; }
    public bool AutoStartOnLaunch { get; init; }
    public bool IsRunning { get; init; }
    public bool CircuitBreakerTripped { get; init; }
    public string? CircuitBreakerReason { get; init; }
    public BaselineReadinessStatus Readiness { get; init; } = new();
    public int PendingQueueCount { get; init; }
    public long TotalEventsInspected { get; init; }
    public long TotalFastAiTriages { get; init; }
    public long TotalDeepAiEscalations { get; init; }
    public long TotalSuspendedCount { get; init; }
    public long TotalQuarantinedCount { get; init; }
    public long TotalDelayedAlerts { get; init; }
    public string ActiveFastModel { get; init; } = string.Empty;
    public string ActiveDeepModel { get; init; } = string.Empty;
    public bool FastModelAvailable { get; init; }
    public bool DeepModelAvailable { get; init; }
    public string? LoadedServerModel { get; init; }
    public int SleepTimeoutMinutes { get; init; }
}

public enum SentinelConsoleCategory
{
    FastPathSkip,
    AiWake,
    AiThinking1B,
    AiThinking14B,
    Decision,
    ModelLifecycle,
    WarningOrError
}

/// <summary>
/// Live, 100% transparent trace entry emitted by Sentinel and the tiered 1B/14B AI router
/// for display in the embedded and popped-out AI Thinking Console.
/// </summary>
public sealed record SentinelConsoleEntry
{
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
    public SentinelConsoleCategory Category { get; init; }
    public SentinelTier Tier { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public int Pid { get; init; }
    public string? ModelName { get; init; }
    public double? ElapsedSeconds { get; init; }
    public int DeterministicFloor { get; init; }
    public int? FinalRiskScore { get; init; }
    public string Headline { get; init; } = string.Empty;
    public string ThoughtProcess { get; init; } = string.Empty;
    public string? RawPrompt { get; init; }
    public string? RawResponse { get; init; }
}
