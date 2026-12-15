namespace SpectraCommitManager.Core.Models;

public enum WorkerRole
{
    Unknown,
    RootHost,
    GpuHelper,
    Renderer,
    Utility,
    Crashpad,
    Other,
}

public enum RegionKind
{
    Private,
    Mapped,
    Image,
}

[Flags]
public enum RegionProtection
{
    None = 0,
    Read = 1,
    Write = 2,
    Execute = 4,
    WriteCopy = 8,
    Guard = 16,
    NoAccess = 32,
}

public enum AlertSeverity
{
    Info,
    Warning,
    Critical,
}

public enum PolicyMode
{
    Off,
    Observe,
    ProposeNotify,
    Auto,
}

public enum ActionKind
{
    None,
    RecycleHelper,
    GracefulRestart,
    LaunchWithDiet,
}

public readonly record struct ProcessIdentity(int ProcessId, DateTime StartTimeUtc, string ExecutablePath);

public sealed record CommitSystemSummary
{
    public ulong CommitTotalBytes { get; init; }
    public ulong CommitLimitBytes { get; init; }
    public ulong CommitPeakBytes { get; init; }
    public double CommitUsedPercent { get; init; }
    public ulong PhysicalTotalBytes { get; init; }
    public ulong PhysicalUsedBytes { get; init; }
    public ulong MemCompressionWorkingSetBytes { get; init; }
    public uint PageSizeBytes { get; init; } = 4096;

    public ulong CommitHeadroomBytes => CommitLimitBytes > CommitTotalBytes ? CommitLimitBytes - CommitTotalBytes : 0;
    public bool HasHealthyHeadroom => CommitUsedPercent < 80.0;
}

public sealed record MemoryRegionItem
{
    public ulong BaseAddress { get; init; }
    public ulong SizeBytes { get; init; }
    public double SizeMb => SizeBytes / (1024.0 * 1024.0);
    public RegionKind Kind { get; init; } = RegionKind.Private;
    public RegionProtection Protection { get; init; }
    public ulong ResidentBytes { get; init; }
    public ulong NotResidentBytes { get; init; }

    /// <summary>0..1, null = not scanned (zero-page scan is strictly opt-in, Phase 9).</summary>
    public double? ZeroPageRatio { get; init; }
}

public sealed record CommitXRayReport
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public DateTime ScannedAtUtc { get; init; }
    public double ScanDurationMs { get; init; }
    public ulong TotalPrivateCommitBytes { get; init; }

    /// <summary>Private committed pages currently in the working set (Valid == 1).</summary>
    public ulong HotResidentPrivateBytes { get; init; }

    /// <summary>Private committed pages NOT in the working set. Includes standby/modified/compressed/pagefile AND never-touched demand-zero pages.</summary>
    public ulong NotResidentPrivateBytes { get; init; }

    public ulong MappedCommitBytes { get; init; }
    public ulong ImageCommitBytes { get; init; }
    public int PrivateRegionCount { get; init; }
    public ulong? EstimatedZeroWastedBytes { get; init; }
    public bool ZeroPageScanExecuted { get; init; }
    public bool ZeroPageScanCapped { get; init; }
    public IReadOnlyList<MemoryRegionItem> TopRegions { get; init; } = Array.Empty<MemoryRegionItem>();
    public string? ErrorMessage { get; init; }
    public bool Succeeded => ErrorMessage is null;
}

public sealed record ProcessWorkerNode
{
    public int ProcessId { get; init; }
    public int ParentProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public DateTime StartTimeUtc { get; init; }
    public string ExecutablePath { get; init; } = string.Empty;
    public WorkerRole Role { get; init; } = WorkerRole.Unknown;
    public string UtilitySubType { get; init; } = string.Empty;
    public string ProfileId { get; init; } = string.Empty;
    public string CommandLine { get; init; } = string.Empty;
    public double WorkingSetMb { get; init; }
    public double PrivateCommitMb { get; init; }

    /// <summary>Rough approximation only: private commit minus working set (working set also includes shared pages).</summary>
    public double NotResidentApproxMb => Math.Max(0, PrivateCommitMb - WorkingSetMb);

    public double CpuSeconds { get; init; }
    public double CommitDelta5mMb { get; init; }
    public double CommitDelta15mMb { get; init; }
    public double CommitDeltaSessionMb { get; init; }
    public double LeakMbPerHour { get; init; }
    public bool ParentIsAlive { get; init; }
    public bool AccessDenied { get; init; }
    public bool IsSystemProtected { get; init; }
    public bool IsAntiCheat { get; init; }
    public bool IsProtectedFromRecycle { get; init; }
    public bool IsManualOnlyRecycle { get; init; }
    public string RecycleNote { get; init; } = string.Empty;

    public ProcessIdentity Identity => new(ProcessId, StartTimeUtc, ExecutablePath);
}

public sealed record CommitLeakAlert
{
    public int ProcessId { get; init; }
    public DateTime StartTimeUtc { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public WorkerRole Role { get; init; }
    public AlertSeverity Severity { get; init; }
    public double CurrentCommitMb { get; init; }
    public double WorkingSetMb { get; init; }
    public double Delta5mMb { get; init; }
    public double Delta15mMb { get; init; }
    public double DeltaSinceStartMb { get; init; }
    public double EstimatedLeakMbPerHour { get; init; }
    public int ConsecutiveGrowthIntervals { get; init; }
    public string Reason { get; init; } = string.Empty;
}

public sealed record CommitActionResult
{
    public string ActionId { get; init; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime TimestampUtc { get; init; } = DateTime.UtcNow;
    public bool Success { get; init; }
    public bool DryRun { get; init; }
    public ActionKind ActionKind { get; init; } = ActionKind.None;
    public string ActionName { get; init; } = string.Empty;
    public int TargetProcessId { get; init; }
    public string TargetProcessName { get; init; } = string.Empty;
    public WorkerRole TargetRole { get; init; }
    public int? RespawnedProcessId { get; init; }
    public string Message { get; init; } = string.Empty;
    public double CommitBeforeMb { get; init; }
    public double CommitAfterMb { get; init; }
    public double SavedMb => Math.Max(0, CommitBeforeMb - CommitAfterMb);
}

public sealed record RecycleDecision(bool Allowed, bool ManualOnly, string Reason);

public sealed record AppProfile
{
    public string Id { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public IReadOnlyList<string> ProcessNames { get; init; } = Array.Empty<string>();
    public bool IsChromiumBased { get; init; } = true;
    public PolicyMode Mode { get; init; } = PolicyMode.ProposeNotify;
    public double HelperRecycleThresholdMb { get; init; } = 350.0;
    public int MinIdleMinutes { get; init; } = 5;
    public int CooldownMinutes { get; init; } = 30;
    public int DailyActionCap { get; init; } = 6;
    public bool AllowAutoGpuHelper { get; init; } = true;
    public bool AllowAutoUtilityHelper { get; init; } = true;
    public IReadOnlyList<string> DietFlags { get; init; } = Array.Empty<string>();
    public ulong JobCommitCeilingMb { get; init; }
    public bool IsBuiltIn { get; init; } = true;
    public bool IsAutoDiscovered { get; init; }
    public bool IsNew { get; init; }
    public bool IsIgnored { get; init; }
    public DateTime? DiscoveredUtc { get; init; }
}

public sealed record CommitSettings
{
    public int SchemaVersion { get; init; } = 1;
    public bool DefaultDryRun { get; init; } = true;
    public bool GlobalKillSwitch { get; init; }
    public int SamplingIntervalSeconds { get; init; } = 10;
    public int RingBufferCapacity { get; init; } = 360;
    public double LeakAlertMinDeltaMb { get; init; } = 40.0;
    public double LeakAlertMinRateMbPerHour { get; init; } = 80.0;
    public int MinSustainedGrowthIntervals { get; init; } = 3;
    public double MaxIdleCpuPercent { get; init; } = 3.0;
    public bool ZeroPageScanDefaultEnabled { get; init; }
    public int ZeroPageScanCapMb { get; init; } = 64;
    public bool MinimizeToTray { get; init; } = true;
    public bool StartWithWindows { get; init; }
    public IReadOnlyList<string> SnoozedProcessNames { get; init; } = Array.Empty<string>();
}

public sealed record ProposedPolicyAction
{
    public string ProfileId { get; init; } = string.Empty;
    public ProcessWorkerNode Target { get; init; } = new();
    public ActionKind ActionKind { get; init; }
    public bool EligibleForAuto { get; init; }
    public bool RequiresConfirmation { get; init; } = true;
    public string Reason { get; init; } = string.Empty;
}

public sealed record SelfTestCheckResult(string Name, bool Passed, string Detail);

public sealed record ProfileObservation
{
    public string ProfileId { get; init; } = string.Empty;
    public DateTime FirstObservedUtc { get; init; }
    public DateTime LastObservedUtc { get; init; }
    public int TickSampleCount { get; init; }
    public int HelperSampleCount { get; init; }
    public int MaxRecyclableHelpers { get; init; }
    public double HelperCommitMeanMb { get; init; }
    public double HelperCommitM2 { get; init; }
    public double HelperPeakMb { get; init; }
    public double HelperColdMeanMb { get; init; }
    public double RootPeakMb { get; init; }
    public double FamilyPeakMb { get; init; }
    public int FamilySampleCount { get; init; }
    public double FamilyCommitMeanMb { get; init; }
    public double FamilyCommitM2 { get; init; }
    public int ExtremeSpikeCount { get; init; }
    public int LeakAlertCount { get; init; }
    public IReadOnlyList<string> ObservedRoles { get; init; } = Array.Empty<string>();

    public double HelperStdDevMb => HelperSampleCount > 1
        ? Math.Sqrt(Math.Max(0.0, HelperCommitM2 / (HelperSampleCount - 1)))
        : 0.0;

    public double FamilyStdDevMb
    {
        get
        {
            int n = FamilySampleCount > 0 ? FamilySampleCount : TickSampleCount;
            return n > 1 ? Math.Sqrt(Math.Max(0.0, FamilyCommitM2 / (n - 1))) : 0.0;
        }
    }
}

public sealed record ProfileRecommendation(
    bool HasBaseline,
    string ConfidenceLabel,
    string SummaryDisplay,
    double? RecommendedThresholdMb,
    PolicyMode SuggestedMode,
    string Reasoning);
