using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Core.Settings;
using SpectraCommitManager.Platform.Windows.Services;

namespace SpectraCommitManager.Desktop.ViewModels;

public sealed class ProcessRowVm
{
    public ProcessWorkerNode Node { get; }
    public string TreeLabel { get; }

    public ProcessRowVm(ProcessWorkerNode node, int depth)
    {
        Node = node;
        string indent = depth > 0 ? new string(' ', depth * 3) + "└─ " : string.Empty;
        TreeLabel = indent + node.ProcessName;
    }

    public int ProcessId => Node.ProcessId;
    public int ParentProcessId => Node.ParentProcessId;
    public string RoleDisplay => string.IsNullOrEmpty(Node.UtilitySubType)
        ? Node.Role.ToString()
        : $"{Node.Role} ({Node.UtilitySubType})";
    public string ProfileId => Node.ProfileId;
    public double PrivateCommitMb => Node.PrivateCommitMb;
    public double WorkingSetMb => Node.WorkingSetMb;
    public double NotResidentApproxMb => Node.NotResidentApproxMb;
    public string Delta15mDisplay => Node.CommitDelta15mMb >= 0 ? $"+{Node.CommitDelta15mMb:F1}" : $"{Node.CommitDelta15mMb:F1}";
    public string LeakRateDisplay => Node.LeakMbPerHour > 1.0 ? $"+{Node.LeakMbPerHour:F0}/h" : "0/h";
    public string EligibilityBadge => Node.AccessDenied
        ? "PPL/DENIED"
        : (Node.IsAntiCheat ? "ANTI-CHEAT" : (Node.IsSystemProtected ? "OS PROTECTED" : (Node.IsProtectedFromRecycle ? "PROTECTED" : (Node.IsManualOnlyRecycle ? "MANUAL" : "AUTO-OK"))));
    public string RecycleNote => Node.RecycleNote;
}

public sealed record FamilySummaryRow(
    string ProfileName,
    string ProfileId,
    PolicyMode PolicyMode,
    int ProcessCount,
    int RecyclableHelpers,
    double TotalPrivateCommitMb,
    double TotalWorkingSetMb,
    double TotalColdApproxMb,
    string PrimaryExecutablePath,
    string StatusBadge = "Built-in",
    bool IsNew = false,
    bool IsAutoDiscovered = false,
    bool IsBuiltIn = true,
    string BaselineSummary = "No observations yet");

public sealed class EditableProfileVm : INotifyPropertyChanged
{
    private string _baselineSummary = "No observations yet";
    private string _baselineDetail = string.Empty;
    private double? _recommendedThresholdMb;
    private PolicyMode _recommendedMode = PolicyMode.Observe;

    public event PropertyChangedEventHandler? PropertyChanged;

    public string Id { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string ProcessNamesCsv { get; set; } = string.Empty;
    public bool IsChromiumBased { get; set; }
    public PolicyMode Mode { get; set; } = PolicyMode.ProposeNotify;
    public double HelperRecycleThresholdMb { get; set; } = 350.0;
    public int MinIdleMinutes { get; set; } = 5;
    public int CooldownMinutes { get; set; } = 30;
    public int DailyActionCap { get; set; } = 6;
    public bool AllowAutoGpuHelper { get; set; } = true;
    public bool AllowAutoUtilityHelper { get; set; } = true;
    public ulong JobCommitCeilingMb { get; set; }
    public string DietFlagsJoined { get; set; } = string.Empty;
    public bool IsBuiltIn { get; set; }
    public bool IsAutoDiscovered { get; set; }
    public bool IsNew { get; set; }
    public bool IsIgnored { get; set; }
    public string EngineDisplay => IsChromiumBased
        ? "Chromium"
        : (ProcessNamesCsv.Contains("firefox", StringComparison.OrdinalIgnoreCase) ||
           ProcessNamesCsv.Contains("librewolf", StringComparison.OrdinalIgnoreCase) ||
           ProcessNamesCsv.Contains("waterfox", StringComparison.OrdinalIgnoreCase)
            ? "Gecko"
            : "Native");
    public string StatusDisplay => IsIgnored
        ? "🚫 Ignored"
        : (IsNew ? "✨ NEW" : (IsAutoDiscovered ? "Auto" : (IsBuiltIn ? "Built-in" : "Custom")));

    public string BaselineSummary
    {
        get => _baselineSummary;
        private set { if (_baselineSummary != value) { _baselineSummary = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(BaselineSummary))); } }
    }

    public string BaselineDetail
    {
        get => _baselineDetail;
        private set { if (_baselineDetail != value) { _baselineDetail = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(BaselineDetail))); } }
    }

    public double? RecommendedThresholdMb
    {
        get => _recommendedThresholdMb;
        private set { if (_recommendedThresholdMb != value) { _recommendedThresholdMb = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(RecommendedThresholdMb))); } }
    }

    public PolicyMode RecommendedMode
    {
        get => _recommendedMode;
        private set { if (_recommendedMode != value) { _recommendedMode = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(RecommendedMode))); } }
    }

    public void UpdateRecommendation(ProfileRecommendation rec)
    {
        ArgumentNullException.ThrowIfNull(rec);
        BaselineSummary = rec.SummaryDisplay;
        BaselineDetail = rec.Reasoning;
        RecommendedThresholdMb = rec.RecommendedThresholdMb;
        RecommendedMode = rec.SuggestedMode;
    }

    public static EditableProfileVm FromModel(AppProfile p) => new()
    {
        Id = p.Id,
        DisplayName = p.DisplayName,
        ProcessNamesCsv = string.Join(", ", p.ProcessNames),
        IsChromiumBased = p.IsChromiumBased,
        Mode = p.Mode,
        HelperRecycleThresholdMb = p.HelperRecycleThresholdMb,
        MinIdleMinutes = p.MinIdleMinutes,
        CooldownMinutes = p.CooldownMinutes,
        DailyActionCap = p.DailyActionCap,
        AllowAutoGpuHelper = p.AllowAutoGpuHelper,
        AllowAutoUtilityHelper = p.AllowAutoUtilityHelper,
        JobCommitCeilingMb = p.JobCommitCeilingMb,
        DietFlagsJoined = string.Join(" ", p.DietFlags),
        IsBuiltIn = p.IsBuiltIn,
        IsAutoDiscovered = p.IsAutoDiscovered,
        IsNew = p.IsNew,
        IsIgnored = p.IsIgnored,
    };

    public AppProfile ToModel(AppProfile existing) => existing with
    {
        DisplayName = DisplayName.Trim(),
        ProcessNames = ProcessNamesCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        Mode = IsIgnored ? PolicyMode.Off : Mode,
        HelperRecycleThresholdMb = Math.Clamp(HelperRecycleThresholdMb, 50, 32768),
        MinIdleMinutes = Math.Clamp(MinIdleMinutes, 1, 180),
        CooldownMinutes = Math.Clamp(CooldownMinutes, 1, 1440),
        DailyActionCap = Math.Clamp(DailyActionCap, 1, 100),
        AllowAutoGpuHelper = AllowAutoGpuHelper,
        AllowAutoUtilityHelper = AllowAutoUtilityHelper,
        JobCommitCeilingMb = JobCommitCeilingMb,
        DietFlags = DietFlagsJoined.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        IsNew = false,
        IsIgnored = IsIgnored,
    };
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    public CommitSettingsStore SettingsStore { get; }
    public ProfileCatalog Profiles { get; }
    public ProfileObservationStore Observations { get; }
    public LeakRadar Radar { get; }
    public ICommitSystemReader SystemReader { get; }
    public IProcessTreeProvider ProcessTree { get; }
    public ICommitScanner Scanner { get; }
    public IWorkerRecycler Recycler { get; }
    public IUserActivityMonitor ActivityMonitor { get; }
    public ICommitDietLauncher DietLauncher { get; }
    public IActionLogger ActionLogger { get; }
    public CommitDiagnosticsService Diagnostics { get; }
    public CommitAiAdvisor AiAdvisor { get; }

    private readonly Dictionary<string, int> _dailyActionsByProfile = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DateTime> _lastActionByProfile = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(int Pid, DateTime StartTimeUtc), DateTime> _autoXRayTimestamps = new();
    private readonly HashSet<string> _dismissedProposalKeys = new(StringComparer.Ordinal);
    private DateTime _actionDayUtc = DateTime.UtcNow.Date;
    private CommitSystemSummary _lastSystemSummary = new();
    private readonly CommitLiveAlertBridge _liveAlertBridge = new();

    private IReadOnlyList<ProcessWorkerNode> _lastTrackedAll = Array.Empty<ProcessWorkerNode>();
    private IReadOnlyList<CommitLeakAlert> _lastAlerts = Array.Empty<CommitLeakAlert>();
    private IReadOnlyList<ProposedPolicyAction> _lastProposals = Array.Empty<ProposedPolicyAction>();
    private TimeSpan _lastIdleDuration;
    private bool _lastFsGame;
    private IReadOnlyCollection<string> _lastAudioApps = Array.Empty<string>();
    private readonly List<AppProfile> _pendingDiscoveredProfiles = new();
    private bool _pendingActionLogReload;
    private bool _pendingXRayRegionsSync;

    public ObservableCollection<ProcessRowVm> ProcessRows { get; } = new();
    public ObservableCollection<FamilySummaryRow> FamilyRows { get; } = new();
    public ObservableCollection<CommitLeakAlert> LeakAlertRows { get; } = new();
    public ObservableCollection<ProposedPolicyAction> ProposalRows { get; } = new();
    public ObservableCollection<EditableProfileVm> ProfileRows { get; } = new();
    public ObservableCollection<CommitActionResult> ActionLogRows { get; } = new();
    public ObservableCollection<MemoryRegionItem> XRayRegions { get; } = new();

    private string _commitSummaryHeadline = "Initializing telemetry...";
    private string _ramSummaryHeadline = "";
    private string _sensorSummaryHeadline = "";
    private double _commitPercent;
    private string _headroomVerdict = "HEALTHY HEADROOM";
    private CommitXRayReport? _pinnedBaselineXRay;
    private CommitXRayReport? _currentXRay;

    public event PropertyChangedEventHandler? PropertyChanged;

    public MainViewModel()
    {
        SettingsStore = new CommitSettingsStore();
        Profiles = new ProfileCatalog();
        Observations = new ProfileObservationStore();
        Radar = new LeakRadar();
        SystemReader = new WindowsCommitSystemReader();
        ProcessTree = new ProcessTreeAnalyzer(Profiles);
        Scanner = new WindowsCommitScanner();
        ActivityMonitor = new WindowsUserActivityMonitor();
        ActionLogger = new JsonlActionLogger();
        Recycler = new SafeWorkerRecycler(ProcessTree, ActionLogger);
        DietLauncher = new JobObjectLauncher(ActionLogger);
        Diagnostics = new CommitDiagnosticsService(SystemReader, ProcessTree, Scanner, ActivityMonitor, ActionLogger);
        AiAdvisor = new CommitAiAdvisor();

        ReloadProfilesIntoView();
        ReloadActionLog();
    }

    public CommitSystemSummary LastSystemSummary => _lastSystemSummary;
    public bool HasPendingUiSync { get; private set; }
    public int BackgroundSamplesWhileUiAsleep { get; private set; }
    public DateTime LastCollectionUtc { get; private set; } = DateTime.MinValue;
    public int ActiveLeakAlertCount => _lastAlerts.Count;

    public string CommitSummaryHeadline
    {
        get => _commitSummaryHeadline;
        private set { _commitSummaryHeadline = value; OnPropertyChanged(); }
    }

    public string RamSummaryHeadline
    {
        get => _ramSummaryHeadline;
        private set { _ramSummaryHeadline = value; OnPropertyChanged(); }
    }

    public string SensorSummaryHeadline
    {
        get => _sensorSummaryHeadline;
        private set { _sensorSummaryHeadline = value; OnPropertyChanged(); }
    }

    public double CommitPercent
    {
        get => _commitPercent;
        private set { _commitPercent = value; OnPropertyChanged(); }
    }

    public string HeadroomVerdict
    {
        get => _headroomVerdict;
        private set { _headroomVerdict = value; OnPropertyChanged(); }
    }

    public CommitXRayReport? CurrentXRay
    {
        get => _currentXRay;
        set { _currentXRay = value; OnPropertyChanged(); }
    }

    public CommitXRayReport? PinnedBaselineXRay
    {
        get => _pinnedBaselineXRay;
        set { _pinnedBaselineXRay = value; OnPropertyChanged(); }
    }

    public void ReloadProfilesIntoView()
    {
        ProfileRows.Clear();
        foreach (AppProfile p in Profiles.Profiles)
        {
            EditableProfileVm vm = EditableProfileVm.FromModel(p);
            vm.UpdateRecommendation(ProfileObservationStore.EvaluateRecommendation(p, Observations.GetObservation(p.Id)));
            ProfileRows.Add(vm);
        }
    }

    public void RefreshProfileBaselinesInPlace()
    {
        foreach (EditableProfileVm row in ProfileRows)
        {
            AppProfile? p = Profiles.Profiles.FirstOrDefault(x => string.Equals(x.Id, row.Id, StringComparison.OrdinalIgnoreCase));
            if (p is not null)
            {
                row.UpdateRecommendation(ProfileObservationStore.EvaluateRecommendation(p, Observations.GetObservation(p.Id)));
            }
        }
    }

    public void ReloadActionLog()
    {
        ActionLogRows.Clear();
        foreach (CommitActionResult item in ActionLogger.ReadRecent(200))
        {
            ActionLogRows.Add(item);
        }
    }

    public async Task<(IReadOnlyList<ProposedPolicyAction> NewNotifications, IReadOnlyList<CommitActionResult> ExecutedAuto, string? AutoXRayNote, IReadOnlyList<AppProfile> NewlyDiscovered)> RefreshTelemetryAsync(
        string? filterText,
        bool treeGrouping,
        bool updateUi = true,
        CancellationToken ct = default)
    {
        CommitSystemSummary sys = await Task.Run(SystemReader.Read, ct).ConfigureAwait(true);
        _lastSystemSummary = sys;

        // Always snapshot ALL accessible processes (Decision #7), then auto-discover any new multi-process/heavy apps
        IReadOnlyList<ProcessWorkerNode> rawAll = await Task.Run(() => ProcessTree.Snapshot(), ct).ConfigureAwait(true);
        IReadOnlyList<AppProfile> newlyDiscovered = Profiles.AutoDiscoverFromSnapshot(rawAll);
        if (newlyDiscovered.Count > 0)
        {
            rawAll = rawAll
                .Select(n => n with { ProfileId = Profiles.ResolveProfile(n.ProcessName).Id })
                .ToList();
            if (updateUi)
            {
                AppendNewProfilesToView(newlyDiscovered);
            }
            else
            {
                foreach (AppProfile p in newlyDiscovered)
                {
                    if (!_pendingDiscoveredProfiles.Any(x => string.Equals(x.Id, p.Id, StringComparison.OrdinalIgnoreCase)))
                    {
                        _pendingDiscoveredProfiles.Add(p);
                    }
                }
            }
        }

        DateTime nowUtc = DateTime.UtcNow;
        if (nowUtc.Date != _actionDayUtc)
        {
            _actionDayUtc = nowUtc.Date;
            _dailyActionsByProfile.Clear();
        }

        IReadOnlyList<ProcessWorkerNode> trackedAll = Radar.Ingest(rawAll, nowUtc, SettingsStore.Settings.RingBufferCapacity);

        TimeSpan idleDur = ActivityMonitor.GetUserIdleDuration();
        bool fsGame = ActivityMonitor.IsFullscreenOrGameActive();
        bool needAudioCheck = updateUi || !sys.HasHealthyHeadroom || Profiles.Profiles.Any(p => p.Mode is PolicyMode.Auto or PolicyMode.ProposeNotify);
        IReadOnlyCollection<string> audioApps = needAudioCheck
            ? await Task.Run(ActivityMonitor.GetActiveAudioProcessNames, ct).ConfigureAwait(true)
            : Array.Empty<string>();

        IReadOnlyList<CommitLeakAlert> alerts = Radar.EvaluateAlerts(SettingsStore.Settings);

        Observations.Ingest(trackedAll, alerts, Profiles, nowUtc);
        Observations.FlushIfDirty();

        var ctx = new PolicyEvaluationContext
        {
            NowUtc = nowUtc,
            UserIdleDuration = idleDur,
            FullscreenGameActive = fsGame,
            ActiveAudioProcessNames = audioApps,
            DailyActionCountByProfile = _dailyActionsByProfile,
            LastActionUtcByProfile = _lastActionByProfile,
        };

        IReadOnlyList<ProposedPolicyAction> allProposals = PolicyEngine.Evaluate(trackedAll, Profiles, SettingsStore.Settings, ctx);
        var executedAuto = new List<CommitActionResult>();
        var newNotify = new List<ProposedPolicyAction>();
        var pendingProposals = new List<ProposedPolicyAction>();

        foreach (ProposedPolicyAction prop in allProposals)
        {
            if (prop.EligibleForAuto)
            {
                bool dryRun = SettingsStore.Settings.DefaultDryRun;
                CommitActionResult res = await Recycler.RecycleHelperAsync(prop.Target, dryRun, userConfirmed: true, ct).ConfigureAwait(true);
                executedAuto.Add(res);
                RecordProfileActionCount(prop.ProfileId, nowUtc);
                continue;
            }

            string propKey = $"{prop.Target.ProcessId}:{prop.Target.StartTimeUtc:O}";
            pendingProposals.Add(prop);
            if (_dismissedProposalKeys.Add(propKey))
            {
                newNotify.Add(prop);
            }
        }

        if (executedAuto.Count > 0)
        {
            if (updateUi) ReloadActionLog();
            else _pendingActionLogReload = true;
        }

        string? autoXRayNote = (updateUi || !sys.HasHealthyHeadroom || alerts.Count > 0)
            ? await TryRunAdaptiveAutoXRayAsync(trackedAll, alerts, sys, nowUtc, updateUi, ct).ConfigureAwait(true)
            : null;

        _liveAlertBridge.PublishIfNeeded(sys, alerts, executedAuto, DateTimeOffset.UtcNow);

        _lastTrackedAll = trackedAll;
        _lastAlerts = alerts;
        _lastProposals = pendingProposals;
        _lastIdleDuration = idleDur;
        _lastFsGame = fsGame;
        _lastAudioApps = audioApps;
        LastCollectionUtc = nowUtc;

        if (updateUi)
        {
            ApplyAllTelemetryToUi(sys, trackedAll, alerts, pendingProposals, idleDur, fsGame, audioApps, filterText, treeGrouping);
            HasPendingUiSync = false;
            BackgroundSamplesWhileUiAsleep = 0;
        }
        else
        {
            HasPendingUiSync = true;
            BackgroundSamplesWhileUiAsleep++;
        }

        return (newNotify, executedAuto, autoXRayNote, newlyDiscovered);
    }

    /// <summary>
    /// Immediately materializes background telemetry captured while the window was hidden, minimized, or unfocused.
    /// </summary>
    public bool SyncPendingUiIfNeeded(string? filterText, bool treeGrouping, out int syncedBackgroundSamples, out int discoveredCount)
    {
        syncedBackgroundSamples = BackgroundSamplesWhileUiAsleep;
        discoveredCount = _pendingDiscoveredProfiles.Count;
        if (!HasPendingUiSync) return false;

        if (_pendingDiscoveredProfiles.Count > 0)
        {
            AppendNewProfilesToView(_pendingDiscoveredProfiles);
            _pendingDiscoveredProfiles.Clear();
        }

        if (_pendingActionLogReload)
        {
            ReloadActionLog();
            _pendingActionLogReload = false;
        }

        if (_pendingXRayRegionsSync && CurrentXRay is not null)
        {
            XRayRegions.Clear();
            foreach (MemoryRegionItem reg in CurrentXRay.TopRegions) XRayRegions.Add(reg);
            _pendingXRayRegionsSync = false;
            OnPropertyChanged(nameof(CurrentXRay));
        }

        ApplyAllTelemetryToUi(
            _lastSystemSummary,
            _lastTrackedAll,
            _lastAlerts,
            _lastProposals,
            _lastIdleDuration,
            _lastFsGame,
            _lastAudioApps,
            filterText,
            treeGrouping);

        HasPendingUiSync = false;
        BackgroundSamplesWhileUiAsleep = 0;
        return true;
    }

    private void ApplyAllTelemetryToUi(
        CommitSystemSummary sys,
        IReadOnlyList<ProcessWorkerNode> trackedAll,
        IReadOnlyList<CommitLeakAlert> alerts,
        IReadOnlyList<ProposedPolicyAction> pendingProposals,
        TimeSpan idleDur,
        bool fsGame,
        IReadOnlyCollection<string> audioApps,
        string? filterText,
        bool treeGrouping)
    {
        CommitPercent = Math.Clamp(sys.CommitUsedPercent, 0, 100);
        CommitSummaryHeadline = string.Format(
            CultureInfo.InvariantCulture,
            "{0:F2} / {1:F2}\u00A0GB ({2:F1}%)  •  Peak {3:F2}\u00A0GB  •  Headroom {4:F2}\u00A0GB",
            sys.CommitTotalBytes / 1073741824.0,
            sys.CommitLimitBytes / 1073741824.0,
            sys.CommitUsedPercent,
            sys.CommitPeakBytes / 1073741824.0,
            sys.CommitHeadroomBytes / 1073741824.0);
        HeadroomVerdict = sys.HasHealthyHeadroom
            ? "🟢 HEALTHY HEADROOM (high commit on idle helpers is accounting only until near limit)"
            : "⚠️ HIGH COMMIT PRESSURE (approaching OS commit limit — recycle idle helpers)";

        RamSummaryHeadline = string.Format(
            CultureInfo.InvariantCulture,
            "RAM: {0:F2} / {1:F2}\u00A0GB used\nMemCompression WS: {2:F0}\u00A0MB  •  PageSize: {3}\u00A0B",
            sys.PhysicalUsedBytes / 1073741824.0,
            sys.PhysicalTotalBytes / 1073741824.0,
            sys.MemCompressionWorkingSetBytes / 1048576.0,
            sys.PageSizeBytes);

        SensorSummaryHeadline = string.Format(
            CultureInfo.InvariantCulture,
            "User Idle: {0:F0}s  •  Fullscreen Guard: {1}\nActive Audio: {2}",
            idleDur.TotalSeconds,
            fsGame ? "🎮 ACTIVE" : "Clear",
            audioApps.Count == 0 ? "None" : string.Join(", ", audioApps.Take(3)));

        string[]? terms = string.IsNullOrWhiteSpace(filterText) ||
                          string.Equals(filterText.Trim(), "all", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(filterText.Trim(), "*", StringComparison.OrdinalIgnoreCase)
            ? null
            : filterText.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        IEnumerable<ProcessWorkerNode> visible = trackedAll;
        if (terms is not null)
        {
            visible = trackedAll.Where(n => terms.Any(t =>
                n.ProcessName.Contains(t, StringComparison.OrdinalIgnoreCase) ||
                n.Role.ToString().Contains(t, StringComparison.OrdinalIgnoreCase) ||
                n.ProfileId.Contains(t, StringComparison.OrdinalIgnoreCase)));
        }

        LeakAlertRows.Clear();
        foreach (CommitLeakAlert a in alerts) LeakAlertRows.Add(a);

        RefreshProfileBaselinesInPlace();

        var visibleList = visible.OrderByDescending(n => n.PrivateCommitMb).ToList();
        PopulateProcessRows(visibleList, treeGrouping);
        PopulateFamilyRows(trackedAll);

        ProposalRows.Clear();
        foreach (ProposedPolicyAction p in pendingProposals) ProposalRows.Add(p);
    }

    private void AppendNewProfilesToView(IReadOnlyList<AppProfile> newlyDiscovered)
    {
        foreach (AppProfile p in newlyDiscovered)
        {
            if (ProfileRows.Any(r => string.Equals(r.Id, p.Id, StringComparison.OrdinalIgnoreCase))) continue;
            int genericIdx = -1;
            for (int i = 0; i < ProfileRows.Count; i++)
            {
                if (string.Equals(ProfileRows[i].Id, "generic-default", StringComparison.OrdinalIgnoreCase))
                {
                    genericIdx = i;
                    break;
                }
            }

            EditableProfileVm vm = EditableProfileVm.FromModel(p);
            vm.UpdateRecommendation(ProfileObservationStore.EvaluateRecommendation(p, Observations.GetObservation(p.Id)));
            if (genericIdx >= 0) ProfileRows.Insert(genericIdx, vm);
            else ProfileRows.Add(vm);
        }
    }

    /// <summary>
    /// Adaptive self-triggered escalation: automatically captures a lightweight read-only Commit X-Ray
    /// whenever LeakRadar detects a leak or a process crosses its threshold (at most once per 10 min per PID).
    /// </summary>
    private async Task<string?> TryRunAdaptiveAutoXRayAsync(
        IReadOnlyList<ProcessWorkerNode> all,
        IReadOnlyList<CommitLeakAlert> alerts,
        CommitSystemSummary sys,
        DateTime nowUtc,
        bool updateUi,
        CancellationToken ct)
    {
        ProcessWorkerNode? suspect = null;
        if (alerts.Count > 0)
        {
            int alertPid = alerts[0].ProcessId;
            suspect = all.FirstOrDefault(n => n.ProcessId == alertPid && !n.IsSystemProtected && !n.IsAntiCheat && !n.AccessDenied);
        }

        if (suspect is null)
        {
            suspect = all
                .Where(n => n.ProcessId > 4 && !n.IsSystemProtected && !n.IsAntiCheat && !n.AccessDenied)
                .OrderByDescending(n => n.PrivateCommitMb)
                .FirstOrDefault(n =>
                {
                    AppProfile prof = Profiles.ResolveProfile(n.ProcessName);
                    return (!sys.HasHealthyHeadroom && n.PrivateCommitMb >= 300.0) ||
                           (prof.Mode != PolicyMode.Off && n.PrivateCommitMb >= prof.HelperRecycleThresholdMb * 1.25);
                });
        }

        if (suspect is null) return null;

        var key = (suspect.ProcessId, suspect.StartTimeUtc);
        if (_autoXRayTimestamps.TryGetValue(key, out DateTime lastScan) && (nowUtc - lastScan).TotalMinutes < 10.0)
        {
            return null;
        }

        _autoXRayTimestamps[key] = nowUtc;
        CommitXRayReport autoReport = await Scanner.ScanAsync(suspect.ProcessId, includeZeroPageScan: false, cancellationToken: ct).ConfigureAwait(true);
        if (!autoReport.Succeeded) return null;

        // If the user has not pinned/selected another X-Ray yet, populate the X-Ray card automatically
        if (CurrentXRay is null)
        {
            if (updateUi)
            {
                CurrentXRay = autoReport;
                XRayRegions.Clear();
                foreach (MemoryRegionItem reg in autoReport.TopRegions) XRayRegions.Add(reg);
                _pendingXRayRegionsSync = false;
            }
            else
            {
                _currentXRay = autoReport;
                _pendingXRayRegionsSync = true;
            }
        }

        return string.Format(
            CultureInfo.InvariantCulture,
            "Auto X-Ray triggered on {0} (PID {1}, {2}): {3:F0} MB private ({4:F0} MB Hot RAM, {5:F0} MB Not-Resident).",
            suspect.ProcessName,
            suspect.ProcessId,
            suspect.Role,
            autoReport.TotalPrivateCommitBytes / 1048576.0,
            autoReport.HotResidentPrivateBytes / 1048576.0,
            autoReport.NotResidentPrivateBytes / 1048576.0);
    }

    public Task<CommitAiAdviceResult> AskSpectraGravityAsync(ProcessWorkerNode node, CommitXRayReport? report, CancellationToken ct = default)
    {
        string profileId = string.IsNullOrEmpty(node.ProfileId) ? Profiles.ResolveProfile(node.ProcessName).Id : node.ProfileId;
        ProfileObservation? obs = Observations.GetObservation(profileId);
        return AiAdvisor.AnalyzeProcessCommitAsync(node, report, _lastSystemSummary, LeakAlertRows, obs, ct);
    }

    public Task<CommitAiAdviceResult> AskSpectraGravityForProfileAsync(AppProfile profile, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ProfileObservation? obs = Observations.GetObservation(profile.Id);
        ProfileRecommendation rec = ProfileObservationStore.EvaluateRecommendation(profile, obs);
        return AiAdvisor.AnalyzeProfileBaselineAsync(profile, obs, rec, _lastSystemSummary, ct);
    }

    public void RecordProfileActionCount(string profileId, DateTime utcNow)
    {
        _dailyActionsByProfile.TryGetValue(profileId, out int cur);
        _dailyActionsByProfile[profileId] = cur + 1;
        _lastActionByProfile[profileId] = utcNow;
    }

    public void SuppressProposal(ProposedPolicyAction prop)
    {
        ArgumentNullException.ThrowIfNull(prop);
        _dismissedProposalKeys.Add($"{prop.Target.ProcessId}:{prop.Target.StartTimeUtc:O}");
        ProposalRows.Remove(prop);
    }

    public void SnoozeProcess(string processName)
    {
        string norm = SafetyRules.NormalizeName(processName);
        if (string.IsNullOrWhiteSpace(norm)) return;
        var list = SettingsStore.Settings.SnoozedProcessNames.ToList();
        if (!list.Contains(norm, StringComparer.OrdinalIgnoreCase))
        {
            list.Add(norm);
            SettingsStore.Save(SettingsStore.Settings with { SnoozedProcessNames = list });
        }
    }

    private void PopulateProcessRows(List<ProcessWorkerNode> visible, bool treeGrouping)
    {
        ProcessRows.Clear();
        if (!treeGrouping)
        {
            foreach (ProcessWorkerNode n in visible) ProcessRows.Add(new ProcessRowVm(n, depth: 0));
            return;
        }

        var byPid = visible.ToDictionary(n => n.ProcessId);
        var childrenMap = new Dictionary<int, List<ProcessWorkerNode>>();
        var roots = new List<ProcessWorkerNode>();

        foreach (ProcessWorkerNode n in visible)
        {
            if (n.ParentIsAlive && byPid.ContainsKey(n.ParentProcessId) && n.ParentProcessId != n.ProcessId)
            {
                if (!childrenMap.TryGetValue(n.ParentProcessId, out List<ProcessWorkerNode>? kids))
                {
                    kids = new List<ProcessWorkerNode>();
                    childrenMap[n.ParentProcessId] = kids;
                }
                kids.Add(n);
            }
            else
            {
                roots.Add(n);
            }
        }

        var visited = new HashSet<int>();
        void EmitTree(ProcessWorkerNode node, int depth)
        {
            if (!visited.Add(node.ProcessId)) return;
            ProcessRows.Add(new ProcessRowVm(node, depth));
            if (childrenMap.TryGetValue(node.ProcessId, out List<ProcessWorkerNode>? kids))
            {
                foreach (ProcessWorkerNode c in kids.OrderByDescending(x => x.PrivateCommitMb))
                {
                    EmitTree(c, Math.Min(depth + 1, 4));
                }
            }
        }

        foreach (ProcessWorkerNode r in roots.OrderByDescending(x => x.PrivateCommitMb))
        {
            EmitTree(r, 0);
        }
    }

    private void PopulateFamilyRows(IReadOnlyList<ProcessWorkerNode> all)
    {
        FamilyRows.Clear();
        var grouped = all
            .Where(n => n.ProcessId > 4)
            .GroupBy(n =>
            {
                string id = string.IsNullOrEmpty(n.ProfileId) ? "generic-default" : n.ProfileId;
                AppProfile? resolved = Profiles.Profiles.FirstOrDefault(p => string.Equals(p.Id, id, StringComparison.OrdinalIgnoreCase));
                return resolved is { IsIgnored: true } ? "generic-default" : id;
            }, StringComparer.OrdinalIgnoreCase);

        var rows = new List<FamilySummaryRow>();
        foreach (var g in grouped)
        {
            AppProfile prof = Profiles.Profiles.FirstOrDefault(p => string.Equals(p.Id, g.Key, StringComparison.OrdinalIgnoreCase))
                              ?? Profiles.ResolveProfile(g.Key);
            string exe = g.Select(x => x.ExecutablePath).FirstOrDefault(x => !string.IsNullOrEmpty(x)) ?? string.Empty;
            string badge = prof.IsNew
                ? "✨ NEW"
                : (prof.IsAutoDiscovered ? "Auto" : (!prof.IsBuiltIn ? "Custom" : (prof.Id == "generic-default" ? "Generic" : "Built-in")));

            ProfileRecommendation rec = ProfileObservationStore.EvaluateRecommendation(prof, Observations.GetObservation(prof.Id));
            rows.Add(new FamilySummaryRow(
                prof.DisplayName,
                prof.Id,
                prof.Mode,
                g.Count(),
                g.Count(x => !x.IsProtectedFromRecycle),
                Math.Round(g.Sum(x => x.PrivateCommitMb), 1),
                Math.Round(g.Sum(x => x.WorkingSetMb), 1),
                Math.Round(g.Sum(x => x.NotResidentApproxMb), 1),
                exe,
                badge,
                prof.IsNew,
                prof.IsAutoDiscovered,
                prof.IsBuiltIn,
                rec.SummaryDisplay));
        }

        foreach (FamilySummaryRow r in rows.OrderByDescending(x => x.IsNew).ThenByDescending(x => x.TotalPrivateCommitMb))
        {
            FamilyRows.Add(r);
        }
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
