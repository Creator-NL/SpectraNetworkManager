using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Threading.Channels;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Platform.Windows.Ai;

namespace SpectraNetworkManager.Platform.Windows.Security;

/// <summary>
/// Full autonomous security orchestration engine ("Spectra Sentinel").
/// Connects ETW/process monitoring, SpectraCommitManager RWX/commit memory inspection,
/// SQLite behavioral learning, tiered multi-model AI (1B Fast Sentinel -> 14B Big Brother),
/// idle model sleep management, and threat-proportional reversible containment.
/// </summary>
[SupportedOSPlatform("windows5.1.2600")]
public sealed class SentinelCoordinator : IDisposable
{
    private readonly SentinelSettingsStore _settingsStore;
    private readonly BehaviorBaselineStore _baselineStore;
    private readonly SentinelAiRouter _aiRouter;
    private readonly ProcessResolver _resolver;
    private readonly ExecutableHashCache _hashCache;
    private readonly CommitMemoryAnomalyScanner _memoryScanner;
    private readonly ProcessSuspendController _suspendController;
    private readonly SentinelCircuitBreaker _circuitBreaker = new();
    private readonly RuleStore _rules;
    private readonly WindowsFirewallEnforcer _enforcer;
    private readonly IConnectionTerminator _terminator;
    private readonly QuarantineManager? _quarantineManager;
    private readonly EtwProcessSecuritySensor _sensor;
    private readonly bool _ownsSensor;
    private readonly Func<IReadOnlyList<ConnectionHistoryRecord>>? _recentConnsProvider;
    private readonly Func<IReadOnlyList<DiscoveredPort>>? _localSocketsProvider;

    private readonly ConcurrentDictionary<string, DateTimeOffset> _dedupCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Channel<SentinelTriggerEvent> _queue;
    private readonly object _lifecycleLock = new();

    private CancellationTokenSource? _cts;
    private Task? _workerTask;
    private Task? _sleepWatcherTask;
    private TieredModelResolution? _lastModels;
    private bool _disposed;

    private long _totalInspected;
    private long _totalFastAi;
    private long _totalDeepAi;
    private long _totalSuspended;
    private long _totalQuarantined;
    private long _totalDelayedAlerts;
    private string _language = "English";
    private string _persona = "Balanced";
    private string? _customPersona;

    public SentinelCoordinator(
        SentinelSettingsStore settingsStore,
        BehaviorBaselineStore baselineStore,
        SentinelAiRouter aiRouter,
        ProcessResolver resolver,
        ExecutableHashCache hashCache,
        CommitMemoryAnomalyScanner memoryScanner,
        ProcessSuspendController suspendController,
        RuleStore rules,
        WindowsFirewallEnforcer enforcer,
        IConnectionTerminator terminator,
        QuarantineManager? quarantineManager = null,
        EtwProcessSecuritySensor? sensor = null,
        Func<IReadOnlyList<ConnectionHistoryRecord>>? recentConnsProvider = null,
        Func<IReadOnlyList<DiscoveredPort>>? localSocketsProvider = null)
    {
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _baselineStore = baselineStore ?? throw new ArgumentNullException(nameof(baselineStore));
        _aiRouter = aiRouter ?? throw new ArgumentNullException(nameof(aiRouter));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _hashCache = hashCache ?? throw new ArgumentNullException(nameof(hashCache));
        _memoryScanner = memoryScanner ?? throw new ArgumentNullException(nameof(memoryScanner));
        _suspendController = suspendController ?? throw new ArgumentNullException(nameof(suspendController));
        _rules = rules ?? throw new ArgumentNullException(nameof(rules));
        _enforcer = enforcer ?? throw new ArgumentNullException(nameof(enforcer));
        _terminator = terminator ?? throw new ArgumentNullException(nameof(terminator));
        _quarantineManager = quarantineManager;
        _ownsSensor = sensor == null;
        _sensor = sensor ?? new EtwProcessSecuritySensor(_resolver);
        _recentConnsProvider = recentConnsProvider;
        _localSocketsProvider = localSocketsProvider;

        _queue = Channel.CreateBounded<SentinelTriggerEvent>(new BoundedChannelOptions(256)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false
        });

        _sensor.TriggerDetected += OnSensorTrigger;
        _aiRouter.ConsoleTraceEmitted += OnAiConsoleTrace;
    }

    private readonly object _consoleLock = new();
    private readonly Queue<SentinelConsoleEntry> _recentConsoleTraces = new();
    private const int MaxConsoleHistory = 250;

    public SentinelSettings Settings => _settingsStore.Settings;
    public BehaviorBaselineStore Baselines => _baselineStore;
    public ProcessSuspendController SuspendController => _suspendController;
    public CommitMemoryAnomalyScanner MemoryScanner => _memoryScanner;
    public SentinelCircuitBreaker CircuitBreaker => _circuitBreaker;
    public SentinelAiRouter AiRouter => _aiRouter;
    public bool IsRunning => _cts != null && !_cts.IsCancellationRequested && !_disposed;

    /// <summary>
    /// When true (e.g. Minimal / Training Mode with GPU AI Model Loading disabled),
    /// Sentinel never wakes or loads the 1B or 14B GGUF models into GPU VRAM (0 MB GPU guaranteed).
    /// </summary>
    public bool SuppressAiModelLoading { get; set; }

    /// <summary>
    /// When true (e.g. Minimal Mode set to "1B Small Model Only"), Sentinel allows the tiny 1B Gatekeeper
    /// model (~1 GB VRAM) to run, while strictly blocking any escalation or pre-escalation to the 14B model.
    /// </summary>
    public bool RestrictAiToSmallModelOnly { get; set; }

    /// <summary>
    /// When true, skips CommitMemoryAnomalyScanner VirtualQueryEx process walks during Minimal Mode.
    /// </summary>
    public bool SuppressMemoryXrayScanning { get; set; }

    /// <summary>
    /// When true, pauses background Sentinel trigger ingestion while Minimal Mode is active.
    /// </summary>
    public bool IsPausedByMinimalMode { get; set; }

    public void EmitMinimalModeLifecycleTrace(string headline, string detail)
    {
        OnAiConsoleTrace(new SentinelConsoleEntry
        {
            Category = SentinelConsoleCategory.ModelLifecycle,
            Tier = SentinelTier.DeterministicGatekeeper,
            Headline = headline,
            ThoughtProcess = detail
        });
    }

    public event Action<SentinelDecisionRecord>? DecisionRecorded;
    public event Action<SentinelDecisionRecord>? UserPromptRequired;
    public event Action<string>? CircuitBreakerTripped;
    public event Action<string>? StatusChanged;
    public event Action<SentinelConsoleEntry>? ConsoleTraceEmitted;

    /// <summary>
    /// Returns recent transparent AI thinking &amp; fast-path trace entries (oldest-to-newest) for late-opening consoles.
    /// </summary>
    public IReadOnlyList<SentinelConsoleEntry> GetRecentConsoleTraces(int max = 200)
    {
        lock (_consoleLock)
        {
            return _recentConsoleTraces.TakeLast(Math.Max(1, max)).ToArray();
        }
    }

    private void OnAiConsoleTrace(SentinelConsoleEntry entry)
    {
        lock (_consoleLock)
        {
            while (_recentConsoleTraces.Count >= MaxConsoleHistory)
                _recentConsoleTraces.Dequeue();
            _recentConsoleTraces.Enqueue(entry);
        }
        try { ConsoleTraceEmitted?.Invoke(entry); }
        catch { }
    }

    public void UpdatePersonaContext(string language, string persona, string? customPersona)
    {
        _language = string.IsNullOrWhiteSpace(language) ? "English" : language;
        _persona = string.IsNullOrWhiteSpace(persona) ? "Balanced" : persona;
        _customPersona = customPersona;
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_lifecycleLock)
        {
            if (_cts != null) return;
            _cts = new CancellationTokenSource();
            var ct = _cts.Token;

            try { _baselineStore.PruneSyntheticPidNoise(); } catch { }

            var s = _settingsStore.Settings;
            _sensor.Start(s.MonitorBackgroundProcessStarts, s.MonitorStartupChanges);

            _workerTask = Task.Run(() => WorkerLoopAsync(ct), ct);
            _sleepWatcherTask = Task.Run(() => SleepWatcherLoopAsync(ct), ct);

            _ = Task.Run(async () =>
            {
                try
                {
                    await RefreshModelResolutionAsync(ct).ConfigureAwait(false);
                    await _aiRouter.SyncServerSleepSettingAsync(s.SleepTimeoutMinutes, ct).ConfigureAwait(false);
                }
                catch { }
            }, ct);
        }

        StatusChanged?.Invoke($"Spectra Sentinel active in {_settingsStore.Settings.Mode} mode.");
    }

    public void Stop()
    {
        lock (_lifecycleLock)
        {
            if (_cts == null) return;
            try { _cts.Cancel(); } catch { }
            try { _sensor.Stop(); } catch { }
            _cts.Dispose();
            _cts = null;
        }

        StatusChanged?.Invoke("Spectra Sentinel background sensor stopped.");
    }

    public void ApplySettings(SentinelSettings updated)
    {
        ArgumentNullException.ThrowIfNull(updated);
        _settingsStore.Save(updated);

        if (updated.Mode == SentinelProtectionMode.Off)
        {
            if (IsRunning) Stop();
        }
        else if (!IsRunning && !_disposed)
        {
            Start();
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await _aiRouter.SyncServerSleepSettingAsync(updated.SleepTimeoutMinutes).ConfigureAwait(false);
                await RefreshModelResolutionAsync().ConfigureAwait(false);
            }
            catch { }
        });

        StatusChanged?.Invoke(updated.Mode == SentinelProtectionMode.Off
            ? "Sentinel turned OFF (not running in background)."
            : $"Sentinel configuration saved: Mode={updated.Mode}, AutoStart={updated.AutoStartOnLaunch}, Sleep={updated.SleepTimeoutMinutes}m");
    }

    public async Task<TieredModelResolution> RefreshModelResolutionAsync(CancellationToken ct = default)
    {
        var s = _settingsStore.Settings;
        var res = await _aiRouter.ResolveModelsAsync(s.FastTriageModel, s.DeepSpecialistModel, ct).ConfigureAwait(false);
        _lastModels = res;
        return res;
    }

    public void ResetCircuitBreaker()
    {
        _circuitBreaker.Reset();
        StatusChanged?.Invoke("Sentinel safety circuit breaker reset.");
    }

    private static readonly HashSet<string> FirstPartySpectraExecutableNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "spectranetworkmanager.exe",
        "spectranetworkmanager.engine.exe",
        "spectranetworkmanager.browserhost.exe",
        "spectragravity.app.exe",
        "spectracommitmanager.app.exe",
        "spectracommitmanager.probe.exe"
    };

    /// <summary>
    /// Returns true when the executable path is one of the first-party Spectra binaries running
    /// from the application's own installation directory.
    /// </summary>
    public static bool IsFirstPartySpectraBinary(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return false;

        string fileName = Path.GetFileName(executablePath.Trim());
        if (!FirstPartySpectraExecutableNames.Contains(fileName))
            return false;

        string baseDir = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        if (string.IsNullOrWhiteSpace(baseDir))
            return false;

        string? fileDir = Path.GetDirectoryName(executablePath.Trim());
        return !string.IsNullOrWhiteSpace(fileDir) &&
               string.Equals(Path.TrimEndingDirectorySeparator(fileDir), baseDir, StringComparison.OrdinalIgnoreCase);
    }

    private static readonly HashSet<string> InternalSpectraHelperNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe",
        "pwsh.exe",
        "netsh.exe",
        "ipconfig.exe",
        "route.exe",
        "icacls.exe"
    };

    public static bool IsInternalSpectraHelperCommand(SentinelTriggerEvent trigger, string? resolvedParentName = null)
    {
        if (trigger is null) return false;
        string childBase = BehaviorBaselineStore.NormalizeProcessBaseName(
            !string.IsNullOrWhiteSpace(trigger.ProcessName) ? trigger.ProcessName : trigger.ExecutablePath);
        if (!InternalSpectraHelperNames.Contains(childBase))
            return false;

        if (trigger.ParentPid is > 0 && trigger.ParentPid.Value == Environment.ProcessId)
            return true;

        string parentBase = BehaviorBaselineStore.NormalizeProcessBaseName(resolvedParentName ?? trigger.ParentName);
        return parentBase.Equals("spectranetworkmanager.exe", StringComparison.OrdinalIgnoreCase) ||
               parentBase.Equals("spectranetworkmanager.engine.exe", StringComparison.OrdinalIgnoreCase);
    }

    public void EnqueueTrigger(SentinelTriggerEvent trigger)
    {
        ArgumentNullException.ThrowIfNull(trigger);
        if (_disposed || IsPausedByMinimalMode || _settingsStore.Settings.Mode == SentinelProtectionMode.Off) return;
        if (trigger.Pid > 0 && trigger.Pid == Environment.ProcessId) return;
        if (IsInternalSpectraHelperCommand(trigger)) return;

        string programKey = BehaviorBaselineStore.NormalizeProgramKey(trigger.ExecutablePath, trigger.ProcessName);
        string dedupTarget = trigger.TriggerKind == SentinelTriggerKind.DgaDns
            ? (!string.IsNullOrWhiteSpace(trigger.DomainOrSni) ? trigger.DomainOrSni : trigger.RemoteEndpoint ?? "")
            : (trigger.RemoteEndpoint ?? "");
        string key = $"{programKey}|{trigger.TriggerKind}|{dedupTarget}";
        var now = DateTimeOffset.UtcNow;

        TimeSpan cooldown = trigger.TriggerKind switch
        {
            SentinelTriggerKind.C2Beaconing => TimeSpan.FromSeconds(180),
            SentinelTriggerKind.DgaDns => TimeSpan.FromSeconds(90),
            SentinelTriggerKind.GeoFenceHit => TimeSpan.FromSeconds(120),
            SentinelTriggerKind.NetworkConnection => TimeSpan.FromSeconds(120),
            _ => TimeSpan.FromSeconds(10)
        };

        // Always enforce per-target cooldown on periodic network hunters even when deterministic floor >= 70.
        bool enforcePeriodicCooldown = trigger.TriggerKind is SentinelTriggerKind.C2Beaconing
            or SentinelTriggerKind.DgaDns
            or SentinelTriggerKind.GeoFenceHit;

        if ((enforcePeriodicCooldown || trigger.DeterministicFloorScore < 70) &&
            _dedupCache.TryGetValue(key, out var last) &&
            now - last < cooldown)
        {
            return;
        }

        // Prevent NetworkConnection bursts from flooding Sentinel when an app opens many sockets in parallel
        if (trigger.TriggerKind == SentinelTriggerKind.NetworkConnection && trigger.DeterministicFloorScore < 45)
        {
            string netBurstKey = $"{programKey}|NetBurst";
            if (_dedupCache.TryGetValue(netBurstKey, out var lastNet) &&
                now - lastNet < TimeSpan.FromSeconds(45))
            {
                return;
            }
            _dedupCache[netBurstKey] = now;
        }

        // Rate-limit repeated C2Beaconing wakes per program (e.g., browser opening multiple endpoints in 60s)
        if (trigger.TriggerKind == SentinelTriggerKind.C2Beaconing)
        {
            string beaconBurstKey = $"{programKey}|BeaconBurst";
            if (_dedupCache.TryGetValue(beaconBurstKey, out var lastBeacon) &&
                now - lastBeacon < TimeSpan.FromSeconds(60))
            {
                return;
            }
            _dedupCache[beaconBurstKey] = now;
        }

        _dedupCache[key] = now;
        if (_dedupCache.Count > 1000)
        {
            var cutoff = now - TimeSpan.FromMinutes(5);
            foreach (var kv in _dedupCache)
            {
                if (kv.Value < cutoff)
                    _dedupCache.TryRemove(kv.Key, out _);
            }
        }

        _queue.Writer.TryWrite(trigger);
    }

    public SentinelStatusSnapshot GetStatusSnapshot()
    {
        var s = _settingsStore.Settings;
        var readiness = _baselineStore.GetReadiness(s.LearningRecommendedPrograms, s.LearningRecommendedHours);
        var models = _lastModels;

        return new SentinelStatusSnapshot
        {
            Mode = s.Mode,
            AutoStartOnLaunch = s.AutoStartOnLaunch,
            IsRunning = IsRunning,
            CircuitBreakerTripped = _circuitBreaker.IsTripped,
            CircuitBreakerReason = _circuitBreaker.TripReason,
            Readiness = readiness,
            PendingQueueCount = _queue.Reader.CanCount ? _queue.Reader.Count : 0,
            TotalEventsInspected = Interlocked.Read(ref _totalInspected),
            TotalFastAiTriages = Interlocked.Read(ref _totalFastAi),
            TotalDeepAiEscalations = Interlocked.Read(ref _totalDeepAi),
            TotalSuspendedCount = Interlocked.Read(ref _totalSuspended),
            TotalQuarantinedCount = Interlocked.Read(ref _totalQuarantined),
            TotalDelayedAlerts = Interlocked.Read(ref _totalDelayedAlerts),
            ActiveFastModel = models?.FastModel ?? s.FastTriageModel,
            ActiveDeepModel = models?.DeepModel ?? s.DeepSpecialistModel,
            FastModelAvailable = models?.FastModelAvailable ?? false,
            DeepModelAvailable = models?.DeepModelAvailable ?? false,
            LoadedServerModel = models?.LoadedServerModel ?? _aiRouter.LastActiveModel,
            SleepTimeoutMinutes = s.SleepTimeoutMinutes
        };
    }

    public async Task<SentinelDecisionRecord> RunManualMemoryAndHostScanAsync(
        int pid,
        string processName,
        string? executablePath = null,
        CancellationToken ct = default)
    {
        var info = pid > 0 ? _resolver.Resolve(pid) : null;
        var trigger = new SentinelTriggerEvent
        {
            ObservedAtUtc = DateTimeOffset.UtcNow,
            TriggerKind = pid > 0 ? SentinelTriggerKind.MemoryAnomaly : SentinelTriggerKind.ManualAudit,
            Pid = pid,
            ParentPid = info?.ParentPid,
            ProcessName = string.IsNullOrWhiteSpace(processName) ? (info?.Name ?? $"PID {pid}") : processName,
            ParentName = info?.ParentName,
            ExecutablePath = executablePath ?? info?.Path,
            CommandLine = info?.CommandLine,
            DeterministicFloorScore = 35
        };

        return await EvaluateTriggerNowAsync(trigger, ct).ConfigureAwait(false);
    }

    public async Task<SentinelDecisionRecord> EvaluateTriggerNowAsync(SentinelTriggerEvent trigger, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(trigger);

        IReadOnlyList<StartupEntry>? startups = null;
        if (trigger.TriggerKind is SentinelTriggerKind.StartupPersistence or SentinelTriggerKind.ManualAudit)
        {
            try { startups = StartupManager.GetAllEntries(); } catch { }
        }

        IReadOnlyList<DiscoveredPort>? sockets = null;
        try { sockets = _localSocketsProvider?.Invoke(); } catch { }

        IReadOnlyList<ConnectionHistoryRecord>? conns = null;
        try { conns = _recentConnsProvider?.Invoke(); } catch { }

        VerifiedProcessEvidence evidence = trigger.Pid > 0
            ? ProcessEvidenceCollector.CollectForPid(
                trigger.Pid,
                _resolver,
                _hashCache,
                startups,
                sockets,
                conns,
                trigger.ProcessName,
                trigger.ExecutablePath,
                trigger.ParentName,
                trigger.CommandLine)
            : ProcessEvidenceCollector.CollectForPath(trigger.ExecutablePath ?? trigger.ProcessName, _hashCache, startups, sockets, conns);

        // Merge any extra trigger context not present in live evidence yet
        var flags = new List<string>(evidence.SecurityFlags);
        if (trigger.TriggerKind == SentinelTriggerKind.DgaDns && !flags.Contains("DgaDnsQuery", StringComparer.OrdinalIgnoreCase))
            flags.Add("DgaDnsQuery");
        if (trigger.TriggerKind == SentinelTriggerKind.C2Beaconing && !flags.Contains("PeriodicC2Beaconing", StringComparer.OrdinalIgnoreCase))
            flags.Add("PeriodicC2Beaconing");
        if (trigger.TriggerKind == SentinelTriggerKind.GeoFenceHit && !flags.Contains("GeoFenceHit", StringComparer.OrdinalIgnoreCase))
            flags.Add("GeoFenceHit");
        if (trigger.IsBackgroundSession && !trigger.HasVisibleWindow && !flags.Contains("BackgroundNoWindow", StringComparer.OrdinalIgnoreCase))
            flags.Add("BackgroundNoWindow");

        var activeConns = new List<string>(evidence.ActiveConnections);
        string? triggerConnContext = BuildTriggerConnectionContext(trigger);
        if (!string.IsNullOrWhiteSpace(triggerConnContext) &&
            !activeConns.Any(c => string.Equals(c, triggerConnContext, StringComparison.OrdinalIgnoreCase)))
        {
            activeConns.Insert(0, triggerConnContext);
        }

        var recentDns = new List<string>(evidence.RecentDnsQueries);
        if (!string.IsNullOrWhiteSpace(trigger.DomainOrSni) &&
            !recentDns.Any(d => string.Equals(d, trigger.DomainOrSni.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            recentDns.Insert(0, trigger.DomainOrSni.Trim());
        }

        evidence = evidence with
        {
            CommandLine = !string.IsNullOrWhiteSpace(evidence.CommandLine) ? evidence.CommandLine : PromptSanitizer.Sanitize(trigger.CommandLine, 512),
            ParentProcessName = evidence.ParentProcessName ?? trigger.ParentName,
            SecurityFlags = flags,
            ActiveConnections = activeConns,
            RecentDnsQueries = recentDns
        };

        ProcessMemoryAnomalySnapshot? mem = null;
        if (!SuppressMemoryXrayScanning && _settingsStore.Settings.MonitorCommitMemoryAnomalies && trigger.Pid > 4)
        {
            mem = _memoryScanner.InspectProcess(trigger.Pid, evidence.ProcessName, evidence.ExecutablePath);
        }

        return await EvaluateEvidenceAsync(trigger, evidence, mem, ct).ConfigureAwait(false);
    }

    public async Task<SentinelDecisionRecord> EvaluateEvidenceAsync(
        SentinelTriggerEvent trigger,
        VerifiedProcessEvidence evidence,
        ProcessMemoryAnomalySnapshot? memory,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(trigger);
        ArgumentNullException.ThrowIfNull(evidence);

        Interlocked.Increment(ref _totalInspected);
        var s = _settingsStore.Settings;
        var sigInfo = new SignatureInfo(evidence.SignatureStatus, evidence.Publisher, evidence.IsOsBinary);

        // 1. Command-line / LOLBin / parent-child lineage analysis
        var cmdResult = CommandLineThreatAnalyzer.Analyze(
            evidence.ProcessName,
            evidence.ExecutablePath,
            evidence.CommandLine,
            evidence.ParentProcessName,
            trigger.IsBackgroundSession,
            trigger.HasVisibleWindow,
            sigInfo);

        var combinedFlags = new List<string>(evidence.SecurityFlags);
        foreach (var f in cmdResult.Flags)
        {
            if (!combinedFlags.Contains(f, StringComparer.OrdinalIgnoreCase))
                combinedFlags.Add(f);
        }
        if (memory is { HasUnbackedPrivateExecutableMemory: true, IsKnownJitProcess: false } &&
            !combinedFlags.Contains("UnbackedPrivateRwxMemory", StringComparer.OrdinalIgnoreCase))
        {
            combinedFlags.Add("UnbackedPrivateRwxMemory");
        }
        if (memory is { CommitManagerLeakAlertActive: true } &&
            !combinedFlags.Contains("CommitManagerLeakAlert", StringComparer.OrdinalIgnoreCase))
        {
            combinedFlags.Add("CommitManagerLeakAlert");
        }
        evidence = evidence with { SecurityFlags = combinedFlags };

        // 2. Gatekeeper & Baseline Drift evaluation
        var gatekeeper = GatekeeperSentinelEngine.Evaluate(evidence);
        bool hasThreatFlag = combinedFlags.Any(f => !GatekeeperSentinelEngine.IsInformationalContextFlag(f));
        bool hasNonBenignCmdFlag = cmdResult.Flags.Any(f =>
            !f.Equals("SilentBackgroundStartup", StringComparison.OrdinalIgnoreCase) &&
            !GatekeeperSentinelEngine.IsInformationalContextFlag(f));

        // 2a. Avoid GPU swaps and baseline/review pollution on transient or access-denied pathless processes with zero threat signs
        bool isPathlessBenignPid =
            string.IsNullOrWhiteSpace(evidence.ExecutablePath) &&
            (BehaviorBaselineStore.IsSyntheticProcessName(evidence.ProcessName) || s.Mode == SentinelProtectionMode.Learning) &&
            (evidence.VerificationLevel == IdentityVerificationLevel.EphemeralOrExited || s.Mode == SentinelProtectionMode.Learning) &&
            trigger.TriggerKind == SentinelTriggerKind.ProcessStart &&
            !cmdResult.IsCriticalLolBin &&
            !hasNonBenignCmdFlag &&
            !(memory?.IsSuspiciousMemory ?? false) &&
            evidence.ListeningPorts.Count == 0 &&
            evidence.ActiveConnections.Count == 0 &&
            trigger.DeterministicFloorScore == 0 &&
            !hasThreatFlag;

        if (isPathlessBenignPid)
        {
            var pathlessRec = new SentinelDecisionRecord
            {
                ObservedAtUtc = trigger.ObservedAtUtc,
                DecidedAtUtc = DateTimeOffset.UtcNow,
                WasDelayedEvaluation = false,
                ModeAtDecision = s.Mode,
                TriggerKind = trigger.TriggerKind,
                HighestTierUsed = SentinelTier.DeterministicGatekeeper,
                ActionTaken = SentinelActionKind.ObserveOnly,
                Pid = trigger.Pid,
                ProcessName = evidence.ProcessName,
                ParentName = evidence.ParentProcessName,
                DeterministicRiskScore = 0,
                FinalRiskScore = 0,
                Summary = "Process exited or restricted path inspection with no anomalous network, command-line, or memory indicators.",
                Reasoning = "Skipped LLM inspection and review queue noise for benign pathless PID.",
                EvidenceFlags = combinedFlags,
                BaselineDriftReasons = Array.Empty<string>(),
                MemorySnapshot = memory
            };
            OnAiConsoleTrace(new SentinelConsoleEntry
            {
                Category = SentinelConsoleCategory.FastPathSkip,
                Tier = SentinelTier.DeterministicGatekeeper,
                ProcessName = evidence.ProcessName,
                Pid = trigger.Pid,
                DeterministicFloor = 0,
                FinalRiskScore = 0,
                Headline = $"Zero-VRAM Pathless Skip: {evidence.ProcessName} (PID {trigger.Pid})",
                ThoughtProcess = pathlessRec.Reasoning
            });
            return pathlessRec;
        }

        var drift = _baselineStore.EvaluateDrift(trigger, evidence.Sha256, sigInfo, memory, cmdResult.NormalizedPattern);
        int deterministicFloor = SentinelActionPlanner.ComputeDeterministicFloor(
            evidence, gatekeeper, cmdResult, drift, memory, trigger.DeterministicFloorScore);

        // 3. Zero-VRAM Fast Path for clean known baseline or explicitly user-trusted software
        bool isRoutineEvent = trigger.TriggerKind is SentinelTriggerKind.ProcessStart or SentinelTriggerKind.NetworkConnection;
        bool matchesCleanBaseline =
            drift.IsTrustOverrideAllowed ||
            (drift.MatchesBaseline &&
             (evidence.SignatureStatus == SignatureStatus.Valid ||
              (evidence.SignatureStatus == SignatureStatus.NotSigned &&
               GatekeeperSentinelEngine.IsStandardInstallDirectory(evidence.ExecutablePath))));

        bool isKnownClean = drift.HasPriorBaseline &&
                            !drift.IsUserFlagged &&
                            matchesCleanBaseline &&
                            deterministicFloor < 30 &&
                            !(memory?.IsSuspiciousMemory ?? false) &&
                            !hasNonBenignCmdFlag &&
                            !hasThreatFlag &&
                            isRoutineEvent;

        bool hasNonBeaconThreatFlag = combinedFlags.Any(f =>
            !GatekeeperSentinelEngine.IsInformationalContextFlag(f) &&
            !f.Equals("PeriodicC2Beaconing", StringComparison.OrdinalIgnoreCase));

        bool isLearnedSignedBeacon = trigger.TriggerKind == SentinelTriggerKind.C2Beaconing &&
                                     drift.HasPriorBaseline &&
                                     !drift.IsUserFlagged &&
                                     matchesCleanBaseline &&
                                     evidence.SignatureStatus == SignatureStatus.Valid &&
                                     GatekeeperSentinelEngine.IsStandardInstallDirectory(evidence.ExecutablePath) &&
                                     deterministicFloor < 30 &&
                                     !(memory?.IsSuspiciousMemory ?? false) &&
                                     !hasNonBenignCmdFlag &&
                                     !hasNonBeaconThreatFlag &&
                                     _baselineStore.IsKnownDestination(trigger.ExecutablePath, trigger.ProcessName, trigger.DomainOrSni, trigger.RemoteEndpoint);

        if ((isKnownClean || isLearnedSignedBeacon) && s.Mode is not SentinelProtectionMode.MonitorOnly and not SentinelProtectionMode.Off)
        {
            _baselineStore.RecordBenignObservation(trigger, evidence.Sha256, sigInfo, memory, cmdResult.NormalizedPattern);
            var cleanRec = new SentinelDecisionRecord
            {
                ObservedAtUtc = trigger.ObservedAtUtc,
                DecidedAtUtc = DateTimeOffset.UtcNow,
                WasDelayedEvaluation = false,
                ModeAtDecision = s.Mode,
                TriggerKind = trigger.TriggerKind,
                HighestTierUsed = SentinelTier.BaselineFastPath,
                ActionTaken = SentinelActionKind.AllowAndLearn,
                Pid = trigger.Pid,
                ProcessName = evidence.ProcessName,
                ExecutablePath = evidence.ExecutablePath,
                CommandLine = evidence.CommandLine,
                ParentName = evidence.ParentProcessName,
                DeterministicRiskScore = deterministicFloor,
                FinalRiskScore = deterministicFloor,
                Summary = $"Matched learned baseline ({drift.DriftReasons.Count} drift warnings).",
                Reasoning = gatekeeper.Reason,
                EvidenceFlags = combinedFlags,
                BaselineDriftReasons = drift.DriftReasons,
                MemorySnapshot = memory
            };
            OnAiConsoleTrace(new SentinelConsoleEntry
            {
                Category = SentinelConsoleCategory.FastPathSkip,
                Tier = SentinelTier.BaselineFastPath,
                ProcessName = evidence.ProcessName,
                Pid = trigger.Pid,
                DeterministicFloor = deterministicFloor,
                FinalRiskScore = deterministicFloor,
                Headline = $"Zero-VRAM Baseline Hit: {evidence.ProcessName} (PID {trigger.Pid}) -> Allow & Learn",
                ThoughtProcess = $"Matched trusted/learned baseline cleanly (Floor={deterministicFloor}, Sig={evidence.SignatureStatus}, 0 GPU tokens used)."
            });
            return cleanRec;
        }

        // 4. Tiered AI Inspection (1B Fast Sentinel -> 14B Big Brother)
        // Skip unnecessary VRAM swaps in Learn Mode on cryptographically verified clean software, first-party Spectra tools,
        // and clean unsigned software inside standard install directories — reserve GPU inference for unknown/drifted/anomalous events.
        SentinelAiInspectionOutcome? aiOutcome = null;
        bool isActiveMode = s.Mode is not SentinelProtectionMode.MonitorOnly and not SentinelProtectionMode.Off;
        bool isCleanBaselineProfile = !drift.IsUserFlagged &&
                                      deterministicFloor < 45 &&
                                      !hasNonBenignCmdFlag &&
                                      !cmdResult.IsCriticalLolBin &&
                                      !(memory?.IsSuspiciousMemory ?? false) &&
                                      !hasThreatFlag;

        bool isCleanVerifiedInLearn = s.Mode == SentinelProtectionMode.Learning &&
                                      isCleanBaselineProfile &&
                                      isRoutineEvent &&
                                      (evidence.SignatureStatus == SignatureStatus.Valid ||
                                       IsFirstPartySpectraBinary(evidence.ExecutablePath) ||
                                       GatekeeperSentinelEngine.IsStandardInstallDirectory(evidence.ExecutablePath));

        bool isCleanOsCore = evidence.IsOsBinary &&
                             evidence.VerificationLevel == IdentityVerificationLevel.VerifiedSystemBinary &&
                             evidence.SignatureStatus == SignatureStatus.Valid &&
                             isCleanBaselineProfile &&
                             deterministicFloor < 30 &&
                             (drift.MatchesBaseline || !drift.HasPriorBaseline) &&
                             isRoutineEvent;

        bool isExitedSignedBeacon = trigger.TriggerKind == SentinelTriggerKind.C2Beaconing &&
                                    trigger.Pid > 4 &&
                                    drift.HasPriorBaseline &&
                                    !drift.IsUserFlagged &&
                                    evidence.SignatureStatus == SignatureStatus.Valid &&
                                    !hasNonBenignCmdFlag &&
                                    !cmdResult.IsCriticalLolBin &&
                                    !(memory?.CommitManagerLeakAlertActive ?? false) &&
                                    (memory is null or { ScanSucceeded: false }) &&
                                    IsProcessExited(trigger.Pid);

        bool shouldInvokeAi = !SuppressAiModelLoading &&
                              (isActiveMode || trigger.TriggerKind == SentinelTriggerKind.ManualAudit) &&
                              !isCleanVerifiedInLearn &&
                              !isCleanOsCore &&
                              !isExitedSignedBeacon &&
                              (deterministicFloor >= 30 || !drift.HasPriorBaseline || !drift.MatchesBaseline || hasNonBenignCmdFlag || hasThreatFlag || (memory?.IsSuspiciousMemory ?? false));

        if (shouldInvokeAi)
        {
            aiOutcome = await _aiRouter.InspectWithMultiModelAsync(
                evidence, s, deterministicFloor, drift.DriftReasons, memory,
                _language, _persona, _customPersona,
                restrictToSmallModelOnly: RestrictAiToSmallModelOnly,
                ct: ct).ConfigureAwait(false);

            if (aiOutcome.FastTriage?.IsAiGenerated == true)
                Interlocked.Increment(ref _totalFastAi);
            if (aiOutcome.HighestTier == SentinelTier.DeepSpecialist14B && aiOutcome.DeepReport?.IsAiGenerated == true)
                Interlocked.Increment(ref _totalDeepAi);
        }
        else if (isActiveMode)
        {
            string skipWhy = SuppressAiModelLoading
                ? $"Minimal Mode (Zero-VRAM Lock active): GPU model loading is disabled (Floor={deterministicFloor}, Sig={evidence.SignatureStatus}) — evaluated deterministically with 0 MB VRAM."
                : isExitedSignedBeacon
                    ? "Exited PID on signed baselined beacon event — skipped duplicate GPU wake."
                    : isCleanVerifiedInLearn
                        ? $"Clean software in Learn Mode ({evidence.SignatureStatus}, std/Spectra path, Floor={deterministicFloor}) — recorded silently without GPU wake."
                        : isCleanOsCore
                            ? $"Verified Windows OS binary (Floor={deterministicFloor}) — zero-VRAM skip."
                            : $"Low-risk routine event (Floor={deterministicFloor} < 30, no drift/flags) — GPU stayed asleep.";
            OnAiConsoleTrace(new SentinelConsoleEntry
            {
                Category = SentinelConsoleCategory.FastPathSkip,
                Tier = SentinelTier.DeterministicGatekeeper,
                ProcessName = evidence.ProcessName,
                Pid = trigger.Pid,
                DeterministicFloor = deterministicFloor,
                Headline = SuppressAiModelLoading
                    ? $"⚡ Minimal Mode Skip (0 VRAM): {evidence.ProcessName} (PID {trigger.Pid})"
                    : $"Zero-VRAM Clean Skip: {evidence.ProcessName} (PID {trigger.Pid})",
                ThoughtProcess = skipWhy
            });
        }

        var decidedAt = DateTimeOffset.UtcNow;
        bool isDelayed = (decidedAt - trigger.ObservedAtUtc).TotalSeconds >= 1.5;

        // 5. Threat-Proportional Response Decision
        var plan = SentinelActionPlanner.DecideAction(
            s,
            evidence,
            deterministicFloor,
            aiOutcome?.FastTriage?.RiskScore,
            aiOutcome?.DeepReport,
            drift,
            cmdResult,
            memory,
            _circuitBreaker,
            decidedAt,
            aiOutcome?.QuestionForUser);

        // 6. Execute chosen containment / learning action
        string? containmentRef = null;
        bool isReversible = false;
        string finalReasoning = plan.Reasoning;

        if (plan.Action == SentinelActionKind.AllowAndLearn)
        {
            _baselineStore.RecordBenignObservation(trigger, evidence.Sha256, sigInfo, memory, cmdResult.NormalizedPattern);
        }
        else if (plan.Action == SentinelActionKind.NetworkIsolate)
        {
            IsolateNetwork(evidence.ExecutablePath, trigger.Pid);
            isReversible = true;
            containmentRef = $"net:{evidence.ExecutablePath ?? trigger.Pid.ToString()}";
        }
        else if (plan.Action == SentinelActionKind.SuspendFirstAndAsk)
        {
            IsolateNetwork(evidence.ExecutablePath, trigger.Pid);
            bool isMasquerade = combinedFlags.Contains("NameMasquerade", StringComparer.OrdinalIgnoreCase);
            string suspMsg = $"No active PID ({trigger.Pid}) to suspend.";
            bool suspended = trigger.Pid > 4 && _suspendController.TrySuspend(
                trigger.Pid, evidence.ProcessName, evidence.ExecutablePath, sigInfo, isMasquerade, plan.Reasoning, out suspMsg);
            _circuitBreaker.RecordContainment(decidedAt, s.CircuitBreakerWindowSeconds);
            if (suspended)
            {
                Interlocked.Increment(ref _totalSuspended);
                isReversible = true;
                containmentRef = $"suspend:{trigger.Pid}";
                finalReasoning = $"{suspMsg} {plan.Reasoning}";
            }
            else
            {
                finalReasoning = $"{suspMsg} Network isolated instead. {plan.Reasoning}";
            }
        }
        else if (plan.Action == SentinelActionKind.QuarantineAndFreeze)
        {
            IsolateNetwork(evidence.ExecutablePath, trigger.Pid);
            bool isMasquerade = combinedFlags.Contains("NameMasquerade", StringComparer.OrdinalIgnoreCase);
            if (trigger.Pid > 4)
            {
                _suspendController.TrySuspend(trigger.Pid, evidence.ProcessName, evidence.ExecutablePath, sigInfo, isMasquerade, plan.Reasoning, out _);
            }
            _circuitBreaker.RecordContainment(decidedAt, s.CircuitBreakerWindowSeconds);

            if (_quarantineManager != null && !string.IsNullOrWhiteSpace(evidence.ExecutablePath))
            {
                var (qOk, qMsg, snapshot) = await _quarantineManager.QuarantineAsync(evidence.ExecutablePath, plan.Reasoning).ConfigureAwait(false);
                if (qOk && snapshot != null)
                {
                    Interlocked.Increment(ref _totalQuarantined);
                    isReversible = true;
                    containmentRef = $"quarantine:{snapshot.Id}";
                    finalReasoning = $"{qMsg} {plan.Reasoning}";
                }
                else
                {
                    finalReasoning = $"{qMsg} {plan.Reasoning}";
                }
            }
            else if (trigger.Pid > 4)
            {
                _suspendController.TryTerminate(trigger.Pid, out _);
                Interlocked.Increment(ref _totalQuarantined);
            }
        }

        if (_circuitBreaker.IsTripped && s.Mode == SentinelProtectionMode.Autonomous)
        {
            _settingsStore.Save(s with { Mode = SentinelProtectionMode.AssistedGuardian });
            CircuitBreakerTripped?.Invoke(_circuitBreaker.TripReason ?? "Circuit breaker downgraded Autonomous Mode to Assisted Guardian.");
        }

        if (isDelayed && plan.Action is SentinelActionKind.AskUserQuestion or SentinelActionKind.SuspendFirstAndAsk or SentinelActionKind.QuarantineAndFreeze or SentinelActionKind.NetworkIsolate)
        {
            Interlocked.Increment(ref _totalDelayedAlerts);
        }

        var record = new SentinelDecisionRecord
        {
            ObservedAtUtc = trigger.ObservedAtUtc,
            DecidedAtUtc = decidedAt,
            WasDelayedEvaluation = isDelayed,
            ModeAtDecision = s.Mode,
            TriggerKind = trigger.TriggerKind,
            HighestTierUsed = aiOutcome?.HighestTier ?? SentinelTier.DeterministicGatekeeper,
            ActionTaken = plan.Action,
            Pid = trigger.Pid,
            ProcessName = evidence.ProcessName,
            ExecutablePath = evidence.ExecutablePath,
            CommandLine = evidence.CommandLine,
            ParentName = evidence.ParentProcessName,
            Sha256 = evidence.Sha256,
            SignatureStatus = evidence.SignatureStatus,
            Publisher = evidence.Publisher,
            RemoteEndpoint = trigger.RemoteEndpoint,
            DomainOrSni = trigger.DomainOrSni,
            DeterministicRiskScore = deterministicFloor,
            FastAiRiskScore = aiOutcome?.FastTriage?.RiskScore,
            FinalRiskScore = plan.FinalRiskScore,
            FastAiModelUsed = aiOutcome?.FastModelUsed,
            DeepAiModelUsed = aiOutcome?.DeepModelUsed,
            Summary = aiOutcome?.DeepReport?.ExecutiveSummary
                      ?? aiOutcome?.FastTriage?.Reason
                      ?? (cmdResult.Findings.Count > 0 ? cmdResult.Findings[0] : (trigger.ExtraSummary ?? "Sentinel evaluation completed.")),
            Reasoning = finalReasoning,
            QuestionForUser = plan.QuestionForUser,
            EvidenceFlags = combinedFlags,
            BaselineDriftReasons = drift.DriftReasons,
            MemorySnapshot = memory,
            IsContainmentReversible = isReversible,
            ContainmentRefId = containmentRef
        };

        // Persist meaningful decisions / containment / alerts (avoid flooding SQLite with pure AllowAndLearn noise unless unfamiliar)
        if (record.ActionTaken != SentinelActionKind.AllowAndLearn || !drift.HasPriorBaseline || record.FinalRiskScore >= 25)
        {
            _baselineStore.SaveDecision(record);
            DecisionRecorded?.Invoke(record);
        }

        if (shouldInvokeAi || record.ActionTaken is not SentinelActionKind.AllowAndLearn)
        {
            OnAiConsoleTrace(new SentinelConsoleEntry
            {
                Category = SentinelConsoleCategory.Decision,
                Tier = record.HighestTierUsed,
                ProcessName = record.ProcessName,
                Pid = record.Pid,
                ModelName = record.DeepAiModelUsed ?? record.FastAiModelUsed,
                DeterministicFloor = record.DeterministicRiskScore,
                FinalRiskScore = record.FinalRiskScore,
                Headline = $"Decision: {record.ActionBadge} for {record.ProcessName} (PID {record.Pid}) | Risk {record.FinalRiskScore}/100",
                ThoughtProcess = $"Chain: {record.ModelChainDisplay} | Summary: {record.Summary}\nReasoning: {record.Reasoning}"
            });
        }

        if (plan.Action is SentinelActionKind.AskUserQuestion or SentinelActionKind.SuspendFirstAndAsk ||
            (plan.Action == SentinelActionKind.QuarantineAndFreeze && isReversible))
        {
            UserPromptRequired?.Invoke(record);
        }

        return record;
    }

    public async Task<(bool Ok, string Message)> AllowAndTrustDecisionAsync(SentinelDecisionRecord decision, bool trustPublisherToo = false)
    {
        ArgumentNullException.ThrowIfNull(decision);

        if (decision.Pid > 4 && _suspendController.IsSuspendedBySentinel(decision.Pid))
        {
            _suspendController.TryResume(decision.Pid, out _);
        }

        if (!string.IsNullOrWhiteSpace(decision.ContainmentRefId) &&
            decision.ContainmentRefId.StartsWith("quarantine:", StringComparison.OrdinalIgnoreCase) &&
            _quarantineManager != null)
        {
            string snapId = decision.ContainmentRefId["quarantine:".Length..];
            await _quarantineManager.RestoreAsync(snapId).ConfigureAwait(false);
        }

        if (!string.IsNullOrWhiteSpace(decision.ExecutablePath))
        {
            try
            {
                _enforcer.Unblock(decision.ExecutablePath);
                _rules.Set(new ProgramRule(decision.ExecutablePath, RuleAction.Allow, DateTimeOffset.Now, null, RuleDirection.Both, TrafficScope.All));

                if (trustPublisherToo)
                {
                    var sig = NativeAuthenticodeVerifier.VerifyFile(decision.ExecutablePath);
                    if (sig is { Status: SignatureStatus.Valid, Publisher: not null })
                    {
                        _rules.TrustPublisher(sig.Publisher);
                    }
                }
            }
            catch { }
        }

        string? sha = !string.IsNullOrWhiteSpace(decision.ExecutablePath) ? TryGetHash(decision.ExecutablePath) : null;
        var sigInfo = !string.IsNullOrWhiteSpace(decision.ExecutablePath) ? TryVerifySig(decision.ExecutablePath) : null;

        _baselineStore.RecordBenignObservation(
            new SentinelTriggerEvent
            {
                ObservedAtUtc = DateTimeOffset.UtcNow,
                TriggerKind = decision.TriggerKind,
                ProcessName = decision.ProcessName,
                ParentName = decision.ParentName,
                ExecutablePath = decision.ExecutablePath,
                CommandLine = decision.CommandLine
            },
            sha,
            sigInfo,
            decision.MemorySnapshot,
            CommandLineThreatAnalyzer.NormalizeCommandPattern(decision.CommandLine),
            forceTrustState: BaselineTrustState.UserTrusted);

        _baselineStore.MarkDecisionUndone(decision.Id);
        return (true, $"Trusted '{decision.ProcessName}' into behavioral baseline and reversed any containment.");
    }

    public Task<(bool Ok, string Message)> ResumeSuspendedDecisionAsync(SentinelDecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (decision.Pid <= 4)
            return Task.FromResult((false, "No live PID associated with this entry."));

        bool ok = _suspendController.TryResume(decision.Pid, out string msg);
        if (ok)
        {
            _baselineStore.MarkDecisionUndone(decision.Id);
        }
        return Task.FromResult((ok, msg));
    }

    public async Task<(bool Ok, string Message)> QuarantineAndStopDecisionAsync(SentinelDecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);

        IsolateNetwork(decision.ExecutablePath, decision.Pid);
        if (decision.Pid > 4)
        {
            _suspendController.TryTerminate(decision.Pid, out _);
        }

        if (_quarantineManager != null && !string.IsNullOrWhiteSpace(decision.ExecutablePath))
        {
            var (ok, msg, _) = await _quarantineManager.QuarantineAsync(decision.ExecutablePath, decision.Reasoning).ConfigureAwait(false);
            _baselineStore.SetTrustState(decision.ExecutablePath, decision.ProcessName, BaselineTrustState.UserFlagged);
            return (ok, msg);
        }

        _baselineStore.SetTrustState(decision.ExecutablePath, decision.ProcessName, BaselineTrustState.UserFlagged);
        return (true, $"Terminated process '{decision.ProcessName}' and applied network block.");
    }

    public Task<(bool Ok, string Message)> BlockNetworkDecisionAsync(SentinelDecisionRecord decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        IsolateNetwork(decision.ExecutablePath, decision.Pid);
        if (decision.Pid > 4 && _suspendController.IsSuspendedBySentinel(decision.Pid))
        {
            _suspendController.TryResume(decision.Pid, out _);
        }
        _baselineStore.SetTrustState(decision.ExecutablePath, decision.ProcessName, BaselineTrustState.UserFlagged);
        return Task.FromResult((true, $"Blocked '{decision.ProcessName}' in Windows Firewall."));
    }

    private void OnSensorTrigger(SentinelTriggerEvent ev) => EnqueueTrigger(ev);

    private void IsolateNetwork(string? executablePath, int pid)
    {
        if (pid > 4)
        {
            try { _terminator.TerminateConnectionsForPid(pid); } catch { }
        }

        if (!string.IsNullOrWhiteSpace(executablePath))
        {
            try
            {
                _terminator.TerminateConnectionsForProgram(executablePath);
                var plan = RulePlanner.Plan(RuleDirection.Both, TrafficScope.All);
                _enforcer.Block(executablePath, plan);
                _rules.Set(new ProgramRule(executablePath, RuleAction.Block, DateTimeOffset.Now, null, RuleDirection.Both, TrafficScope.All));
            }
            catch { }
        }
    }

    private async Task WorkerLoopAsync(CancellationToken ct)
    {
        await foreach (var ev in _queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            try
            {
                await EvaluateTriggerNowAsync(ev, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }
        }
    }

    private async Task SleepWatcherLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
                int timeout = _settingsStore.Settings.SleepTimeoutMinutes;
                bool slept = await _aiRouter.CheckIdleSleepAsync(timeout, DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
                if (slept)
                {
                    StatusChanged?.Invoke($"Spectra AI entered idle sleep after {timeout} minute(s) (VRAM freed).");
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }
        }
    }

    private string? TryGetHash(string path)
    {
        try { return File.Exists(path) ? _hashCache.GetSha256(path) : null; }
        catch { return null; }
    }

    private static string? BuildTriggerConnectionContext(SentinelTriggerEvent trigger)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(trigger.DomainOrSni))
            parts.Add($"Domain={PromptSanitizer.Sanitize(trigger.DomainOrSni, 120)}");
        if (!string.IsNullOrWhiteSpace(trigger.RemoteEndpoint))
            parts.Add($"Endpoint={PromptSanitizer.Sanitize(trigger.RemoteEndpoint, 80)}");
        if (!string.IsNullOrWhiteSpace(trigger.ExtraSummary))
            parts.Add($"Note={PromptSanitizer.Sanitize(trigger.ExtraSummary, 160)}");

        return parts.Count > 0 ? $"[{trigger.TriggerKind}] {string.Join(" | ", parts)}" : null;
    }

    private static bool IsProcessExited(int pid)
    {
        if (pid <= 4)
            return false;

        try
        {
            using var proc = System.Diagnostics.Process.GetProcessById(pid);
            return proc.HasExited;
        }
        catch (ArgumentException)
        {
            return true;
        }
        catch
        {
            // Access denied / transient handle failure indicates the OS process still exists.
            return false;
        }
    }

    private static SignatureInfo? TryVerifySig(string path)
    {
        try { return File.Exists(path) ? NativeAuthenticodeVerifier.VerifyFile(path) : null; }
        catch { return null; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _sensor.TriggerDetected -= OnSensorTrigger;
        _aiRouter.ConsoleTraceEmitted -= OnAiConsoleTrace;
        Stop();
        if (_ownsSensor)
            _sensor.Dispose();
    }
}
