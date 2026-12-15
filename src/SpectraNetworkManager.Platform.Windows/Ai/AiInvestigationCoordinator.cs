using System.Runtime.Versioning;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Platform.Windows.Ai;

[SupportedOSPlatform("windows5.1.2600")]
public sealed class AiInvestigationCoordinator
{
    private readonly ProcessResolver _resolver;
    private readonly ExecutableHashCache _hashCache;
    private readonly OllamaClient _ollama;
    private readonly AiInvestigationDatabase _db;

    public AiInvestigationCoordinator(
        ProcessResolver resolver,
        ExecutableHashCache hashCache,
        AiInvestigationDatabase db,
        OllamaClient? ollama = null)
    {
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _hashCache = hashCache ?? throw new ArgumentNullException(nameof(hashCache));
        _db = db ?? throw new ArgumentNullException(nameof(db));
        _ollama = ollama ?? new OllamaClient();
    }

    public OllamaClient Ollama => _ollama;
    public AiInvestigationDatabase Database => _db;

    /// <summary>
    /// When true (e.g. Minimal Mode with GPU AI Model Loading disabled), investigations use
    /// 100% deterministic + SQLite forensic telemetry without loading models into GPU VRAM.
    /// </summary>
    public bool SuppressAiModelLoading { get; set; }

    /// <summary>
    /// When true (e.g. Minimal Mode set to "1B Small Model Only"), investigations cap model selection
    /// strictly to a small fast GGUF model (never waking a 7B/14B model into VRAM).
    /// </summary>
    public bool RestrictToSmallModelOnly { get; set; }

    /// <summary>
    /// Preferred small (0.5B–4B) GGUF model name used when <see cref="RestrictToSmallModelOnly"/> is active.
    /// </summary>
    public string? SmallModelOverride { get; set; }

    public async Task<InvestigationReport> InvestigatePidAsync(
        int pid,
        string language = "English",
        string? modelOverride = null,
        IReadOnlyList<StartupEntry>? startupEntries = null,
        IReadOnlyList<DiscoveredPort>? localSockets = null,
        IReadOnlyList<ConnectionHistoryRecord>? recentConnections = null,
        bool twoStepEnabled = false,
        string persona = "Balanced",
        string? customPersonaPrompt = null,
        string? fallbackProcessName = null,
        string? fallbackExecutablePath = null,
        SentinelDecisionRecord? historicalDecision = null,
        BehaviorBaselineRecord? historicalBaseline = null,
        CancellationToken ct = default)
    {
        var evidence = ProcessEvidenceCollector.CollectForPid(
            pid,
            _resolver,
            _hashCache,
            startupEntries,
            localSockets,
            recentConnections,
            fallbackProcessName ?? historicalDecision?.ProcessName ?? historicalBaseline?.ProcessName,
            fallbackExecutablePath ?? historicalDecision?.ExecutablePath ?? historicalBaseline?.ExecutablePath,
            historicalDecision?.ParentName ?? (historicalBaseline is { KnownParentNames.Count: > 0 } ? historicalBaseline.KnownParentNames[0] : null),
            historicalDecision?.CommandLine ?? (historicalBaseline is { KnownCommandPatterns.Count: > 0 } ? historicalBaseline.KnownCommandPatterns[0] : null));

        evidence = EnrichEvidenceWithSentinelHistory(evidence, historicalDecision, historicalBaseline);

        return await ProcessEvidenceInvestigationAsync(
            evidence, language, modelOverride, twoStepEnabled, persona, customPersonaPrompt,
            historicalDecision, historicalBaseline, ct).ConfigureAwait(false);
    }

    public async Task<InvestigationReport> InvestigatePathAsync(
        string path,
        string language = "English",
        string? modelOverride = null,
        IReadOnlyList<StartupEntry>? startupEntries = null,
        IReadOnlyList<DiscoveredPort>? localSockets = null,
        IReadOnlyList<ConnectionHistoryRecord>? recentConnections = null,
        bool twoStepEnabled = false,
        string persona = "Balanced",
        string? customPersonaPrompt = null,
        SentinelDecisionRecord? historicalDecision = null,
        BehaviorBaselineRecord? historicalBaseline = null,
        CancellationToken ct = default)
    {
        var evidence = ProcessEvidenceCollector.CollectForPath(
            path, _hashCache, startupEntries, localSockets, recentConnections);

        evidence = EnrichEvidenceWithSentinelHistory(evidence, historicalDecision, historicalBaseline);

        return await ProcessEvidenceInvestigationAsync(
            evidence, language, modelOverride, twoStepEnabled, persona, customPersonaPrompt,
            historicalDecision, historicalBaseline, ct).ConfigureAwait(false);
    }

    public async Task<InvestigationReport> InvestigateDomainAsync(
        string domain,
        string clientIp,
        string queryType,
        string result,
        string? detail,
        bool isBlocked,
        string language = "English",
        string? modelOverride = null,
        CancellationToken ct = default)
    {
        string cleanDomain = DomainFilter.Normalize(domain).TrimEnd('.');
        if (string.IsNullOrWhiteSpace(cleanDomain))
        {
            cleanDomain = domain.Trim();
        }

        var analysis = DomainIntelligence.Analyze(cleanDomain, isBlocked, isFailed: false);

        int riskScore = analysis.Category switch
        {
            DomainCategory.AdvertisingTracker => 72,
            DomainCategory.TelemetryAnalytics => 58,
            DomainCategory.SocialTracker => 54,
            DomainCategory.CdnInfrastructure => 22,
            DomainCategory.StreamingMedia => 18,
            DomainCategory.SystemCore => 10,
            DomainCategory.SearchEngine => 12,
            _ => 35
        };

        ThreatVerdict verdict = analysis.Category switch
        {
            DomainCategory.AdvertisingTracker => ThreatVerdict.Suspicious,
            DomainCategory.TelemetryAnalytics => ThreatVerdict.LowRisk,
            DomainCategory.SocialTracker => ThreatVerdict.LowRisk,
            DomainCategory.CdnInfrastructure or DomainCategory.StreamingMedia or DomainCategory.SystemCore or DomainCategory.SearchEngine => ThreatVerdict.Safe,
            _ => ThreatVerdict.LowRisk
        };

        RecommendedAction recommendation = analysis.Advice switch
        {
            BlockAdvice.SafeToBlock => RecommendedAction.BlockFirewall,
            BlockAdvice.EssentialKeepAllowed => RecommendedAction.Allow,
            _ => RecommendedAction.Monitor
        };

        var findings = new List<string>
        {
            $"Target Domain: {cleanDomain} (Root Domain: {analysis.RootDomain})",
            $"Category: {analysis.CategoryName} — Service/Organization: {analysis.ServiceName}",
            $"Requesting Device / Client IP: {clientIp} (Query Type: {queryType}, Current Status: {result})",
            $"Blocking Advice: {analysis.AdviceTitle} — {analysis.AdviceDetail}",
            $"Service Intelligence: {analysis.Description}"
        };

        if (!string.IsNullOrWhiteSpace(detail))
        {
            findings.Add($"Resolution / Proxy Details: {detail}");
        }

        var capabilities = new List<string>
        {
            analysis.CategoryName,
            $"Root: {analysis.RootDomain}",
            isBlocked ? "Sinkhole Blocked" : "Active Resolution"
        };

        string execSummary = $"{cleanDomain} ({analysis.ServiceName}) is categorized as {analysis.CategoryName}. {analysis.Description} {analysis.AdviceTitle}: {analysis.AdviceDetail}";
        string modelName = "Deterministic Domain Intelligence";
        bool aiGenerated = false;

        try
        {
            if (!SuppressAiModelLoading && await _ollama.IsAvailableAsync(ct).ConfigureAwait(false))
            {
                var (allowCall, effectiveModel) = await ResolveEffectiveModelAsync(modelOverride, ct).ConfigureAwait(false);
                if (allowCall)
                {
                    string sysPrompt = language.StartsWith("Neder", StringComparison.OrdinalIgnoreCase)
                        ? "Je bent Spectra AI, een cybersecurity en netwerk-DNS analist. Geef een beknopte samenvatting (3-4 zinnen) over dit domein, of het advertenties/tracking bevat, en of blokkeren veilig is."
                        : "You are Spectra AI, a cybersecurity and network DNS analyst. Provide a concise 3-4 sentence executive assessment of this domain, whether it serves ads/telemetry/tracking, and whether blocking it in the DNS sinkhole is safe or could break app functionality.";
                    string usrPrompt = $"Domain: {cleanDomain}\nRoot Domain: {analysis.RootDomain}\nDetected Category: {analysis.CategoryName}\nService: {analysis.ServiceName}\nClient Device: {clientIp}\nQuery Type: {queryType}\nDetails: {detail}\nOffline Assessment: {analysis.Description} ({analysis.AdviceDetail})";

                    string? llmReply = await _ollama.GenerateChatCompletionAsync(sysPrompt, usrPrompt, effectiveModel, ct).ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(llmReply))
                    {
                        execSummary = llmReply.Trim();
                        modelName = $"SpectraGravity AI Core ({effectiveModel ?? _ollama.DefaultModel}) + Domain Intel";
                        aiGenerated = true;
                    }
                }
            }
        }
        catch { }

        var evidence = new VerifiedProcessEvidence
        {
            Pid = 0,
            ProcessName = $"🌐 {cleanDomain}",
            ExecutablePath = cleanDomain,
            CompanyName = analysis.ServiceName,
            FileDescription = $"{analysis.CategoryName} ({analysis.RootDomain})",
            Publisher = analysis.ServiceName,
            SignatureStatus = analysis.Category is DomainCategory.SystemCore or DomainCategory.CdnInfrastructure or DomainCategory.SearchEngine
                ? SignatureStatus.Valid
                : SignatureStatus.Unknown,
            VerificationLevel = analysis.Category is DomainCategory.AdvertisingTracker
                ? IdentityVerificationLevel.UnsignedOrUnverified
                : IdentityVerificationLevel.VerifiedPublisherBinary,
            RecentDnsQueries = new[] { $"{cleanDomain} ({queryType} -> {result})" },
            ActiveConnections = string.IsNullOrWhiteSpace(detail) ? Array.Empty<string>() : new[] { $"{clientIp} -> {detail}" },
            DeterministicConfidenceScore = 100 - riskScore
        };

        var report = new InvestigationReport
        {
            TargetType = "Domain",
            TargetIdentifier = cleanDomain,
            Pid = null,
            ProcessName = $"🌐 {cleanDomain}",
            VerificationLevel = evidence.VerificationLevel,
            Verdict = verdict,
            RiskScore = riskScore,
            ExecutiveSummary = execSummary,
            KeyFindings = findings,
            IdentifiedCapabilities = capabilities,
            Uncertainties = Array.Empty<string>(),
            Recommendation = recommendation,
            IsAiGenerated = aiGenerated,
            ModelUsed = modelName,
            Evidence = evidence
        };

        try
        {
            await _db.SaveInvestigationAsync(report).ConfigureAwait(false);
        }
        catch { }

        return report;
    }

    private async Task<InvestigationReport> ProcessEvidenceInvestigationAsync(
        VerifiedProcessEvidence evidence,
        string language,
        string? modelOverride,
        bool twoStepEnabled,
        string persona,
        string? customPersonaPrompt,
        SentinelDecisionRecord? historicalDecision,
        BehaviorBaselineRecord? historicalBaseline,
        CancellationToken ct)
    {
        InvestigationReport report;

        if (twoStepEnabled)
        {
            var triage = GatekeeperSentinelEngine.Evaluate(evidence);
            if (!triage.EscalateToSpecialist)
            {
                // Gatekeeper determined the binary is completely benign and safe.
                // No need to wake up the 14B model or burn GPU VRAM!
                report = new InvestigationReport
                {
                    TargetType = "Process",
                    TargetIdentifier = evidence.ExecutablePath ?? evidence.ProcessName,
                    Pid = evidence.Pid > 0 ? evidence.Pid : null,
                    ProcessName = evidence.ProcessName,
                    VerificationLevel = evidence.VerificationLevel,
                    Verdict = ThreatVerdict.Safe,
                    RiskScore = triage.InitialRiskScore,
                    ExecutiveSummary = language.StartsWith("Neder", StringComparison.OrdinalIgnoreCase)
                        ? $"🛡️ Spectra Sentinel Gatekeeper heeft dit proces goedgekeurd als veilig: {triage.Reason}. Deep 14B VRAM auto-wake was niet nodig."
                        : $"🛡️ Spectra Sentinel Gatekeeper passed this process as safe: {triage.Reason}. Deep 14B VRAM auto-wake was not required.",
                    KeyFindings = new[] { triage.Reason },
                    IdentifiedCapabilities = Array.Empty<string>(),
                    Uncertainties = Array.Empty<string>(),
                    Recommendation = RecommendedAction.Allow,
                    IsAiGenerated = false,
                    ModelUsed = "🛡️ Spectra Gatekeeper (Fast Sentinel Triage - Pass)",
                    Evidence = evidence
                };

                report = EnrichReportWithSentinelHistory(report, historicalDecision, historicalBaseline);

                try
                {
                    await _db.SaveInvestigationAsync(report).ConfigureAwait(false);
                }
                catch { }

                return report;
            }
        }

        bool ollamaReady = !SuppressAiModelLoading && await _ollama.IsAvailableAsync(ct).ConfigureAwait(false);
        var (modelAllowed, effectiveModel) = ollamaReady
            ? await ResolveEffectiveModelAsync(modelOverride, ct).ConfigureAwait(false)
            : (false, modelOverride);

        if (ollamaReady && modelAllowed)
        {
            string systemPrompt = PromptSanitizer.BuildSystemPrompt(language, persona, customPersonaPrompt);
            string userPrompt = PromptSanitizer.BuildInvestigationUserPrompt(evidence, language);

            string? llmResponse = await _ollama.GenerateChatCompletionAsync(
                systemPrompt, userPrompt, effectiveModel, ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(llmResponse))
            {
                string suffix = twoStepEnabled ? " [Escalated via Sentinel]" : "";
                string modelName = $"SpectraGravity AI Core ({effectiveModel ?? _ollama.DefaultModel}){suffix}";
                report = InvestigationValidator.ValidateAndNormalize(llmResponse, evidence, modelName, language);
            }
            else
            {
                report = DeterministicAnalysisEngine.Analyze(evidence, language, isFallback: true);
            }
        }
        else
        {
            report = DeterministicAnalysisEngine.Analyze(evidence, language, isFallback: false);
        }

        report = EnrichReportWithSentinelHistory(report, historicalDecision, historicalBaseline);

        // Persist to history database
        try
        {
            await _db.SaveInvestigationAsync(report).ConfigureAwait(false);
        }
        catch { }

        return report;
    }

    private static VerifiedProcessEvidence EnrichEvidenceWithSentinelHistory(
        VerifiedProcessEvidence evidence,
        SentinelDecisionRecord? decision,
        BehaviorBaselineRecord? baseline)
    {
        if (decision is null && baseline is null)
            return evidence;

        string procName = !BehaviorBaselineStore.IsSyntheticProcessName(evidence.ProcessName)
            ? evidence.ProcessName
            : (decision?.ProcessName ?? baseline?.ProcessName ?? evidence.ProcessName);

        string? execPath = !string.IsNullOrWhiteSpace(evidence.ExecutablePath)
            ? evidence.ExecutablePath
            : (decision?.ExecutablePath ?? baseline?.ExecutablePath);

        string? parentName = !string.IsNullOrWhiteSpace(evidence.ParentProcessName)
            ? evidence.ParentProcessName
            : (decision?.ParentName ?? (baseline is { KnownParentNames.Count: > 0 } ? baseline.KnownParentNames[0] : null));

        string? cmdLine = !string.IsNullOrWhiteSpace(evidence.CommandLine)
            ? evidence.CommandLine
            : (decision?.CommandLine ?? (baseline is { KnownCommandPatterns.Count: > 0 } ? baseline.KnownCommandPatterns[0] : null));

        string? sha256 = !string.IsNullOrWhiteSpace(evidence.Sha256)
            ? evidence.Sha256
            : (decision?.Sha256 ?? baseline?.LatestSha256);

        SignatureStatus sigStatus = evidence.SignatureStatus != SignatureStatus.Unknown
            ? evidence.SignatureStatus
            : (decision is { SignatureStatus: not SignatureStatus.Unknown }
                ? decision.SignatureStatus
                : (baseline?.SignatureStatus ?? SignatureStatus.Unknown));

        string? publisher = !string.IsNullOrWhiteSpace(evidence.Publisher)
            ? evidence.Publisher
            : (decision?.Publisher ?? baseline?.Publisher);

        bool isOs = evidence.IsOsBinary || (baseline?.IsOsBinary ?? false);

        var mergedFlags = new List<string>(evidence.SecurityFlags);
        if (decision?.EvidenceFlags is { Count: > 0 })
        {
            foreach (var f in decision.EvidenceFlags)
            {
                if (!mergedFlags.Contains(f, StringComparer.OrdinalIgnoreCase))
                    mergedFlags.Add(f);
            }
        }

        if (decision?.MemorySnapshot is { ScanSucceeded: true } mem)
        {
            string memFlag = $"MemXray:{mem.FormatSummary()}";
            if (!mergedFlags.Any(f => f.StartsWith("MemXray:", StringComparison.OrdinalIgnoreCase)))
                mergedFlags.Add(memFlag);
        }

        var mergedConns = new List<string>(evidence.ActiveConnections);
        if (!string.IsNullOrWhiteSpace(decision?.RemoteEndpoint) && !mergedConns.Contains(decision.RemoteEndpoint))
            mergedConns.Add(decision.RemoteEndpoint);

        var mergedDns = new List<string>(evidence.RecentDnsQueries);
        if (!string.IsNullOrWhiteSpace(decision?.DomainOrSni) && !mergedDns.Contains(decision.DomainOrSni))
            mergedDns.Add(decision.DomainOrSni);

        var verLevel = evidence.VerificationLevel;
        if (verLevel == IdentityVerificationLevel.EphemeralOrExited && !string.IsNullOrWhiteSpace(execPath))
        {
            if (execPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                execPath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase))
            {
                verLevel = IdentityVerificationLevel.SuspiciousLocation;
            }
            else if (sigStatus == SignatureStatus.Valid)
            {
                verLevel = isOs ? IdentityVerificationLevel.VerifiedSystemBinary : IdentityVerificationLevel.VerifiedPublisherBinary;
            }
            else if (sigStatus == SignatureStatus.NotSigned)
            {
                verLevel = IdentityVerificationLevel.UnsignedOrUnverified;
            }
        }

        return evidence with
        {
            ProcessName = procName,
            ExecutablePath = execPath,
            ProcessStartTimeUtc = evidence.ProcessStartTimeUtc ?? decision?.ObservedAtUtc,
            ParentProcessName = parentName,
            CommandLine = cmdLine,
            Sha256 = sha256,
            SignatureStatus = sigStatus,
            Publisher = publisher,
            IsOsBinary = isOs,
            VerificationLevel = verLevel,
            SecurityFlags = mergedFlags,
            ActiveConnections = mergedConns,
            RecentDnsQueries = mergedDns
        };
    }

    private static InvestigationReport EnrichReportWithSentinelHistory(
        InvestigationReport report,
        SentinelDecisionRecord? decision,
        BehaviorBaselineRecord? baseline)
    {
        if (decision is null && baseline is null)
            return report;

        var findings = new List<string>();

        if (decision is not null)
        {
            string trace = decision.DescribeActivityTrace();
            if (!string.IsNullOrWhiteSpace(trace))
                findings.Add($"Activity / Origin Trace: {trace}");

            findings.Add($"Captured by Sentinel at {decision.ObservedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} ({decision.DelayedBadge}) — Action: {decision.ActionBadge}, Risk: {decision.FinalRiskScore}/100 ({decision.ModelChainDisplay})");

            if (!string.IsNullOrWhiteSpace(decision.ParentName))
                findings.Add($"Parent Process (Launcher): {decision.ParentName}");

            if (!string.IsNullOrWhiteSpace(decision.CommandLine))
                findings.Add($"Captured Command Line: {decision.CommandLine}");

            if (!string.IsNullOrWhiteSpace(decision.ExecutablePath))
            {
                bool existsOnDisk = File.Exists(decision.ExecutablePath);
                findings.Add(existsOnDisk
                    ? $"Disk Status: File present at '{decision.ExecutablePath}'"
                    : $"Disk Status: Temporary/ephemeral file no longer on disk ('{decision.ExecutablePath}' was deleted after execution)");
            }

            if (decision.MemorySnapshot is { ScanSucceeded: true } mem)
                findings.Add($"Memory X-Ray at Execution: {mem.FormatSummary()}");

            if (decision.EvidenceFlags.Count > 0)
                findings.Add($"Sentinel Telemetry Flags: {string.Join(", ", decision.EvidenceFlags)}");

            if (decision.BaselineDriftReasons.Count > 0)
                findings.Add($"Baseline Drift: {string.Join("; ", decision.BaselineDriftReasons)}");
        }
        else if (baseline is not null)
        {
            findings.Add($"Learned Baseline Profile: Seen {baseline.ObservationCount} time(s), Trust={baseline.TrustState}, Peak Commit={baseline.PeakPrivateCommitMb:F1} MB");
            if (baseline.KnownParentNames.Count > 0)
                findings.Add($"Known Parent Launchers: {string.Join(", ", baseline.KnownParentNames)}");
            if (baseline.KnownCommandPatterns.Count > 0)
                findings.Add($"Learned Command Pattern: {baseline.KnownCommandPatterns[0]}");
        }

        foreach (var existing in report.KeyFindings)
        {
            if (!findings.Contains(existing, StringComparer.OrdinalIgnoreCase))
                findings.Add(existing);
        }

        string summary = report.ExecutiveSummary;
        int risk = report.RiskScore;
        ThreatVerdict verdict = report.Verdict;
        string modelUsed = report.ModelUsed;

        // If the live process had already exited and SpectraGravity was offline, replace the generic
        // "Insufficient runtime telemetry" fallback with the rich captured Sentinel assessment + origin trace.
        if (decision is not null &&
            (!report.IsAiGenerated || summary.Contains("Insufficient runtime telemetry", StringComparison.OrdinalIgnoreCase)))
        {
            string trace = decision.DescribeActivityTrace();
            summary = !string.IsNullOrWhiteSpace(decision.Summary) && !decision.Summary.Equals("Sentinel evaluation completed.", StringComparison.OrdinalIgnoreCase)
                ? $"{decision.Summary} | Trace: {trace}"
                : trace;
            risk = Math.Max(risk, decision.FinalRiskScore);
            verdict = risk >= 85
                ? ThreatVerdict.Suspicious
                : (risk >= 45 ? ThreatVerdict.Suspicious : (risk >= 25 ? ThreatVerdict.LowRisk : ThreatVerdict.Safe));
            if (!string.IsNullOrWhiteSpace(decision.DeepAiModelUsed))
                modelUsed = $"Captured Sentinel 14B ({decision.DeepAiModelUsed}) + Forensic Trace";
        }

            return report with
        {
            ProcessName = !BehaviorBaselineStore.IsSyntheticProcessName(report.ProcessName)
                ? report.ProcessName
                : (decision?.ProcessName ?? baseline?.ProcessName ?? report.ProcessName),
            Verdict = verdict,
            RiskScore = risk,
            ExecutiveSummary = summary,
            KeyFindings = findings,
            Uncertainties = BuildEnrichedUncertainties(report.Uncertainties, decision),
            ModelUsed = modelUsed
        };
    }

    private static IReadOnlyList<string> BuildEnrichedUncertainties(
        IReadOnlyList<string> existing,
        SentinelDecisionRecord? decision)
    {
        var list = new List<string>(existing);
        if (decision is not null &&
            !string.IsNullOrWhiteSpace(decision.ExecutablePath) &&
            !File.Exists(decision.ExecutablePath))
        {
            string note = $"Temporary or uninstaller executable '{decision.ExecutablePath}' was already deleted after execution (reconstructed from Sentinel SQLite telemetry).";
            if (!list.Contains(note, StringComparer.OrdinalIgnoreCase))
                list.Insert(0, note);
        }

        return list;
    }

    internal async Task<(bool Allowed, string? ModelName)> ResolveEffectiveModelAsync(
        string? requestedModel,
        CancellationToken ct)
    {
        if (!RestrictToSmallModelOnly)
            return (true, requestedModel);

        string? candidate = !string.IsNullOrWhiteSpace(requestedModel) ? requestedModel : _ollama.DefaultModel;
        if (SentinelAiRouter.IsFastSmallModelName(candidate))
            return (true, candidate);

        if (!string.IsNullOrWhiteSpace(SmallModelOverride) && SentinelAiRouter.IsFastSmallModelName(SmallModelOverride))
            return (true, SmallModelOverride);

        try
        {
            var models = await _ollama.GetAvailableModelsAsync(ct).ConfigureAwait(false);
            string? small = models.FirstOrDefault(SentinelAiRouter.IsFastSmallModelName);
            if (!string.IsNullOrWhiteSpace(small))
                return (true, small);
        }
        catch { }

        return (false, null);
    }
}
