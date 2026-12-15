using SpectraNetworkManager.Core.Ai;

namespace SpectraNetworkManager.Core.Hunting;

public sealed record SentinelActionPlan(
    SentinelActionKind Action,
    int FinalRiskScore,
    bool IsCriticalThreat,
    string Reasoning,
    string? QuestionForUser);

/// <summary>
/// Deterministic threat-proportional response planner combining cryptographic identity,
/// LOLBin indicators, SpectraCommitManager memory anomalies, behavioral baseline drift,
/// 1B Fast Triage score, and 14B Big Brother analysis into reversible containment actions.
/// </summary>
public static class SentinelActionPlanner
{
    public static int ComputeDeterministicFloor(
        VerifiedProcessEvidence evidence,
        GatekeeperTriageDecision gatekeeper,
        CommandLineThreatResult cmdResult,
        BaselineDriftEvaluation drift,
        ProcessMemoryAnomalySnapshot? memory,
        int extraTriggerFloor = 0)
    {
        ArgumentNullException.ThrowIfNull(evidence);
        ArgumentNullException.ThrowIfNull(gatekeeper);
        ArgumentNullException.ThrowIfNull(cmdResult);
        ArgumentNullException.ThrowIfNull(drift);

        int floor = Math.Max(gatekeeper.InitialRiskScore, cmdResult.RiskScore);
        floor = Math.Max(floor, extraTriggerFloor);

        // Apply behavioral baseline drift
        if (drift.IsTrustOverrideAllowed && !cmdResult.IsCriticalLolBin && !(memory?.IsSuspiciousMemory ?? false))
        {
            // User explicitly trusted exact binary + parent
            floor = Math.Min(floor, 25);
        }
        else if (drift.MatchesBaseline &&
                 evidence.SignatureStatus == SignatureStatus.Valid &&
                 !cmdResult.IsCriticalLolBin &&
                 !(memory?.IsSuspiciousMemory ?? false))
        {
            floor = Math.Min(floor, 15);
        }
        else if (drift.MatchesBaseline &&
                 !drift.IsUserFlagged &&
                 evidence.VerificationLevel is not IdentityVerificationLevel.TamperedOrUntrusted
                     and not IdentityVerificationLevel.SuspiciousLocation &&
                 !cmdResult.IsCriticalLolBin &&
                 !(memory?.IsSuspiciousMemory ?? false) &&
                 GatekeeperSentinelEngine.CountThreatFlags(evidence.SecurityFlags) == 0)
        {
            floor = Math.Min(floor, 22);
        }
        else
        {
            floor = Math.Min(100, floor + drift.DriftRiskDelta);
        }

        // Apply SpectraCommitManager virtual-memory / RWX anomaly boost
        if (memory is { HasUnbackedPrivateExecutableMemory: true, IsKnownJitProcess: false })
        {
            bool signedKnown = evidence.SignatureStatus == SignatureStatus.Valid;
            floor = Math.Max(floor, signedKnown ? 65 : 85);
            if (memory.PrivateRwxRegionCount > 2)
                floor = Math.Min(100, floor + 10);
        }

        if (memory is { CommitManagerLeakAlertActive: true, IsKnownJitProcess: false } &&
            evidence.SignatureStatus != SignatureStatus.Valid)
        {
            floor = Math.Max(floor, 42);
        }

        // Critical unbypassable indicators
        bool isMasquerade = evidence.SecurityFlags.Contains("NameMasquerade", StringComparer.OrdinalIgnoreCase);
        if (isMasquerade || evidence.VerificationLevel == IdentityVerificationLevel.TamperedOrUntrusted)
        {
            floor = Math.Max(floor, 88);
        }

        if (cmdResult.IsCriticalLolBin)
        {
            floor = Math.Max(floor, 82);
        }

        return Math.Clamp(floor, 0, 100);
    }

    public static SentinelActionPlan DecideAction(
        SentinelSettings settings,
        VerifiedProcessEvidence evidence,
        int deterministicFloor,
        int? fastAiRiskScore,
        InvestigationReport? deepReport,
        BaselineDriftEvaluation drift,
        CommandLineThreatResult cmdResult,
        ProcessMemoryAnomalySnapshot? memory,
        SentinelCircuitBreaker circuitBreaker,
        DateTimeOffset nowUtc,
        string? suggestedUserQuestion = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(evidence);
        ArgumentNullException.ThrowIfNull(drift);
        ArgumentNullException.ThrowIfNull(cmdResult);
        ArgumentNullException.ThrowIfNull(circuitBreaker);

        // Hard mathematical floor prevents LLM prompt injection from lowering severe risks.
        // When 14B Big Brother completes an investigation, it supersedes 1B's quick pre-screen score
        // so a hallucinated 1B spike cannot overrule 14B's verified Safe/LowRisk assessment.
        int aiRiskSignal = deepReport is not null
            ? deepReport.RiskScore
            : (fastAiRiskScore ?? 0);
        int combined = Math.Clamp(Math.Max(deterministicFloor, aiRiskSignal), 0, 100);
        bool isCritical = combined >= settings.QuarantineCriticalRiskThreshold || cmdResult.IsCriticalLolBin;

        string summaryReason = deepReport?.ExecutiveSummary
            ?? (cmdResult.Findings.Count > 0 ? string.Join(" ", cmdResult.Findings) : null)
            ?? (drift.DriftReasons.Count > 0 ? string.Join(" ", drift.DriftReasons) : "Evaluated against behavioral baseline.");

        string? question = !string.IsNullOrWhiteSpace(suggestedUserQuestion)
            ? suggestedUserQuestion
            : BuildDefaultQuestion(evidence, combined, drift, cmdResult, memory);

        if (settings.Mode is SentinelProtectionMode.Off or SentinelProtectionMode.MonitorOnly)
        {
            return new SentinelActionPlan(SentinelActionKind.ObserveOnly, combined, isCritical, summaryReason, null);
        }

        if (settings.Mode == SentinelProtectionMode.Learning)
        {
            // Learn Mode is strictly silent / zero-popup and zero-user-profiling:
            // - Genuine threats/anomalies (tampered sig, Temp/Downloads, LOLBin abuse, non-JIT RWX,
            //   threat flags, or AI suspicion) are excluded from the baseline and queued silently for Review.
            // - Normal software — including clean unsigned installed software or valid-signed apps whose
            //   network/heuristic alert (e.g. PeriodicC2Beaconing on a browser) was explicitly cleared by 14B —
            //   is learned quietly via AllowAndLearn instead of accumulating under Review.
            bool clearedByDeepAi = CanLearnAfterDeepNetworkClearance(
                evidence, drift, cmdResult, memory, deepReport, settings.AskUserRiskThreshold);
            bool hasHardAnomaly = HasHardAnomalyForLearning(
                evidence, drift, cmdResult, memory, settings.AskUserRiskThreshold, clearedByDeepAi);
            bool aiEvaluated = deepReport is not null || fastAiRiskScore.HasValue;
            int? aiEffectiveRisk = deepReport?.RiskScore ?? fastAiRiskScore;
            bool aiCleared = aiEvaluated && aiEffectiveRisk!.Value < settings.AskUserRiskThreshold;
            bool aiFlagged = aiEvaluated && aiEffectiveRisk!.Value >= settings.AskUserRiskThreshold;

            if (hasHardAnomaly || aiFlagged || (!aiCleared && combined >= 60))
            {
                return new SentinelActionPlan(
                    SentinelActionKind.ObserveOnly,
                    combined,
                    isCritical,
                    $"[Learn Mode — Queued for Quiet Review] Unfamiliar/elevated program behavior logged silently (no popups, excluded from baseline): {summaryReason}",
                    null);
            }

            int learnedRisk = aiCleared ? Math.Min(combined, aiEffectiveRisk!.Value) : combined;
            return new SentinelActionPlan(
                SentinelActionKind.AllowAndLearn,
                learnedRisk,
                false,
                $"[Learn Mode — Program Study Only] {summaryReason}",
                null);
        }

        if (settings.Mode == SentinelProtectionMode.AskMode)
        {
            bool askMasquerade = evidence.SecurityFlags.Contains("NameMasquerade", StringComparer.OrdinalIgnoreCase);
            var askSig = new SignatureInfo(evidence.SignatureStatus, evidence.Publisher, evidence.IsOsBinary);
            bool isProtectedCore = SentinelCircuitBreaker.IsProtectedTarget(
                evidence.ProcessName,
                evidence.ExecutablePath,
                askSig,
                askMasquerade,
                out _);

            string procFileLower = (evidence.ProcessName ?? string.Empty).Trim().ToLowerInvariant();
            bool isScriptLolBin = procFileLower is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe" or "certutil.exe" or "regsvr32.exe" or "rundll32.exe";

            bool hasNonBenignCmdFlag = cmdResult.Flags.Any(f =>
                !f.Equals("SilentBackgroundStartup", StringComparison.OrdinalIgnoreCase) &&
                !f.Equals("BackgroundNoWindow", StringComparison.OrdinalIgnoreCase));

            // Never nag on clean Windows core binaries or already-learned/user-trusted clean matches
            if ((isProtectedCore && !isScriptLolBin && !askMasquerade && !(memory?.IsSuspiciousMemory ?? false) && !cmdResult.IsCriticalLolBin) ||
                (drift.HasPriorBaseline &&
                 (drift.IsTrustOverrideAllowed || (drift.MatchesBaseline && evidence.SignatureStatus == SignatureStatus.Valid)) &&
                 !drift.IsUserFlagged &&
                 combined < 30 &&
                 !hasNonBenignCmdFlag &&
                 !(memory?.IsSuspiciousMemory ?? false)))
            {
                return new SentinelActionPlan(
                    SentinelActionKind.AllowAndLearn,
                    combined,
                    false,
                    summaryReason,
                    null);
            }

            return new SentinelActionPlan(
                SentinelActionKind.AskUserQuestion,
                combined,
                isCritical,
                $"[Ask Mode] New or unfamiliar activity detected: {summaryReason}",
                question);
        }

        if (combined < settings.AskUserRiskThreshold)
        {
            return new SentinelActionPlan(
                SentinelActionKind.AllowAndLearn,
                combined,
                false,
                summaryReason,
                null);
        }

        // Check immutable OS Shield before considering any Suspend / Quarantine containment
        bool isMasquerade = evidence.SecurityFlags.Contains("NameMasquerade", StringComparer.OrdinalIgnoreCase);
        var sigInfo = new SignatureInfo(evidence.SignatureStatus, evidence.Publisher, evidence.IsOsBinary);
        if (SentinelCircuitBreaker.IsProtectedTarget(evidence.ProcessName, evidence.ExecutablePath, sigInfo, isMasquerade, out string shieldReason))
        {
            // Exception: if a protected LOLBin interpreter (e.g. powershell.exe / cmd.exe / mshta.exe) is abused with critical flags,
            // we can still Suspend/Ask/Network-Isolate a non-kernel script interpreter or ask the user immediately,
            // EXCEPT core desktop/OS daemons (explorer, svchost, csrss, lsass, Spectra*) which MUST NEVER be frozen/killed.
            string procFile = (evidence.ProcessName ?? string.Empty).Trim().ToLowerInvariant();
            bool isScriptLolBin = procFile is "powershell.exe" or "pwsh.exe" or "cmd.exe" or "mshta.exe" or "wscript.exe" or "cscript.exe" or "certutil.exe" or "regsvr32.exe" or "rundll32.exe";
            if (!isScriptLolBin)
            {
                return new SentinelActionPlan(
                    SentinelActionKind.BlockedBySafetyShield,
                    combined,
                    isCritical,
                    $"{summaryReason} (Safety Shield: {shieldReason})",
                    combined >= settings.SuspendFirstRiskThreshold ? question : null);
            }

            // For abused Windows scripting interpreters: NEVER IFEO-quarantine system32 interpreter globally (that breaks Windows),
            // instead Suspend specific offending PID and ask user!
            if (settings.Mode == SentinelProtectionMode.Autonomous &&
                combined >= settings.SuspendFirstRiskThreshold &&
                circuitBreaker.TryAllowContainment(nowUtc, settings.CircuitBreakerMaxActions, settings.CircuitBreakerWindowSeconds, out _))
            {
                return new SentinelActionPlan(
                    SentinelActionKind.SuspendFirstAndAsk,
                    combined,
                    true,
                    $"Suspended suspicious Windows script host PID {evidence.Pid} (Protected binary not quarantined globally). {summaryReason}",
                    question);
            }

            return new SentinelActionPlan(SentinelActionKind.AskUserQuestion, combined, isCritical, summaryReason, question);
        }

        // Assisted Guardian Mode: SuspendFirst ONLY on severe Autonomous or ask user first
        if (settings.Mode == SentinelProtectionMode.AssistedGuardian)
        {
            return new SentinelActionPlan(
                SentinelActionKind.AskUserQuestion,
                combined,
                isCritical,
                summaryReason,
                question);
        }

        // Autonomous Mode: threat-proportional response with Circuit Breaker
        if (combined >= settings.QuarantineCriticalRiskThreshold)
        {
            if (circuitBreaker.TryAllowContainment(nowUtc, settings.CircuitBreakerMaxActions, settings.CircuitBreakerWindowSeconds, out string cbReason))
            {
                return new SentinelActionPlan(
                    SentinelActionKind.QuarantineAndFreeze,
                    combined,
                    true,
                    $"Critical threat (Risk {combined}/100): Freezing process, isolating network, and moving to reversible Quarantine Vault. {summaryReason}",
                    question);
            }

            return new SentinelActionPlan(
                SentinelActionKind.AskUserQuestion,
                combined,
                true,
                $"{cbReason} {summaryReason}",
                question);
        }

        if (combined >= settings.SuspendFirstRiskThreshold)
        {
            if (circuitBreaker.TryAllowContainment(nowUtc, settings.CircuitBreakerMaxActions, settings.CircuitBreakerWindowSeconds, out string cbReason))
            {
                return new SentinelActionPlan(
                    SentinelActionKind.SuspendFirstAndAsk,
                    combined,
                    false,
                    $"High suspicion (Risk {combined}/100): Suspended process & isolated network pending your confirmation. {summaryReason}",
                    question);
            }

            return new SentinelActionPlan(
                SentinelActionKind.AskUserQuestion,
                combined,
                false,
                $"{cbReason} {summaryReason}",
                question);
        }

        return new SentinelActionPlan(
            SentinelActionKind.AskUserQuestion,
            combined,
            false,
            summaryReason,
            question);
    }

    private static readonly HashSet<string> DeepClearableNetworkFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "PeriodicC2Beaconing",
        "UnsignedNetworkListener",
        "UnbackedPrivateRwxMemory"
    };

    private static bool CanLearnAfterDeepNetworkClearance(
        VerifiedProcessEvidence evidence,
        BaselineDriftEvaluation drift,
        CommandLineThreatResult cmdResult,
        ProcessMemoryAnomalySnapshot? memory,
        InvestigationReport? deepReport,
        int askUserRiskThreshold)
    {
        bool isProtectedInstallOrOsDir =
            GatekeeperSentinelEngine.IsStandardInstallDirectory(evidence.ExecutablePath) ||
            (!string.IsNullOrWhiteSpace(evidence.ExecutablePath) &&
             evidence.ExecutablePath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) &&
             !evidence.ExecutablePath.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase));
        bool hasSmallClearableRwx = memory is null ||
                                    !memory.IsSuspiciousMemory ||
                                    (isProtectedInstallOrOsDir &&
                                     memory.PrivateRwxMb <= 2.0 &&
                                     !memory.CommitManagerLeakAlertActive);

        if (deepReport is not { IsAiGenerated: true } ||
            deepReport.Verdict is not (ThreatVerdict.Safe or ThreatVerdict.LowRisk) ||
            deepReport.RiskScore >= askUserRiskThreshold ||
            evidence.SignatureStatus != SignatureStatus.Valid ||
            evidence.VerificationLevel is IdentityVerificationLevel.TamperedOrUntrusted or IdentityVerificationLevel.SuspiciousLocation ||
            IsSuspiciousUserDirectory(evidence.ExecutablePath) ||
            drift.IsUserFlagged ||
            cmdResult.IsCriticalLolBin ||
            cmdResult.RiskScore >= askUserRiskThreshold ||
            !hasSmallClearableRwx)
        {
            return false;
        }

        foreach (var flag in evidence.SecurityFlags)
        {
            if (GatekeeperSentinelEngine.IsInformationalContextFlag(flag))
                continue;
            if (flag.StartsWith("MemXray:", StringComparison.OrdinalIgnoreCase) ||
                flag.StartsWith("Drift:", StringComparison.OrdinalIgnoreCase) ||
                DeepClearableNetworkFlags.Contains(flag))
            {
                continue;
            }
            return false;
        }

        return true;
    }

    private static bool HasHardAnomalyForLearning(
        VerifiedProcessEvidence evidence,
        BaselineDriftEvaluation drift,
        CommandLineThreatResult cmdResult,
        ProcessMemoryAnomalySnapshot? memory,
        int askUserRiskThreshold,
        bool clearedByDeepAi) =>
        drift.IsUserFlagged ||
        evidence.SignatureStatus is SignatureStatus.Untrusted or SignatureStatus.Tampered ||
        evidence.VerificationLevel is IdentityVerificationLevel.TamperedOrUntrusted
            or IdentityVerificationLevel.SuspiciousLocation ||
        IsSuspiciousUserDirectory(evidence.ExecutablePath) ||
        cmdResult.IsCriticalLolBin ||
        cmdResult.RiskScore >= askUserRiskThreshold ||
        (!clearedByDeepAi && (memory?.IsSuspiciousMemory ?? false)) ||
        (!clearedByDeepAi && GatekeeperSentinelEngine.CountThreatFlags(evidence.SecurityFlags) > 0);

    private static bool IsSuspiciousUserDirectory(string? executablePath) =>
        !string.IsNullOrWhiteSpace(executablePath) &&
        (executablePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
         executablePath.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) ||
         executablePath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase));

    private static string BuildDefaultQuestion(
        VerifiedProcessEvidence evidence,
        int riskScore,
        BaselineDriftEvaluation drift,
        CommandLineThreatResult cmdResult,
        ProcessMemoryAnomalySnapshot? memory)
    {
        string parent = string.IsNullOrWhiteSpace(evidence.ParentProcessName) ? "unknown parent" : evidence.ParentProcessName;
        if (memory is { HasUnbackedPrivateExecutableMemory: true, IsKnownJitProcess: false })
            return $"'{evidence.ProcessName}' (started by {parent}) holds unbacked private RWX executable memory ({memory.PrivateRwxMb:F1} MB). Did you expect this program to run right now? (Risk {riskScore}/100)";

        if (cmdResult.Flags.Count > 0)
            return $"'{evidence.ProcessName}' launched from '{parent}' with suspicious flags ({string.Join(", ", cmdResult.Flags)}). Allow or quarantine?";

        if (drift.IsNewParent)
            return $"'{evidence.ProcessName}' was started unexpectedly by '{parent}' in the background. Did you trigger this action?";

        return $"Unknown/drifted program '{evidence.ProcessName}' (Risk {riskScore}/100) started via '{parent}'. Trust into baseline or block?";
    }
}
