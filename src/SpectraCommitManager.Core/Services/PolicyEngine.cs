using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

public sealed record PolicyEvaluationContext
{
    public DateTime NowUtc { get; init; } = DateTime.UtcNow;
    public TimeSpan UserIdleDuration { get; init; }
    public bool FullscreenGameActive { get; init; }
    public IReadOnlyCollection<string> ActiveAudioProcessNames { get; init; } = Array.Empty<string>();
    public IReadOnlyDictionary<string, int> DailyActionCountByProfile { get; init; } = new Dictionary<string, int>();
    public IReadOnlyDictionary<string, DateTime> LastActionUtcByProfile { get; init; } = new Dictionary<string, DateTime>();
}

/// <summary>
/// Pure policy evaluator enforcing build plan §6 eligibility, SafetyRules, cooldowns, caps, and audio/fullscreen guards.
/// </summary>
public static class PolicyEngine
{
    public static IReadOnlyList<ProposedPolicyAction> Evaluate(
        IReadOnlyList<ProcessWorkerNode> nodes,
        ProfileCatalog catalog,
        CommitSettings settings,
        PolicyEvaluationContext context)
    {
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(context);

        if (settings.GlobalKillSwitch)
        {
            return Array.Empty<ProposedPolicyAction>();
        }

        var alivePids = new HashSet<int>(nodes.Select(n => n.ProcessId));
        var activeAudioSet = new HashSet<string>(
            context.ActiveAudioProcessNames.Select(SafetyRules.NormalizeName),
            StringComparer.OrdinalIgnoreCase);
        var snoozed = new HashSet<string>(
            settings.SnoozedProcessNames.Select(SafetyRules.NormalizeName),
            StringComparer.OrdinalIgnoreCase);

        var proposals = new List<ProposedPolicyAction>();
        var nativeCandidates = new Dictionary<string, (AppProfile Profile, double FamilyCommitMb, ProcessWorkerNode Heaviest)>(StringComparer.OrdinalIgnoreCase);

        foreach (ProcessWorkerNode node in nodes)
        {
            if (snoozed.Contains(SafetyRules.NormalizeName(node.ProcessName))) continue;

            RecycleDecision safety = SafetyRules.EvaluateRecycle(node.Role, node.ProcessName, node.UtilitySubType, node.AccessDenied);
            AppProfile profile = catalog.ResolveProfile(node.ProcessName);
            if (!safety.Allowed)
            {
                // Native / non-helper family monitoring: if user enabled ProposeNotify (or Auto, which
                // strictly downgrades to advisory-only for native apps), track the family total and raise
                // one non-destructive X-Ray / Graceful Close advisory on the heaviest live process.
                if (!profile.IsIgnored &&
                    !profile.IsChromiumBased &&
                    !string.Equals(profile.Id, "generic-default", StringComparison.OrdinalIgnoreCase) &&
                    profile.Mode is PolicyMode.ProposeNotify or PolicyMode.Auto &&
                    !SafetyRules.IsProtectedName(node.ProcessName) &&
                    !SafetyRules.IsAntiCheat(node.ProcessName) &&
                    !node.AccessDenied &&
                    node.ProcessId > 4)
                {
                    if (!nativeCandidates.TryGetValue(profile.Id, out var cur))
                    {
                        nativeCandidates[profile.Id] = (profile, node.PrivateCommitMb, node);
                    }
                    else
                    {
                        ProcessWorkerNode heaviest = node.PrivateCommitMb > cur.Heaviest.PrivateCommitMb ? node : cur.Heaviest;
                        nativeCandidates[profile.Id] = (profile, cur.FamilyCommitMb + node.PrivateCommitMb, heaviest);
                    }
                }
                continue;
            }

            if (profile.IsIgnored || profile.Mode is PolicyMode.Off or PolicyMode.Observe) continue;
            if (node.PrivateCommitMb < profile.HelperRecycleThresholdMb) continue;

            // Dormant / excess commit signature check OR explicit threshold breach on helper
            bool parentAlive = node.ParentProcessId > 0 && alivePids.Contains(node.ParentProcessId);
            if (!parentAlive) continue;

            bool isAudioActiveForApp = activeAudioSet.Contains(SafetyRules.NormalizeName(node.ProcessName));
            bool dormantSlab = node.WorkingSetMb < node.PrivateCommitMb * 0.55 || node.PrivateCommitMb >= profile.HelperRecycleThresholdMb * 1.35;

            bool rolePermitsAuto = !safety.ManualOnly && (
                (node.Role == WorkerRole.GpuHelper && profile.AllowAutoGpuHelper) ||
                (node.Role == WorkerRole.Utility && profile.AllowAutoUtilityHelper && !ChromiumRoleClassifier.IsAudioUtilitySubType(node.UtilitySubType)));

            bool cooldownOk = !context.LastActionUtcByProfile.TryGetValue(profile.Id, out DateTime lastAct) ||
                              (context.NowUtc - lastAct).TotalMinutes >= profile.CooldownMinutes;
            bool dailyCapOk = !context.DailyActionCountByProfile.TryGetValue(profile.Id, out int countToday) ||
                              countToday < profile.DailyActionCap;

            bool idleOk = context.UserIdleDuration.TotalMinutes >= profile.MinIdleMinutes;
            bool autoReady = profile.Mode == PolicyMode.Auto
                             && rolePermitsAuto
                             && idleOk
                             && !isAudioActiveForApp
                             && !context.FullscreenGameActive
                             && dormantSlab
                             && cooldownOk
                             && dailyCapOk;

            string idleText = idleOk ? $"idle {context.UserIdleDuration.TotalMinutes:F1}m" : $"active ({context.UserIdleDuration.TotalMinutes:F1}m < {profile.MinIdleMinutes}m)";
            string reason = autoReady
                ? $"{profile.DisplayName} {node.Role} ({node.PrivateCommitMb:F0} MB commit, WS {node.WorkingSetMb:F0} MB, {idleText}): auto-recycle eligible."
                : $"{profile.DisplayName} {node.Role} exceeded {profile.HelperRecycleThresholdMb:F0} MB ({node.PrivateCommitMb:F0} MB commit). {BuildManualHoldReason(safety.ManualOnly, isAudioActiveForApp, context.FullscreenGameActive, idleOk, cooldownOk, dailyCapOk)}";

            proposals.Add(new ProposedPolicyAction
            {
                ProfileId = profile.Id,
                Target = node,
                ActionKind = ActionKind.RecycleHelper,
                EligibleForAuto = autoReady,
                RequiresConfirmation = !autoReady,
                Reason = reason,
            });
        }

        // Emit Native Advisory proposals for persistent non-Chromium apps whose total commit exceeds threshold
        // (unless the family already produced a direct Chromium/Gecko helper recycle proposal this tick).
        var helperProposalProfileIds = new HashSet<string>(proposals.Select(p => p.ProfileId), StringComparer.OrdinalIgnoreCase);
        foreach (var entry in nativeCandidates.Values)
        {
            if (helperProposalProfileIds.Contains(entry.Profile.Id)) continue;
            if (entry.FamilyCommitMb < entry.Profile.HelperRecycleThresholdMb) continue;

            proposals.Add(new ProposedPolicyAction
            {
                ProfileId = entry.Profile.Id,
                Target = entry.Heaviest,
                ActionKind = ActionKind.None,
                EligibleForAuto = false,
                RequiresConfirmation = true,
                Reason = $"{entry.Profile.DisplayName} native family commit {entry.FamilyCommitMb:F0} MB (PID {entry.Heaviest.ProcessId}: {entry.Heaviest.PrivateCommitMb:F0} MB, WS {entry.Heaviest.WorkingSetMb:F0} MB) exceeded {entry.Profile.HelperRecycleThresholdMb:F0} MB monitor cap. Advisory only: inspect in Commit X-Ray or Graceful Close.",
            });
        }

        return proposals.OrderByDescending(p => p.Target.PrivateCommitMb).ToList();
    }

    private static string BuildManualHoldReason(
        bool manualOnly,
        bool audioActive,
        bool fullscreenGame,
        bool idleOk,
        bool cooldownOk,
        bool dailyCapOk)
    {
        if (manualOnly) return "Renderer requires manual confirmation.";
        if (audioActive) return "Auto paused: audio/voice session active.";
        if (fullscreenGame) return "Auto paused: fullscreen game/D3D active.";
        if (!idleOk) return "Propose-only until user idle threshold reached.";
        if (!cooldownOk) return "Propose-only (profile cooldown active).";
        if (!dailyCapOk) return "Propose-only (daily action cap reached).";
        return "Propose-and-notify policy active.";
    }
}
