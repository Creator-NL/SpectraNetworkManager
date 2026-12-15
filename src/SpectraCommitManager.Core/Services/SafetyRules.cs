using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

/// <summary>Hard non-overridable safety rules. Everything that can affect a live process passes through here.</summary>
public static class SafetyRules
{
    private static readonly HashSet<string> ProtectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "MemCompression", "Memory Compression", "Idle", "System Idle Process",
        "csrss", "smss", "wininit", "winlogon", "services", "lsass", "dwm", "svchost",
        "SpectraNetworkManager", "SpectraNetworkManager.Engine", "SpectraNetworkManager.BrowserHost",
        "SpectraCommitManager", "SpectraCommitManager.App", "SpectraCommitManager.Probe",
    };

    /// <summary>Anti-cheat processes: may be displayed read-only, never touched or acted on.</summary>
    private static readonly HashSet<string> AntiCheatNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "vgc", "vgtray", "EasyAntiCheat", "EasyAntiCheat_EOS", "BEService", "BEDaisy",
        "FaceItClient", "faceitservice", "XignCode", "GameGuard", "nProtect",
    };

    public static IReadOnlyCollection<string> ProtectedProcessNames => ProtectedNames;
    public static IReadOnlyCollection<string> AntiCheatProcessNames => AntiCheatNames;

    public static string NormalizeName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return string.Empty;
        string trimmed = name.Trim();
        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? trimmed[..^4] : trimmed;
    }

    public static bool IsProtectedName(string name) => ProtectedNames.Contains(NormalizeName(name));

    public static bool IsAntiCheat(string name) => AntiCheatNames.Contains(NormalizeName(name));

    public static RecycleDecision EvaluateRecycle(WorkerRole role, string processName) =>
        EvaluateRecycle(role, processName, utilitySubType: null, accessDenied: false);

    public static RecycleDecision EvaluateRecycle(WorkerRole role, string processName, string? utilitySubType, bool accessDenied = false)
    {
        if (accessDenied)
        {
            return new RecycleDecision(false, false, "Process command line/memory inaccessible (protected/PPL).");
        }

        if (IsProtectedName(processName))
        {
            return new RecycleDecision(false, false, "Protected OS / Spectra host process.");
        }

        if (IsAntiCheat(processName))
        {
            return new RecycleDecision(false, false, "Anti-cheat process: excluded from all actions.");
        }

        if (role == WorkerRole.Utility && ChromiumRoleClassifier.IsAudioUtilitySubType(utilitySubType))
        {
            return new RecycleDecision(false, false, $"Protected audio utility service ({utilitySubType}): never recycled.");
        }

        return role switch
        {
            WorkerRole.GpuHelper => new RecycleDecision(true, false, "GPU helper: crash-recoverable, parent respawns cleanly."),
            WorkerRole.Utility => new RecycleDecision(true, false, string.IsNullOrWhiteSpace(utilitySubType)
                ? "Utility helper: parent respawns it."
                : $"Utility helper ({utilitySubType}): parent respawns it."),
            WorkerRole.Renderer => new RecycleDecision(true, true, "Renderer: manual recycle only (reloads tab/window)."),
            WorkerRole.RootHost => new RecycleDecision(false, false, "Root host (UI/audio/voice): never auto-recycled."),
            WorkerRole.Crashpad => new RecycleDecision(false, false, "Crashpad handler: leave untouched."),
            _ => new RecycleDecision(false, false, "Role unknown or standalone: never recycled automatically."),
        };
    }

    /// <summary>Prevents PID-reuse races by verifying PID, start time (within 2 s), and executable path before acting.</summary>
    public static bool VerifyIdentityUnchanged(ProcessIdentity expected, ProcessIdentity? current, out string mismatchReason)
    {
        if (current is null)
        {
            mismatchReason = $"PID {expected.ProcessId} is no longer running.";
            return false;
        }

        if (expected.ProcessId != current.Value.ProcessId || expected.ProcessId <= 4)
        {
            mismatchReason = $"Invalid or mismatched PID ({expected.ProcessId} vs {current.Value.ProcessId}).";
            return false;
        }

        if (expected.StartTimeUtc != DateTime.MinValue && current.Value.StartTimeUtc != DateTime.MinValue)
        {
            double diffSec = Math.Abs((expected.StartTimeUtc - current.Value.StartTimeUtc).TotalSeconds);
            if (diffSec > 2.0)
            {
                mismatchReason = $"PID {expected.ProcessId} was reused by another process (start time shifted by {diffSec:F1} s).";
                return false;
            }
        }

        if (!string.IsNullOrWhiteSpace(expected.ExecutablePath) &&
            !string.IsNullOrWhiteSpace(current.Value.ExecutablePath) &&
            !string.Equals(expected.ExecutablePath, current.Value.ExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            mismatchReason = $"PID {expected.ProcessId} executable path changed ({expected.ExecutablePath} -> {current.Value.ExecutablePath}).";
            return false;
        }

        mismatchReason = string.Empty;
        return true;
    }
}
