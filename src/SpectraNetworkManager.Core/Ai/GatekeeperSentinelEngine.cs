namespace SpectraNetworkManager.Core.Ai;

public sealed record GatekeeperTriageDecision(
    bool IsAnomalous,
    int InitialRiskScore,
    string Reason,
    bool EscalateToSpecialist);

/// <summary>
/// Lightweight Tier 1 Gatekeeper / Sentinel Engine.
/// Rapidly evaluates process and network evidence to determine whether a binary is benign
/// or if an anomaly warrants escalating to the heavy 14B Specialist AI strike team.
/// </summary>
public static class GatekeeperSentinelEngine
{
    private static readonly HashSet<string> InformationalContextFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "BackgroundNoWindow",
        "SilentBackgroundStartup",
        "RunsAsService",
        "AutoStartPersistence",
        "CommitManagerLeakAlert"
    };

    /// <summary>
    /// Returns true for architectural/contextual telemetry tags (e.g. headless service or no window at 120ms)
    /// that enrich LLM prompts without independently proving malicious intent on cryptographically signed apps.
    /// </summary>
    public static bool IsInformationalContextFlag(string? flag) =>
        !string.IsNullOrWhiteSpace(flag) && InformationalContextFlags.Contains(flag.Trim());

    public static int CountThreatFlags(IReadOnlyList<string>? flags)
    {
        if (flags == null || flags.Count == 0) return 0;
        int count = 0;
        foreach (var flag in flags)
        {
            if (!IsInformationalContextFlag(flag))
                count++;
        }
        return count;
    }

    /// <summary>
    /// Returns true for standard non-temporary application installation folders (Program Files, AppData\Local\Programs,
    /// Discord/Roblox app roots, or the running Spectra install directory).
    /// </summary>
    public static bool IsStandardInstallDirectory(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return false;

        if (executablePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (executablePath.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\AppData\Local\Programs\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\AppData\Local\Discord\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\AppData\Local\Roblox\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\AppData\Local\Microsoft\WinGet\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string baseDir = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        return !string.IsNullOrWhiteSpace(baseDir) &&
               executablePath.StartsWith(baseDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    public static GatekeeperTriageDecision Evaluate(VerifiedProcessEvidence evidence)
    {
        ArgumentNullException.ThrowIfNull(evidence);

        int threatFlags = CountThreatFlags(evidence.SecurityFlags);

        // 1. High-confidence Benign: Microsoft-signed binary in Windows directory
        if (evidence.IsOsBinary &&
            evidence.SignatureStatus == SignatureStatus.Valid &&
            evidence.VerificationLevel == IdentityVerificationLevel.VerifiedSystemBinary &&
            threatFlags == 0)
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: false,
                InitialRiskScore: 5,
                Reason: "Verified Windows system component with authentic Microsoft digital signature.",
                EscalateToSpecialist: false);
        }

        // 2. High-confidence Benign: Verified publisher in Program Files or Windows directory
        if (evidence.SignatureStatus == SignatureStatus.Valid &&
            evidence.VerificationLevel == IdentityVerificationLevel.VerifiedPublisherBinary &&
            threatFlags == 0 &&
            !string.IsNullOrWhiteSpace(evidence.ExecutablePath) &&
            (evidence.ExecutablePath.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase) ||
             evidence.ExecutablePath.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) ||
             evidence.ExecutablePath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase)))
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: false,
                InitialRiskScore: 12,
                Reason: $"Legitimate application signed by verified publisher '{evidence.Publisher}'.",
                EscalateToSpecialist: false);
        }

        // 3. Verified publisher outside Program Files (e.g. AppData\Local\Programs or custom user folder, not Temp/Downloads)
        if (evidence.SignatureStatus == SignatureStatus.Valid &&
            evidence.VerificationLevel == IdentityVerificationLevel.VerifiedPublisherBinary &&
            threatFlags == 0 &&
            !string.IsNullOrWhiteSpace(evidence.ExecutablePath))
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: false,
                InitialRiskScore: 18,
                Reason: $"Signed application from verified publisher '{evidence.Publisher}'.",
                EscalateToSpecialist: false);
        }

        // 4. Red Flags: Tampered, invalid, or test signing certs
        if (evidence.SignatureStatus is SignatureStatus.Untrusted or SignatureStatus.Tampered ||
            evidence.VerificationLevel == IdentityVerificationLevel.TamperedOrUntrusted)
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: true,
                InitialRiskScore: 88,
                Reason: "Critical signature anomaly: untrusted or tampered digital signature detected.",
                EscalateToSpecialist: true);
        }

        // 5. Red Flags: Suspicious execution directories (Temp, Downloads)
        if (evidence.VerificationLevel == IdentityVerificationLevel.SuspiciousLocation ||
            (!string.IsNullOrWhiteSpace(evidence.ExecutablePath) &&
             (evidence.ExecutablePath.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
              evidence.ExecutablePath.Contains(@"\Windows\Temp\", StringComparison.OrdinalIgnoreCase))))
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: true,
                InitialRiskScore: 78,
                Reason: "Executable launched from transient/temporary user directory with network activity.",
                EscalateToSpecialist: true);
        }

        // 6. Unsigned binary (lower baseline risk inside standard install folders when zero threat flags exist)
        if (evidence.SignatureStatus == SignatureStatus.NotSigned ||
            evidence.VerificationLevel == IdentityVerificationLevel.UnsignedOrUnverified)
        {
            if (threatFlags == 0 && IsStandardInstallDirectory(evidence.ExecutablePath))
            {
                return new GatekeeperTriageDecision(
                    IsAnomalous: false,
                    InitialRiskScore: 28,
                    Reason: "Unsigned binary residing in a standard application installation directory with no threat flags.",
                    EscalateToSpecialist: false);
            }

            return new GatekeeperTriageDecision(
                IsAnomalous: true,
                InitialRiskScore: 55,
                Reason: "Unsigned / unverified executable outside standard install directories initiating activity.",
                EscalateToSpecialist: true);
        }

        // 7. Real security threat flags present
        if (threatFlags > 0)
        {
            var realFlags = evidence.SecurityFlags.Where(f => !IsInformationalContextFlag(f));
            return new GatekeeperTriageDecision(
                IsAnomalous: true,
                InitialRiskScore: 65,
                Reason: $"Telemetry flagged anomalous behaviors: {string.Join(", ", realFlags)}.",
                EscalateToSpecialist: true);
        }

        // 8. Short-lived process that exited before image/signature lookup could finish, with zero threat flags
        if (evidence.VerificationLevel == IdentityVerificationLevel.EphemeralOrExited)
        {
            return new GatekeeperTriageDecision(
                IsAnomalous: false,
                InitialRiskScore: 22,
                Reason: "Short-lived process exited before full verification; no threat indicators present.",
                EscalateToSpecialist: false);
        }

        // Default conservative: escalate to 1B/specialist triage
        return new GatekeeperTriageDecision(
            IsAnomalous: false,
            InitialRiskScore: 35,
            Reason: "Standard operational profile. Moderate confidence.",
            EscalateToSpecialist: true);
    }
}
