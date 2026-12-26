using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class SpectraAiAdvisorTests
{
    private static SpectraAiTargetContext CreateRealtekContext()
    {
        var evidence = new VerifiedProcessEvidence
        {
            Pid = 4120,
            ProcessName = "RAVCpl64.exe",
            ExecutablePath = @"C:\Program Files\Realtek\Audio\HDA\RAVCpl64.exe",
            FileDescription = "Realtek HD Audio Manager",
            CompanyName = "Realtek Semiconductor",
            FileVersion = "1.0.0.918",
            Sha256 = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            SignatureStatus = SignatureStatus.Valid,
            Publisher = "Microsoft Windows Hardware Compatibility Publisher",
            IsOsBinary = true,
            VerificationLevel = IdentityVerificationLevel.VerifiedSystemBinary
        };

        var report = new InvestigationReport
        {
            Pid = 4120,
            ProcessName = "RAVCpl64.exe",
            VerificationLevel = IdentityVerificationLevel.VerifiedSystemBinary,
            Verdict = ThreatVerdict.Safe,
            RiskScore = 5,
            ExecutiveSummary = "Process 'RAVCpl64.exe' is cryptographically verified and safe.",
            KeyFindings = ["Configured for automatic system startup: RTHDVCPL (Registry: HKLM\\...\\Run)"],
            IdentifiedCapabilities = ["Auto-Start Persistence"],
            Recommendation = RecommendedAction.Allow,
            Evidence = evidence
        };

        return new SpectraAiTargetContext(
            Report: report,
            SelectedExecutablePath: evidence.ExecutablePath,
            FileDescription: evidence.FileDescription,
            ProductName: "Realtek High Definition Audio Driver",
            CompanyName: evidence.CompanyName,
            FileVersion: evidence.FileVersion,
            FileSizeFormatted: "18.40 MB",
            FirewallDecision: "Allowed",
            ActiveEstablishedCount: 0,
            ActiveListeningCount: 0,
            ActiveUdpCount: 0,
            MatchingStartupEntries: ["RTHDVCPL (HKLM Run, Enabled)"],
            TotalTrackedPrograms: 99,
            TotalEstablishedConnections: 30,
            UnverifiedProgramsCount: 3,
            DnsSinkholeActive: true,
            StrictModeActive: false);
    }

    [Fact]
    public void AnswerQuestion_ProducesDistinctConversationalRepliesForDifferentQuestions()
    {
        var ctx = CreateRealtekContext();

        string helloReply = SpectraAiDeterministicAdvisor.AnswerQuestion("hello ?", ctx);
        string aboutReply = SpectraAiDeterministicAdvisor.AnswerQuestion("can you tell me more about the program ?", ctx);
        string startupReply = SpectraAiDeterministicAdvisor.AnswerQuestion("does this run at startup?", ctx);
        string networkReply = SpectraAiDeterministicAdvisor.AnswerQuestion("what active connections or ports does it use?", ctx);
        string safetyReply = SpectraAiDeterministicAdvisor.AnswerQuestion("is this safe?", ctx);
        string blockReply = SpectraAiDeterministicAdvisor.AnswerQuestion("what happens if I block it?", ctx);
        string publisherReply = SpectraAiDeterministicAdvisor.AnswerQuestion("explain publisher signature", ctx);
        string pathReply = SpectraAiDeterministicAdvisor.AnswerQuestion("where is the file path and sha-256 hash?", ctx);
        string overviewReply = SpectraAiDeterministicAdvisor.AnswerQuestion("give me a system status overview", ctx);

        // Ensure replies are distinct (fixes the bug where every random question returned the same summary)
        var uniqueReplies = new HashSet<string>(StringComparer.Ordinal)
        {
            helloReply,
            aboutReply,
            startupReply,
            networkReply,
            safetyReply,
            blockReply,
            publisherReply,
            pathReply,
            overviewReply
        };
        Assert.Equal(9, uniqueReplies.Count);

        Assert.Contains("Hello! Spectra AI Security Assistant here", helloReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Realtek HD Audio Control Panel", aboutReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("RTHDVCPL", startupReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("0` established", networkReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("SAFE", safetyReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Block Outbound", blockReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Microsoft Windows Hardware Compatibility Publisher", publisherReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("0123456789ABCDEF", pathReply, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("99", overviewReply, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MinimalManualOverridePaused_PersistsAcrossAppSettingsReload_AndPreserves1BPolicy()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"spectra_settings_test_{Guid.NewGuid():N}.json");
        try
        {
            var store = new AppSettingsStore(tempFile);
            store.Save(store.Settings with
            {
                MinimalAutoEnableOnHeavyTraining = true,
                MinimalAllowOnlySmall1BModel = true,
                MinimalModeEnabled = false,
                MinimalManualOverridePaused = true
            });

            var reloaded = new AppSettingsStore(tempFile);
            Assert.True(reloaded.Settings.MinimalManualOverridePaused);
            Assert.False(reloaded.Settings.MinimalModeEnabled);
            Assert.True(reloaded.Settings.MinimalAllowOnlySmall1BModel);

            // When Smart Training Guard activates (while armed), preserving MinimalAllowOnlySmall1BModel yields Small1BOnly
            var armedAndTriggered = reloaded.Settings with
            {
                MinimalManualOverridePaused = false,
                MinimalModeEnabled = true
            };
            Assert.Equal(MinimalAiModelPolicy.Small1BOnly, armedAndTriggered.GetEffectiveMinimalAiPolicy());
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
        }
    }
}
