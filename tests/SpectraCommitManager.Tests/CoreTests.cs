using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Tests;

public class ChromiumRoleClassifierTests
{
    [Theory]
    [InlineData("\"C:\\Discord\\Discord.exe\"", WorkerRole.RootHost)]
    [InlineData("\"C:\\DiscordCanary\\DiscordCanary.exe\" --type=gpu-process --field-trial-handle=1234", WorkerRole.GpuHelper)]
    [InlineData("chrome.exe --type=renderer --enable-blink-features=x", WorkerRole.Renderer)]
    [InlineData("msedge.exe --type=utility --utility-sub-type=network.mojom.NetworkService", WorkerRole.Utility)]
    [InlineData("DiscordPTB.exe --type=utility --utility-sub-type=audio.mojom.AudioService", WorkerRole.Utility)]
    [InlineData("Discord.exe --type=crashpad-handler /prefetch:4", WorkerRole.Crashpad)]
    [InlineData("Discord.exe --type=zygote", WorkerRole.Other)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -osint", WorkerRole.RootHost)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.1\" -appDir \"C:\\Program Files\\Mozilla Firefox\\browser\" {abc} tab", WorkerRole.Renderer)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.2\" 999 gpu", WorkerRole.GpuHelper)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.3\" 999 rdd", WorkerRole.Utility)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.4\" 999 socket", WorkerRole.Utility)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.5\" 999 utility", WorkerRole.Utility)]
    [InlineData("\"C:\\Program Files\\Mozilla Firefox\\firefox.exe\" -contentproc --channel=\"1234.6\" 999 crashhelper", WorkerRole.Crashpad)]
    [InlineData("", WorkerRole.Unknown)]
    [InlineData(null, WorkerRole.Unknown)]
    public void Classify_ReturnsExpectedRole(string? cmd, WorkerRole expected) =>
        Assert.Equal(expected, ChromiumRoleClassifier.Classify(cmd));

    [Fact]
    public void UtilitySubType_AndAudioDetection_WorkAccurately()
    {
        string? netSub = ChromiumRoleClassifier.GetUtilitySubType("x.exe --type=utility --utility-sub-type=network.mojom.NetworkService");
        string? audioSub = ChromiumRoleClassifier.GetUtilitySubType("Discord.exe --type=utility --utility-sub-type=audio.mojom.AudioService");
        string? geckoRdd = ChromiumRoleClassifier.GetUtilitySubType("firefox.exe -contentproc 999 rdd");

        Assert.Equal("network.mojom.NetworkService", netSub);
        Assert.False(ChromiumRoleClassifier.IsAudioUtilitySubType(netSub));
        Assert.Equal("audio.mojom.AudioService", audioSub);
        Assert.True(ChromiumRoleClassifier.IsAudioUtilitySubType(audioSub));
        Assert.Equal("gecko:rdd", geckoRdd);
    }
}

public class SafetyRulesTests
{
    [Theory]
    [InlineData("lsass.exe")]
    [InlineData("SVCHOST")]
    [InlineData("SpectraNetworkManager")]
    [InlineData("SpectraNetworkManager.Engine")]
    [InlineData("SpectraNetworkManager.BrowserHost")]
    [InlineData("SpectraCommitManager")]
    [InlineData("dwm")]
    public void ProtectedNames_NeverRecyclable(string name)
    {
        RecycleDecision d = SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, name);
        Assert.False(d.Allowed);
    }

    [Fact]
    public void RootHost_AndUnknown_AndAccessDenied_AreNeverRecyclable()
    {
        Assert.False(SafetyRules.EvaluateRecycle(WorkerRole.RootHost, "Discord").Allowed);
        Assert.False(SafetyRules.EvaluateRecycle(WorkerRole.Unknown, "Discord").Allowed);
        Assert.False(SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, "Discord", null, accessDenied: true).Allowed);
    }

    [Fact]
    public void AudioUtility_IsProtectedFromRecycle()
    {
        RecycleDecision audio = SafetyRules.EvaluateRecycle(WorkerRole.Utility, "Discord", "audio.mojom.AudioService");
        Assert.False(audio.Allowed);

        RecycleDecision net = SafetyRules.EvaluateRecycle(WorkerRole.Utility, "Discord", "network.mojom.NetworkService");
        Assert.True(net.Allowed);
        Assert.False(net.ManualOnly);
    }

    [Fact]
    public void GpuHelper_IsAutoEligible_AndRenderer_IsManualOnly()
    {
        RecycleDecision gpu = SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, "DiscordPTB");
        Assert.True(gpu.Allowed);
        Assert.False(gpu.ManualOnly);

        RecycleDecision ren = SafetyRules.EvaluateRecycle(WorkerRole.Renderer, "chrome");
        Assert.True(ren.Allowed);
        Assert.True(ren.ManualOnly);
    }

    [Theory]
    [InlineData("EasyAntiCheat")]
    [InlineData("vgc.exe")]
    [InlineData("BEService")]
    public void AntiCheat_IsExcluded(string name) =>
        Assert.False(SafetyRules.EvaluateRecycle(WorkerRole.GpuHelper, name).Allowed);

    [Fact]
    public void PidReuseGuard_CatchesShiftedStartTimeOrExePathChange()
    {
        DateTime t0 = new(2026, 11, 10, 12, 0, 0, DateTimeKind.Utc);
        var expected = new ProcessIdentity(4242, t0, @"C:\Apps\Discord.exe");

        Assert.True(SafetyRules.VerifyIdentityUnchanged(expected, expected with { StartTimeUtc = t0.AddSeconds(0.5) }, out _));
        Assert.False(SafetyRules.VerifyIdentityUnchanged(expected, expected with { StartTimeUtc = t0.AddSeconds(10) }, out string msg1));
        Assert.Contains("reused", msg1, StringComparison.OrdinalIgnoreCase);

        Assert.False(SafetyRules.VerifyIdentityUnchanged(expected, expected with { ExecutablePath = @"C:\Temp\evil.exe" }, out string msg2));
        Assert.Contains("path changed", msg2, StringComparison.OrdinalIgnoreCase);

        Assert.False(SafetyRules.VerifyIdentityUnchanged(expected, null, out _));
    }
}

public class LeakRadarTests
{
    [Fact]
    public void LeakRadar_FlagsSteadyLeak_IgnoresPlateau_AndIsolatesPidReuse()
    {
        var radar = new LeakRadar();
        var settings = new CommitSettings
        {
            LeakAlertMinDeltaMb = 40,
            LeakAlertMinRateMbPerHour = 60,
            MinSustainedGrowthIntervals = 3,
            MaxIdleCpuPercent = 5.0,
        };

        DateTime t0 = new(2026, 11, 10, 10, 0, 0, DateTimeKind.Utc);
        DateTime procStartA = t0.AddMinutes(-20);
        DateTime procStartB = t0.AddMinutes(-1);

        // Simulate 5 samples at 1-minute steps: Leaking GPU helper (+30 MB/min) vs Stable Chrome
        for (int i = 0; i < 5; i++)
        {
            DateTime tick = t0.AddMinutes(i);
            radar.Ingest(new[]
            {
                new ProcessWorkerNode
                {
                    ProcessId = 1001,
                    ParentProcessId = 1000,
                    ProcessName = "Discord",
                    StartTimeUtc = procStartA,
                    Role = WorkerRole.GpuHelper,
                    PrivateCommitMb = 200 + i * 30,
                    WorkingSetMb = 120,
                    CpuSeconds = 2.0 + i * 0.05,
                },
                new ProcessWorkerNode
                {
                    ProcessId = 2002,
                    ParentProcessId = 2000,
                    ProcessName = "chrome",
                    StartTimeUtc = procStartB,
                    Role = WorkerRole.Renderer,
                    PrivateCommitMb = 300,
                    WorkingSetMb = 290,
                    CpuSeconds = 10.0,
                },
            }, tick);
        }

        IReadOnlyList<CommitLeakAlert> alerts = radar.EvaluateAlerts(settings);
        CommitLeakAlert leak = Assert.Single(alerts);
        Assert.Equal("Discord", leak.ProcessName);
        Assert.Equal(120, leak.DeltaSinceStartMb, 1);
        Assert.True(leak.EstimatedLeakMbPerHour > 1500);

        // PID reuse test: same PID 1001 appears later with NEW StartTimeUtc -> must reset history cleanly!
        var latest = radar.Ingest(new[]
        {
            new ProcessWorkerNode
            {
                ProcessId = 1001,
                ParentProcessId = 1000,
                ProcessName = "notepad",
                StartTimeUtc = t0.AddMinutes(10),
                Role = WorkerRole.RootHost,
                PrivateCommitMb = 18,
                WorkingSetMb = 15,
            },
        }, t0.AddMinutes(10));

        Assert.Single(latest);
        Assert.Equal(0, latest[0].CommitDeltaSessionMb);
        Assert.Empty(radar.EvaluateAlerts(settings));
    }
}

public class PolicyEngineTests
{
    [Fact]
    public void PolicyEngine_EnforcesAutoEligibility_AndGuardsAudioFullscreenAndRenderer()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-pol-{Guid.NewGuid():N}");
        try
        {
            var catalog = new ProfileCatalog(Path.Combine(tempDir, "profiles.json"));
            AppProfile discord = catalog.ResolveProfile("DiscordCanary") with
            {
                Mode = PolicyMode.Auto,
                HelperRecycleThresholdMb = 300,
                MinIdleMinutes = 5,
            };
            catalog.UpsertProfile(discord);

            DateTime now = DateTime.UtcNow;
            var nodes = new[]
            {
                new ProcessWorkerNode
                {
                    ProcessId = 500,
                    ParentProcessId = 100,
                    ProcessName = "DiscordCanary",
                    StartTimeUtc = now.AddHours(-2),
                    Role = WorkerRole.RootHost,
                    PrivateCommitMb = 450,
                    WorkingSetMb = 300,
                },
                new ProcessWorkerNode
                {
                    ProcessId = 501,
                    ParentProcessId = 500,
                    ProcessName = "DiscordCanary",
                    StartTimeUtc = now.AddHours(-2),
                    Role = WorkerRole.GpuHelper,
                    PrivateCommitMb = 620,
                    WorkingSetMb = 110, // Dormant bloat
                },
                new ProcessWorkerNode
                {
                    ProcessId = 502,
                    ParentProcessId = 500,
                    ProcessName = "DiscordCanary",
                    StartTimeUtc = now.AddHours(-2),
                    Role = WorkerRole.Renderer,
                    PrivateCommitMb = 550,
                    WorkingSetMb = 120,
                },
            };

            var settings = new CommitSettings();

            // 1. All conditions hold -> GpuHelper is EligibleForAuto, Renderer stays RequiresConfirmation
            var ctxOk = new PolicyEvaluationContext
            {
                NowUtc = now,
                UserIdleDuration = TimeSpan.FromMinutes(8),
                FullscreenGameActive = false,
                ActiveAudioProcessNames = Array.Empty<string>(),
            };
            IReadOnlyList<ProposedPolicyAction> props = PolicyEngine.Evaluate(nodes, catalog, settings, ctxOk);
            Assert.Equal(2, props.Count);
            Assert.True(props.Single(p => p.Target.ProcessId == 501).EligibleForAuto);
            Assert.False(props.Single(p => p.Target.ProcessId == 502).EligibleForAuto);

            // 2. Active voice/audio pauses Auto safely
            var ctxAudio = ctxOk with { ActiveAudioProcessNames = new[] { "DiscordCanary" } };
            Assert.False(PolicyEngine.Evaluate(nodes, catalog, settings, ctxAudio).Single(p => p.Target.ProcessId == 501).EligibleForAuto);

            // 3. Fullscreen game pauses Auto safely
            var ctxGame = ctxOk with { FullscreenGameActive = true };
            Assert.False(PolicyEngine.Evaluate(nodes, catalog, settings, ctxGame).Single(p => p.Target.ProcessId == 501).EligibleForAuto);

            // 4. Global Kill Switch stops all proposals
            Assert.Empty(PolicyEngine.Evaluate(nodes, catalog, settings with { GlobalKillSwitch = true }, ctxOk));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProfileCatalog_AndSettingsStore_ResolveMultiAppProfiles_AndRecoverCorruptJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-store-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string setPath = Path.Combine(tempDir, "settings.json");
            File.WriteAllText(setPath, "{ broken json !!");

            var store = new CommitSettingsStore(setPath);
            Assert.True(store.WasCorruptedRecovered);
            Assert.True(File.Exists(setPath + ".bad"));
            store.Save(store.Settings with { SamplingIntervalSeconds = 15 });
            Assert.Equal(15, new CommitSettingsStore(setPath).Settings.SamplingIntervalSeconds);

            var cat = new ProfileCatalog(Path.Combine(tempDir, "profiles.json"));
            Assert.Equal("discord-ptb", cat.ResolveProfile("DiscordPTB.exe").Id);
            Assert.Equal("brave", cat.ResolveProfile("brave").Id);
            Assert.Equal("spotify", cat.ResolveProfile("Spotify.exe").Id);
            Assert.Equal("generic-default", cat.ResolveProfile("RandomCustomApp.exe").Id);

            // Deterministic AI Advisor fallback test
            var node = new ProcessWorkerNode
            {
                ProcessId = 777,
                ParentProcessId = 100,
                ProcessName = "Discord",
                Role = WorkerRole.GpuHelper,
                PrivateCommitMb = 680,
                WorkingSetMb = 120,
            };
            var sys = new CommitSystemSummary { CommitTotalBytes = 12UL * 1073741824, CommitLimitBytes = 64UL * 1073741824 };
            CommitAiAdviceResult advice = CommitAiAdvisor.BuildDeterministicDiagnosis(node, null, sys, Array.Empty<CommitLeakAlert>());
            Assert.Contains("dormant/trimmed", advice.DiagnosisText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Urgency: LOW", advice.DiagnosisText, StringComparison.OrdinalIgnoreCase);

            Assert.Equal(string.Empty, CommitAiAdvisor.NormalizeModelName("None"));
            Assert.Equal(string.Empty, CommitAiAdvisor.NormalizeModelName("offline"));
            Assert.Equal(string.Empty, CommitAiAdvisor.NormalizeModelName("  "));
            Assert.Equal("Qwen2.5-7B.gguf", CommitAiAdvisor.NormalizeModelName(" Qwen2.5-7B.gguf "));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProfileCatalog_AutoDiscoversMultiProcessApps_MarksSeen_AndRespectsIgnore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-autodisc-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string profilesPath = Path.Combine(tempDir, "profiles.json");
            var cat = new ProfileCatalog(profilesPath);

            var snapshot = new List<ProcessWorkerNode>
            {
                // Multi-process Firefox (should be auto-discovered as NEW with Observe mode)
                new() { ProcessId = 2001, ProcessName = "firefox", ExecutablePath = @"C:\Program Files\Mozilla Firefox\firefox.exe", PrivateCommitMb = 180 },
                new() { ProcessId = 2002, ProcessName = "firefox", ExecutablePath = @"C:\Program Files\Mozilla Firefox\firefox.exe", CommandLine = "firefox.exe -contentproc 2001 tab", PrivateCommitMb = 320 },
                // Windows system binary (must NOT be auto-discovered)
                new() { ProcessId = 3001, ProcessName = "conhost", ExecutablePath = @"C:\Windows\System32\conhost.exe", PrivateCommitMb = 12 },
                new() { ProcessId = 3002, ProcessName = "conhost", ExecutablePath = @"C:\Windows\System32\conhost.exe", PrivateCommitMb = 12 },
                // Small single-process tool (must stay in generic-default)
                new() { ProcessId = 4001, ProcessName = "notepadpp", ExecutablePath = @"C:\Tools\notepadpp.exe", PrivateCommitMb = 45 },
            };

            IReadOnlyList<AppProfile> added = cat.AutoDiscoverFromSnapshot(snapshot);
            Assert.Single(added);
            AppProfile ff = added[0];
            Assert.Equal("Firefox", ff.DisplayName);
            Assert.Equal(PolicyMode.Observe, ff.Mode);
            Assert.True(ff.IsAutoDiscovered);
            Assert.True(ff.IsNew);
            Assert.False(ff.IsBuiltIn);

            // Second pass must NOT re-discover Firefox
            Assert.Empty(cat.AutoDiscoverFromSnapshot(snapshot));

            // Reload from disk and verify persistence
            var reloaded = new ProfileCatalog(profilesPath);
            AppProfile ffReloaded = reloaded.ResolveProfile("firefox.exe");
            Assert.Equal(ff.Id, ffReloaded.Id);
            Assert.True(ffReloaded.IsNew);

            // Mark seen clears IsNew
            Assert.True(reloaded.MarkProfileSeen(ff.Id));
            Assert.False(reloaded.ResolveProfile("firefox").IsNew);

            // Ignoring switches mode to Off and prevents re-discovery
            AppProfile? ignored = reloaded.SetProfileIgnored(ff.Id, ignored: true);
            Assert.NotNull(ignored);
            Assert.True(ignored!.IsIgnored);
            Assert.Equal(PolicyMode.Off, ignored.Mode);
            Assert.Empty(reloaded.AutoDiscoverFromSnapshot(snapshot));

            // Manual custom profile + delete
            AppProfile custom = reloaded.AddOrActivateCustomProfile("obs64.exe", "OBS Studio", PolicyMode.ProposeNotify);
            Assert.Equal("OBS Studio", custom.DisplayName);
            Assert.Equal(PolicyMode.ProposeNotify, custom.Mode);
            Assert.True(reloaded.RemoveCustomProfile(custom.Id));
            Assert.False(reloaded.RemoveCustomProfile("discord-stable"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProfileObservationStore_LearnsSteadyBaseline_ResistsExtremeSpikes_AndPersists()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-obs-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            var catalog = new ProfileCatalog(Path.Combine(tempDir, "profiles.json"));
            AppProfile ff = catalog.AddOrActivateCustomProfile("firefox", "Firefox", PolicyMode.Observe);
            AppProfile nativeTool = catalog.AddOrActivateCustomProfile("mytool", "My Tool", PolicyMode.Observe);

            string obsPath = Path.Combine(tempDir, "observations.json");
            var store = new ProfileObservationStore(obsPath);
            DateTime t0 = new(2026, 11, 11, 12, 0, 0, DateTimeKind.Utc);

            // Feed 25 steady ticks (helpers ~150 MB) plus 1 extreme leak spike (2400 MB) at tick 25
            for (int i = 0; i < 25; i++)
            {
                double helperCommit = i == 24 ? 2400.0 : 140.0 + (i % 3) * 10.0;
                var nodes = new List<ProcessWorkerNode>
                {
                    new() { ProcessId = 1001, ProcessName = "firefox", ProfileId = ff.Id, Role = WorkerRole.RootHost, PrivateCommitMb = 420, WorkingSetMb = 350, IsProtectedFromRecycle = true },
                    new() { ProcessId = 1002, ProcessName = "firefox", ProfileId = ff.Id, Role = WorkerRole.GpuHelper, PrivateCommitMb = helperCommit, WorkingSetMb = 120, IsProtectedFromRecycle = false },
                    new() { ProcessId = 2001, ProcessName = "mytool", ProfileId = nativeTool.Id, Role = WorkerRole.RootHost, PrivateCommitMb = 300, WorkingSetMb = 250, IsProtectedFromRecycle = true },
                };
                store.Ingest(nodes, Array.Empty<CommitLeakAlert>(), catalog, t0.AddSeconds(i * 10));
            }

            store.FlushIfDirty(force: true);
            Assert.True(File.Exists(obsPath));

            var reloaded = new ProfileObservationStore(obsPath);
            ProfileObservation? ffObs = reloaded.GetObservation(ff.Id);
            Assert.NotNull(ffObs);
            Assert.Equal(25, ffObs!.TickSampleCount);
            Assert.Equal(2400.0, ffObs.HelperPeakMb);
            Assert.Equal(1, ffObs.ExtremeSpikeCount);
            // Mean should remain anchored near steady state (~150-165 MB), NOT dragged up to 240 MB+
            Assert.InRange(ffObs.HelperCommitMeanMb, 130.0, 190.0);

            ProfileRecommendation ffRec = ProfileObservationStore.EvaluateRecommendation(ff, ffObs);
            Assert.True(ffRec.HasBaseline);
            Assert.NotNull(ffRec.RecommendedThresholdMb);
            Assert.InRange(ffRec.RecommendedThresholdMb!.Value, 225.0, 500.0);
            Assert.Equal(PolicyMode.ProposeNotify, ffRec.SuggestedMode);

            // Native tool without recyclable helpers should learn a Native monitor threshold & stay Observe without leaks
            ProfileObservation? nativeObs = reloaded.GetObservation(nativeTool.Id);
            ProfileRecommendation nativeRec = ProfileObservationStore.EvaluateRecommendation(nativeTool, nativeObs);
            Assert.True(nativeRec.HasBaseline);
            Assert.NotNull(nativeRec.RecommendedThresholdMb);
            Assert.InRange(nativeRec.RecommendedThresholdMb!.Value, 350.0, 600.0);
            Assert.Contains("Native", nativeRec.SummaryDisplay);
            Assert.Equal(PolicyMode.Observe, nativeRec.SuggestedMode);

            // Offline AI baseline advice sanity check
            var sys = new CommitSystemSummary { CommitTotalBytes = 12UL * 1073741824, CommitLimitBytes = 64UL * 1073741824 };
            CommitAiAdviceResult advice = CommitAiAdvisor.BuildDeterministicProfileAdvice(ff, ffObs, ffRec, sys);
            Assert.Contains("MIN COMMIT MB", advice.DiagnosisText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("ProposeNotify", advice.DiagnosisText, StringComparison.OrdinalIgnoreCase);

            Assert.True(reloaded.ResetObservation(ff.Id));
            Assert.Null(reloaded.GetObservation(ff.Id));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProfileCatalog_NeverAutoDiscoversSelfProcess_AndPrunesStaleSelfEntry()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-self-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string profilesPath = Path.Combine(tempDir, "profiles.json");
            var seedCatalog = new ProfileCatalog(profilesPath);
            seedCatalog.UpsertProfile(new AppProfile
            {
                Id = "auto-spectracommitmanager-app",
                DisplayName = "SpectraCommitManager.App",
                ProcessNames = ["SpectraCommitManager.App"],
                Mode = PolicyMode.Observe,
                IsAutoDiscovered = true,
                IsNew = true,
            });

            // Reloading should automatically prune stale auto-discovered protected self entries.
            var reloaded = new ProfileCatalog(profilesPath);
            Assert.DoesNotContain(reloaded.Profiles, p => p.Id == "auto-spectracommitmanager-app");

            var snapshot = new List<ProcessWorkerNode>
            {
                new() { ProcessId = 5001, ProcessName = "SpectraCommitManager.App", Role = WorkerRole.RootHost, PrivateCommitMb = 400 },
                new() { ProcessId = 5002, ProcessName = "SpectraCommitManager.Probe", Role = WorkerRole.RootHost, PrivateCommitMb = 300 },
            };
            IReadOnlyList<AppProfile> discovered = reloaded.AutoDiscoverFromSnapshot(snapshot);
            Assert.Empty(discovered);
            Assert.True(SafetyRules.IsProtectedName("SpectraCommitManager.App"));
            Assert.True(SafetyRules.IsProtectedName("SpectraCommitManager.Probe"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProfileObservationStore_EvaluateRecommendation_HandlesMultiHelperAndTinyUtilitiesCleanly()
    {
        var firefox = new AppProfile { Id = "auto-firefox", DisplayName = "Firefox", ProcessNames = ["firefox"], Mode = PolicyMode.Observe };
        var ffObs = new ProfileObservation
        {
            ProfileId = "auto-firefox",
            TickSampleCount = 3000,
            HelperSampleCount = 8000,
            MaxRecyclableHelpers = 13,
            HelperCommitMeanMb = 66.0,
            HelperCommitM2 = 8000.0 * 90.0 * 90.0,
            HelperPeakMb = 1266.0,
            ExtremeSpikeCount = 12,
            LeakAlertCount = 1,
        };
        ProfileRecommendation ffRec = ProfileObservationStore.EvaluateRecommendation(firefox, ffObs);
        Assert.True(ffRec.HasBaseline);
        Assert.InRange(ffRec.RecommendedThresholdMb!.Value, 400.0, 700.0);
        Assert.Equal(PolicyMode.ProposeNotify, ffRec.SuggestedMode);

        var discord = new AppProfile { Id = "discord-stable", DisplayName = "Discord", ProcessNames = ["Discord"], Mode = PolicyMode.ProposeNotify };
        var discObs = new ProfileObservation
        {
            ProfileId = "discord-stable",
            TickSampleCount = 3000,
            HelperSampleCount = 6000,
            MaxRecyclableHelpers = 4,
            HelperCommitMeanMb = 188.0,
            HelperCommitM2 = 6000.0 * 120.0 * 120.0,
            HelperPeakMb = 617.0,
            ExtremeSpikeCount = 0,
        };
        ProfileRecommendation discRec = ProfileObservationStore.EvaluateRecommendation(discord, discObs);
        Assert.True(discRec.HasBaseline);
        // Should sit around steady upper / buffered peak, never wildly exceeding the observed peak (617 MB).
        Assert.InRange(discRec.RecommendedThresholdMb!.Value, 425.0, 625.0);

        var webview = new AppProfile { Id = "auto-msedgewebview2", DisplayName = "Msedgewebview2", ProcessNames = ["msedgewebview2"], IsChromiumBased = true, Mode = PolicyMode.Observe };
        var wvObs = new ProfileObservation
        {
            ProfileId = "auto-msedgewebview2",
            TickSampleCount = 3000,
            HelperSampleCount = 5000,
            MaxRecyclableHelpers = 5,
            HelperCommitMeanMb = 37.0,
            HelperCommitM2 = 5000.0 * 25.0 * 25.0,
            HelperPeakMb = 92.0,
            ExtremeSpikeCount = 0,
        };
        ProfileRecommendation wvRec = ProfileObservationStore.EvaluateRecommendation(webview, wvObs);
        Assert.Equal(150.0, wvRec.RecommendedThresholdMb);
        Assert.Equal(PolicyMode.Observe, wvRec.SuggestedMode);
    }

    [Fact]
    public void FirefoxDietService_AppliesBacksUpAndRestoresCleanly()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"scm-ff-{Guid.NewGuid():N}");
        try
        {
            string profileDir = Path.Combine(tempRoot, "abcd1234.default-release");
            Directory.CreateDirectory(profileDir);
            string prefsJs = Path.Combine(profileDir, "prefs.js");
            string userJs = Path.Combine(profileDir, "user.js");
            File.WriteAllText(prefsJs, "user_pref(\"browser.startup.homepage\", \"about:home\");\nuser_pref(\"dom.ipc.processCount\", 4);\n");
            File.WriteAllText(userJs, "user_pref(\"toolkit.telemetry.enabled\", false);\n");

            CommitActionResult dry = FirefoxDietService.ApplyContentProcessLimit(4, 1, dryRun: true, tempRoot);
            Assert.True(dry.Success);
            Assert.True(dry.DryRun);
            Assert.Equal(0, FirefoxDietService.GetStatus(tempRoot).ActiveProfileCount);

            CommitActionResult apply = FirefoxDietService.ApplyContentProcessLimit(4, 1, dryRun: false, tempRoot);
            Assert.True(apply.Success);
            Assert.True(File.Exists(userJs + ".spectra.bak"));
            string appliedContent = File.ReadAllText(userJs);
            Assert.Contains("toolkit.telemetry.enabled", appliedContent);
            Assert.Contains("user_pref(\"dom.ipc.processCount\", 4);", appliedContent);
            Assert.Contains("user_pref(\"dom.ipc.processCount.webIsolated\", 1);", appliedContent);
            Assert.Equal(1, FirefoxDietService.GetStatus(tempRoot).ActiveProfileCount);

            CommitActionResult restore = FirefoxDietService.RemoveContentProcessLimit(isFirefoxRunning: false, dryRun: false, tempRoot);
            Assert.True(restore.Success);
            string restoredUserJs = File.ReadAllText(userJs);
            Assert.Contains("toolkit.telemetry.enabled", restoredUserJs);
            Assert.DoesNotContain(FirefoxDietService.BlockStartMarker, restoredUserJs);
            Assert.DoesNotContain("dom.ipc.processCount", File.ReadAllText(prefsJs));
            Assert.Equal(0, FirefoxDietService.GetStatus(tempRoot).ActiveProfileCount);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public void AutoDiscovery_FiltersTransientCliAndInstallers_AndDiscoversPersistentNativeWithAdvisory()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-native-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string profilesPath = Path.Combine(tempDir, "profiles.json");
            var cat = new ProfileCatalog(profilesPath);

            var nodes = new List<ProcessWorkerNode>
            {
                // Transient CLI/installers (must NOT be auto-discovered even after 6 ticks)
                new() { ProcessId = 101, ProcessName = "git", PrivateCommitMb = 300, IsProtectedFromRecycle = true, Role = WorkerRole.RootHost },
                new() { ProcessId = 102, ProcessName = "7z", PrivateCommitMb = 900, IsProtectedFromRecycle = true, Role = WorkerRole.RootHost },
                new() { ProcessId = 103, ProcessName = "SpectraCommitManager-v1.0.0-Setup.tmp", PrivateCommitMb = 400, IsProtectedFromRecycle = true, Role = WorkerRole.RootHost },
                // Persistent heavy native VR server
                new() { ProcessId = 201, ProcessName = "OVRServer_x64", ExecutablePath = @"C:\Program Files\Oculus\OVRServer_x64.exe", PrivateCommitMb = 620, WorkingSetMb = 210, IsProtectedFromRecycle = true, Role = WorkerRole.RootHost },
            };

            // Ticks 1-5: native app must not trigger clutter yet
            for (int i = 0; i < ProfileCatalog.NativeAutoDiscoverMinTicks - 1; i++)
            {
                Assert.Empty(cat.AutoDiscoverFromSnapshot(nodes));
            }

            // Tick 6: persistent native app is discovered; git/7z/setup are filtered out
            IReadOnlyList<AppProfile> added = cat.AutoDiscoverFromSnapshot(nodes);
            Assert.Single(added);
            Assert.Equal("OVRServer_x64", added[0].DisplayName);
            Assert.False(added[0].IsChromiumBased);

            // Switch native app to ProposeNotify with 500 MB monitor cap: emits ActionKind.None advisory, NEVER EligibleForAuto
            AppProfile monProf = added[0] with { Mode = PolicyMode.ProposeNotify, HelperRecycleThresholdMb = 500.0, IsNew = false };
            cat.UpsertProfile(monProf);

            IReadOnlyList<ProposedPolicyAction> props = PolicyEngine.Evaluate(
                nodes,
                cat,
                new CommitSettings(),
                new PolicyEvaluationContext { UserIdleDuration = TimeSpan.FromMinutes(10) });

            ProposedPolicyAction ovrProp = Assert.Single(props, p => p.ProfileId == monProf.Id);
            Assert.Equal(ActionKind.None, ovrProp.ActionKind);
            Assert.False(ovrProp.EligibleForAuto);
            Assert.Contains("Advisory only", ovrProp.Reason);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void LegacyNativeObservations_SeedIndependentFamilyMeanWithoutReset()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"scm-legacy-obs-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string profilesPath = Path.Combine(tempDir, "profiles.json");
            string obsPath = Path.Combine(tempDir, "observations.json");

            var cat = new ProfileCatalog(profilesPath);
            var nativeProf = new AppProfile
            {
                Id = "auto-langserver",
                DisplayName = "Language_server",
                ProcessNames = new[] { "language_server" },
                IsAutoDiscovered = true,
                Mode = PolicyMode.Observe,
            };
            cat.UpsertProfile(nativeProf);

            // Simulate pre-fix upgraded observations.json (6500 ticks, no FamilySampleCount, stale low mean)
            File.WriteAllText(obsPath, """
            [
              {
                "ProfileId": "auto-langserver",
                "TickSampleCount": 6500,
                "FamilyPeakMb": 847.0,
                "RootPeakMb": 847.0,
                "FamilyCommitMeanMb": 0.8
              }
            ]
            """);

            var store = new ProfileObservationStore(obsPath);
            ProfileObservation? before = store.GetObservation(nativeProf.Id);
            Assert.NotNull(before);
            ProfileRecommendation recBefore = ProfileObservationStore.EvaluateRecommendation(nativeProf, before);
            Assert.DoesNotContain("Native 1 ", recBefore.SummaryDisplay);
            Assert.Contains("Native Peak 847 MB", recBefore.SummaryDisplay);

            // One new sample (420 MB) should seed FamilySampleCount=1 and recover the true 420 MB mean immediately
            var nodes = new List<ProcessWorkerNode>
            {
                new()
                {
                    ProcessId = 3210,
                    ProcessName = "language_server",
                    ProfileId = nativeProf.Id,
                    PrivateCommitMb = 420.0,
                    IsProtectedFromRecycle = true,
                    Role = WorkerRole.RootHost,
                },
            };
            store.Ingest(nodes, Array.Empty<CommitLeakAlert>(), cat, DateTime.UtcNow);

            ProfileObservation? after = store.GetObservation(nativeProf.Id);
            Assert.NotNull(after);
            Assert.Equal(6501, after!.TickSampleCount);
            Assert.Equal(1, after.FamilySampleCount);
            Assert.Equal(420.0, after.FamilyCommitMeanMb);
            Assert.Equal(847.0, after.FamilyPeakMb);

            ProfileRecommendation recAfter = ProfileObservationStore.EvaluateRecommendation(nativeProf, after);
            Assert.Contains("Native 420 / Peak 847 MB", recAfter.SummaryDisplay);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CommitLiveAlertBridge_BuildsImportantAlerts_AndPublishesAtomically()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraCommitTests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(tempDir);
        try
        {
            string bridgePath = Path.Combine(tempDir, "live-alerts.json");
            var bridge = new CommitLiveAlertBridge(bridgePath);
            DateTimeOffset now = DateTimeOffset.UtcNow;

            var criticalSys = new CommitSystemSummary
            {
                CommitTotalBytes = 29UL * 1024 * 1024 * 1024,
                CommitLimitBytes = 32UL * 1024 * 1024 * 1024,
                CommitUsedPercent = 91.5,
            };
            var alerts = new List<CommitLeakAlert>
            {
                new()
                {
                    ProcessId = 4512,
                    ProcessName = "firefox",
                    Role = WorkerRole.Renderer,
                    Severity = AlertSeverity.Critical,
                    CurrentCommitMb = 2400,
                    DeltaSinceStartMb = 1100,
                    EstimatedLeakMbPerHour = 420,
                },
            };
            var actions = new List<CommitActionResult>
            {
                new() { Success = true, DryRun = true, TargetProcessId = 11, TargetProcessName = "Discord", Message = "dry run skip" },
                new() { Success = true, DryRun = false, TargetProcessId = 12, TargetProcessName = "Discord", Message = "recycled gpu" },
            };

            bridge.PublishIfNeeded(criticalSys, alerts, actions, now);
            CommitLiveStatusSnapshot? read = CommitLiveAlertBridge.TryReadFreshSnapshot(now.AddSeconds(5), TimeSpan.FromMinutes(2), bridgePath);
            Assert.NotNull(read);
            Assert.True(read!.CriticalCommitPressure);
            Assert.Equal(3, read.ImportantAlerts.Count);
            Assert.Contains(read.ImportantAlerts, a => a.AlertKey == "sys-commit-critical");
            Assert.Contains(read.ImportantAlerts, a => a.ProcessName == "firefox" && a.Severity == "Critical");
            Assert.DoesNotContain(read.ImportantAlerts, a => a.Summary.Contains("dry run skip", StringComparison.Ordinal));
            Assert.False(File.Exists(bridgePath + ".tmp"));

            // Stale threshold returns null
            Assert.Null(CommitLiveAlertBridge.TryReadFreshSnapshot(now.AddMinutes(5), TimeSpan.FromMinutes(2), bridgePath));

            // Transition back to healthy writes clean empty snapshot
            var healthySys = new CommitSystemSummary { CommitUsedPercent = 45.0, CommitLimitBytes = 32UL << 30, CommitTotalBytes = 14UL << 30 };
            bridge.PublishIfNeeded(healthySys, Array.Empty<CommitLeakAlert>(), Array.Empty<CommitActionResult>(), now.AddSeconds(10));
            CommitLiveStatusSnapshot? cleared = CommitLiveAlertBridge.TryReadFreshSnapshot(now.AddSeconds(12), TimeSpan.FromMinutes(2), bridgePath);
            Assert.NotNull(cleared);
            Assert.False(cleared!.CriticalCommitPressure);
            Assert.Empty(cleared.ImportantAlerts);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void CommitFocusCommand_RoundTripsPidProcessAndShow()
    {
        var pidCmd = new CommitFocusCommand(CommitFocusAction.InspectPid, Pid: 9876);
        CommitFocusCommand parsedPid = CommitFocusCommand.Parse(pidCmd.Serialize());
        Assert.Equal(CommitFocusAction.InspectPid, parsedPid.Action);
        Assert.Equal(9876, parsedPid.Pid);

        var procCmd = new CommitFocusCommand(CommitFocusAction.FilterProcess, ProcessName: "firefox");
        CommitFocusCommand parsedProc = CommitFocusCommand.Parse(procCmd.Serialize());
        Assert.Equal(CommitFocusAction.FilterProcess, parsedProc.Action);
        Assert.Equal("firefox", parsedProc.ProcessName);

        CommitFocusCommand show = CommitFocusCommand.Parse("  ");
        Assert.Equal(CommitFocusAction.Show, show.Action);
    }
}
