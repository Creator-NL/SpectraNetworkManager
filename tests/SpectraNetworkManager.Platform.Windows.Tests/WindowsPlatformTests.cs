using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Platform.Windows;
using SpectraNetworkManager.Platform.Windows.Ai;
using SpectraNetworkManager.Platform.Windows.Security;

namespace SpectraNetworkManager.Platform.Windows.Tests;

[SupportedOSPlatform("windows")]
public class WindowsPlatformTests
{
    [Fact]
    public void ProcessResolver_ResolvesCurrentProcess()
    {
        var resolver = new ProcessResolver();
        int currentPid = Environment.ProcessId;

        var info = resolver.Resolve(currentPid);
        Assert.Equal(currentPid, info.Pid);
        Assert.NotNull(info.Name);
        Assert.NotEmpty(info.Name);
        Assert.NotNull(info.Path);
        Assert.True(File.Exists(info.Path));
        Assert.NotNull(info.StartTimeUtc);
        Assert.NotNull(info.ParentPid);
        Assert.True(info.ParentPid > 0);
    }

    [Fact]
    public void ProcessResolver_ResolvesSystemAndPid0()
    {
        var resolver = new ProcessResolver();

        var pid0 = resolver.Resolve(0);
        Assert.Equal(0, pid0.Pid);
        Assert.Contains("none", pid0.Name, StringComparison.OrdinalIgnoreCase);

        var pid4 = resolver.Resolve(4);
        Assert.Equal(4, pid4.Pid);
        Assert.Equal("System", pid4.Name);
    }

    [Fact]
    public void IpHelperConnectionSource_FindsOwnListeningSocket()
    {
        // Open a local TCP listener on dynamic port
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        try
        {
            var source = new IpHelperConnectionSource();
            var connections = source.GetConnections();

            int currentPid = Environment.ProcessId;
            var match = connections.FirstOrDefault(c =>
                c.Protocol == Protocol.Tcp &&
                c.Local?.Port == port &&
                c.ProcessId == currentPid);

            Assert.NotNull(match);
            Assert.Equal(ConnectionState.Listen, match.State);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public void DevicePathConverter_ConvertsOrPreservesPath()
    {
        var converter = new DevicePathConverter();
        string testPath = @"C:\Windows\System32\notepad.exe";
        string converted = converter.ToDosPath(testPath);
        Assert.Equal(testPath, converted);
    }

    [Fact]
    [Trait("Category", "FirewallAdmin")]
    public void FirewallEnforcer_AddAndRemoveRule_OnlyOnElevatedCI()
    {
        bool isCi = string.Equals(Environment.GetEnvironmentVariable("CI"), "true", StringComparison.OrdinalIgnoreCase);
        bool isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

        if (!isCi || !isAdmin)
        {
            // Skip on local development machines to follow the safety contract (never touch firewall unprompted).
            return;
        }

        var enforcer = new WindowsFirewallEnforcer();
        string testApp = Process.GetCurrentProcess().MainModule?.FileName ?? @"C:\Windows\System32\notepad.exe";
        var plan = RulePlanner.Plan(RuleDirection.Outbound, TrafficScope.All);

        try
        {
            enforcer.Block(testApp, plan, "CI test rule");
            var counts = enforcer.CountByProgram();
            Assert.True(counts.ContainsKey(testApp));
            Assert.True(counts[testApp] > 0);
        }
        finally
        {
            enforcer.Unblock(testApp);
        }
    }

    [Fact]
    public void TcpConnectionTerminator_SafeWithInvalidInputs()
    {
        var terminator = new TcpConnectionTerminator();
        Assert.Equal(0, terminator.TerminateConnectionsForPid(-1));
        Assert.Equal(0, terminator.TerminateConnectionsForPid(0));
        Assert.Equal(0, terminator.TerminateConnectionsForPid(999999999));
        Assert.Equal(0, terminator.TerminateConnectionsForProgram(""));
        Assert.Equal(0, terminator.TerminateConnectionsForProgram("NonExistentFakeProgram_XYZ123.exe"));

        var ep1 = new IPEndPoint(IPAddress.IPv6Loopback, 12345);
        var ep2 = new IPEndPoint(IPAddress.IPv6Loopback, 54321);
        Assert.False(terminator.TerminateConnection(ep1, ep2));
    }

    [Fact]
    public void TcpConnectionTerminator_KillProcess_SafeWithInvalidPid()
    {
        Assert.False(TcpConnectionTerminator.KillProcess(-1));
        Assert.False(TcpConnectionTerminator.KillProcess(0));
        Assert.False(TcpConnectionTerminator.KillProcess(999999999));
    }

    [Fact]
    public void ElevationHelper_IsAdministrator_ReturnsBooleanWithoutThrowing()
    {
        bool isAdmin = ElevationHelper.IsAdministrator();
        using var identity = WindowsIdentity.GetCurrent();
        bool expected = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        Assert.Equal(expected, isAdmin);
    }

    [Fact]
    public void ProcessResolver_IsExecutableAlive_DetectsCurrentProcessAndRejectsMissingExe()
    {
        string? currentExe = Environment.ProcessPath;
        Assert.False(string.IsNullOrWhiteSpace(currentExe));
        Assert.True(ProcessResolver.IsExecutableAlive(currentExe!));
        // Case-insensitive match (like lowercase Event 5157 paths)
        Assert.True(ProcessResolver.IsExecutableAlive(currentExe!.ToLowerInvariant()));
        Assert.False(ProcessResolver.IsExecutableAlive(@"C:\DefinitelyMissingFolder\no_such_app_99999.exe"));
    }

    [Fact]
    public void ElevationHelper_RegistryAppCompatFlags_EnablesAndDisablesCleanly()
    {
        string dummyPath = @"C:\FakeApp_Test_" + Guid.NewGuid().ToString("N") + @"\test.exe";
        try
        {
            Assert.False(ElevationHelper.IsAlwaysRunAsAdminRegistry(dummyPath));

            ElevationHelper.SetAlwaysRunAsAdminRegistry(dummyPath, true);
            Assert.True(ElevationHelper.IsAlwaysRunAsAdminRegistry(dummyPath));

            ElevationHelper.SetAlwaysRunAsAdminRegistry(dummyPath, false);
            Assert.False(ElevationHelper.IsAlwaysRunAsAdminRegistry(dummyPath));
        }
        finally
        {
            ElevationHelper.SetAlwaysRunAsAdminRegistry(dummyPath, false);
        }
    }

    [Fact]
    public void StartupManager_TryParseScheduledTaskXml_ResolvesWorkingDirectoryAndLogonTrigger()
    {
        string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
        string xml = $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                </LogonTrigger>
              </Triggers>
              <Settings>
                <Enabled>true</Enabled>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>notepad.exe</Command>
                  <Arguments>--auto-run</Arguments>
                  <WorkingDirectory>{sysDir}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;

        bool ok = StartupManager.TryParseScheduledTaskXml("PurpleTest", @"\PurpleTest", null, xml, out var entry);
        Assert.True(ok);
        Assert.NotNull(entry);
        Assert.Equal("PurpleTest", entry!.Name);
        Assert.Equal(StartupSourceKind.ScheduledTask, entry.SourceKind);
        Assert.Equal("Task Scheduler (Logon)", entry.LocationDisplay);
        Assert.True(entry.IsEnabled);
        Assert.Equal(Path.Combine(sysDir, "notepad.exe"), entry.ExecutablePath, ignoreCase: true);
        Assert.Contains("--auto-run", entry.RawCommand);
    }

    [Fact]
    public void StartupManager_ExtractExecutablePath_PreservesUnquotedFilePathsWithSpaces()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "Spectra Startup Test With Spaces " + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string cmdFile = Path.Combine(tempDir, "OpenClaw Gateway.cmd");
        try
        {
            File.WriteAllText(cmdFile, "@echo off\r\necho hello\r\n");
            string extracted = StartupManager.ExtractExecutablePath(cmdFile);
            Assert.Equal(cmdFile, extracted, ignoreCase: true);
            Assert.True(File.Exists(extracted));

            string? pubHint = StartupManager.ResolvePublisherHint(extracted, null);
            Assert.NotNull(pubHint);
            Assert.Contains(".cmd", pubHint, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void StartupManager_GetAllEntries_DiscoversSystemEntriesAndAppxStartupTasks()
    {
        var entries = StartupManager.GetAllEntries();
        Assert.NotNull(entries);
        Assert.NotEmpty(entries);
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public void ProcessEvidenceCollector_CollectForPid_UsesTriggerFallbackWhenPidExited()
    {
        var resolver = new ProcessResolver();
        var hashCache = new ExecutableHashCache();
        string notepadPath = Path.Combine(Environment.SystemDirectory, "notepad.exe");

        var evidence = SpectraNetworkManager.Platform.Windows.Ai.ProcessEvidenceCollector.CollectForPid(
            99_999_999,
            resolver,
            hashCache,
            fallbackProcessName: "notepad.exe",
            fallbackExecutablePath: notepadPath,
            fallbackParentName: "explorer.exe",
            fallbackCommandLine: "notepad.exe readme.txt");

        Assert.Equal("notepad.exe", evidence.ProcessName, ignoreCase: true);
        Assert.Equal(notepadPath, evidence.ExecutablePath, ignoreCase: true);
        Assert.Equal("explorer.exe", evidence.ParentProcessName, ignoreCase: true);
        Assert.NotEqual(IdentityVerificationLevel.EphemeralOrExited, evidence.VerificationLevel);
        Assert.NotNull(evidence.Sha256);
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task CommitMemoryScannerAndSentinelCoordinator_RecognizeSpectraSuiteAndSkipSelfLoop()
    {
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("SpectraGravity.App.exe", @"C:\Program Files\SpectraNetworkManager\SpectraGravity.App.exe"));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("language_server_windows_x64.exe", null));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("SpectraCommitManager.Probe.exe", null));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("customhelper.exe", Path.Combine(AppContext.BaseDirectory, "customhelper.exe")));

        string suiteGravityPath = Path.Combine(AppContext.BaseDirectory, "SpectraGravity.App.exe");
        Assert.True(SentinelCoordinator.IsFirstPartySpectraBinary(suiteGravityPath));
        Assert.False(SentinelCoordinator.IsFirstPartySpectraBinary(@"C:\Users\Victim\Downloads\SpectraGravity.App.exe"));

        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraSentinelCoordTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var settingsStore = new SentinelSettingsStore(Path.Combine(tempDir, "sentinel-settings.json"));
            settingsStore.Save(new SentinelSettings
            {
                Mode = SentinelProtectionMode.Learning,
                MultiModelEscalationEnabled = true,
                FastTriageModel = "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                DeepSpecialistModel = "Qwen2.5-14B-Instruct-Q6_K.gguf"
            });

            var baselineStore = new BehaviorBaselineStore(Path.Combine(tempDir, "baselines.db"));
            var aiBackend = new CountingSentinelAiBackend();
            using var aiRouter = new SentinelAiRouter(aiBackend, () => Array.Empty<string>());
            using var coordinator = new SentinelCoordinator(
                settingsStore,
                baselineStore,
                aiRouter,
                new ProcessResolver(),
                new ExecutableHashCache(),
                new CommitMemoryAnomalyScanner(),
                new ProcessSuspendController(),
                new RuleStore(Path.Combine(tempDir, "rules.json")),
                new WindowsFirewallEnforcer(),
                new NullConnectionTerminator());

            // 1. Self PID must never enqueue
            coordinator.EnqueueTrigger(new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.ProcessStart,
                Pid = Environment.ProcessId,
                ProcessName = "dotnet.exe"
            });

            // 2. First-party SpectraGravity.App.exe in Learn Mode -> zero AI calls and AllowAndLearn
            var gravityTrigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.ProcessStart,
                Pid = 4100,
                ProcessName = "SpectraGravity.App.exe",
                ExecutablePath = suiteGravityPath,
                ParentName = "SpectraNetworkManager.exe"
            };
            var gravityEv = new VerifiedProcessEvidence
            {
                Pid = 4100,
                ProcessName = "SpectraGravity.App.exe",
                ExecutablePath = suiteGravityPath,
                Sha256 = "ABC123",
                SignatureStatus = SignatureStatus.NotSigned,
                VerificationLevel = IdentityVerificationLevel.UnsignedOrUnverified,
                ParentProcessName = "SpectraNetworkManager.exe"
            };
            var firstDecision = await coordinator.EvaluateEvidenceAsync(gravityTrigger, gravityEv, null);
            Assert.Equal(SentinelActionKind.AllowAndLearn, firstDecision.ActionTaken);
            Assert.Equal(0, aiBackend.TotalCalls);

            // Second launch of learned unsigned suite binary hits BaselineFastPath cleanly
            var secondDecision = await coordinator.EvaluateEvidenceAsync(gravityTrigger, gravityEv, null);
            Assert.Equal(SentinelActionKind.AllowAndLearn, secondDecision.ActionTaken);
            Assert.Equal(SentinelTier.BaselineFastPath, secondDecision.HighestTierUsed);
            Assert.Equal(0, aiBackend.TotalCalls);

            // 3. Benign NetworkConnection for signed msedgewebview2 with CommitManagerLeakAlert -> zero AI & AllowAndLearn
            var webViewTrigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.NetworkConnection,
                Pid = 4101,
                ProcessName = "msedgewebview2.exe",
                ExecutablePath = @"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\146.0\msedgewebview2.exe",
                RemoteEndpoint = "20.190.151.132:443",
                DomainOrSni = "login.microsoftonline.com"
            };
            var webViewEv = new VerifiedProcessEvidence
            {
                Pid = 4101,
                ProcessName = "msedgewebview2.exe",
                ExecutablePath = webViewTrigger.ExecutablePath,
                Sha256 = "DEF456",
                SignatureStatus = SignatureStatus.Valid,
                Publisher = "Microsoft Corporation",
                VerificationLevel = IdentityVerificationLevel.VerifiedPublisherBinary
            };
            var webViewMem = new ProcessMemoryAnomalySnapshot
            {
                Pid = 4101,
                ProcessName = "msedgewebview2.exe",
                ScanSucceeded = true,
                IsKnownJitProcess = true,
                CommitManagerLeakAlertActive = true
            };
            var netDecision = await coordinator.EvaluateEvidenceAsync(webViewTrigger, webViewEv, webViewMem);
            Assert.Equal(SentinelActionKind.AllowAndLearn, netDecision.ActionTaken);
            Assert.Equal(0, aiBackend.TotalCalls);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public void ProcessEvidenceCollector_IgnoresLoopbackListeners_And_FlagsExposedNonStandardUnsignedListeners()
    {
        var resolver = new ProcessResolver();
        var hashCache = new ExecutableHashCache();
        const int loopbackPid = 999997;
        const int exposedPid = 999998;

        var loopbackSockets = new[]
        {
            new DiscoveredPort(42111, Protocol.Tcp, "rpc", "", 0, loopbackPid, "language_server_windows_x64.exe", null, IsLocalExposed: false)
        };
        var evLoopback = ProcessEvidenceCollector.CollectForPid(
            loopbackPid,
            resolver,
            hashCache,
            localSockets: loopbackSockets,
            fallbackProcessName: "language_server_windows_x64.exe",
            fallbackExecutablePath: @"C:\Users\Creator\AppData\Local\Programs\Antigravity\resources\bin\language_server_windows_x64.exe");

        Assert.DoesNotContain("UnsignedNetworkListener", evLoopback.SecurityFlags);

        var exposedSockets = new[]
        {
            new DiscoveredPort(4444, Protocol.Tcp, "custom", "", 0, exposedPid, "rogue.exe", null, IsLocalExposed: true)
        };
        var evExposed = ProcessEvidenceCollector.CollectForPid(
            exposedPid,
            resolver,
            hashCache,
            localSockets: exposedSockets,
            fallbackProcessName: "rogue.exe",
            fallbackExecutablePath: @"C:\Users\Creator\AppData\Roaming\RogueTool\rogue.exe");

        Assert.Contains("UnsignedNetworkListener", evExposed.SecurityFlags);
    }

    [Fact]
    public void CommitMemoryAnomalyScanner_RecognizesBrowserHostAndTesthostAsKnownJit()
    {
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("SpectraNetworkManager.BrowserHost.exe", null));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("testhost.exe", null));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("vstest.console.exe", null));
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task SentinelCoordinator_DeduplicatesHighFloorBeaconsAndPassesDgaDomainContext()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraSentinelDedupTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var settingsStore = new SentinelSettingsStore(Path.Combine(tempDir, "sentinel-settings.json"));
            settingsStore.Save(new SentinelSettings
            {
                Mode = SentinelProtectionMode.Learning,
                MultiModelEscalationEnabled = true,
                FastTriageModel = "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                DeepSpecialistModel = "Qwen2.5-14B-Instruct-Q6_K.gguf"
            });

            var baselineStore = new BehaviorBaselineStore(Path.Combine(tempDir, "baselines.db"));
            var aiBackend = new CountingSentinelAiBackend();
            using var aiRouter = new SentinelAiRouter(aiBackend, () => Array.Empty<string>());
            using var coordinator = new SentinelCoordinator(
                settingsStore,
                baselineStore,
                aiRouter,
                new ProcessResolver(),
                new ExecutableHashCache(),
                new CommitMemoryAnomalyScanner(),
                new ProcessSuspendController(),
                new RuleStore(Path.Combine(tempDir, "rules.json")),
                new WindowsFirewallEnforcer(),
                new NullConnectionTerminator());

            var traces = new List<SentinelConsoleEntry>();
            coordinator.ConsoleTraceEmitted += e => { lock (traces) traces.Add(e); };

            // 1. DgaDns trigger passes DomainOrSni + ExtraSummary into Wake trace and 14B user prompt
            var dgaTrigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.DgaDns,
                Pid = 0,
                ProcessName = "DNS Client",
                DomainOrSni = "xj9k2m1p9q.biz",
                ExtraSummary = "Entropy 4.35 -> Flagged",
                DeterministicFloorScore = 80
            };

            await coordinator.EvaluateTriggerNowAsync(dgaTrigger);

            Assert.Contains(aiBackend.CapturedUserPrompts, p => p.Contains("xj9k2m1p9q.biz", StringComparison.OrdinalIgnoreCase));
            lock (traces)
            {
                Assert.Contains(traces, t =>
                    t.Category == SentinelConsoleCategory.AiWake &&
                    t.ThoughtProcess.Contains("xj9k2m1p9q.biz", StringComparison.OrdinalIgnoreCase));
            }

            // 2. High-floor C2Beaconing triggers (>= 70) must still be deduplicated by EnqueueTrigger
            int callsBeforeBeacon = aiBackend.TotalCalls;
            coordinator.Start();

            for (int i = 0; i < 3; i++)
            {
                coordinator.EnqueueTrigger(new SentinelTriggerEvent
                {
                    TriggerKind = SentinelTriggerKind.C2Beaconing,
                    Pid = 4840,
                    ProcessName = "firefox.exe",
                    ExecutablePath = @"C:\Program Files\Mozilla Firefox\firefox.exe",
                    RemoteEndpoint = "104.16.1.1:443",
                    DeterministicFloorScore = 75
                });
            }

            var deadline = DateTimeOffset.UtcNow.AddSeconds(3);
            while (DateTimeOffset.UtcNow < deadline && aiBackend.TotalCalls == callsBeforeBeacon)
                await Task.Delay(30);

            // Allow time for any non-deduplicated items to drain from the channel
            await Task.Delay(150);
            coordinator.Stop();

            Assert.Equal(callsBeforeBeacon + 1, aiBackend.TotalCalls);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public void WindowsStorageSecurityHelper_EnsureSharedDataPermissions_DoesNotThrowAndPreservesData()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraAclTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            Directory.CreateDirectory(Path.Combine(tempDir, "logs"));
            Directory.CreateDirectory(Path.Combine(tempDir, "blocklists"));
            string probeFile = Path.Combine(tempDir, "sample.json");
            File.WriteAllText(probeFile, "{}");

            WindowsStorageSecurityHelper.EnsureSharedDataPermissions(tempDir);

            Assert.True(Directory.Exists(tempDir));
            Assert.Equal("{}", File.ReadAllText(probeFile));
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task LearnedSignedBeacon_And_InternalSpectraHelpers_SkipGpuWake()
    {
        // 1. Verify Known JIT runtime list covers PowerShell, NGenTask, TaskHostW, and Language Server
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("powershell.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("ngentask.exe", @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\NGenTask.exe"));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("taskhostw.exe", @"C:\Windows\System32\taskhostw.exe"));
        Assert.True(CommitMemoryAnomalyScanner.IsKnownJitRuntime("language_server.exe", @"C:\Users\Creator\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe"));

        // 2. Verify SpectraNetworkManager's own child powershell.exe DNS helper is recognized as an internal Spectra helper
        var internalPsTrigger = new SentinelTriggerEvent
        {
            TriggerKind = SentinelTriggerKind.ProcessStart,
            Pid = 99999,
            ProcessName = "powershell.exe",
            ParentName = "SpectraNetworkManager.exe",
            ExecutablePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            CommandLine = "powershell.exe -NoProfile -NonInteractive -EncodedCommand JABQAHIAbwBnAHIAZQBzAHMA"
        };
        Assert.True(SentinelCoordinator.IsInternalSpectraHelperCommand(internalPsTrigger));

        // 3. Verify already-learned signed browser beacon (e.g. Firefox -> push.services.mozilla.com) hits BaselineFastPath without waking AI
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraBeaconLearnTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "baseline.db");
        try
        {
            var settingsStore = new SentinelSettingsStore(Path.Combine(tempDir, "sentinel-settings.json"));
            settingsStore.Save(new SentinelSettings
            {
                Mode = SentinelProtectionMode.Learning,
                MultiModelEscalationEnabled = true,
                FastTriageModel = "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                DeepSpecialistModel = "Qwen2.5-14B-Instruct-Q6_K.gguf"
            });
            var baselineStore = new BehaviorBaselineStore(dbPath);
            var aiBackend = new CountingSentinelAiBackend();
            using var aiRouter = new SentinelAiRouter(aiBackend, () => new[] { "Llama-3.2-1B-Instruct-Q4_K_M.gguf", "Qwen2.5-14B-Instruct-Q6_K.gguf" });

            using var coordinator = new SentinelCoordinator(
                settingsStore,
                baselineStore,
                aiRouter,
                new ProcessResolver(),
                new ExecutableHashCache(),
                new CommitMemoryAnomalyScanner(),
                new ProcessSuspendController(),
                new RuleStore(Path.Combine(tempDir, "rules.json")),
                new WindowsFirewallEnforcer(),
                new NullConnectionTerminator());

            string ffPath = @"C:\Program Files\Mozilla Firefox\firefox.exe";
            var ffSig = new SignatureInfo(SignatureStatus.Valid, "Mozilla Corporation", false);
            var beaconTrigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.C2Beaconing,
                Pid = 19796,
                ProcessName = "firefox.exe",
                ExecutablePath = ffPath,
                DomainOrSni = "push.services.mozilla.com",
                RemoteEndpoint = "34.107.243.93:443",
                DeterministicFloorScore = 15
            };

            // Seed baseline with known destination push.services.mozilla.com / 34.107.243.93:443
            baselineStore.RecordBenignObservation(beaconTrigger, "FF_SHA_1", ffSig, null, "firefox.exe");
            Assert.True(baselineStore.IsKnownDestination(ffPath, "firefox.exe", "push.services.mozilla.com", "34.107.243.93:443"));

            var ffEvidence = new VerifiedProcessEvidence
            {
                Pid = 19796,
                ProcessName = "firefox.exe",
                ExecutablePath = ffPath,
                Sha256 = "FF_SHA_1",
                SignatureStatus = SignatureStatus.Valid,
                Publisher = "Mozilla Corporation",
                VerificationLevel = IdentityVerificationLevel.VerifiedPublisherBinary,
                SecurityFlags = new[] { "PeriodicC2Beaconing" }
            };

            var decision = await coordinator.EvaluateEvidenceAsync(beaconTrigger, ffEvidence, null);
            Assert.Equal(SentinelActionKind.AllowAndLearn, decision.ActionTaken);
            Assert.Equal(SentinelTier.BaselineFastPath, decision.HighestTierUsed);
            Assert.Equal(0, aiBackend.TotalCalls);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task AiInvestigationCoordinator_ReconstructsForensicEvidenceForExitedTempUninstaller()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraAiHistTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var aiDb = new SpectraNetworkManager.Core.Ai.AiInvestigationDatabase(Path.Combine(tempDir, "ai.db"));
            var coordinator = new SpectraNetworkManager.Platform.Windows.Ai.AiInvestigationCoordinator(
                new ProcessResolver(),
                new ExecutableHashCache(),
                aiDb,
                new SpectraNetworkManager.Core.Ai.OllamaClient("http://127.0.0.1:1"));

            var historicalDecision = new SentinelDecisionRecord
            {
                ObservedAtUtc = new DateTimeOffset(2026, 11, 14, 21, 22, 30, TimeSpan.Zero),
                DecidedAtUtc = new DateTimeOffset(2026, 11, 14, 21, 22, 37, TimeSpan.Zero),
                TriggerKind = SentinelTriggerKind.ProcessStart,
                ActionTaken = SentinelActionKind.ObserveOnly,
                HighestTierUsed = SentinelTier.DeepSpecialist14B,
                Pid = 12248,
                ProcessName = "old-uninstaller.exe",
                ExecutablePath = @"C:\Users\Creator\AppData\Local\Temp\nsu427B.tmp\old-uninstaller.exe",
                ParentName = "Antigravity-x64.exe",
                CommandLine = @"""C:\Users\Creator\AppData\Local\Temp\nsu427B.tmp\old-uninstaller.exe"" /S /KEEP_APP_DATA /currentuser --keep-shortcuts --updated _?=C:\Users\Creator\AppData\Local\Programs\antigravity",
                DeterministicRiskScore = 93,
                FinalRiskScore = 93,
                DeepAiModelUsed = "Qwen2.5-14B-Instruct-Q6_K.gguf",
                Summary = "The process 'old-uninstaller.exe' exhibits suspicious characteristics, including running from a temporary directory and being unsigned.",
                Reasoning = "Executed silently with NSIS update arguments.",
                EvidenceFlags = new[] { "RunsFromTemp", "BackgroundNoWindow", "UnsignedBinaryInTempOrDownloads", "SilentBackgroundStartup" },
                MemorySnapshot = new ProcessMemoryAnomalySnapshot
                {
                    Pid = 12248,
                    ProcessName = "old-uninstaller.exe",
                    ScanSucceeded = true,
                    PrivateCommitMb = 1.31,
                    ImageCommitMb = 53.74
                }
            };

            var report = await coordinator.InvestigatePidAsync(
                99_999_998,
                fallbackProcessName: historicalDecision.ProcessName,
                fallbackExecutablePath: historicalDecision.ExecutablePath,
                historicalDecision: historicalDecision,
                historicalBaseline: null);

            Assert.Equal("old-uninstaller.exe", report.ProcessName);
            Assert.Equal(93, report.RiskScore);
            Assert.DoesNotContain("Insufficient runtime telemetry", report.ExecutiveSummary, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Antigravity-x64.exe", report.ExecutiveSummary);
            Assert.Contains(report.KeyFindings, f => f.Contains("Antigravity-x64.exe", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.KeyFindings, f => f.Contains("_?=C:\\Users\\Creator\\AppData\\Local\\Programs\\antigravity", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.Uncertainties, u => u.Contains("deleted after execution", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task SentinelCoordinator_MinimalModeSuppressesAiModelLoading_GuaranteesZeroVram()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraMinimalModeTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string dbPath = Path.Combine(tempDir, "baseline.db");
        try
        {
            var settingsStore = new SentinelSettingsStore(Path.Combine(tempDir, "sentinel-settings.json"));
            settingsStore.Save(new SentinelSettings
            {
                Mode = SentinelProtectionMode.Learning,
                MultiModelEscalationEnabled = true,
                FastTriageModel = "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                DeepSpecialistModel = "Qwen2.5-14B-Instruct-Q6_K.gguf"
            });
            var baselineStore = new BehaviorBaselineStore(dbPath);
            var aiBackend = new CountingSentinelAiBackend();
            using var aiRouter = new SentinelAiRouter(aiBackend, () => new[] { "Llama-3.2-1B-Instruct-Q4_K_M.gguf", "Qwen2.5-14B-Instruct-Q6_K.gguf" });

            using var coordinator = new SentinelCoordinator(
                settingsStore,
                baselineStore,
                aiRouter,
                new ProcessResolver(),
                new ExecutableHashCache(),
                new CommitMemoryAnomalyScanner(),
                new ProcessSuspendController(),
                new RuleStore(Path.Combine(tempDir, "rules.json")),
                new WindowsFirewallEnforcer(),
                new NullConnectionTerminator())
            {
                SuppressAiModelLoading = true,
                SuppressMemoryXrayScanning = true
            };

            var traces = new List<SentinelConsoleEntry>();
            coordinator.ConsoleTraceEmitted += traces.Add;

            string pyPath = @"C:\Users\Creator\AppData\Local\Programs\Python\Python310\python.exe";
            var pyTrigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.NetworkConnection,
                Pid = 19536,
                ProcessName = "python.exe",
                ParentName = "cmd.exe",
                ExecutablePath = pyPath,
                DomainOrSni = "deploy.static.akamaitechnologies.com",
                RemoteEndpoint = "2600:1401::1:443",
                DeterministicFloorScore = 45
            };
            var pyEvidence = new VerifiedProcessEvidence
            {
                Pid = 19536,
                ProcessName = "python.exe",
                ExecutablePath = pyPath,
                Sha256 = "PY_SHA_1",
                SignatureStatus = SignatureStatus.Valid,
                Publisher = "Python Software Foundation",
                VerificationLevel = IdentityVerificationLevel.VerifiedPublisherBinary,
                SecurityFlags = Array.Empty<string>()
            };

            var decision = await coordinator.EvaluateEvidenceAsync(pyTrigger, pyEvidence, null);
            Assert.Equal(0, aiBackend.TotalCalls);
            Assert.Equal(SentinelTier.DeterministicGatekeeper, decision.HighestTierUsed);
            Assert.Contains(traces, t => t.Category == SentinelConsoleCategory.FastPathSkip && t.Headline.Contains("Minimal Mode Skip (0 VRAM)", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task BrowserExtensionHost_UnifiedJsonAndStdioLoop_HandlesPingAndGetRulesWithoutCrashing()
    {
        var coreJsonRef = typeof(EngineStoragePaths).Assembly
            .GetReferencedAssemblies()
            .First(a => a.Name == "System.Text.Json");
        var platformJsonRef = typeof(SpectraNetworkManager.Platform.Windows.BrowserGuard.BrowserExtensionHost).Assembly
            .GetReferencedAssemblies()
            .First(a => a.Name == "System.Text.Json");

        Assert.Equal(coreJsonRef.Version, platformJsonRef.Version);
        Assert.True(coreJsonRef.Version >= new Version(9, 0, 0, 0),
            $"Expected unified System.Text.Json >= 9.0.0.0 across Core and Platform.Windows, got {coreJsonRef.Version}");

        string tempDir = Path.Combine(Path.GetTempPath(), $"SpectraBrowserHostTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string configPath = Path.Combine(tempDir, "browser_guard.json");
            var guardManager = new SpectraNetworkManager.Core.BrowserGuard.BrowserGuardManager(configPath);

            string pingJson = await SpectraNetworkManager.Platform.Windows.BrowserGuard.BrowserExtensionHost
                .ProcessNativeMessageAsync("{\"type\":\"ping\"}", guardManager, CancellationToken.None);
            using (var pingDoc = System.Text.Json.JsonDocument.Parse(pingJson))
            {
                Assert.Equal("pong", pingDoc.RootElement.GetProperty("type").GetString());
            }

            string rulesJson = await SpectraNetworkManager.Platform.Windows.BrowserGuard.BrowserExtensionHost
                .ProcessNativeMessageAsync("{\"type\":\"get_rules\"}", guardManager, CancellationToken.None);
            using (var rulesDoc = System.Text.Json.JsonDocument.Parse(rulesJson))
            {
                Assert.Equal("rules_update", rulesDoc.RootElement.GetProperty("type").GetString());
            }

            static void WriteFrame(Stream stream, string payload)
            {
                byte[] bytes = System.Text.Encoding.UTF8.GetBytes(payload);
                stream.Write(BitConverter.GetBytes(bytes.Length));
                stream.Write(bytes);
            }

            static string ReadFrame(Stream stream)
            {
                byte[] lenBuf = new byte[4];
                stream.ReadExactly(lenBuf);
                int len = BitConverter.ToInt32(lenBuf, 0);
                Assert.True(len > 0 && len < 1024 * 1024, $"Unexpected native frame length: {len}");
                byte[] payloadBuf = new byte[len];
                stream.ReadExactly(payloadBuf);
                return System.Text.Encoding.UTF8.GetString(payloadBuf);
            }

            using var stdin = new MemoryStream();
            WriteFrame(stdin, "{\"type\":\"ping\"}");
            WriteFrame(stdin, "{\"type\":\"get_rules\"}");
            stdin.Position = 0;

            using var stdout = new MemoryStream();
            await SpectraNetworkManager.Platform.Windows.BrowserGuard.BrowserExtensionHost
                .RunStreamLoopAsync(stdin, stdout, guardManager, CancellationToken.None);

            stdout.Position = 0;
            using (var frame1 = System.Text.Json.JsonDocument.Parse(ReadFrame(stdout)))
            {
                Assert.Equal("pong", frame1.RootElement.GetProperty("type").GetString());
            }
            using (var frame2 = System.Text.Json.JsonDocument.Parse(ReadFrame(stdout)))
            {
                Assert.Equal("rules_update", frame2.RootElement.GetProperty("type").GetString());
            }
            Assert.Equal(stdout.Length, stdout.Position);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SupportedOSPlatform("windows5.1.2600")]
    public async Task SentinelCoordinator_MinimalMode1BOnly_RunsSmallModelAndBlocks14BEscalation()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SpectraMinimal1BOnlyTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var settingsStore = new SentinelSettingsStore(Path.Combine(tempDir, "sentinel_settings.json"));
            settingsStore.Save(new SentinelSettings
            {
                Mode = SentinelProtectionMode.Learning,
                MultiModelEscalationEnabled = true,
                FastTriageEscalationThreshold = 45,
                FastTriageModel = "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                DeepSpecialistModel = "Qwen2.5-14B-Instruct-Q6_K.gguf"
            });

            var baselineStore = new BehaviorBaselineStore(Path.Combine(tempDir, "baseline.db"));
            var aiBackend = new CountingSentinelAiBackend
            {
                ResponseFactory = model => SentinelAiRouter.IsFastSmallModelName(model)
                    ? "{\"risk_score\":78,\"verdict\":\"Suspicious\",\"escalate_to_big_brother\":true,\"need_user_question\":false,\"question_for_user\":\"\",\"reason\":\"Suspicious script\"}"
                    : "{\"verdict\":\"Suspicious\",\"risk_score\":80,\"executive_summary\":\"14B ran\",\"key_findings\":[],\"identified_capabilities\":[],\"uncertainties\":[],\"recommendation\":\"Monitor\"}"
            };
            using var aiRouter = new SentinelAiRouter(aiBackend, () => new[] { "Llama-3.2-1B-Instruct-Q4_K_M.gguf", "Qwen2.5-14B-Instruct-Q6_K.gguf" });

            using var coordinator = new SentinelCoordinator(
                settingsStore,
                baselineStore,
                aiRouter,
                new ProcessResolver(),
                new ExecutableHashCache(),
                new CommitMemoryAnomalyScanner(),
                new ProcessSuspendController(),
                new RuleStore(Path.Combine(tempDir, "rules.json")),
                new WindowsFirewallEnforcer(),
                new NullConnectionTerminator())
            {
                SuppressAiModelLoading = false,
                RestrictAiToSmallModelOnly = true,
                SuppressMemoryXrayScanning = true
            };

            var trigger = new SentinelTriggerEvent
            {
                TriggerKind = SentinelTriggerKind.NetworkConnection,
                Pid = 22100,
                ProcessName = "sample.exe",
                ExecutablePath = @"C:\Tools\sample.exe",
                DeterministicFloorScore = 70
            };
            var evidence = new VerifiedProcessEvidence
            {
                Pid = 22100,
                ProcessName = "sample.exe",
                ExecutablePath = @"C:\Tools\sample.exe",
                Sha256 = "SAMPLE_SHA",
                SignatureStatus = SignatureStatus.NotSigned,
                VerificationLevel = IdentityVerificationLevel.UnsignedOrUnverified,
                SecurityFlags = new[] { "UnsignedProcess" }
            };

            var decision = await coordinator.EvaluateEvidenceAsync(trigger, evidence, null);
            Assert.Equal(1, aiBackend.TotalCalls);
            Assert.Single(aiBackend.RequestedModels);
            Assert.True(SentinelAiRouter.IsFastSmallModelName(aiBackend.RequestedModels[0]));
            Assert.Equal(SentinelTier.FastSlm1B, decision.HighestTierUsed);
        }
        finally
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void ProcessResolver_RetainsResolvedIdentityAcrossTransientSocketClosePrune()
    {
        var resolver = new ProcessResolver();
        int fakeExitedPid = 999_991;

        // First ensure current PID stays cached across empty-socket-snapshot Prune()
        int selfPid = Environment.ProcessId;
        var initial = resolver.Resolve(selfPid);
        Assert.NotNull(initial.Path);

        resolver.Prune(new HashSet<int>());
        var afterPrune = resolver.Resolve(selfPid);
        Assert.Equal(initial.Path, afterPrune.Path);

        // Synthetic unresolvable dead PIDs are NOT retained across Prune()
        var dead = resolver.Resolve(fakeExitedPid);
        Assert.StartsWith("(pid ", dead.Name, StringComparison.OrdinalIgnoreCase);
        resolver.Prune(new HashSet<int>());
    }

    [Fact]
    public void DownloadTokenBucket_RefillsTriggersOverBudgetAndClampsDebt()
    {
        // 8 Mbps = 1,000,000 bytes/sec
        var bucket = new DownloadTokenBucket(8_000_000);

        // 20 KB in 40 ms (= 500 KB/s < 1 MB/s) stays within budget
        bool over1 = bucket.Step(0.040, 20_000);
        Assert.False(over1);

        // 500 KB spike in 40 ms exceeds burst allowance -> triggers micro-pause
        bool over2 = bucket.Step(0.040, 500_000);
        Assert.True(over2);
        Assert.True(bucket.AvailableTokensBytes >= bucket.MaxDebtBytes);

        // Huge 50 MB spike clamps debt at MaxDebtBytes (~250 ms) so app never stalls for seconds
        bool over3 = bucket.Step(0.040, 50_000_000);
        Assert.True(over3);
        Assert.Equal(bucket.MaxDebtBytes, bucket.AvailableTokensBytes, precision: 1);

        // 300 ms with 0 bytes received refills tokens back above 0 -> resumes process
        bool overAfterRecovery = bucket.Step(0.300, 0);
        Assert.False(overAfterRecovery);
        Assert.True(bucket.AvailableTokensBytes >= 0);
    }

    [Fact]
    public void TrafficLimiter_ProtectsSystemAndAntiCheat_AndPersistsUploadAndDownloadLimits()
    {
        string sysExe = Path.Combine(Environment.SystemDirectory, "svchost.exe");
        Assert.False(DownloadRateLimiter.CanThrottleDownload(sysExe, out string sysReason));
        Assert.NotEmpty(sysReason);

        Assert.False(DownloadRateLimiter.CanThrottleDownload(@"C:\Program Files\SpectraNetworkManager\SpectraNetworkManager.exe", out _));
        Assert.False(DownloadRateLimiter.CanThrottleDownload(@"C:\Program Files\EasyAntiCheat\EasyAntiCheat.exe", out _));
        Assert.True(DownloadRateLimiter.CanThrottleDownload(@"D:\Roberts Space Industries\RSI Launcher\RSI Launcher.exe", out _));

        string tempStore = Path.Combine(Path.GetTempPath(), $"spectra-qos-test-{Guid.NewGuid():N}.json");
        try
        {
            const string launcherPath = @"D:\Roberts Space Industries\RSI Launcher\RSI Launcher.exe";

            // Simulate legacy qos-limits.json without DownloadThrottleRateBitsPerSec
            string legacyJson = """
                [
                  {
                    "ExePath": "D:\\Roberts Space Industries\\RSI Launcher\\RSI Launcher.exe",
                    "ProgramName": "RSI Launcher.exe",
                    "ThrottleRateBitsPerSec": 2000000,
                    "PolicyName": "Spectra_QoS_RSI Launcher_1234abcd",
                    "SetAtUtc": "2026-11-24T12:00:00Z"
                  }
                ]
                """;
            File.WriteAllText(tempStore, legacyJson);

            var legacyEntry = QosRateLimiter.GetEntry(launcherPath, tempStore);
            Assert.NotNull(legacyEntry);
            Assert.Equal(2_000_000L, legacyEntry.UploadThrottleRateBitsPerSec);
            Assert.Equal(0L, legacyEntry.DownloadThrottleRateBitsPerSec);

            // Add a 50 Mbps download limit while keeping existing 2 Mbps upload limit
            QosRateLimiter.SetDownloadLimitInStore(launcherPath, 50_000_000L, tempStore);
            var combined = QosRateLimiter.GetEntry(launcherPath, tempStore);
            Assert.NotNull(combined);
            Assert.Equal(2_000_000L, combined.UploadThrottleRateBitsPerSec);
            Assert.Equal(50_000_000L, combined.DownloadThrottleRateBitsPerSec);
            Assert.Contains("MB/s", combined.DownloadRateDisplay);

            // Clearing both upload and download removes the entry cleanly
            QosRateLimiter.UpsertStoreEntry(launcherPath, uploadBitsPerSec: 0, downloadBitsPerSec: 0, customStorePath: tempStore);
            Assert.Null(QosRateLimiter.GetEntry(launcherPath, tempStore));
            Assert.Empty(QosRateLimiter.LoadStore(tempStore));
        }
        finally
        {
            try { if (File.Exists(tempStore)) File.Delete(tempStore); } catch { }
        }
    }

    private sealed class CountingSentinelAiBackend : ISentinelAiBackend
    {
        public int TotalCalls { get; private set; }
        public List<string> CapturedUserPrompts { get; } = new();
        public List<string?> RequestedModels { get; } = new();
        public Func<string?, string?>? ResponseFactory { get; set; }
        public Task<SpectraGravityStatus> GetStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new SpectraGravityStatus(IsOnline: true));
        public Task<IReadOnlyList<string>> GetAvailableModelsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(new[] { "Llama-3.2-1B-Instruct-Q4_K_M.gguf", "Qwen2.5-14B-Instruct-Q6_K.gguf" });
        public Task<bool> ConfigureSleepAsync(bool enabled, int timeoutMinutes, CancellationToken ct = default) =>
            Task.FromResult(true);
        public Task<bool> UnloadModelAsync(CancellationToken ct = default) =>
            Task.FromResult(true);
        public Task<string?> GenerateChatCompletionAsync(string systemPrompt, string userPrompt, string? modelOverride, CancellationToken ct = default)
        {
            TotalCalls++;
            lock (CapturedUserPrompts) CapturedUserPrompts.Add(userPrompt);
            lock (RequestedModels) RequestedModels.Add(modelOverride);
            return Task.FromResult<string?>(ResponseFactory?.Invoke(modelOverride));
        }
    }

    private sealed class NullConnectionTerminator : IConnectionTerminator
    {
        public int TerminateConnectionsForPid(int pid) => 0;
        public int TerminateConnectionsForProgram(string pathOrName) => 0;
        public bool TerminateConnection(IPEndPoint local, IPEndPoint remote) => false;
    }
}
