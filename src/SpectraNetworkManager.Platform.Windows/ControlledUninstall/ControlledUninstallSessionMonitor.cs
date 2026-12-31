using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Principal;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.ControlledInstall;
using SpectraNetworkManager.Core.ControlledUninstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledUninstall;

public sealed record ControlledUninstallLiveProgress(
    int TrackedProcesses,
    int ActiveProcesses,
    int BlockedPhoneHomeAttempts,
    int FileEventsObserved,
    bool AirGapActive,
    TimeSpan? AirGapTimeRemaining,
    string StatusText);

/// <summary>
/// Full Controlled Uninstall orchestrator supporting:
/// 1. Full Air-Gap Blackout (0 outbound packets system-wide with live dead-man countdown + red-handed WFP block logging)
/// 2. App &amp; Child-Tree Firewall Cage (blocks target app, uninstaller, and all spawned child/%TEMP% helpers)
/// 3. Zero-Execution Brute-Force Surgical Removal (never runs vendor uninstaller; kills, strips services/tasks, sweeps leftovers)
/// 4. Monitor-Only Standard Uninstall (observes &amp; sweeps leftovers without blocking network)
/// Plus seamless 1-click Escalation to Brute-Force if a vendor uninstaller hangs or refuses to run offline!
/// </summary>
[SupportedOSPlatform("windows6.1")]
public sealed class ControlledUninstallSessionMonitor : IDisposable
{
    private readonly ProcessResolver _processResolver;
    private readonly ControlledUninstallStore _store;
    private readonly ControlledInstallStore _installStore;
    private readonly UninstallAirGapController _airGap;
    private readonly TcpConnectionTerminator _socketTerminator = new();
    private readonly object _sync = new();

    private readonly ConcurrentDictionary<int, InstallProcessRecord> _processes = new();
    private readonly ConcurrentDictionary<string, UninstallBlockedAttempt> _blockedAttempts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, InstallFileChange> _fileEvents = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = [];

    private CancellationTokenSource? _cts;
    private Task? _pollTask;
    private ControlledUninstallManifest? _activeManifest;
    private InstalledProgramEntry? _activeTarget;
    private int _rootUninstallerPid;
    private bool _rootExitedNotified;
    private DateTimeOffset _airGapDeadlineUtc;
    private bool _disposed;

    public bool IsSessionActive => _activeManifest != null && _cts != null && !_cts.IsCancellationRequested;
    public bool IsAirGapActive => _airGap.IsAirGapActive;
    public string ActiveAppName => _activeManifest?.AppName ?? string.Empty;

    public event Action<ControlledUninstallLiveProgress>? ProgressUpdated;
    public event Action<string>? LiveEventLogged;
    public event Action<int, int?>? VendorUninstallerExited;
    public event Action<string>? AirGapAutoRestored;

    public ControlledUninstallSessionMonitor(
        ProcessResolver processResolver,
        ControlledUninstallStore store,
        ControlledInstallStore installStore)
    {
        _processResolver = processResolver ?? throw new ArgumentNullException(nameof(processResolver));
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _installStore = installStore ?? throw new ArgumentNullException(nameof(installStore));
        _airGap = new UninstallAirGapController(_store);
    }

    public async Task<(bool Started, string Message, ControlledUninstallManifest? ImmediateBruteForceManifest)> StartUninstallSessionAsync(
        InstalledProgramEntry target,
        ControlledUninstallGuardrails guardrails,
        bool preferQuietUninstall = false,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(target);

        if (IsSessionActive)
            return (false, "A Controlled Uninstall session is already running. Finish or cancel it first.", null);

        ResetBuffers();

        var manifest = new ControlledUninstallManifest
        {
            AppName = target.DisplayName,
            AppVersion = target.DisplayVersion,
            Publisher = target.Publisher,
            InstallLocation = target.InstallLocation,
            RegistryUninstallKey = target.RegistryKeyPath,
            LinkedControlledInstallId = target.LinkedControlledInstallId,
            Guardrails = guardrails,
            StartedAtUtc = DateTimeOffset.UtcNow,
            EscalatedToBruteForce = guardrails.IsolationMode == UninstallIsolationMode.ZeroExecutionBruteForce
        };

        // 1. Optional Windows System Restore Point
        if (guardrails.CreateSystemRestorePoint)
        {
            if (IsAdministrator())
            {
                EmitLog($"💾 Creating Windows System Restore Point before removing {manifest.AppName}...");
                var (rpOk, rpStatus) = await Task.Run(() => TryCreateRestorePoint($"Before removing {manifest.AppName} (Spectra Controlled Uninstall)"), ct).ConfigureAwait(false);
                manifest.RestorePointCreated = rpOk;
                manifest.RestorePointStatus = rpStatus;
                EmitLog(rpOk ? $"✔ Restore point created: {rpStatus}" : $"⚠ Restore point note: {rpStatus}");
            }
            else
            {
                manifest.RestorePointStatus = "Skipped (requires Administrator mode)";
                EmitLog("⚠ Restore point skipped (requires Administrator privileges).");
            }
        }

        // Parse vendor uninstall command (if applicable)
        string rawCmd = preferQuietUninstall && !string.IsNullOrWhiteSpace(target.QuietUninstallString)
            ? target.QuietUninstallString
            : (!string.IsNullOrWhiteSpace(target.UninstallString) ? target.UninstallString : target.QuietUninstallString);
        var (uninstExe, uninstArgs, isMsi) = UninstallCommandParser.Parse(rawCmd);
        manifest.UninstallCommandUsed = guardrails.IsolationMode == UninstallIsolationMode.ZeroExecutionBruteForce
            ? "(Zero-Execution Brute-Force — Vendor Uninstaller Skipped)"
            : rawCmd;

        // 2. Engage Isolation Shield BEFORE touching or killing the app (so it cannot fire an "uninstall/exit" beacon!)
        if (guardrails.IsolationMode == UninstallIsolationMode.FullAirGapBlackout)
        {
            var (ok, msg) = _airGap.EnableFullAirGapBlackout(manifest.AppName);
            EmitLog(msg);
            if (!ok)
                return (false, msg, null);

            int minutes = Math.Clamp(guardrails.AirGapTimeoutMinutes, 1, 30);
            _airGapDeadlineUtc = DateTimeOffset.UtcNow.AddMinutes(minutes);
            EmitLog($"⏱️ Dead-Man Safety Timer armed for {minutes} min (auto-restores internet automatically when done or on timeout).");
        }
        else if (guardrails.IsolationMode == UninstallIsolationMode.AppTreeFirewallCage)
        {
            int caged = _airGap.CageDirectoryExecutables(target.InstallLocation);
            if (!string.IsNullOrWhiteSpace(target.PrimaryExecutablePath) && _airGap.TryCageBinary(target.PrimaryExecutablePath))
                caged++;
            if (!string.IsNullOrWhiteSpace(uninstExe) && !isMsi && _airGap.TryCageBinary(uninstExe))
                caged++;
            EmitLog($"🔒 App & Child-Tree Firewall Cage active: blocked {caged} target binaries (new child/%TEMP% binaries will be caged automatically).");
        }

        // 3. Pre-Kill Running Processes & Cut Active TCP Sockets (plus optional Temp Anti-Respawn IFEO Lock)
        var preFootprint = await Task.Run(() => InstalledProgramScanner.ScanFootprint(target, _installStore, null, _processResolver), ct).ConfigureAwait(false);
        if (guardrails.TempAntiRespawnIfeoLock && IsAdministrator())
        {
            var lockCandidates = new List<string>();
            if (!string.IsNullOrWhiteSpace(target.PrimaryExecutablePath)) lockCandidates.Add(target.PrimaryExecutablePath);
            lockCandidates.AddRange(preFootprint.RunningProcesses.Select(p => p.ExecutablePath).Where(p => !string.IsNullOrWhiteSpace(p)));
            if (!string.IsNullOrWhiteSpace(target.InstallLocation) && Directory.Exists(target.InstallLocation))
            {
                try
                {
                    lockCandidates.AddRange(Directory.EnumerateFiles(target.InstallLocation, "*.exe", SearchOption.AllDirectories).Take(25));
                }
                catch { }
            }

            string? excluded = guardrails.IsolationMode == UninstallIsolationMode.ZeroExecutionBruteForce ? null : uninstExe;
            int lockedCount = _airGap.ApplyTempAntiRespawnIfeoLocks(lockCandidates, excluded);
            if (lockedCount > 0)
            {
                EmitLog($"🧊 Temp Anti-Respawn IFEO Guard locked {lockedCount} target executable(s) against relaunching during uninstall.");
            }
        }

        if (guardrails.PreKillProcessesAndSockets || guardrails.IsolationMode == UninstallIsolationMode.ZeroExecutionBruteForce)
        {
            var (killedProcs, cutSockets) = PreKillTargetProcessesAndSockets(preFootprint.RunningProcesses, manifest);
            manifest.PreKilledProcessCount = killedProcs;
            manifest.PreTerminatedSocketCount = cutSockets;
            if (killedProcs > 0 || cutSockets > 0)
            {
                EmitLog($"💀 Pre-Kill completed: terminated {killedProcs} process(es) and cut {cutSockets} active TCP socket(s).");
            }
        }

        // 4. MODE 3: Zero-Execution Brute-Force Surgical Removal (skip vendor uninstaller completely!)
        if (guardrails.IsolationMode == UninstallIsolationMode.ZeroExecutionBruteForce)
        {
            EmitLog("🚫 Zero-Execution Brute-Force mode: vendor uninstaller was NOT executed. Presenting full verified footprint for surgical removal.");
            manifest.VendorUninstallerRan = false;
            manifest.LeftoverCandidates = preFootprint.Candidates;
            manifest.CompletedAtUtc = DateTimeOffset.UtcNow;
            manifest.SummaryNote = "Prepared Zero-Execution Brute-Force removal plan without running vendor code.";
            // Release Air-Gap/Temp IFEO only AFTER the user sweeps or cancels — OR keep temp IFEO active until sweep finishes?
            // Keep zero risk: restore Air-Gap immediately once processes are dead and no vendor code will run!
            var (_, restoreMsg) = _airGap.RestoreAllIsolation();
            EmitLog(restoreMsg);
            _store.Save(manifest);
            return (true, $"Zero-Execution Brute-Force scan ready for '{manifest.AppName}' ({manifest.LeftoverCandidates.Count} targets found — review and click 'Sweep Selected').", manifest);
        }

        // 5. Modes 1, 2, 4: Launch official vendor uninstaller under live supervision!
        if (string.IsNullOrWhiteSpace(uninstExe))
        {
            _airGap.RestoreAllIsolation();
            return (false, $"'{manifest.AppName}' has no registered Windows UninstallString. Switch Isolation Mode to '🚫 Brute-Force / Zero-Execution Removal' to remove it cleanly without a vendor uninstaller!", null);
        }

        StartFileSystemWatchers(target.InstallLocation);

        Process? launched;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = uninstExe,
                Arguments = uninstArgs,
                WorkingDirectory = Directory.Exists(target.InstallLocation)
                    ? target.InstallLocation
                    : (Path.GetDirectoryName(uninstExe) ?? Environment.CurrentDirectory),
                UseShellExecute = true
            };
            launched = Process.Start(psi);
        }
        catch (Exception ex)
        {
            StopFileSystemWatchers();
            _airGap.RestoreAllIsolation();
            return (false, $"Could not launch uninstaller '{uninstExe}': {ex.Message}\n\nTip: You can switch to '🚫 Brute-Force / Zero-Execution Removal' to remove this app without running its uninstaller!", null);
        }

        if (launched == null)
        {
            StopFileSystemWatchers();
            _airGap.RestoreAllIsolation();
            return (false, "Windows cancelled or did not return an uninstaller process handle.", null);
        }

        using (launched)
        {
            _rootUninstallerPid = launched.Id;
        }

        manifest.VendorUninstallerRan = true;
        lock (_sync)
        {
            _activeManifest = manifest;
            _activeTarget = target;
            _cts = new CancellationTokenSource();
        }

        RegisterTrackedProcess(_rootUninstallerPid, null, uninstExe, uninstArgs);
        EmitLog($"🚀 Launched vendor uninstaller '{Path.GetFileName(uninstExe)}' (PID {_rootUninstallerPid}) under {guardrails.IsolationMode}.");

        var token = _cts.Token;
        _pollTask = Task.Run(() => MonitorLoopAsync(token), token);
        PublishProgress("Monitoring isolated uninstall...");
        return (true, $"Monitoring '{manifest.AppName}' uninstaller (PID {_rootUninstallerPid}). Click '⏹ Finish & Scan Leftovers' once uninstall finishes (or '💥 Escalate to Brute-Force' if it refuses to uninstall offline).", null);
    }

    public void ExtendAirGapMinutes(int extraMinutes = 5)
    {
        if (!_airGap.IsAirGapActive) return;
        _airGapDeadlineUtc = _airGapDeadlineUtc.AddMinutes(Math.Clamp(extraMinutes, 1, 15));
        EmitLog($"⏱️ Extended Air-Gap safety timer by +{extraMinutes} min.");
        PublishProgress("Air-Gap extended — monitoring uninstall...");
    }

    public void RestoreNetworkNow()
    {
        var (_, msg) = _airGap.RestoreAllIsolation();
        EmitLog(msg);
        PublishProgress("Network restored — still logging remaining uninstall activity...");
    }

    /// <summary>
    /// Feeds real-time WFP Firewall Drop events into the active Controlled Uninstall session so every
    /// blocked phone-home attempt (even from %TEMP% helpers, services, or forced browser URLs!) is logged red-handed.
    /// </summary>
    public void RecordBlockedFirewallEvent(BlockEvent ev, Func<string, string?>? domainLookup = null)
    {
        if (!IsSessionActive || ev == null) return;
        if (ev.Inbound) return;

        if (string.IsNullOrWhiteSpace(ev.DestinationAddress) ||
            ev.DestinationAddress.StartsWith("127.", StringComparison.Ordinal) ||
            ev.DestinationAddress.Equals("::1", StringComparison.Ordinal))
            return;

        string appPath = ev.Application ?? string.Empty;
        string procName = string.IsNullOrWhiteSpace(appPath) ? "Unknown Process" : Path.GetFileName(appPath);
        bool isTrackedBinary = _processes.Values.Any(p =>
            !string.IsNullOrWhiteSpace(appPath) &&
            p.ExecutablePath.Equals(appPath, StringComparison.OrdinalIgnoreCase));
        bool isTargetOwned = _activeTarget != null &&
                             InstalledProgramScanner.IsPathOwnedByTarget(appPath, _activeTarget.InstallLocation, _activeTarget.PrimaryExecutablePath);
        bool isTempUninstaller = appPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase);

        // During Full Air-Gap Blackout, log target-related, temp-uninstaller, AND browser phone-home attempts cleanly!
        bool isBrowserLaunch = procName.Equals("firefox.exe", StringComparison.OrdinalIgnoreCase) ||
                               procName.Equals("chrome.exe", StringComparison.OrdinalIgnoreCase) ||
                               procName.Equals("msedge.exe", StringComparison.OrdinalIgnoreCase) ||
                               procName.Equals("brave.exe", StringComparison.OrdinalIgnoreCase);

        if (!_airGap.IsAirGapActive && !isTrackedBinary && !isTargetOwned && !isTempUninstaller)
            return;

        string protoStr = ev.ProtocolNumber switch
        {
            6 => "TCP",
            17 => "UDP",
            1 => "ICMP",
            58 => "ICMPv6",
            _ => $"IP({ev.ProtocolNumber})"
        };
        string remote = $"{ev.DestinationAddress}:{ev.DestinationPort}";
        string key = $"WFP|{procName}|{remote}|{protoStr}";
        if (_blockedAttempts.ContainsKey(key)) return;

        string host = domainLookup?.Invoke(ev.DestinationAddress) ?? string.Empty;
        string action = _airGap.IsAirGapActive
            ? (isBrowserLaunch ? "🚫 Blocked (Air-Gap Browser/Other)" : "🚫 Blocked (Air-Gap Blackout)")
            : "🚫 Blocked (Uninstall Cage)";

        var rec = new UninstallBlockedAttempt
        {
            ObservedAtUtc = ev.Time,
            Pid = ev.ProcessId,
            ProcessName = procName,
            ExecutablePath = appPath,
            Protocol = protoStr,
            RemoteEndpoint = remote,
            HostnameOrDomain = host,
            EnforcementAction = action,
            Source = "WFP Firewall"
        };

        if (_blockedAttempts.TryAdd(key, rec))
        {
            EmitLog($"🚫 BLOCKED PHONE-HOME: {procName} -> {remote} {(string.IsNullOrEmpty(host) ? "" : $"({host})")} [{action}]");
            PublishProgress("Blocked outbound phone-home attempt!");
        }
    }

    public void RecordObservedConnections(IEnumerable<ConnectionView> connections, Func<IPAddress, string?>? hostLookup = null)
    {
        if (!IsSessionActive || connections == null) return;

        foreach (var v in connections)
        {
            int pid = v.Connection.ProcessId;
            if (pid <= 4) continue;

            bool tracked = _processes.TryGetValue(pid, out var proc);
            bool owned = !tracked && _activeTarget != null &&
                         InstalledProgramScanner.IsPathOwnedByTarget(v.Process.Path, _activeTarget.InstallLocation, _activeTarget.PrimaryExecutablePath);
            if (!tracked && !owned) continue;

            var rem = v.Connection.Remote;
            if (rem == null || IPAddress.IsLoopback(rem.Address) ||
                rem.Address.Equals(IPAddress.Any) || rem.Address.Equals(IPAddress.IPv6Any))
                continue;

            string remote = $"{rem.Address}:{rem.Port}";
            string procName = proc?.ProcessName ?? v.Process.Name ?? $"PID {pid}";
            string key = $"SOCK|{pid}|{v.Connection.Protocol}|{remote}";

            // If we are in AppTreeCage or AirGap, actively tear down any socket this target/child managed to open!
            bool killedSocket = false;
            if (_activeManifest?.Guardrails.IsolationMode is UninstallIsolationMode.FullAirGapBlackout or UninstallIsolationMode.AppTreeFirewallCage)
            {
                if (!string.IsNullOrWhiteSpace(v.Process.Path))
                {
                    _airGap.TryCageBinary(v.Process.Path);
                }
                if (v.Connection.Protocol == Protocol.Tcp)
                {
                    killedSocket = _socketTerminator.TerminateConnectionsForPid(pid) > 0;
                }
            }

            if (_blockedAttempts.ContainsKey(key)) continue;

            string host = hostLookup?.Invoke(rem.Address) ?? string.Empty;
            var rec = new UninstallBlockedAttempt
            {
                ObservedAtUtc = DateTimeOffset.UtcNow,
                Pid = pid,
                ProcessName = procName,
                ExecutablePath = proc?.ExecutablePath ?? v.Process.Path ?? string.Empty,
                Protocol = v.Connection.Protocol.ToString().ToUpperInvariant(),
                RemoteEndpoint = remote,
                HostnameOrDomain = host,
                EnforcementAction = killedSocket ? "🚫 Socket Terminated & Caged" : (_airGap.IsAirGapActive ? "🚫 Blocked (Air-Gap)" : "Observed"),
                Source = "Live Socket Monitor"
            };

            if (_blockedAttempts.TryAdd(key, rec))
            {
                EmitLog($"🌐 {(killedSocket ? "CUT SOCKET" : "Network attempt")}: {procName} (PID {pid}) -> {remote} {(string.IsNullOrEmpty(host) ? "" : $"({host})")}");
            }
        }
    }

    /// <summary>
    /// Kills a hung/refusing vendor uninstaller, restores network safely, and escalates seamlessly
    /// to Brute-Force Surgical Removal + Deep Leftover Scan!
    /// </summary>
    public async Task<ControlledUninstallManifest?> EscalateToBruteForceAsync(CancellationToken ct = default)
    {
        EmitLog("💥 Escalating to Brute-Force Removal: terminating uninstaller & child processes...");
        foreach (int pid in _processes.Keys.ToList())
        {
            if (pid > 4 && pid != Environment.ProcessId)
            {
                TcpConnectionTerminator.KillProcess(pid);
            }
        }

        if (_activeManifest != null)
        {
            _activeManifest.EscalatedToBruteForce = true;
            _activeManifest.SummaryNote = "Escalated from vendor uninstaller to Brute-Force Surgical Removal.";
        }

        return await FinalizeSessionAsync(ct).ConfigureAwait(false);
    }

    public async Task<ControlledUninstallManifest?> FinalizeSessionAsync(CancellationToken ct = default)
    {
        ControlledUninstallManifest? manifest;
        InstalledProgramEntry? target;
        CancellationTokenSource? cts;

        lock (_sync)
        {
            manifest = _activeManifest;
            target = _activeTarget;
            cts = _cts;
            _activeManifest = null;
            _activeTarget = null;
            _cts = null;
        }

        if (manifest == null) return null;

        try { cts?.Cancel(); } catch { }
        StopFileSystemWatchers();

        if (_pollTask != null)
        {
            try { await _pollTask.ConfigureAwait(false); } catch { }
            _pollTask = null;
        }
        cts?.Dispose();

        // Always restore Air-Gap & clear Temp IFEO locks immediately!
        var (_, restoreMsg) = _airGap.RestoreAllIsolation();
        EmitLog(restoreMsg);

        EmitLog("🔍 Scanning system for remaining leftover files, folders, services, drivers, tasks, startup & Registry keys...");
        manifest.CompletedAtUtc = DateTimeOffset.UtcNow;
        manifest.BlockedNetworkAttempts = _blockedAttempts.Values.OrderBy(x => x.ObservedAtUtc).ToList();
        manifest.SpawnedProcesses = _processes.Values.OrderBy(x => x.StartedAtUtc).ToList();
        manifest.ObservedFileChanges = _fileEvents.Values.OrderBy(x => x.Path, StringComparer.OrdinalIgnoreCase).ToList();

        if (target != null)
        {
            var postFootprint = await Task.Run(() => InstalledProgramScanner.ScanFootprint(target, _installStore, null, _processResolver), ct).ConfigureAwait(false);
            manifest.LeftoverCandidates = postFootprint.Candidates;

            // Also include any NEW non-temp file created/dropped by the uninstaller itself during uninstall!
            var seen = new HashSet<string>(manifest.LeftoverCandidates.Select(c => c.TargetPath), StringComparer.OrdinalIgnoreCase);
            foreach (var f in manifest.ObservedFileChanges.Where(x => x.ChangeKind == InstallFileChangeKind.Created))
            {
                if (!File.Exists(f.Path) || !seen.Add(f.Path)) continue;
                if (!ControlledUninstallSafetyGuard.IsSafeFileOrFolderToRemove(f.Path, out _)) continue;
                manifest.LeftoverCandidates.Add(new UninstallSweepCandidate
                {
                    Kind = UninstallSweepItemKind.File,
                    TargetPath = f.Path,
                    SizeBytes = f.SizeBytes,
                    Reason = "⚠ Dropped onto disk BY THE UNINSTALLER during removal!",
                    IsHighConfidence = true,
                    Selected = true
                });
            }
        }

        _store.Save(manifest);
        EmitLog($"✅ Controlled Uninstall monitoring finished: {manifest.BlockedNetworkAttempts.Count} blocked phone-home attempt(s), {manifest.LeftoverCandidates.Count} leftover candidate(s) ready to review & sweep.");
        return manifest;
    }

    public void CancelSession()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            _activeManifest = null;
            _activeTarget = null;
            cts = _cts;
            _cts = null;
        }

        try { cts?.Cancel(); } catch { }
        StopFileSystemWatchers();
        _airGap.RestoreAllIsolation();
        cts?.Dispose();
    }

    private (int KilledProcs, int CutSockets) PreKillTargetProcessesAndSockets(
        IReadOnlyList<InstallProcessRecord> targetProcs,
        ControlledUninstallManifest manifest)
    {
        int killed = 0;
        int cutSockets = 0;
        foreach (var p in targetProcs)
        {
            if (p.Pid <= 4 || p.Pid == Environment.ProcessId) continue;
            try
            {
                cutSockets += _socketTerminator.TerminateConnectionsForPid(p.Pid);
            }
            catch { }

            if (TcpConnectionTerminator.KillProcess(p.Pid))
            {
                killed++;
                _processes.TryAdd(p.Pid, p with { ExitedAtUtc = DateTimeOffset.UtcNow, ExitCode = -1 });
            }
        }
        return (killed, cutSockets);
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                // Enforce Dead-Man's Air-Gap Safety Timer so user can NEVER lose internet permanently!
                if (_airGap.IsAirGapActive && DateTimeOffset.UtcNow >= _airGapDeadlineUtc)
                {
                    var (_, msg) = _airGap.RestoreAllIsolation();
                    EmitLog($"⏰ Air-Gap safety timer expired — automatically restored network! {msg}");
                    AirGapAutoRestored?.Invoke(msg);
                }

                PollTrackedProcessTree();
                PublishProgress("Monitoring isolated uninstall...");
            }
            catch { }

            try
            {
                await Task.Delay(350, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void PollTrackedProcessTree()
    {
        var live = new Dictionary<int, (int? ParentPid, string Name, string Path, string Cmd)>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                int pid = p.Id;
                if (pid <= 4) continue;
                var info = _processResolver.Resolve(pid);
                live[pid] = (info.ParentPid, info.Name ?? p.ProcessName, info.Path ?? string.Empty, info.CommandLine ?? string.Empty);
            }
            catch { }
            finally { p.Dispose(); }
        }

        // Discover newly spawned child/grandchild processes (including %TEMP% unpacked uninstallers & forced browser launches!)
        bool addedAny;
        do
        {
            addedAny = false;
            foreach (var (pid, info) in live)
            {
                if (_processes.ContainsKey(pid)) continue;
                bool isChildOfTracked = info.ParentPid is int pp && _processes.ContainsKey(pp);
                bool isTargetOwned = _activeTarget != null &&
                                     InstalledProgramScanner.IsPathOwnedByTarget(info.Path, _activeTarget.InstallLocation, _activeTarget.PrimaryExecutablePath);

                if (isChildOfTracked || isTargetOwned)
                {
                    RegisterTrackedProcess(pid, info.ParentPid, info.Path, info.Cmd);
                    addedAny = true;

                    // Dynamically cage newly spawned child / %TEMP% helper binaries immediately!
                    if (_activeManifest?.Guardrails.IsolationMode is UninstallIsolationMode.AppTreeFirewallCage or UninstallIsolationMode.FullAirGapBlackout &&
                        !string.IsNullOrWhiteSpace(info.Path))
                    {
                        _airGap.TryCageBinary(info.Path);
                    }
                }
            }
        } while (addedAny);

        // Mark exited processes
        int activeCount = 0;
        int? rootExitCode = null;
        foreach (var (pid, rec) in _processes)
        {
            if (live.ContainsKey(pid))
            {
                activeCount++;
            }
            else if (rec.ExitedAtUtc == null)
            {
                _processes[pid] = rec with { ExitedAtUtc = DateTimeOffset.UtcNow };
                if (pid == _rootUninstallerPid)
                {
                    rootExitCode = rec.ExitCode;
                }
            }
        }

        if (!_rootExitedNotified && _rootUninstallerPid > 0 && activeCount == 0)
        {
            _rootExitedNotified = true;
            if (_activeManifest != null) _activeManifest.VendorUninstallerExitCode = rootExitCode;
            EmitLog($"🏁 Uninstaller process tree finished (Root PID {_rootUninstallerPid}). Click '⏹ Finish & Scan Leftovers' to restore network and sweep any remaining junk.");
            VendorUninstallerExited?.Invoke(_rootUninstallerPid, rootExitCode);
        }
    }

    private void RegisterTrackedProcess(int pid, int? parentPid, string exePath, string? cmdLine)
    {
        string procName = !string.IsNullOrWhiteSpace(exePath) ? Path.GetFileName(exePath) : $"PID {pid}";
        var rec = new InstallProcessRecord
        {
            Pid = pid,
            ParentPid = parentPid,
            ProcessName = procName,
            ExecutablePath = exePath,
            CommandLine = cmdLine ?? string.Empty,
            StartedAtUtc = DateTimeOffset.UtcNow
        };
        if (_processes.TryAdd(pid, rec))
        {
            EmitLog($"🌳 Spawned process: {procName} (PID {pid}, Parent {parentPid?.ToString(CultureInfo.InvariantCulture) ?? "-"}) {(string.IsNullOrWhiteSpace(cmdLine) ? "" : cmdLine)}");
        }
    }

    private void StartFileSystemWatchers(string? installDir)
    {
        StopFileSystemWatchers();
        var roots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
        };
        if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
            roots.Add(installDir);

        foreach (string dir in roots.Where(d => !string.IsNullOrWhiteSpace(d) && Directory.Exists(d))
                                    .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var fsw = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite,
                    InternalBufferSize = 32768
                };
                fsw.Created += (_, e) => OnFsEvent(e.FullPath, InstallFileChangeKind.Created);
                fsw.Deleted += (_, e) => OnFsEvent(e.FullPath, InstallFileChangeKind.Deleted);
                fsw.EnableRaisingEvents = true;
                _watchers.Add(fsw);
            }
            catch { }
        }
    }

    private void StopFileSystemWatchers()
    {
        foreach (var w in _watchers)
        {
            try
            {
                w.EnableRaisingEvents = false;
                w.Dispose();
            }
            catch { }
        }
        _watchers.Clear();
    }

    private void OnFsEvent(string fullPath, InstallFileChangeKind kind)
    {
        if (string.IsNullOrWhiteSpace(fullPath)) return;
        if (fullPath.Contains("SpectraNetworkManager", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Cache\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Code Cache\", StringComparison.OrdinalIgnoreCase) ||
            fullPath.Contains(@"\Crashpad\", StringComparison.OrdinalIgnoreCase))
            return;

        if (_activeTarget != null)
        {
            bool relevant = (!string.IsNullOrWhiteSpace(_activeTarget.InstallLocation) &&
                             fullPath.StartsWith(_activeTarget.InstallLocation, StringComparison.OrdinalIgnoreCase)) ||
                            ControlledUninstallSafetyGuard
                                .ExtractSafeSearchTokens(_activeTarget.DisplayName, _activeTarget.Publisher, _activeTarget.InstallLocation)
                                .Any(t => fullPath.Contains(t, StringComparison.OrdinalIgnoreCase));
            if (!relevant) return;
        }

        long sz = 0;
        if (kind != InstallFileChangeKind.Deleted && File.Exists(fullPath))
        {
            try { sz = new FileInfo(fullPath).Length; } catch { }
        }

        _fileEvents[fullPath] = new InstallFileChange
        {
            Path = fullPath,
            ChangeKind = kind,
            SizeBytes = sz,
            IsExecutableOrDriver = ControlledInstallSafetyGuard.IsExecutableOrDriverExtension(fullPath),
            ObservedAtUtc = DateTimeOffset.UtcNow
        };
    }

    private void PublishProgress(string status)
    {
        int activeProcs = _processes.Values.Count(p => p.ExitedAtUtc == null);
        TimeSpan? remaining = _airGap.IsAirGapActive
            ? TimeSpan.FromSeconds(Math.Max(0, (_airGapDeadlineUtc - DateTimeOffset.UtcNow).TotalSeconds))
            : null;
        ProgressUpdated?.Invoke(new ControlledUninstallLiveProgress(
            _processes.Count,
            activeProcs,
            _blockedAttempts.Count,
            _fileEvents.Count,
            _airGap.IsAirGapActive,
            remaining,
            status));
    }

    private void EmitLog(string line) =>
        LiveEventLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] {line}");

    private void ResetBuffers()
    {
        _processes.Clear();
        _blockedAttempts.Clear();
        _fileEvents.Clear();
        _rootUninstallerPid = 0;
        _rootExitedNotified = false;
    }

    private static (bool Created, string Status) TryCreateRestorePoint(string description)
    {
        try
        {
            string safeDesc = description.Replace("'", "", StringComparison.Ordinal).Replace("\"", "", StringComparison.Ordinal);
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"Checkpoint-Computer -Description '{safeDesc}' -RestorePointType 'APPLICATION_UNINSTALL' -ErrorAction Stop\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            });
            if (proc == null) return (false, "Could not start PowerShell Checkpoint-Computer.");
            if (!proc.WaitForExit(25000))
            {
                try { proc.Kill(); } catch { }
                return (false, "System Restore timed out after 25s (continuing uninstall).");
            }
            string err = proc.StandardError.ReadToEnd().Trim();
            return proc.ExitCode == 0
                ? (true, $"Created '{safeDesc}'")
                : (false, string.IsNullOrWhiteSpace(err) ? $"Exit code {proc.ExitCode}" : err.Split('\n')[0].Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CancelSession();
        _airGap.Dispose();
    }
}
