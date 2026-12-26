using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.ControlledInstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledInstall;

public sealed record ControlledInstallLiveProgress(
    int TrackedProcesses,
    int ActiveProcesses,
    int FilesObserved,
    int NetworkConnections,
    string StatusText);

/// <summary>
/// Full Controlled Install monitoring session:
/// - Captures pre-install &amp; post-install Registry, Services/Drivers, Startup, Environment, and Shortcut snapshots.
/// - Applies optional pre-install guardrails (System Restore Point, Offline Install Firewall Sandbox, Auto-Disable Startup).
/// - Launches or attaches to an installer (.exe / .msi) and tracks its entire child/grandchild process tree,
///   real-time FileSystem creations/modifications, and live network/DNS callouts.
/// </summary>
[SupportedOSPlatform("windows6.1")]
public sealed class ControlledInstallSessionMonitor : IDisposable
{
    public const string SandboxFirewallGroup = "SpectraNetworkManager-InstallSandbox";

    private readonly ProcessResolver _processResolver;
    private readonly ExecutableHashCache _hashCache;
    private readonly ControlledInstallStore _store;
    private readonly object _sync = new();

    private readonly ConcurrentDictionary<int, InstallProcessRecord> _processes = new();
    private readonly ConcurrentDictionary<string, InstallFileChange> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, InstallNetworkRecord> _networkEvents = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _sandboxedBinaries = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = [];

    private CancellationTokenSource? _cts;
    private Task? _pollTask;
    private SystemSnapshot? _preSnapshot;
    private ControlledInstallManifest? _activeManifest;
    private int _rootPid;
    private bool _rootExitedNotified;
    private bool _disposed;

    public bool IsSessionActive => _activeManifest != null && _cts != null && !_cts.IsCancellationRequested;
    public string ActiveInstallerName => _activeManifest != null ? Path.GetFileName(_activeManifest.InstallerPath) : string.Empty;
    public DateTimeOffset? SessionStartedAt => _activeManifest?.StartedAtUtc;

    public event Action<ControlledInstallLiveProgress>? ProgressUpdated;
    public event Action<string>? LiveEventLogged;
    public event Action<int>? RootInstallerExited;

    public ControlledInstallSessionMonitor(
        ProcessResolver processResolver,
        ExecutableHashCache hashCache,
        ControlledInstallStore store)
    {
        _processResolver = processResolver ?? throw new ArgumentNullException(nameof(processResolver));
        _hashCache = hashCache ?? throw new ArgumentNullException(nameof(hashCache));
        _store = store ?? throw new ArgumentNullException(nameof(store));

        // Clean up any leftover temporary offline-sandbox rules from an unexpected exit
        TryClearOfflineSandboxFirewallRules();
    }

    public bool IsTrackedPid(int pid) => pid > 4 && _processes.ContainsKey(pid);

    public async Task<(bool Started, string Message)> StartInstallSessionAsync(
        string installerPath,
        string? arguments,
        ControlledInstallGuardrails guardrails,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsSessionActive)
            return (false, "A Controlled Install session is already running. Finish or cancel it first.");

        if (string.IsNullOrWhiteSpace(installerPath) || !File.Exists(installerPath))
            return (false, "Selected installer file does not exist.");

        ResetBuffers();

        string fullInstallerPath = Path.GetFullPath(installerPath);
        string sha256 = _hashCache.GetOrCompute(fullInstallerPath) ?? string.Empty;
        SignatureInfo sig = NativeAuthenticodeVerifier.VerifyFile(fullInstallerPath);
        string signerText = DescribeSignature(sig);

        var manifest = new ControlledInstallManifest
        {
            AppName = Path.GetFileNameWithoutExtension(fullInstallerPath),
            Publisher = sig.Publisher ?? string.Empty,
            InstallerPath = fullInstallerPath,
            InstallerArguments = arguments?.Trim() ?? string.Empty,
            InstallerSha256 = sha256,
            InstallerSigner = signerText,
            StartedAtUtc = DateTimeOffset.UtcNow,
            Guardrails = guardrails
        };

        EmitLog($"📸 Capturing pre-install baseline (Registry, Services, Drivers, Startup, Shortcuts)...");
        _preSnapshot = await Task.Run(CaptureSystemSnapshot, ct).ConfigureAwait(false);

        if (guardrails.CreateSystemRestorePoint)
        {
            if (IsAdministrator())
            {
                EmitLog("💾 Creating Windows System Restore Point before launching installer...");
                var (rpOk, rpStatus) = await Task.Run(() => TryCreateRestorePoint($"Before {manifest.AppName} (Spectra Controlled Install)"), ct).ConfigureAwait(false);
                manifest.RestorePointCreated = rpOk;
                manifest.RestorePointStatus = rpStatus;
                EmitLog(rpOk ? $"✔ Restore point created: {rpStatus}" : $"⚠ Restore point note: {rpStatus}");
            }
            else
            {
                manifest.RestorePointStatus = "Skipped (requires Administrator mode)";
                EmitLog("⚠ Restore point skipped (switch to Administrator mode to create restore points).");
            }
        }

        if (guardrails.OfflineInstallSandbox)
        {
            if (IsAdministrator())
            {
                TryApplyOfflineSandboxBlock(fullInstallerPath);
                EmitLog($"🌐 Offline Install Sandbox active: blocked network access for {Path.GetFileName(fullInstallerPath)} during setup.");
            }
            else
            {
                EmitLog("⚠ Offline Install Sandbox requires Administrator privileges.");
            }
        }

        // Start file watchers right before launching the installer
        StartFileSystemWatchers();

        Process? launched;
        try
        {
            string ext = Path.GetExtension(fullInstallerPath);
            ProcessStartInfo psi;
            if (ext.Equals(".msi", StringComparison.OrdinalIgnoreCase) || ext.Equals(".msp", StringComparison.OrdinalIgnoreCase))
            {
                string flag = ext.Equals(".msp", StringComparison.OrdinalIgnoreCase) ? "/p" : "/i";
                string extra = string.IsNullOrWhiteSpace(arguments) ? string.Empty : " " + arguments.Trim();
                psi = new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                    Arguments = $"{flag} \"{fullInstallerPath}\"{extra}",
                    WorkingDirectory = Path.GetDirectoryName(fullInstallerPath) ?? Environment.CurrentDirectory,
                    UseShellExecute = true
                };
            }
            else
            {
                psi = new ProcessStartInfo
                {
                    FileName = fullInstallerPath,
                    Arguments = arguments?.Trim() ?? string.Empty,
                    WorkingDirectory = Path.GetDirectoryName(fullInstallerPath) ?? Environment.CurrentDirectory,
                    UseShellExecute = true
                };
            }

            launched = Process.Start(psi);
        }
        catch (Exception ex)
        {
            StopFileSystemWatchers();
            TryClearOfflineSandboxFirewallRules();
            return (false, $"Failed to start installer: {ex.Message}");
        }

        if (launched == null)
        {
            StopFileSystemWatchers();
            TryClearOfflineSandboxFirewallRules();
            return (false, "Windows cancelled or did not return an installer process handle.");
        }

        using (launched)
        {
            _rootPid = launched.Id;
        }

        lock (_sync)
        {
            _activeManifest = manifest;
            _cts = new CancellationTokenSource();
        }

        RegisterTrackedProcess(_rootPid, null, fullInstallerPath, manifest.InstallerArguments);
        EmitLog($"🚀 Launched installer '{Path.GetFileName(fullInstallerPath)}' (Root PID {_rootPid}). Monitoring child processes, files, Registry & network...");

        var token = _cts.Token;
        _pollTask = Task.Run(() => MonitorLoopAsync(token), token);
        PublishProgress("Monitoring active installer...");
        return (true, $"Monitoring '{Path.GetFileName(fullInstallerPath)}' (PID {_rootPid}). Click 'Finish & Save Report' once setup completes.");
    }

    public async Task<(bool Started, string Message)> AttachToProcessSessionAsync(
        int pid,
        ControlledInstallGuardrails guardrails,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (IsSessionActive)
            return (false, "A Controlled Install session is already running.");

        var info = _processResolver.Resolve(pid);
        string exePath = info.Path ?? info.Name ?? $"PID {pid}";

        ResetBuffers();
        EmitLog("📸 Capturing baseline snapshot before attaching to running installer...");
        _preSnapshot = await Task.Run(CaptureSystemSnapshot, ct).ConfigureAwait(false);

        string sha256 = File.Exists(exePath) ? (_hashCache.GetOrCompute(exePath) ?? string.Empty) : string.Empty;
        string signer = File.Exists(exePath) ? DescribeSignature(NativeAuthenticodeVerifier.VerifyFile(exePath)) : "unknown";

        var manifest = new ControlledInstallManifest
        {
            AppName = File.Exists(exePath) ? Path.GetFileNameWithoutExtension(exePath) : (info.Name ?? $"Installer-{pid}"),
            InstallerPath = exePath,
            InstallerArguments = info.CommandLine ?? string.Empty,
            InstallerSha256 = sha256,
            InstallerSigner = signer,
            StartedAtUtc = DateTimeOffset.UtcNow,
            Guardrails = guardrails
        };

        if (guardrails.OfflineInstallSandbox && IsAdministrator() && File.Exists(exePath))
        {
            TryApplyOfflineSandboxBlock(exePath);
        }

        StartFileSystemWatchers();
        _rootPid = pid;
        lock (_sync)
        {
            _activeManifest = manifest;
            _cts = new CancellationTokenSource();
        }

        RegisterTrackedProcess(pid, info.ParentPid, exePath, info.CommandLine);
        EmitLog($"🔗 Attached to running installer '{Path.GetFileName(exePath)}' (PID {pid}).");

        var token = _cts.Token;
        _pollTask = Task.Run(() => MonitorLoopAsync(token), token);
        PublishProgress("Attached & monitoring...");
        return (true, $"Attached to PID {pid} ({Path.GetFileName(exePath)}).");
    }

    public void RecordObservedConnections(IEnumerable<ConnectionView> connections, Func<System.Net.IPAddress, string?>? hostLookup = null)
    {
        if (!IsSessionActive || _processes.IsEmpty || connections == null) return;

        foreach (var v in connections)
        {
            int pid = v.Connection.ProcessId;
            if (pid <= 4 || !_processes.TryGetValue(pid, out var proc)) continue;
            var remoteEp = v.Connection.Remote;
            if (remoteEp == null || System.Net.IPAddress.IsLoopback(remoteEp.Address)) continue;
            if (remoteEp.Address.Equals(System.Net.IPAddress.Any) || remoteEp.Address.Equals(System.Net.IPAddress.IPv6Any)) continue;

            string remote = $"{remoteEp.Address}:{remoteEp.Port}";
            string key = $"{pid}|{v.Connection.Protocol}|{remote}";
            if (_networkEvents.ContainsKey(key)) continue;

            string host = hostLookup?.Invoke(remoteEp.Address) ?? string.Empty;
            var rec = new InstallNetworkRecord
            {
                ObservedAtUtc = DateTimeOffset.UtcNow,
                Pid = pid,
                ProcessName = proc.ProcessName,
                Protocol = v.Connection.Protocol.ToString().ToUpperInvariant(),
                RemoteEndpoint = remote,
                HostnameOrDomain = host,
                WasBlocked = _activeManifest?.Guardrails.OfflineInstallSandbox == true
            };

            if (_networkEvents.TryAdd(key, rec))
            {
                EmitLog($"🌐 Network callout by {proc.ProcessName} (PID {pid}) -> {remote} {(string.IsNullOrEmpty(host) ? "" : $"({host})")}");
            }
        }
    }

    public async Task<ControlledInstallManifest?> FinalizeSessionAsync(
        Action<string, ControlledInstallFirewallPolicy>? applyFirewallPolicyCallback = null,
        CancellationToken ct = default)
    {
        ControlledInstallManifest? manifest;
        CancellationTokenSource? cts;
        lock (_sync)
        {
            manifest = _activeManifest;
            cts = _cts;
            _activeManifest = null;
            _cts = null;
        }

        if (manifest == null) return null;

        try { cts?.Cancel(); } catch { }
        StopFileSystemWatchers();
        TryClearOfflineSandboxFirewallRules();

        if (_pollTask != null)
        {
            try { await _pollTask.ConfigureAwait(false); } catch { }
            _pollTask = null;
        }
        cts?.Dispose();

        EmitLog("🔍 Computing post-install Registry, Services, Drivers, Startup, and File diffs...");
        var postSnapshot = await Task.Run(CaptureSystemSnapshot, ct).ConfigureAwait(false);
        manifest.CompletedAtUtc = DateTimeOffset.UtcNow;

        await Task.Run(async () =>
        {
            // 1. Diff Uninstall entries first to discover official DisplayName, Version, Publisher, InstallLocation & UninstallString
            if (_preSnapshot != null)
            {
                DiffUninstallEntries(_preSnapshot, postSnapshot, manifest);
                DiffRegistrySnapshots(_preSnapshot, postSnapshot, manifest);
                DiffServicesAndDrivers(_preSnapshot, postSnapshot, manifest);
                await DiffStartupAndShortcutsAsync(_preSnapshot, postSnapshot, manifest).ConfigureAwait(false);
            }

            // 2. If InstallLocation was discovered in Registry Uninstall key, ensure all files inside it are indexed
            if (!string.IsNullOrWhiteSpace(manifest.InstallLocation) && Directory.Exists(manifest.InstallLocation))
            {
                ScanDirectoryIntoFiles(manifest.InstallLocation, manifest.StartedAtUtc);
            }

            // 3. Finalize File list with SHA-256 & Authenticode signature on dropped binaries/drivers
            var finalizedFiles = new List<InstallFileChange>(_files.Count);
            foreach (var f in _files.Values.OrderBy(x => x.Path, StringComparer.OrdinalIgnoreCase))
            {
                bool exists = File.Exists(f.Path);
                if (!exists && f.ChangeKind == InstallFileChangeKind.Created)
                {
                    // Ephemeral temp unpack file already deleted by installer before finish — skip noise
                    if (IsTempDirectoryPath(f.Path)) continue;
                }

                long len = exists ? SafeFileLength(f.Path) : f.SizeBytes;
                bool isBin = ControlledInstallSafetyGuard.IsExecutableOrDriverExtension(f.Path);
                string sha = string.Empty;
                string signer = string.Empty;
                if (exists && isBin && len > 0 && len <= 250L * 1024 * 1024)
                {
                    sha = _hashCache.GetOrCompute(f.Path) ?? string.Empty;
                    signer = DescribeSignature(NativeAuthenticodeVerifier.VerifyFile(f.Path));
                }

                finalizedFiles.Add(f with
                {
                    SizeBytes = len,
                    IsExecutableOrDriver = isBin,
                    Sha256 = sha,
                    SignerSummary = signer
                });
            }

            manifest.Files = finalizedFiles;
            manifest.Processes = _processes.Values.OrderBy(p => p.StartedAtUtc).ToList();
            manifest.NetworkEvents = _networkEvents.Values.OrderBy(n => n.ObservedAtUtc).ToList();

            // Pick PrimaryExecutablePath (largest non-uninstall .exe in InstallLocation or newly created .exe)
            var candidateExes = manifest.Files
                .Where(f => f.ChangeKind != InstallFileChangeKind.Deleted &&
                            f.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                            !Path.GetFileName(f.Path).Contains("unins", StringComparison.OrdinalIgnoreCase) &&
                            !IsTempDirectoryPath(f.Path))
                .OrderByDescending(f => !string.IsNullOrWhiteSpace(manifest.InstallLocation) &&
                                        f.Path.StartsWith(manifest.InstallLocation, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(f => f.SizeBytes)
                .ToList();

            if (candidateExes.Count > 0)
            {
                manifest.PrimaryExecutablePath = candidateExes[0].Path;
                if (manifest.Guardrails.PostInstallFirewallPolicy != ControlledInstallFirewallPolicy.AskMode &&
                    applyFirewallPolicyCallback != null)
                {
                    foreach (var exe in candidateExes.Take(6))
                    {
                        if (!ProtectedPrograms.IsProtected(exe.Path))
                        {
                            applyFirewallPolicyCallback(exe.Path, manifest.Guardrails.PostInstallFirewallPolicy);
                        }
                    }
                }
            }

            _store.SaveManifest(manifest);
        }, ct).ConfigureAwait(false);

        EmitLog($"✅ Controlled Install finalized for '{manifest.AppName}': {manifest.Files.Count} files, {manifest.RegistryChanges.Count} Registry changes, {manifest.PersistenceChanges.Count} service/startup items.");
        return manifest;
    }

    public void CancelSession()
    {
        CancellationTokenSource? cts;
        lock (_sync)
        {
            _activeManifest = null;
            cts = _cts;
            _cts = null;
        }
        try { cts?.Cancel(); } catch { }
        cts?.Dispose();
        StopFileSystemWatchers();
        TryClearOfflineSandboxFirewallRules();
        ResetBuffers();
        EmitLog("⏹ Controlled Install session cancelled.");
    }

    private void ResetBuffers()
    {
        _processes.Clear();
        _files.Clear();
        _networkEvents.Clear();
        _sandboxedBinaries.Clear();
        _preSnapshot = null;
        _rootPid = 0;
        _rootExitedNotified = false;
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(300, ct).ConfigureAwait(false);

                var alivePids = new HashSet<int>();
                foreach (var proc in Process.GetProcesses())
                {
                    int pid = 0;
                    try
                    {
                        pid = proc.Id;
                        alivePids.Add(pid);
                    }
                    catch { }
                    finally { proc.Dispose(); }

                    if (pid <= 4 || pid == Environment.ProcessId || _processes.ContainsKey(pid))
                        continue;

                    var info = _processResolver.Resolve(pid);
                    if (info.ParentPid is int ppid && _processes.ContainsKey(ppid))
                    {
                        RegisterTrackedProcess(pid, ppid, info.Path, info.CommandLine);
                        if (_activeManifest?.Guardrails.OfflineInstallSandbox == true &&
                            IsAdministrator() &&
                            !string.IsNullOrWhiteSpace(info.Path) &&
                            !ProtectedPrograms.IsProtected(info.Path))
                        {
                            TryApplyOfflineSandboxBlock(info.Path);
                        }
                    }
                }

                // Update exited status on tracked PIDs
                int activeCount = 0;
                foreach (var kv in _processes)
                {
                    if (alivePids.Contains(kv.Key))
                    {
                        activeCount++;
                    }
                    else if (kv.Value.ExitedAtUtc == null)
                    {
                        _processes[kv.Key] = kv.Value with { ExitedAtUtc = DateTimeOffset.UtcNow };
                    }
                }

                if (_rootPid > 0 && !_rootExitedNotified && !alivePids.Contains(_rootPid) && activeCount == 0)
                {
                    _rootExitedNotified = true;
                    EmitLog("🏁 Installer and all child processes have exited. Click 'Finish & Save Report' whenever ready.");
                    RootInstallerExited?.Invoke(_rootPid);
                }

                string status = activeCount > 0
                    ? $"Monitoring {activeCount} active process(es)..."
                    : "Installer exited — ready to finalize snapshot";
                PublishProgress(status, activeCount);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }
        }
    }

    private void RegisterTrackedProcess(int pid, int? parentPid, string? exePath, string? cmdLine)
    {
        var resolved = _processResolver.Resolve(pid);
        string path = !string.IsNullOrWhiteSpace(exePath) ? exePath : (resolved.Path ?? string.Empty);
        string name = !string.IsNullOrWhiteSpace(path)
            ? Path.GetFileName(path)
            : (resolved.Name ?? $"PID {pid}");

        var rec = new InstallProcessRecord
        {
            Pid = pid,
            ParentPid = parentPid ?? resolved.ParentPid,
            ProcessName = name,
            ExecutablePath = path,
            CommandLine = !string.IsNullOrWhiteSpace(cmdLine) ? cmdLine : (resolved.CommandLine ?? string.Empty),
            StartedAtUtc = DateTimeOffset.UtcNow
        };

        if (_processes.TryAdd(pid, rec))
        {
            EmitLog($"🌳 Process spawned: {name} (PID {pid}{(rec.ParentPid.HasValue ? $", Parent {rec.ParentPid}" : "")})");
        }
    }

    private void PublishProgress(string status, int activeCount = 1)
    {
        ProgressUpdated?.Invoke(new ControlledInstallLiveProgress(
            TrackedProcesses: _processes.Count,
            ActiveProcesses: activeCount,
            FilesObserved: _files.Count,
            NetworkConnections: _networkEvents.Count,
            StatusText: status));
    }

    private void EmitLog(string text) => LiveEventLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] {text}");

    // ── FileSystem Watchers ───────────────────────────────────────────────────

    private void StartFileSystemWatchers()
    {
        StopFileSystemWatchers();

        var roots = new (string Path, bool Subdirs, bool BinariesOnly)[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), true, false),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), true, false),
            (Environment.SystemDirectory, true, true), // C:\Windows\System32 (binaries & drivers only)
            (Environment.GetFolderPath(Environment.SpecialFolder.SystemX86), true, true)
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (root, subdirs, binariesOnly) in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root) || !seen.Add(root))
                continue;

            try
            {
                var w = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = subdirs,
                    InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime
                };

                w.Created += (_, e) => OnFileEvent(e.FullPath, InstallFileChangeKind.Created, binariesOnly);
                w.Changed += (_, e) => OnFileEvent(e.FullPath, InstallFileChangeKind.Modified, binariesOnly);
                w.Renamed += (_, e) => OnFileEvent(e.FullPath, InstallFileChangeKind.Created, binariesOnly);
                w.Deleted += (_, e) => OnFileEvent(e.FullPath, InstallFileChangeKind.Deleted, binariesOnly);
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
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

    private void OnFileEvent(string fullPath, InstallFileChangeKind kind, bool binariesOnly)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || _files.Count >= 12000) return;
        if (IsNoisyBackgroundFilePath(fullPath)) return;
        if (binariesOnly && !ControlledInstallSafetyGuard.IsExecutableOrDriverExtension(fullPath)) return;
        if (Directory.Exists(fullPath)) return;

        _files.AddOrUpdate(
            fullPath,
            p => new InstallFileChange
            {
                Path = p,
                ChangeKind = kind,
                SizeBytes = kind == InstallFileChangeKind.Deleted ? 0 : SafeFileLength(p),
                IsExecutableOrDriver = ControlledInstallSafetyGuard.IsExecutableOrDriverExtension(p),
                ObservedAtUtc = DateTimeOffset.UtcNow
            },
            (p, existing) =>
            {
                // Keep 'Created' if a newly created file is subsequently written/flushed
                var mergedKind = existing.ChangeKind == InstallFileChangeKind.Created && kind == InstallFileChangeKind.Modified
                    ? InstallFileChangeKind.Created
                    : kind;
                return existing with
                {
                    ChangeKind = mergedKind,
                    SizeBytes = kind == InstallFileChangeKind.Deleted ? 0 : SafeFileLength(p)
                };
            });
    }

    private void ScanDirectoryIntoFiles(string directory, DateTimeOffset sessionStart)
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories).Take(5000))
            {
                if (_files.ContainsKey(file)) continue;
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.CreationTimeUtc >= sessionStart.UtcDateTime.AddMinutes(-2) ||
                        fi.LastWriteTimeUtc >= sessionStart.UtcDateTime.AddMinutes(-2))
                    {
                        _files.TryAdd(file, new InstallFileChange
                        {
                            Path = file,
                            ChangeKind = InstallFileChangeKind.Created,
                            SizeBytes = fi.Length,
                            IsExecutableOrDriver = ControlledInstallSafetyGuard.IsExecutableOrDriverExtension(file),
                            ObservedAtUtc = DateTimeOffset.UtcNow
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static bool IsNoisyBackgroundFilePath(string path)
    {
        return path.Contains(@"\SpectraNetworkManager\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\SpectraGravity", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Google\Chrome\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Microsoft\Edge\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\BraveSoftware\Brave-Browser\User Data\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Mozilla\Firefox\Profiles\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Microsoft\Windows\Notifications\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Microsoft\Windows\WebCache\", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Microsoft\Windows\Explorer\thumbcache", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Packages\Microsoft.Windows.", StringComparison.OrdinalIgnoreCase)
            || path.Contains(@"\Antigravity\", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".etl", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".pf", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith(".log", StringComparison.OrdinalIgnoreCase) && path.Contains(@"\Logs\", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsTempDirectoryPath(string path) =>
        path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(Path.GetTempPath(), StringComparison.OrdinalIgnoreCase);

    private static long SafeFileLength(string path)
    {
        try
        {
            var fi = new FileInfo(path);
            return fi.Exists ? fi.Length : 0;
        }
        catch
        {
            return 0;
        }
    }

    // ── Snapshot & Diff Engine (Registry, Services, Drivers, Startup, Shortcuts) ──

    private sealed record UninstallRecord(
        string KeyPath,
        string DisplayName,
        string DisplayVersion,
        string Publisher,
        string InstallLocation,
        string UninstallString);

    private sealed record ServiceSnap(
        string Name,
        string DisplayName,
        string ImagePath,
        int ServiceType,
        int StartType);

    private sealed class SystemSnapshot
    {
        public Dictionary<string, UninstallRecord> UninstallEntries { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Dictionary<string, (string Kind, string Data)>> RegistryKeys { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, ServiceSnap> Services { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, StartupEntry> StartupEntries { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Shortcuts { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private static SystemSnapshot CaptureSystemSnapshot()
    {
        var snap = new SystemSnapshot();

        // 1. Uninstall databases (HKLM 64, HKLM 32, HKCU)
        CaptureUninstallBranch(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM", snap);
        CaptureUninstallBranch(RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM", snap);
        CaptureUninstallBranch(RegistryHive.CurrentUser, RegistryView.Default, @"Software\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU", snap);

        // 2. Targeted Registry trees (Software vendor/app trees depth 3, Persistence/Run depth 2, Environment, Shell ContextMenuHandlers)
        CaptureRegistryTree(RegistryHive.CurrentUser, RegistryView.Default, "HKCU", @"Software", maxDepth: 3, snap);
        CaptureRegistryTree(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM", @"SOFTWARE", maxDepth: 2, snap);
        CaptureRegistryTree(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM", @"SOFTWARE\WOW6432Node", maxDepth: 2, snap);

        string[] deepPersistencePaths =
        [
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            @"Environment"
        ];
        foreach (string sub in deepPersistencePaths)
        {
            CaptureRegistryTree(RegistryHive.CurrentUser, RegistryView.Default, "HKCU", sub, maxDepth: 2, snap);
        }

        string[] hklmDeepPaths =
        [
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
            @"SOFTWARE\Classes\*\shellex\ContextMenuHandlers",
            @"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers",
            @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
        ];
        foreach (string sub in hklmDeepPaths)
        {
            CaptureRegistryTree(RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM", sub, maxDepth: 2, snap);
        }

        // 3. Services & Kernel Drivers (HKLM\SYSTEM\CurrentControlSet\Services)
        CaptureServicesSnapshot(snap);

        // 4. Startup entries
        try
        {
            foreach (var s in StartupManager.GetAllEntries())
            {
                if (!string.IsNullOrWhiteSpace(s.Id))
                    snap.StartupEntries[s.Id] = s;
            }
        }
        catch { }

        // 5. Desktop & Start Menu shortcuts
        string[] shortcutDirs =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.Programs),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms)
        ];
        foreach (string dir in shortcutDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (string f in Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories))
                {
                    if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".url", StringComparison.OrdinalIgnoreCase))
                        snap.Shortcuts.Add(f);
                }
            }
            catch { }
        }

        return snap;
    }

    private static void CaptureUninstallBranch(RegistryHive hive, RegistryView view, string subKeyPath, string hiveLabel, SystemSnapshot snap)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninst = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (uninst == null) return;

            foreach (string childName in uninst.GetSubKeyNames())
            {
                try
                {
                    using var child = uninst.OpenSubKey(childName, writable: false);
                    if (child == null) continue;
                    string disp = child.GetValue("DisplayName")?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(disp)) continue;

                    string fullPath = $"{hiveLabel}\\{subKeyPath}\\{childName}";
                    snap.UninstallEntries[fullPath] = new UninstallRecord(
                        KeyPath: fullPath,
                        DisplayName: disp.Trim(),
                        DisplayVersion: child.GetValue("DisplayVersion")?.ToString()?.Trim() ?? string.Empty,
                        Publisher: child.GetValue("Publisher")?.ToString()?.Trim() ?? string.Empty,
                        InstallLocation: child.GetValue("InstallLocation")?.ToString()?.Trim() ?? string.Empty,
                        UninstallString: (child.GetValue("UninstallString") ?? child.GetValue("QuietUninstallString"))?.ToString()?.Trim() ?? string.Empty);
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CaptureRegistryTree(
        RegistryHive hive,
        RegistryView view,
        string hiveLabel,
        string subKeyPath,
        int maxDepth,
        SystemSnapshot snap)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var root = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (root == null) return;

            WalkRegistryKey(root, $"{hiveLabel}\\{subKeyPath}", 0, maxDepth, snap);
        }
        catch { }
    }

    private static void WalkRegistryKey(RegistryKey key, string fullLabel, int depth, int maxDepth, SystemSnapshot snap)
    {
        // Skip noisy OS telemetry / classes / MUI caches inside HKCU\Software\Classes or Microsoft\Windows
        if (fullLabel.EndsWith(@"\Software\Classes", StringComparison.OrdinalIgnoreCase) ||
            fullLabel.EndsWith(@"\SOFTWARE\Classes", StringComparison.OrdinalIgnoreCase) ||
            fullLabel.Contains(@"\Local Settings\Software\Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) ||
            fullLabel.Contains(@"\SpectraNetworkManager", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var values = new Dictionary<string, (string Kind, string Data)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (string valName in key.GetValueNames())
            {
                try
                {
                    RegistryValueKind kind = key.GetValueKind(valName);
                    object? raw = key.GetValue(valName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    values[valName] = (kind.ToString(), FormatRegistryValue(raw));
                }
                catch { }
            }
        }
        catch { }

        snap.RegistryKeys[fullLabel] = values;

        if (depth >= maxDepth || snap.RegistryKeys.Count > 45000)
            return;

        try
        {
            foreach (string sub in key.GetSubKeyNames())
            {
                try
                {
                    using var child = key.OpenSubKey(sub, writable: false);
                    if (child != null)
                    {
                        WalkRegistryKey(child, $"{fullLabel}\\{sub}", depth + 1, maxDepth, snap);
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CaptureServicesSnapshot(SystemSnapshot snap)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var svcRoot = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services", writable: false);
            if (svcRoot == null) return;

            foreach (string name in svcRoot.GetSubKeyNames())
            {
                try
                {
                    using var sk = svcRoot.OpenSubKey(name, writable: false);
                    if (sk == null) continue;
                    string img = sk.GetValue("ImagePath")?.ToString() ?? string.Empty;
                    string disp = sk.GetValue("DisplayName")?.ToString() ?? name;
                    int type = sk.GetValue("Type") is int t ? t : 0;
                    int start = sk.GetValue("Start") is int s ? s : 0;
                    snap.Services[name] = new ServiceSnap(name, disp, img, type, start);
                }
                catch { }
            }
        }
        catch { }
    }

    private static void DiffUninstallEntries(SystemSnapshot pre, SystemSnapshot post, ControlledInstallManifest manifest)
    {
        foreach (var (key, rec) in post.UninstallEntries)
        {
            bool isNew = !pre.UninstallEntries.TryGetValue(key, out var oldRec);
            bool isUpdated = !isNew && oldRec != null &&
                             (!string.Equals(oldRec.DisplayVersion, rec.DisplayVersion, StringComparison.Ordinal) ||
                              !string.Equals(oldRec.UninstallString, rec.UninstallString, StringComparison.Ordinal));
            if (!isNew && !isUpdated) continue;

            if (!string.IsNullOrWhiteSpace(rec.DisplayName))
                manifest.AppName = rec.DisplayName;
            if (!string.IsNullOrWhiteSpace(rec.DisplayVersion))
                manifest.AppVersion = rec.DisplayVersion;
            if (!string.IsNullOrWhiteSpace(rec.Publisher))
                manifest.Publisher = rec.Publisher;
            if (!string.IsNullOrWhiteSpace(rec.InstallLocation))
                manifest.InstallLocation = rec.InstallLocation;
            if (!string.IsNullOrWhiteSpace(rec.UninstallString))
                manifest.UninstallCommand = rec.UninstallString;

            manifest.RegistryChanges.Add(new InstallRegistryChange
            {
                KeyPath = rec.KeyPath,
                ValueName = "DisplayName / UninstallString",
                ChangeKind = isNew ? InstallRegistryChangeKind.KeyAdded : InstallRegistryChangeKind.ValueModified,
                ValueKind = "String",
                OldValue = oldRec?.DisplayVersion ?? string.Empty,
                NewValue = $"{rec.DisplayName} {rec.DisplayVersion} ({rec.UninstallString})".Trim(),
                Category = InstallRegistryCategory.Uninstall
            });
        }
    }

    private static void DiffRegistrySnapshots(SystemSnapshot pre, SystemSnapshot post, ControlledInstallManifest manifest)
    {
        foreach (var (keyPath, postVals) in post.RegistryKeys)
        {
            var category = ClassifyRegistryKey(keyPath);
            if (!pre.RegistryKeys.TryGetValue(keyPath, out var preVals))
            {
                manifest.RegistryChanges.Add(new InstallRegistryChange
                {
                    KeyPath = keyPath,
                    ValueName = "(New Key)",
                    ChangeKind = InstallRegistryChangeKind.KeyAdded,
                    Category = category
                });

                foreach (var (vName, vInfo) in postVals)
                {
                    manifest.RegistryChanges.Add(new InstallRegistryChange
                    {
                        KeyPath = keyPath,
                        ValueName = string.IsNullOrEmpty(vName) ? "(Default)" : vName,
                        ChangeKind = InstallRegistryChangeKind.ValueAdded,
                        ValueKind = vInfo.Kind,
                        NewValue = vInfo.Data,
                        Category = category
                    });
                }

                // Also walk 2 extra levels inside newly created vendor/product keys so deep app settings are captured
                ExpandNewSubKeysIntoManifest(keyPath, category, manifest);
                continue;
            }

            foreach (var (vName, postVal) in postVals)
            {
                if (!preVals.TryGetValue(vName, out var preVal))
                {
                    manifest.RegistryChanges.Add(new InstallRegistryChange
                    {
                        KeyPath = keyPath,
                        ValueName = string.IsNullOrEmpty(vName) ? "(Default)" : vName,
                        ChangeKind = InstallRegistryChangeKind.ValueAdded,
                        ValueKind = postVal.Kind,
                        NewValue = postVal.Data,
                        Category = category
                    });
                }
                else if (!string.Equals(preVal.Data, postVal.Data, StringComparison.Ordinal))
                {
                    manifest.RegistryChanges.Add(new InstallRegistryChange
                    {
                        KeyPath = keyPath,
                        ValueName = string.IsNullOrEmpty(vName) ? "(Default)" : vName,
                        ChangeKind = InstallRegistryChangeKind.ValueModified,
                        ValueKind = postVal.Kind,
                        OldValue = preVal.Data,
                        NewValue = postVal.Data,
                        Category = category
                    });
                }
            }
        }

        foreach (var (keyPath, _) in pre.RegistryKeys)
        {
            if (!post.RegistryKeys.ContainsKey(keyPath))
            {
                manifest.RegistryChanges.Add(new InstallRegistryChange
                {
                    KeyPath = keyPath,
                    ValueName = "(Deleted Key)",
                    ChangeKind = InstallRegistryChangeKind.KeyDeleted,
                    Category = ClassifyRegistryKey(keyPath)
                });
            }
        }
    }

    private static void ExpandNewSubKeysIntoManifest(string fullKeyPath, InstallRegistryCategory category, ControlledInstallManifest manifest)
    {
        if (manifest.RegistryChanges.Count > 3000) return;
        try
        {
            int slash = fullKeyPath.IndexOf('\\');
            if (slash <= 0) return;
            string hiveStr = fullKeyPath[..slash];
            string subPath = fullKeyPath[(slash + 1)..];
            RegistryHive hive = hiveStr.Equals("HKLM", StringComparison.OrdinalIgnoreCase)
                ? RegistryHive.LocalMachine
                : RegistryHive.CurrentUser;
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var k = baseKey.OpenSubKey(subPath, writable: false);
            if (k == null) return;

            foreach (string childName in k.GetSubKeyNames().Take(40))
            {
                string childFull = $"{fullKeyPath}\\{childName}";
                if (manifest.RegistryChanges.Any(r => r.KeyPath.Equals(childFull, StringComparison.OrdinalIgnoreCase)))
                    continue;
                using var ck = k.OpenSubKey(childName, writable: false);
                if (ck == null) continue;

                manifest.RegistryChanges.Add(new InstallRegistryChange
                {
                    KeyPath = childFull,
                    ValueName = "(New Key)",
                    ChangeKind = InstallRegistryChangeKind.KeyAdded,
                    Category = category
                });

                foreach (string vn in ck.GetValueNames().Take(40))
                {
                    object? raw = ck.GetValue(vn, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    manifest.RegistryChanges.Add(new InstallRegistryChange
                    {
                        KeyPath = childFull,
                        ValueName = string.IsNullOrEmpty(vn) ? "(Default)" : vn,
                        ChangeKind = InstallRegistryChangeKind.ValueAdded,
                        ValueKind = ck.GetValueKind(vn).ToString(),
                        NewValue = FormatRegistryValue(raw),
                        Category = category
                    });
                }
            }
        }
        catch { }
    }

    private static void DiffServicesAndDrivers(SystemSnapshot pre, SystemSnapshot post, ControlledInstallManifest manifest)
    {
        foreach (var (svcName, svc) in post.Services)
        {
            if (pre.Services.ContainsKey(svcName)) continue;

            // Win32 service Type: 0x01 = KERNEL_DRIVER, 0x02 = FILE_SYSTEM_DRIVER
            bool isDriver = (svc.ServiceType & 0x03) != 0 ||
                            svc.ImagePath.EndsWith(".sys", StringComparison.OrdinalIgnoreCase);

            string startLabel = svc.StartType switch
            {
                0 => "Boot Start (0)",
                1 => "System Start (1)",
                2 => "Auto-Start (2)",
                3 => "Manual / Demand (3)",
                4 => "Disabled (4)",
                _ => $"Start={svc.StartType}"
            };

            manifest.PersistenceChanges.Add(new InstallPersistenceChange
            {
                Kind = isDriver ? InstallPersistenceKind.KernelDriver : InstallPersistenceKind.WindowsService,
                Name = $"{svcName} ({svc.DisplayName})",
                TargetPath = svc.ImagePath,
                LocationOrStartType = startLabel
            });

            manifest.RegistryChanges.Add(new InstallRegistryChange
            {
                KeyPath = $@"HKLM\SYSTEM\CurrentControlSet\Services\{svcName}",
                ValueName = "ImagePath",
                ChangeKind = InstallRegistryChangeKind.KeyAdded,
                ValueKind = "ExpandString",
                NewValue = $"{svc.ImagePath} [{startLabel}]",
                Category = InstallRegistryCategory.ServiceOrDriver
            });
        }
    }

    private static async Task DiffStartupAndShortcutsAsync(SystemSnapshot pre, SystemSnapshot post, ControlledInstallManifest manifest)
    {
        foreach (var (id, entry) in post.StartupEntries)
        {
            if (pre.StartupEntries.ContainsKey(id)) continue;

            bool autoDisabled = false;
            if (manifest.Guardrails.AutoDisableNewStartupItems && entry.IsEnabled)
            {
                try
                {
                    var (ok, _) = await StartupManager.SetEnabledAsync(entry, enable: false).ConfigureAwait(false);
                    autoDisabled = ok;
                }
                catch { }
            }

            var pKind = entry.SourceKind switch
            {
                StartupSourceKind.ScheduledTask => InstallPersistenceKind.ScheduledTask,
                StartupSourceKind.AppxStartupTask => InstallPersistenceKind.AppxStartupTask,
                StartupSourceKind.UserStartupFolder or StartupSourceKind.CommonStartupFolder => InstallPersistenceKind.StartupFolder,
                StartupSourceKind.WindowsService => InstallPersistenceKind.WindowsService,
                _ => InstallPersistenceKind.RegistryRun
            };

            manifest.PersistenceChanges.Add(new InstallPersistenceChange
            {
                Kind = pKind,
                Name = entry.Name,
                TargetPath = !string.IsNullOrWhiteSpace(entry.ExecutablePath) ? entry.ExecutablePath : entry.RawCommand,
                LocationOrStartType = entry.LocationDisplay,
                WasAutoDisabled = autoDisabled,
                StartupEntryId = entry.Id
            });
        }

        foreach (string lnk in post.Shortcuts)
        {
            if (pre.Shortcuts.Contains(lnk)) continue;
            manifest.PersistenceChanges.Add(new InstallPersistenceChange
            {
                Kind = InstallPersistenceKind.Shortcut,
                Name = Path.GetFileNameWithoutExtension(lnk),
                TargetPath = lnk,
                LocationOrStartType = lnk.Contains(@"\Desktop\", StringComparison.OrdinalIgnoreCase) ? "Desktop Shortcut" : "Start Menu Shortcut"
            });
        }
    }

    private static InstallRegistryCategory ClassifyRegistryKey(string keyPath)
    {
        if (keyPath.Contains(@"\Uninstall\", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.Uninstall;
        if (keyPath.Contains(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase) ||
            keyPath.Contains(@"\Policies\Explorer\Run", StringComparison.OrdinalIgnoreCase) ||
            keyPath.Contains(@"\Image File Execution Options", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.StartupPersistence;
        if (keyPath.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.ServiceOrDriver;
        if (keyPath.Contains(@"\Classes\", StringComparison.OrdinalIgnoreCase) ||
            keyPath.Contains(@"\shellex\", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.FileAssociationOrShell;
        if (keyPath.EndsWith(@"\Environment", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.EnvironmentOrPath;
        if (keyPath.Contains(@"\Software\", StringComparison.OrdinalIgnoreCase))
            return InstallRegistryCategory.Software;
        return InstallRegistryCategory.Other;
    }

    private static string FormatRegistryValue(object? raw)
    {
        if (raw == null) return string.Empty;
        if (raw is byte[] bytes)
            return Convert.ToHexString(bytes.AsSpan(0, Math.Min(bytes.Length, 32))) + (bytes.Length > 32 ? "..." : "");
        if (raw is string[] arr)
            return string.Join(" | ", arr);
        string s = raw.ToString() ?? string.Empty;
        return s.Length > 320 ? s[..317] + "..." : s;
    }

    private static string DescribeSignature(SignatureInfo sig) => sig.Status switch
    {
        SignatureStatus.Valid => $"✔ {sig.Publisher ?? "Verified"}",
        SignatureStatus.Tampered => $"✘ Broken signature ({sig.Publisher ?? "Tampered"})",
        SignatureStatus.NotSigned => "Not signed",
        _ => "Unknown"
    };

    // ── Offline Install Sandbox & System Restore Helpers ─────────────────────

    private void TryApplyOfflineSandboxBlock(string binaryPath)
    {
        if (string.IsNullOrWhiteSpace(binaryPath) || !_sandboxedBinaries.TryAdd(binaryPath, 1))
            return;

        try
        {
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FWPolicy2");
            Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
            if (policyType == null || ruleType == null) return;

            dynamic policy = Activator.CreateInstance(policyType)!;
            foreach (int dir in new[] { 1, 2 }) // 1 = Inbound, 2 = Outbound
            {
                dynamic rule = Activator.CreateInstance(ruleType)!;
                rule.Name = $"Spectra Controlled Install Sandbox ({Path.GetFileName(binaryPath)} #{dir})";
                rule.Description = "Temporary offline install sandbox rule created by SpectraNetworkManager Controlled Install.";
                rule.ApplicationName = binaryPath;
                rule.Direction = dir;
                rule.Action = 0; // Block
                rule.Profiles = 0x7FFFFFFF;
                rule.Grouping = SandboxFirewallGroup;
                rule.Enabled = true;
                policy.Rules.Add(rule);
            }
        }
        catch { }
    }

    public static void TryClearOfflineSandboxFirewallRules()
    {
        try
        {
            if (!IsAdministrator()) return;
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FWPolicy2");
            if (policyType == null) return;

            dynamic policy = Activator.CreateInstance(policyType)!;
            var toRemove = new List<string>();
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string grp = rule.Grouping as string ?? string.Empty;
                    if (grp.Equals(SandboxFirewallGroup, StringComparison.OrdinalIgnoreCase))
                    {
                        string name = rule.Name as string ?? string.Empty;
                        if (!string.IsNullOrEmpty(name))
                            toRemove.Add(name);
                    }
                }
                catch { }
            }

            foreach (string name in toRemove)
            {
                try { policy.Rules.Remove(name); } catch { }
            }
        }
        catch { }
    }

    private static (bool Created, string Status) TryCreateRestorePoint(string description)
    {
        try
        {
            string safeDesc = description.Replace("'", "", StringComparison.Ordinal).Replace("\"", "", StringComparison.Ordinal);
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -Command \"Checkpoint-Computer -Description '{safeDesc}' -RestorePointType 'APPLICATION_INSTALL' -ErrorAction Stop\"",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return (false, "Could not start PowerShell Checkpoint-Computer.");
            if (!proc.WaitForExit(25000))
            {
                try { proc.Kill(); } catch { }
                return (false, "System Restore timed out after 25s (continuing install).");
            }
            string err = proc.StandardError.ReadToEnd().Trim();
            if (proc.ExitCode == 0)
                return (true, $"Created '{safeDesc}'");
            return (false, string.IsNullOrWhiteSpace(err) ? $"Exit code {proc.ExitCode}" : err.Split('\n')[0].Trim());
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
    }
}
