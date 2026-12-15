using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Platform.Windows.Security;

/// <summary>
/// Real-time background Process Start & Persistence Sensor.
/// Uses ETW (Microsoft-Windows-Kernel-Process provider) when Administrator for instant process-start telemetry,
/// backed automatically by a resilient snapshot-diff fallback and Startup persistence change watcher so it works
/// seamlessly whether elevated or standard-user.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwProcessSecuritySensor : IDisposable
{
    public const string SessionName = "SpectraNetworkManager-Process-ETW";
    public static readonly Guid KernelProcessProviderGuid = new("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716");

    private readonly ProcessResolver _resolver;
    private readonly DevicePathConverter _devicePathConverter = new();
    private readonly ConcurrentDictionary<int, byte> _seenPids = new();
    private readonly ConcurrentDictionary<string, byte> _knownStartupIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();

    private TraceEventSession? _session;
    private Task? _etwTask;
    private Task? _pollTask;
    private CancellationTokenSource? _cts;
    private bool _disposed;

    public bool IsRunning => _cts != null && !_cts.IsCancellationRequested && !_disposed;
    public bool IsEtwActive => _session != null;
    public bool IsElevated { get; }

    public event Action<SentinelTriggerEvent>? TriggerDetected;

    public EtwProcessSecuritySensor(ProcessResolver resolver)
    {
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        IsElevated = IsAdministrator();
    }

    public void Start(bool monitorProcessStarts = true, bool monitorStartupChanges = true)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            if (_cts != null) return;
            _cts = new CancellationTokenSource();
        }

        // Seed current alive PIDs & Startup entries so existing baseline processes do not trigger a boot flood
        SeedCurrentState(monitorStartupChanges);

        if (monitorProcessStarts && IsElevated)
        {
            TryStartEtwSession();
        }

        var token = _cts.Token;
        _pollTask = Task.Run(() => PollLoopAsync(monitorProcessStarts, monitorStartupChanges, token), token);
    }

    public void Stop()
    {
        lock (_sync)
        {
            if (_cts == null) return;
            try { _cts.Cancel(); } catch { }
            try
            {
                _session?.Stop(true);
                _session?.Dispose();
            }
            catch { }
            _session = null;
            _cts.Dispose();
            _cts = null;
        }
    }

    private void SeedCurrentState(bool monitorStartup)
    {
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try { _seenPids[p.Id] = 1; } catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }

        if (monitorStartup)
        {
            try
            {
                foreach (var entry in StartupManager.GetAllEntries())
                {
                    if (!string.IsNullOrWhiteSpace(entry.Id))
                        _knownStartupIds[entry.Id] = 1;
                }
            }
            catch { }
        }
    }

    private void TryStartEtwSession()
    {
        try
        {
            try
            {
                var stale = TraceEventSession.GetActiveSession(SessionName);
                stale?.Stop(true);
            }
            catch { }

            var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create)
            {
                StopOnDispose = true
            };

            // Keyword 0x10 = WINEVENT_KEYWORD_PROCESS (ProcessStart / ProcessStop)
            session.EnableProvider(KernelProcessProviderGuid, TraceEventLevel.Informational, 0x10);

            session.Source.Dynamic.All += data =>
            {
                try
                {
                    // Event ID 1 on Microsoft-Windows-Kernel-Process = ProcessStart
                    if ((int)data.ID != 1) return;

                    int pid = ReadIntPayload(data, "ProcessID");
                    if (pid <= 4 || pid == Environment.ProcessId) return;
                    if (!_seenPids.TryAdd(pid, 1)) return;

                    int parentPid = ReadIntPayload(data, "ParentProcessID");
                    int sessionId = ReadIntPayload(data, "SessionID");
                    string? imageName = ReadStringPayload(data, "ImageName");
                    string? etwCommandLine = ReadStringPayload(data, "CommandLine");

                    _ = Task.Run(() =>
                    {
                        // Resolve right away so short-lived child processes are cached before they exit
                        var immediateInfo = _resolver.Resolve(pid);
                        return EmitProcessStartAsync(pid, parentPid > 0 ? parentPid : null, sessionId, imageName, etwCommandLine, immediateInfo);
                    });
                }
                catch { }
            };

            _session = session;
            _etwTask = Task.Run(() =>
            {
                try { session.Source.Process(); } catch { }
            });
        }
        catch
        {
            _session?.Dispose();
            _session = null;
        }
    }

    private async Task PollLoopAsync(bool monitorProcesses, bool monitorStartup, CancellationToken ct)
    {
        int tick = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(1500, ct).ConfigureAwait(false);
                tick++;

                if (monitorProcesses)
                {
                    var alive = new HashSet<int>();
                    foreach (var p in Process.GetProcesses())
                    {
                        int pid = 0;
                        int sessionId = 1;
                        bool hasWindow = false;
                        string procName = string.Empty;
                        try
                        {
                            pid = p.Id;
                            alive.Add(pid);
                            procName = p.ProcessName;
                            sessionId = p.SessionId;
                            hasWindow = p.MainWindowHandle != IntPtr.Zero;
                        }
                        catch { }
                        finally { p.Dispose(); }

                        if (pid > 4 && pid != Environment.ProcessId && _seenPids.TryAdd(pid, 1))
                        {
                            EmitProcessStartWithDetails(pid, null, sessionId, hasWindow, procName);
                        }
                    }

                    // Prune dead PIDs periodically so Windows PID reuse is detected cleanly
                    if (tick % 8 == 0)
                    {
                        foreach (int tracked in _seenPids.Keys)
                        {
                            if (!alive.Contains(tracked))
                                _seenPids.TryRemove(tracked, out _);
                        }
                    }
                }

                if (monitorStartup && tick % 7 == 0)
                {
                    CheckStartupPersistenceDiff();
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch { }
        }
    }

    private async Task EmitProcessStartAsync(int pid, int? parentPid, int sessionId, string? rawImage, string? etwCommandLine, ProcessInfo? immediateInfo)
    {
        // Brief 120ms breather gives Windows loader time to finish mapping command line + initial main window
        try { await Task.Delay(120).ConfigureAwait(false); } catch { }
        bool hasWindow = false;
        try
        {
            using var proc = Process.GetProcessById(pid);
            hasWindow = proc.MainWindowHandle != IntPtr.Zero;
        }
        catch { }

        EmitProcessStartWithDetails(pid, parentPid, sessionId, hasWindow, rawImage, etwCommandLine, immediateInfo);
    }

    private void EmitProcessStartWithDetails(
        int pid,
        int? hintParentPid,
        int sessionId,
        bool hasWindow,
        string? fallbackName,
        string? etwCommandLine = null,
        ProcessInfo? immediateInfo = null)
    {
        var info = _resolver.Resolve(pid);
        int? parentPid = info.ParentPid ?? immediateInfo?.ParentPid ?? hintParentPid;
        string? parentName = FirstRealName(info.ParentName, immediateInfo?.ParentName);
        string? parentPath = null;
        string? parentCmd = null;

        if (parentPid is int pp && pp > 4)
        {
            var pInfo = _resolver.Resolve(pp);
            parentName ??= FirstRealName(pInfo.Name);
            parentPath = pInfo.Path;
            parentCmd = pInfo.CommandLine;
        }

        string? dosFallback = !string.IsNullOrWhiteSpace(fallbackName)
            ? _devicePathConverter.ToDosPath(fallbackName.Trim())
            : null;
        string? fallbackExePath = IsAbsoluteWindowsPath(dosFallback) ? dosFallback : null;
        string? resolvedPath = !string.IsNullOrWhiteSpace(info.Path)
            ? info.Path
            : (!string.IsNullOrWhiteSpace(immediateInfo?.Path) ? immediateInfo.Path : fallbackExePath);

        string name = FirstRealName(
            resolvedPath != null ? Path.GetFileName(resolvedPath) : null,
            info.Name,
            immediateInfo?.Name,
            dosFallback != null ? Path.GetFileName(dosFallback) : null) ?? $"PID {pid}";

        if (!string.IsNullOrEmpty(name) && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(resolvedPath))
        {
            name = Path.GetFileName(resolvedPath);
        }

        string? commandLine = !string.IsNullOrWhiteSpace(info.CommandLine)
            ? info.CommandLine
            : (!string.IsNullOrWhiteSpace(immediateInfo?.CommandLine) ? immediateInfo.CommandLine : etwCommandLine);

        TriggerDetected?.Invoke(new SentinelTriggerEvent
        {
            ObservedAtUtc = DateTimeOffset.UtcNow,
            TriggerKind = SentinelTriggerKind.ProcessStart,
            Pid = pid,
            ParentPid = parentPid,
            ProcessName = name,
            ParentName = parentName,
            ExecutablePath = resolvedPath,
            ParentPath = parentPath,
            CommandLine = commandLine,
            ParentCommandLine = parentCmd,
            IsBackgroundSession = sessionId == 0 || !hasWindow,
            HasVisibleWindow = hasWindow
        });
    }

    private static string? FirstRealName(params string?[] candidates)
    {
        foreach (var candidate in candidates)
        {
            if (!BehaviorBaselineStore.IsSyntheticProcessName(candidate))
                return candidate!.Trim();
        }
        return null;
    }

    private static bool IsAbsoluteWindowsPath(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Length < 4) return false;
        return char.IsAsciiLetter(candidate[0]) && candidate[1] == ':' && candidate[2] == '\\';
    }

    private void CheckStartupPersistenceDiff()
    {
        try
        {
            var entries = StartupManager.GetAllEntries();
            foreach (var entry in entries)
            {
                if (string.IsNullOrWhiteSpace(entry.Id)) continue;
                if (_knownStartupIds.TryAdd(entry.Id, 1))
                {
                    TriggerDetected?.Invoke(new SentinelTriggerEvent
                    {
                        ObservedAtUtc = DateTimeOffset.UtcNow,
                        TriggerKind = SentinelTriggerKind.StartupPersistence,
                        Pid = 0,
                        ProcessName = Path.GetFileName(entry.ExecutablePath ?? entry.Name),
                        ExecutablePath = entry.ExecutablePath,
                        CommandLine = entry.RawCommand,
                        IsBackgroundSession = true,
                        HasVisibleWindow = false,
                        DeterministicFloorScore = 50,
                        ExtraSummary = $"New startup persistence registered at {entry.LocationDisplay}: {entry.Name}"
                    });
                }
            }
        }
        catch { }
    }

    private static int ReadIntPayload(TraceEvent data, string fieldName)
    {
        try
        {
            object? val = data.PayloadByName(fieldName);
            return val switch
            {
                int i => i,
                uint u => (int)u,
                long l => (int)l,
                _ => 0
            };
        }
        catch
        {
            return 0;
        }
    }

    private static string? ReadStringPayload(TraceEvent data, string fieldName)
    {
        try
        {
            return data.PayloadByName(fieldName) as string;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
    }
}
