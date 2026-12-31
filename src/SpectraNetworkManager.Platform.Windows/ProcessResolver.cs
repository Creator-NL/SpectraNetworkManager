using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Platform.Windows;

/// <summary>Maps a PID to a program name, full image path, parent PID/name, command line, start time, and hosted Windows services.</summary>
[SupportedOSPlatform("windows")]
public sealed class ProcessResolver : IProcessResolver
{
    private static readonly TimeSpan ExitedProcessRetention = TimeSpan.FromMinutes(2);
    private const uint StillActiveExitCode = 259;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    /// <summary>
    /// Cache-free live OS check returning true ONLY if at least one currently alive Windows process
    /// (STILL_ACTIVE) is running from the exact specified executable path (case-insensitive).
    /// Scopes strictly to Process.GetProcessesByName(exeBaseName) so it completes in under 1 ms.
    /// </summary>
    public static bool IsExecutableAlive(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath)) return false;

        string normalizedTarget;
        try { normalizedTarget = Path.GetFullPath(executablePath); }
        catch { normalizedTarget = executablePath.Trim(); }

        string baseName = Path.GetFileNameWithoutExtension(normalizedTarget);
        if (string.IsNullOrWhiteSpace(baseName)) return false;

        Process[] candidates;
        try { candidates = Process.GetProcessesByName(baseName); }
        catch { return false; }

        bool foundAlive = false;
        foreach (var proc in candidates)
        {
            try
            {
                if (foundAlive) continue;
                int pid = proc.Id;
                if (pid <= 4) continue;

                IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
                if (handle == IntPtr.Zero) continue;
                try
                {
                    if (!GetExitCodeProcess(handle, out uint exitCode) || exitCode != StillActiveExitCode)
                        continue;

                    string? imagePath = QueryImagePathFromHandle(handle);
                    if (!string.IsNullOrWhiteSpace(imagePath))
                    {
                        string normalizedImage;
                        try { normalizedImage = Path.GetFullPath(imagePath); }
                        catch { normalizedImage = imagePath.Trim(); }

                        if (string.Equals(normalizedImage, normalizedTarget, StringComparison.OrdinalIgnoreCase))
                        {
                            foundAlive = true;
                        }
                    }
                }
                finally
                {
                    NativeMethods.CloseHandle(handle);
                }
            }
            catch
            {
                // Process exited mid-check or access denied
            }
            finally
            {
                proc.Dispose();
            }
        }

        return foundAlive;
    }
    private readonly ConcurrentDictionary<int, ProcessInfo> _cache = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _lastSeenUtc = new();

    public ProcessInfo Resolve(int pid)
    {
        if (pid == 0) return new ProcessInfo(0, "(none / closing)", null);
        if (pid == 4) return new ProcessInfo(4, "System", null);

        var now = DateTimeOffset.UtcNow;

        if (_cache.TryGetValue(pid, out var cached))
        {
            // Guard against Windows PID reuse: verify start time if the process is still alive.
            // If the process recently exited (currentStart is null), keep any previously resolved real path/name until pruned or reused.
            var currentStart = TryGetProcessStartTimeUtc(pid);
            if (currentStart == cached.StartTimeUtc ||
                (currentStart is null && (!string.IsNullOrWhiteSpace(cached.Path) || !BehaviorBaselineStore.IsSyntheticProcessName(cached.Name))))
            {
                if (currentStart is not null)
                {
                    _lastSeenUtc[pid] = now;
                    // If svchost or another host process started hosting a service after initial lookup, refresh service names if empty.
                    if (string.IsNullOrEmpty(cached.ServiceNames))
                    {
                        var svc = WindowsServiceManager.GetServiceSummaryForPid(pid);
                        if (!string.IsNullOrEmpty(svc))
                        {
                            cached = cached with { ServiceNames = svc };
                            _cache[pid] = cached;
                        }
                    }
                }
                return cached;
            }
        }

        var info = Lookup(pid);
        if (!BehaviorBaselineStore.IsSyntheticProcessName(info.Name) ||
            cached is null ||
            BehaviorBaselineStore.IsSyntheticProcessName(cached.Name))
        {
            _cache[pid] = info;
            if (!BehaviorBaselineStore.IsSyntheticProcessName(info.Name))
            {
                _lastSeenUtc[pid] = now;
            }
        }
        return info;
    }

    public void Remove(int pid)
    {
        _cache.TryRemove(pid, out _);
        _lastSeenUtc.TryRemove(pid, out _);
    }

    // Retain real resolved entries briefly after socket closure so ETW bandwidth / closed sockets
    // of short-lived worker processes resolve to their real executable instead of "(pid NNNN)".
    public void Prune(IReadOnlySet<int> alivePids)
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var pid in _cache.Keys)
        {
            if (alivePids.Contains(pid))
            {
                _lastSeenUtc[pid] = now;
                continue;
            }

            if (_cache.TryGetValue(pid, out var info) &&
                (!string.IsNullOrWhiteSpace(info.Path) || !BehaviorBaselineStore.IsSyntheticProcessName(info.Name)) &&
                _lastSeenUtc.TryGetValue(pid, out var lastSeen) &&
                (now - lastSeen) <= ExitedProcessRetention)
            {
                continue;
            }

            _cache.TryRemove(pid, out _);
            _lastSeenUtc.TryRemove(pid, out _);
        }
    }

    /// <summary>
    /// Fast, low-overhead live PID lookup suitable for ETW packet callbacks.
    /// Captures image path and process start time while a short-lived worker process is still alive.
    /// </summary>
    internal static (string? Path, string? Name, DateTimeOffset? StartTimeUtc) TryQuickResolveLivePid(int pid)
    {
        if (pid <= 0) return (null, null, null);
        if (pid == 4) return (null, "System", null);

        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        int openError = handle == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
        if (handle != IntPtr.Zero)
        {
            try
            {
                string? path = QueryImagePathFromHandle(handle);
                DateTimeOffset? start = QueryStartTimeFromHandle(handle);
                if (!string.IsNullOrWhiteSpace(path))
                {
                    return (path, System.IO.Path.GetFileName(path), start);
                }
            }
            finally
            {
                NativeMethods.CloseHandle(handle);
            }
        }

        try
        {
            using var p = Process.GetProcessById(pid);
            const int ErrorAccessDenied = 5;
            if (openError == ErrorAccessDenied)
            {
                string? osPath = TryResolveProtectedSystemBinaryPath(p.ProcessName);
                if (!string.IsNullOrWhiteSpace(osPath))
                {
                    return (osPath, System.IO.Path.GetFileName(osPath), null);
                }
            }

            string? name = p.ProcessName;
            if (!string.IsNullOrWhiteSpace(name) && !BehaviorBaselineStore.IsSyntheticProcessName(name))
            {
                string normalized = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name : name + ".exe";
                return (null, normalized, null);
            }
        }
        catch
        {
            // Process already exited before handle could be opened
        }

        return (null, null, null);
    }

    private ProcessInfo Lookup(int pid)
    {
        if (pid == 0) return new ProcessInfo(0, "(none / closing)", null);
        if (pid == 4) return new ProcessInfo(4, "System", null);

        string? path = null;
        DateTimeOffset? startTimeUtc = null;
        int? parentPid = null;
        string? commandLine = null;

        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        int openError = handle == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
        if (handle != IntPtr.Zero)
        {
            try
            {
                path = QueryImagePathFromHandle(handle);
                startTimeUtc = QueryStartTimeFromHandle(handle);
                parentPid = QueryParentPidFromHandle(handle);
                commandLine = QueryCommandLineFromHandle(handle);
            }
            finally
            {
                NativeMethods.CloseHandle(handle);
            }
        }

        string? parentName = null;
        if (parentPid is > 0 && parentPid.Value != pid)
        {
            parentName = QueryQuickProcessName(parentPid.Value);
        }

        string? serviceNames = WindowsServiceManager.GetServiceSummaryForPid(pid);

        if (path is not null)
        {
            return new ProcessInfo(
                pid,
                System.IO.Path.GetFileName(path),
                path,
                parentPid,
                parentName,
                commandLine,
                startTimeUtc,
                serviceNames);
        }

        // Protected or elevated processes may refuse OpenProcess in Standard User mode;
        // Process.GetProcessById often still returns the process name, and protected OS binaries
        // can be resolved safely when a Microsoft OS-signed image exists in System32/Windows.
        try
        {
            using var p = Process.GetProcessById(pid);
            const int ErrorAccessDenied = 5;
            if (openError == ErrorAccessDenied)
            {
                string? osPath = TryResolveProtectedSystemBinaryPath(p.ProcessName);
                if (!string.IsNullOrWhiteSpace(osPath))
                {
                    return new ProcessInfo(
                        pid,
                        System.IO.Path.GetFileName(osPath),
                        osPath,
                        parentPid,
                        parentName,
                        commandLine,
                        startTimeUtc,
                        serviceNames);
                }
            }

            return new ProcessInfo(
                pid,
                p.ProcessName,
                null,
                parentPid,
                parentName,
                commandLine,
                startTimeUtc,
                serviceNames);
        }
        catch (Exception)
        {
            return new ProcessInfo(pid, $"(pid {pid})", null, parentPid, parentName, commandLine, startTimeUtc, serviceNames);
        }
    }

    private static string? TryResolveProtectedSystemBinaryPath(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return null;
        string trimmed = processName.Trim();
        if (trimmed.IndexOfAny(['\\', '/', ':']) >= 0) return null;

        string exeName = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : trimmed + ".exe";

        string[] candidateDirs =
        [
            Environment.SystemDirectory,
            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
        ];

        foreach (var dir in candidateDirs)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            string candidate = Path.Combine(dir, exeName);
            if (!File.Exists(candidate)) continue;

            if (!OperatingSystem.IsWindowsVersionAtLeast(5, 1, 2600))
                return null;

            var sig = NativeAuthenticodeVerifier.VerifyFile(candidate);
            if (sig.Status == SignatureStatus.Valid && sig.IsOsBinary)
                return candidate;
        }

        return null;
    }

    private static DateTimeOffset? TryGetProcessStartTimeUtc(int pid)
    {
        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            return QueryStartTimeFromHandle(handle);
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    private static string? QueryQuickProcessName(int pid)
    {
        if (pid == 0) return "System Idle";
        if (pid == 4) return "System";

        IntPtr handle = NativeMethods.OpenProcess(NativeMethods.ProcessQueryLimitedInformation, false, pid);
        if (handle != IntPtr.Zero)
        {
            try
            {
                var p = QueryImagePathFromHandle(handle);
                if (!string.IsNullOrEmpty(p))
                    return System.IO.Path.GetFileName(p);
            }
            finally
            {
                NativeMethods.CloseHandle(handle);
            }
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return null;
        }
    }

    private static string? QueryImagePathFromHandle(IntPtr handle)
    {
        var sb = new StringBuilder(1024);
        int size = sb.Capacity;
        return NativeMethods.QueryFullProcessImageNameW(handle, 0, sb, ref size) ? sb.ToString(0, size) : null;
    }

    private static DateTimeOffset? QueryStartTimeFromHandle(IntPtr handle)
    {
        if (NativeMethods.GetProcessTimes(handle, out long creationTime, out _, out _, out _) && creationTime > 0)
        {
            try
            {
                return DateTimeOffset.FromFileTime(creationTime).ToUniversalTime();
            }
            catch
            {
                return null;
            }
        }
        return null;
    }

    private static int? QueryParentPidFromHandle(IntPtr handle)
    {
        int size = Marshal.SizeOf<NativeMethods.ProcessBasicInformation>();
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            int status = NativeMethods.NtQueryInformationProcess(
                handle,
                NativeMethods.ProcessBasicInformationClass,
                buffer,
                size,
                out _);
            if (status == 0)
            {
                var pbi = Marshal.PtrToStructure<NativeMethods.ProcessBasicInformation>(buffer);
                int ppid = (int)pbi.InheritedFromUniqueProcessId.ToInt64();
                return ppid > 0 ? ppid : null;
            }
        }
        catch
        {
            // Ignore
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return null;
    }

    private static string? QueryCommandLineFromHandle(IntPtr handle)
    {
        int returnLength = 0;
        NativeMethods.NtQueryInformationProcess(
            handle,
            NativeMethods.ProcessCommandLineInformationClass,
            IntPtr.Zero,
            0,
            out returnLength);

        if (returnLength <= 0 || returnLength > 65536) return null;

        IntPtr buffer = Marshal.AllocHGlobal(returnLength);
        try
        {
            int status = NativeMethods.NtQueryInformationProcess(
                handle,
                NativeMethods.ProcessCommandLineInformationClass,
                buffer,
                returnLength,
                out _);

            if (status == 0)
            {
                var unicodeStr = Marshal.PtrToStructure<NativeMethods.UnicodeString>(buffer);
                if (unicodeStr.Length > 0 && unicodeStr.Buffer != IntPtr.Zero)
                {
                    int charCount = unicodeStr.Length / 2;
                    string raw = Marshal.PtrToStringUni(unicodeStr.Buffer, charCount) ?? "";
                    raw = raw.Trim();
                    if (raw.Length > 512)
                        raw = raw[..512] + "…";
                    return string.IsNullOrWhiteSpace(raw) ? null : raw;
                }
            }
        }
        catch
        {
            // Ignore
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
        return null;
    }
}
