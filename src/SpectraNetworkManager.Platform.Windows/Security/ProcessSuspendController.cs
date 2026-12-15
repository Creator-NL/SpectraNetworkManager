using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Platform.Windows.Security;

public sealed record SuspendedProcessRecord(
    int Pid,
    string ProcessName,
    string? ExecutablePath,
    string Reason,
    DateTimeOffset SuspendedAtUtc);

/// <summary>
/// Freezes/resumes suspect processes safely via native ntdll.dll NtSuspendProcess / NtResumeProcess.
/// Preserves process memory state so false positives can be resumed seamlessly while preventing
/// malicious code from continuing execution, encrypting files, or exfiltrating data.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ProcessSuspendController
{
    private const uint ProcessSuspendResume = 0x0800;

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll", SetLastError = false)]
    private static extern int NtResumeProcess(IntPtr processHandle);

    private readonly ConcurrentDictionary<int, SuspendedProcessRecord> _suspended = new();

    public IReadOnlyList<SuspendedProcessRecord> GetSuspendedProcesses() =>
        _suspended.Values.OrderByDescending(s => s.SuspendedAtUtc).ToArray();

    public bool IsSuspendedBySentinel(int pid) => _suspended.ContainsKey(pid);

    public bool TrySuspend(
        int pid,
        string processName,
        string? executablePath,
        SignatureInfo? signature,
        bool isNameMasquerade,
        string reason,
        out string message)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            message = $"Refused to suspend protected PID {pid}.";
            return false;
        }

        // Core desktop & Spectra components can never be frozen unless masquerading
        string file = !string.IsNullOrWhiteSpace(executablePath)
            ? Path.GetFileName(executablePath)
            : (processName ?? string.Empty).Trim();

        if (!isNameMasquerade && ProtectedPrograms.DisallowedExecutionLockoutBinaries.Contains(file))
        {
            // Note: we only refuse core daemons/browsers/Spectra, NOT abused scripting engines handled cleanly
            bool isScriptHost = file.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
                                file.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
                                file.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase);
            if (!isScriptHost)
            {
                message = $"Protected binary '{file}' is shielded from suspension.";
                return false;
            }
        }
        else if (!isNameMasquerade &&
                 signature is { Status: SignatureStatus.Valid, IsOsBinary: true } &&
                 !(file.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("pwsh.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("mshta.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("wscript.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("cscript.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("certutil.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("regsvr32.exe", StringComparison.OrdinalIgnoreCase) ||
                   file.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase)))
        {
            message = $"Verified OS binary '{file}' is protected from suspension.";
            return false;
        }

        IntPtr handle = NativeMethods.OpenProcess(ProcessSuspendResume, false, pid);
        if (handle == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            message = $"Failed to open PID {pid} for suspend (Win32 error {err}).";
            return false;
        }

        try
        {
            int status = NtSuspendProcess(handle);
            if (status < 0)
            {
                message = $"NtSuspendProcess failed for PID {pid} (NTSTATUS 0x{status:X8}).";
                return false;
            }

            _suspended[pid] = new SuspendedProcessRecord(
                pid,
                string.IsNullOrWhiteSpace(processName) ? file : processName,
                executablePath,
                reason,
                DateTimeOffset.UtcNow);

            message = $"Process PID {pid} ({file}) suspended in place (reversible).";
            return true;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public bool TryResume(int pid, out string message)
    {
        if (pid <= 4)
        {
            message = "Invalid PID.";
            return false;
        }

        IntPtr handle = NativeMethods.OpenProcess(ProcessSuspendResume, false, pid);
        if (handle == IntPtr.Zero)
        {
            _suspended.TryRemove(pid, out _);
            message = $"Process PID {pid} is no longer running.";
            return false;
        }

        try
        {
            int status = NtResumeProcess(handle);
            _suspended.TryRemove(pid, out _);
            if (status < 0)
            {
                message = $"NtResumeProcess failed for PID {pid} (NTSTATUS 0x{status:X8}).";
                return false;
            }

            message = $"Process PID {pid} resumed successfully.";
            return true;
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public bool TryTerminate(int pid, out string message)
    {
        if (pid <= 4 || pid == Environment.ProcessId)
        {
            message = $"Refused to terminate protected PID {pid}.";
            return false;
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            string name = proc.ProcessName;
            proc.Kill(entireProcessTree: true);
            _suspended.TryRemove(pid, out _);
            message = $"Terminated process tree for '{name}' (PID {pid}).";
            return true;
        }
        catch (ArgumentException)
        {
            _suspended.TryRemove(pid, out _);
            message = $"Process PID {pid} already exited.";
            return true;
        }
        catch (Exception ex)
        {
            message = $"Failed to terminate PID {pid}: {ex.Message}";
            return false;
        }
    }

    public int ResumeAll()
    {
        int resumed = 0;
        foreach (int pid in _suspended.Keys.ToArray())
        {
            if (TryResume(pid, out _))
                resumed++;
        }
        return resumed;
    }
}
