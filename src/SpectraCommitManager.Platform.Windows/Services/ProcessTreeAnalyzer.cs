using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Platform.Windows.Native;
using static SpectraCommitManager.Platform.Windows.Native.NativeCommitMethods;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Read-only pure Win32 process tree & role builder using CreateToolhelp32Snapshot +
/// NtQueryInformationProcess (ProcessCommandLineInformation) with PEB ReadProcessMemory fallback.
/// Zero WMI dependency.
/// </summary>
public sealed class ProcessTreeAnalyzer : IProcessTreeProvider
{
    private const double Mb = 1024.0 * 1024.0;
    private readonly ProfileCatalog _profiles;

    public ProcessTreeAnalyzer(ProfileCatalog? profiles = null)
    {
        _profiles = profiles ?? new ProfileCatalog();
    }

    public IReadOnlyList<ProcessWorkerNode> Snapshot(IReadOnlyCollection<string>? processNames = null)
    {
        HashSet<string>? filter = processNames is { Count: > 0 }
            ? new HashSet<string>(processNames.Select(SafetyRules.NormalizeName), StringComparer.OrdinalIgnoreCase)
            : null;

        var rawEntries = EnumerateToolhelp();
        var startByPid = new Dictionary<int, DateTime>(rawEntries.Count);
        var nameByPid = new Dictionary<int, string>(rawEntries.Count);
        var built = new List<ProcessWorkerNode>(rawEntries.Count);

        foreach ((int pid, int ppid, string exeName) in rawEntries)
        {
            string normalizedName = SafetyRules.NormalizeName(exeName);
            if (filter is not null && !filter.Contains(normalizedName))
            {
                continue;
            }

            ProcessWorkerNode node = BuildNode(pid, ppid, normalizedName);
            built.Add(node);
            if (node.StartTimeUtc != DateTime.MinValue)
            {
                startByPid[pid] = node.StartTimeUtc;
            }
            if (pid > 4)
            {
                nameByPid[pid] = node.ProcessName;
            }
        }

        // Second pass: determine ParentIsAlive (guarding against recycled parent PIDs)
        // and classify generic same-name child workers as Other rather than duplicate RootHosts.
        var finalNodes = new List<ProcessWorkerNode>(built.Count);
        foreach (ProcessWorkerNode node in built)
        {
            bool parentAlive = node.ParentProcessId > 4
                               && startByPid.TryGetValue(node.ParentProcessId, out DateTime parentStart)
                               && (node.StartTimeUtc == DateTime.MinValue || parentStart <= node.StartTimeUtc.AddSeconds(2));

            bool isSameNameGenericChild = parentAlive
                                          && node.Role == WorkerRole.RootHost
                                          && !node.IsSystemProtected
                                          && !node.IsAntiCheat
                                          && !node.AccessDenied
                                          && nameByPid.TryGetValue(node.ParentProcessId, out string? parentName)
                                          && string.Equals(parentName, node.ProcessName, StringComparison.OrdinalIgnoreCase);

            finalNodes.Add(isSameNameGenericChild
                ? node with
                {
                    ParentIsAlive = true,
                    Role = WorkerRole.Other,
                    RecycleNote = "Child worker of same-name parent (non-Chromium/Gecko): never auto-recycled.",
                }
                : node with { ParentIsAlive = parentAlive });
        }

        return finalNodes;
    }

    public bool TryReadProcessSnapshot(int processId, out ProcessWorkerNode? node)
    {
        node = null;
        if (processId <= 4) return false;

        foreach ((int pid, int ppid, string exeName) in EnumerateToolhelp())
        {
            if (pid == processId)
            {
                node = BuildNode(pid, ppid, SafetyRules.NormalizeName(exeName));
                return true;
            }
        }

        return false;
    }

    private static unsafe List<(int Pid, int ParentPid, string ExeName)> EnumerateToolhelp()
    {
        var list = new List<(int, int, string)>(256);
        using SafeSnapshotHandle? snap = ProcessHandles.OpenProcessSnapshot(out _);
        if (snap is null) return list;

        var pe = new PROCESSENTRY32W
        {
            dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>(),
        };

        if (!Process32First(snap.DangerousGetHandle(), ref pe)) return list;

        do
        {
            int pid = (int)pe.th32ProcessID;
            int ppid = (int)pe.th32ParentProcessID;
            string name = new(pe.szExeFile);
            list.Add((pid, ppid, name));
        }
        while (Process32Next(snap.DangerousGetHandle(), ref pe));

        return list;
    }

    private ProcessWorkerNode BuildNode(int pid, int ppid, string normalizedName)
    {
        bool isProtected = SafetyRules.IsProtectedName(normalizedName);
        bool isAntiCheat = SafetyRules.IsAntiCheat(normalizedName);
        string profileId = _profiles.ResolveProfile(normalizedName).Id;

        if (pid <= 4)
        {
            return new ProcessWorkerNode
            {
                ProcessId = pid,
                ParentProcessId = ppid,
                ProcessName = normalizedName,
                ProfileId = profileId,
                Role = WorkerRole.RootHost,
                IsSystemProtected = true,
                IsProtectedFromRecycle = true,
                RecycleNote = "Protected OS kernel / idle pseudo-process.",
            };
        }

        string exePath = string.Empty;
        DateTime startTimeUtc = DateTime.MinValue;
        double cpuSeconds = 0;
        double wsMb = 0;
        double privateMb = 0;
        string cmdLine = string.Empty;
        bool accessDenied = false;

        using SafeProcessHandle? limitedHandle = ProcessHandles.Open(pid, PROCESS_QUERY_LIMITED_INFORMATION, out int err);
        if (limitedHandle is null)
        {
            accessDenied = err == 5;
        }
        else
        {
            exePath = TryQueryExePath(limitedHandle);
            TryReadTimes(limitedHandle, out startTimeUtc, out cpuSeconds);
            TryReadMemoryCounters(limitedHandle, out wsMb, out privateMb);

            // Infoclass 60 works with PROCESS_QUERY_LIMITED_INFORMATION on modern Windows
            if (!TryReadCommandLineViaNtQuery(limitedHandle, out cmdLine) && !isProtected && !isAntiCheat)
            {
                // Fallback to PEB read if elevated VM_READ is allowed
                using SafeProcessHandle? vmHandle = ProcessHandles.Open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, out _);
                if (vmHandle is not null)
                {
                    TryReadCommandLineViaPeb(vmHandle, out cmdLine);
                }
            }
        }

        WorkerRole role = accessDenied ? WorkerRole.Unknown : ChromiumRoleClassifier.Classify(cmdLine);
        string subType = ChromiumRoleClassifier.GetUtilitySubType(cmdLine) ?? string.Empty;
        RecycleDecision decision = SafetyRules.EvaluateRecycle(role, normalizedName, subType, accessDenied);

        return new ProcessWorkerNode
        {
            ProcessId = pid,
            ParentProcessId = ppid,
            ProcessName = normalizedName,
            StartTimeUtc = startTimeUtc,
            ExecutablePath = exePath,
            Role = role,
            UtilitySubType = subType,
            ProfileId = profileId,
            CommandLine = cmdLine,
            WorkingSetMb = Math.Round(wsMb, 2),
            PrivateCommitMb = Math.Round(privateMb, 2),
            CpuSeconds = Math.Round(cpuSeconds, 2),
            AccessDenied = accessDenied,
            IsSystemProtected = isProtected,
            IsAntiCheat = isAntiCheat,
            IsProtectedFromRecycle = !decision.Allowed,
            IsManualOnlyRecycle = decision.ManualOnly,
            RecycleNote = decision.Reason,
        };
    }

    private static unsafe string TryQueryExePath(SafeProcessHandle handle)
    {
        Span<char> buf = stackalloc char[1024];
        uint len = (uint)buf.Length;
        fixed (char* p = buf)
        {
            if (QueryFullProcessImageName(handle, 0, p, ref len) && len > 0)
            {
                return new string(buf[..(int)len]);
            }
        }
        return string.Empty;
    }

    private static void TryReadTimes(SafeProcessHandle handle, out DateTime startTimeUtc, out double cpuSeconds)
    {
        if (GetProcessTimes(handle, out FILETIME create, out _, out FILETIME kernel, out FILETIME user))
        {
            long ft = create.ToInt64();
            startTimeUtc = ft > 0 ? DateTime.FromFileTimeUtc(ft) : DateTime.MinValue;
            cpuSeconds = (kernel.ToInt64() + user.ToInt64()) / 10_000_000.0;
        }
        else
        {
            startTimeUtc = DateTime.MinValue;
            cpuSeconds = 0;
        }
    }

    private static void TryReadMemoryCounters(SafeProcessHandle handle, out double workingSetMb, out double privateCommitMb)
    {
        var pmc = new PROCESS_MEMORY_COUNTERS_EX
        {
            cb = (uint)Marshal.SizeOf<PROCESS_MEMORY_COUNTERS_EX>(),
        };

        if (GetProcessMemoryInfo(handle, out pmc, pmc.cb))
        {
            workingSetMb = pmc.WorkingSetSize / Mb;
            privateCommitMb = pmc.PrivateUsage / Mb;
        }
        else
        {
            workingSetMb = 0;
            privateCommitMb = 0;
        }
    }

    private static unsafe bool TryReadCommandLineViaNtQuery(SafeProcessHandle handle, out string commandLine)
    {
        commandLine = string.Empty;
        uint bufSize = 4096;
        for (int attempt = 0; attempt < 2; attempt++)
        {
            byte[] buf = new byte[bufSize];
            fixed (byte* pBuf = buf)
            {
                int status = NtQueryInformationProcess(handle, ProcessCommandLineInformation, pBuf, bufSize, out uint needed);
                if (status == 0)
                {
                    var us = *(UNICODE_STRING*)pBuf;
                    if (us.Length == 0 || us.Buffer == 0)
                    {
                        commandLine = string.Empty;
                        return true;
                    }

                    long offset = us.Buffer - (nint)pBuf;
                    if (offset >= 0 && offset + us.Length <= buf.Length)
                    {
                        commandLine = Encoding.Unicode.GetString(buf, (int)offset, us.Length);
                        return true;
                    }

                    return false;
                }

                // STATUS_INFO_LENGTH_MISMATCH (0xC0000004) or STATUS_BUFFER_TOO_SMALL (0xC0000023)
                if ((status == unchecked((int)0xC0000004) || status == unchecked((int)0xC0000023)) && needed > bufSize && needed <= 131072)
                {
                    bufSize = needed + 64;
                    continue;
                }

                return false;
            }
        }

        return false;
    }

    private static unsafe bool TryReadCommandLineViaPeb(SafeProcessHandle vmHandle, out string commandLine)
    {
        commandLine = string.Empty;
        if (!Environment.Is64BitProcess) return false;

        PROCESS_BASIC_INFORMATION pbi;
        int status = NtQueryInformationProcess(vmHandle, ProcessBasicInformation, &pbi, (uint)sizeof(PROCESS_BASIC_INFORMATION), out _);
        if (status != 0 || pbi.PebBaseAddress == 0) return false;

        // 64-bit PEB -> ProcessParameters at offset 0x20; RTL_USER_PROCESS_PARAMETERS.CommandLine at offset 0x70
        nuint procParamsPtr = 0;
        if (!ReadProcessMemory(vmHandle, pbi.PebBaseAddress + 0x20, (byte*)&procParamsPtr, 8, out nuint read1) || read1 != 8 || procParamsPtr == 0)
        {
            return false;
        }

        UNICODE_STRING cmdUs;
        if (!ReadProcessMemory(vmHandle, procParamsPtr + 0x70, (byte*)&cmdUs, (nuint)sizeof(UNICODE_STRING), out nuint read2) ||
            read2 != (nuint)sizeof(UNICODE_STRING) || cmdUs.Length == 0 || cmdUs.Length > 32768 || cmdUs.Buffer == 0)
        {
            return false;
        }

        byte[] strBytes = new byte[cmdUs.Length];
        fixed (byte* pStr = strBytes)
        {
            if (!ReadProcessMemory(vmHandle, (nuint)cmdUs.Buffer, pStr, cmdUs.Length, out nuint read3) || read3 != cmdUs.Length)
            {
                return false;
            }
        }

        commandLine = Encoding.Unicode.GetString(strBytes);
        return true;
    }
}
