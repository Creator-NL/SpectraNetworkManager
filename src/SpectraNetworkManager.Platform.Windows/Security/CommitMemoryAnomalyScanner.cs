using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Platform.Windows.Security;

/// <summary>
/// Integrates SpectraCommitManager virtual-memory forensics directly into SpectraNetworkManager.
/// Uses Win32 VirtualQueryEx to spot unbacked MEM_PRIVATE + PAGE_EXECUTE_* (RWX/RX) allocations
/// (characteristic of shellcode injection / process hollowing) while distinguishing legitimate JIT runtimes,
/// and correlates live telemetry from %LocalAppData%\SpectraCommitManager when present.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CommitMemoryAnomalyScanner
{
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint MemMapped = 0x40000;
    private const uint MemImage = 0x1000000;

    private const uint PageExecute = 0x10;
    private const uint PageExecuteRead = 0x20;
    private const uint PageExecuteReadWrite = 0x40;
    private const uint PageExecuteWriteCopy = 0x80;

    private const uint ProcessQueryInformation = 0x0400;
    private const uint ProcessVmRead = 0x0010;

    private static readonly HashSet<string> KnownJitProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe",
        "opera.exe", "vivaldi.exe", "code.exe", "antigravity.exe", "discord.exe",
        "spotify.exe", "steamwebhelper.exe", "electron.exe", "node.exe",
        "dotnet.exe", "devenv.exe", "msbuild.exe", "java.exe", "javaw.exe",
        "powershell.exe", "pwsh.exe", "ngentask.exe", "ngen.exe", "mscorsvw.exe", "taskhostw.exe",
        "spectranetworkmanager.exe", "spectranetworkmanager.engine.exe",
        "spectranetworkmanager.browserhost.exe",
        "spectracommitmanager.app.exe", "spectracommitmanager.probe.exe",
        "spectragravity.app.exe", "spectragravity.exe", "spectragravity.server.exe",
        "language_server.exe", "language_server_windows_x64.exe",
        "testhost.exe", "vstest.console.exe",
        "robloxplayerbeta.exe", "robloxstudiobeta.exe", "robloxcrashhandler.exe",
        "teams.exe", "ms-teams.exe", "slack.exe", "obs64.exe"
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public UIntPtr BaseAddress;
        public UIntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(
        IntPtr hProcess,
        UIntPtr lpAddress,
        out MEMORY_BASIC_INFORMATION lpBuffer,
        UIntPtr dwLength);

    private readonly object _cacheSync = new();
    private DateTimeOffset _lastBridgeReadUtc = DateTimeOffset.MinValue;
    private Dictionary<string, (double PeakLeakRate, string Note)> _commitManagerNotes = new(StringComparer.OrdinalIgnoreCase);

    public ProcessMemoryAnomalySnapshot InspectProcess(int pid, string processName, string? executablePath = null)
    {
        string safeName = string.IsNullOrWhiteSpace(processName)
            ? (Path.GetFileName(executablePath) ?? $"PID {pid}")
            : processName.Trim();

        bool isKnownJit = IsKnownJitRuntime(safeName, executablePath);
        var bridge = GetCommitManagerObservation(safeName);

        if (pid <= 4)
        {
            return new ProcessMemoryAnomalySnapshot
            {
                Pid = pid,
                ProcessName = safeName,
                ScanSucceeded = false,
                IsKnownJitProcess = isKnownJit,
                ErrorMessage = "Kernel/system PID skipped."
            };
        }

        IntPtr handle = NativeMethods.OpenProcess(ProcessQueryInformation | ProcessVmRead, false, pid);
        if (handle == IntPtr.Zero)
        {
            // Retry with query-only right so Protected/PPL processes still surrender MBI regions cleanly when permitted
            handle = NativeMethods.OpenProcess(ProcessQueryInformation, false, pid);
        }

        if (handle == IntPtr.Zero)
        {
            return new ProcessMemoryAnomalySnapshot
            {
                Pid = pid,
                ProcessName = safeName,
                ScanSucceeded = false,
                IsKnownJitProcess = isKnownJit,
                CommitManagerLeakAlertActive = bridge.HasLeakAlert,
                CommitManagerLeakMbPerHour = bridge.LeakMbPerHour,
                CommitManagerNote = bridge.Note,
                ErrorMessage = $"OpenProcess denied (Win32 error {Marshal.GetLastWin32Error()})."
            };
        }

        try
        {
            ulong privateBytes = 0;
            ulong mappedBytes = 0;
            ulong imageBytes = 0;
            ulong rwxPrivateBytes = 0;
            int privateCount = 0;
            int privateExecCount = 0;
            int privateRwxCount = 0;

            nuint addr = 0;
            nuint mbiSize = (nuint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            const int MaxRegions = 25000;

            for (int iter = 0; iter < MaxRegions; iter++)
            {
                UIntPtr queried = VirtualQueryEx(handle, addr, out MEMORY_BASIC_INFORMATION mbi, mbiSize);
                if (queried == UIntPtr.Zero)
                    break;

                ulong size = mbi.RegionSize;
                if (size == 0)
                    break;

                if (mbi.State == MemCommit)
                {
                    if (mbi.Type == MemPrivate)
                    {
                        privateBytes += size;
                        privateCount++;

                        uint prot = mbi.Protect & 0xFF;
                        bool isExec = (prot & (PageExecute | PageExecuteRead | PageExecuteReadWrite | PageExecuteWriteCopy)) != 0;
                        bool isRwx = (prot & (PageExecuteReadWrite | PageExecuteWriteCopy)) != 0;

                        if (isExec)
                        {
                            privateExecCount++;
                        }

                        if (isRwx)
                        {
                            privateRwxCount++;
                            rwxPrivateBytes += size;
                        }
                    }
                    else if (mbi.Type == MemMapped)
                    {
                        mappedBytes += size;
                    }
                    else if (mbi.Type == MemImage)
                    {
                        imageBytes += size;
                    }
                }

                nuint next = (nuint)mbi.BaseAddress + (nuint)mbi.RegionSize;
                if (next <= addr)
                    break;
                addr = next;
            }

            bool isStandardInstallPath = SpectraNetworkManager.Core.Ai.GatekeeperSentinelEngine.IsStandardInstallDirectory(executablePath);

            // Real RWX (writable + executable) is always flagged outside known JIT engines.
            // Pure read-only Private RX (privateRwxCount == 0) inside standard OS/application folders
            // (\Windows\, \Program Files\, \WindowsApps\ UWP/WinUI XAML W^X) is standard codegen and must not raise false RWX/80+ alerts.
            bool hasUnbackedExec = privateRwxCount > 0 || (!isStandardInstallPath && privateExecCount >= 2);
            const double Mb = 1024.0 * 1024.0;

            return new ProcessMemoryAnomalySnapshot
            {
                Pid = pid,
                ProcessName = safeName,
                ScanSucceeded = true,
                PrivateCommitMb = Math.Round(privateBytes / Mb, 2),
                HotResidentPrivateMb = 0,
                MappedCommitMb = Math.Round(mappedBytes / Mb, 2),
                ImageCommitMb = Math.Round(imageBytes / Mb, 2),
                PrivateRegionCount = privateCount,
                PrivateExecutableRegionCount = privateExecCount,
                PrivateRwxRegionCount = privateRwxCount,
                PrivateRwxMb = Math.Round(rwxPrivateBytes / Mb, 2),
                HasUnbackedPrivateExecutableMemory = hasUnbackedExec,
                IsKnownJitProcess = isKnownJit,
                CommitManagerLeakAlertActive = bridge.HasLeakAlert,
                CommitManagerLeakMbPerHour = bridge.LeakMbPerHour,
                CommitManagerNote = bridge.Note
            };
        }
        catch (Exception ex)
        {
            return new ProcessMemoryAnomalySnapshot
            {
                Pid = pid,
                ProcessName = safeName,
                ScanSucceeded = false,
                IsKnownJitProcess = isKnownJit,
                CommitManagerLeakAlertActive = bridge.HasLeakAlert,
                CommitManagerLeakMbPerHour = bridge.LeakMbPerHour,
                CommitManagerNote = bridge.Note,
                ErrorMessage = ex.Message
            };
        }
        finally
        {
            NativeMethods.CloseHandle(handle);
        }
    }

    public static bool IsKnownJitRuntime(string? processName, string? executablePath)
    {
        string file = !string.IsNullOrWhiteSpace(processName)
            ? Path.GetFileName(processName.Trim())
            : (!string.IsNullOrWhiteSpace(executablePath) ? Path.GetFileName(executablePath.Trim()) : string.Empty);

        if (string.IsNullOrWhiteSpace(file))
            return false;

        if (!file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            file += ".exe";

        if (KnownJitProcessNames.Contains(file))
            return true;

        // .NET Framework / Core / Electron / Spectra suite binaries and Roblox/IDE JIT hosts
        if (string.IsNullOrWhiteSpace(executablePath))
            return false;

        if (executablePath.Contains(@"\dotnet\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\Microsoft.NET\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\Microsoft Visual Studio\", StringComparison.OrdinalIgnoreCase) ||
            executablePath.Contains(@"\AppData\Local\Roblox\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string baseDir = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        return !string.IsNullOrWhiteSpace(baseDir) &&
               executablePath.StartsWith(baseDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private (bool HasLeakAlert, double LeakMbPerHour, string? Note) GetCommitManagerObservation(string processName)
    {
        try
        {
            var now = DateTimeOffset.UtcNow;
            lock (_cacheSync)
            {
                if (now - _lastBridgeReadUtc > TimeSpan.FromSeconds(15))
                {
                    _lastBridgeReadUtc = now;
                    _commitManagerNotes = LoadCommitManagerBridgeNotes();
                }

                string key = Path.GetFileNameWithoutExtension(processName);
                if (_commitManagerNotes.TryGetValue(key, out var item))
                {
                    return (item.PeakLeakRate >= 80.0, item.PeakLeakRate, item.Note);
                }

                if (_commitManagerNotes.TryGetValue(processName, out var exact))
                {
                    return (exact.PeakLeakRate >= 80.0, exact.PeakLeakRate, exact.Note);
                }
            }
        }
        catch { }

        return (false, 0, null);
    }

    private static Dictionary<string, (double PeakLeakRate, string Note)> LoadCommitManagerBridgeNotes()
    {
        var map = new Dictionary<string, (double, string)>(StringComparer.OrdinalIgnoreCase);
        string cmDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SpectraCommitManager");

        if (!Directory.Exists(cmDir))
            return map;

        string obsPath = Path.Combine(cmDir, "observations.json");
        if (File.Exists(obsPath))
        {
            try
            {
                using var stream = File.OpenRead(obsPath);
                using var doc = JsonDocument.Parse(stream);
                if (doc.RootElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in doc.RootElement.EnumerateArray())
                    {
                        string? name = el.TryGetProperty("ProcessName", out var p) ? p.GetString()
                                     : (el.TryGetProperty("processName", out var p2) ? p2.GetString() : null);
                        if (string.IsNullOrWhiteSpace(name)) continue;

                        double peakMb = el.TryGetProperty("PeakPrivateCommitMb", out var pm) && pm.TryGetDouble(out var pmVal) ? pmVal : 0;
                        int samples = el.TryGetProperty("SampleCount", out var sc) && sc.TryGetInt32(out var scVal) ? scVal : 0;
                        map[name] = (0, $"CommitManager baseline: peak {peakMb:F0} MB ({samples} samples)");
                    }
                }
            }
            catch { }
        }

        string logPath = Path.Combine(cmDir, "action-log.jsonl");
        if (File.Exists(logPath))
        {
            try
            {
                // Tail last 150 lines without locking writer
                using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs);
                var lines = new Queue<string>(155);
                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    if (lines.Count >= 150) lines.Dequeue();
                    lines.Enqueue(line);
                }

                foreach (var entryLine in lines)
                {
                    if (string.IsNullOrWhiteSpace(entryLine)) continue;
                    using var entryDoc = JsonDocument.Parse(entryLine);
                    var root = entryDoc.RootElement;
                    string? proc = root.TryGetProperty("ProcessName", out var pProp) ? pProp.GetString() : null;
                    if (string.IsNullOrWhiteSpace(proc)) continue;

                    string msg = root.TryGetProperty("Message", out var mProp) ? (mProp.GetString() ?? string.Empty) : string.Empty;
                    bool isLeak = msg.Contains("leak", StringComparison.OrdinalIgnoreCase) ||
                                  msg.Contains("spike", StringComparison.OrdinalIgnoreCase);

                    if (isLeak)
                    {
                        map[proc] = (120.0, $"CommitManager recent alert: {msg}");
                    }
                }
            }
            catch { }
        }

        return map;
    }
}
