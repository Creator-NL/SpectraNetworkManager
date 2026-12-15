using System.Diagnostics;
using System.Runtime.InteropServices;
using SpectraGravity.Core.Models;

namespace SpectraGravity.Engine.Llama;

public class LlamaProcessManager : IDisposable
{
    private Process? _process;
    private IntPtr _jobHandle = IntPtr.Zero;
    private readonly object _lock = new();
    private string? _currentModelPath;
    private int _currentGpuLayers = 99;
    private int _currentContextLength = 8192;
    private readonly int _serverPort;

    public int ServerPort => _serverPort;
    public bool IsRunning => _process != null && !_process.HasExited;
    public string? CurrentModelPath => _currentModelPath;
    public int CurrentGpuLayers => _currentGpuLayers;
    public string OffloadedLayersReport { get; private set; } = "All Layers";
    public int CurrentContextLength => _currentContextLength;

    public event Action<string>? OnLog;

    public LlamaProcessManager(int internalPort = 58231)
    {
        _serverPort = internalPort;
        InitializeJobObject();
        KillOrphanedLlamaProcesses();
    }

    private void InitializeJobObject()
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;
        try
        {
            _jobHandle = CreateJobObject(IntPtr.Zero, null);
            if (_jobHandle != IntPtr.Zero)
            {
                var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
                {
                    BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                    {
                        LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                    }
                };
                int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
                IntPtr extendedInfoPtr = Marshal.AllocHGlobal(length);
                try
                {
                    Marshal.StructureToPtr(info, extendedInfoPtr, false);
                    SetInformationJobObject(_jobHandle, JobObjectExtendedLimitInformation, extendedInfoPtr, (uint)length);
                }
                finally
                {
                    Marshal.FreeHGlobal(extendedInfoPtr);
                }
            }
        }
        catch
        {
            // Ignore if OS restricts job object creation
        }
    }

    public void KillOrphanedLlamaProcesses()
    {
        try
        {
            var orphans = Process.GetProcessesByName("llama-server");
            foreach (var proc in orphans)
            {
                try
                {
                    if (_process != null && proc.Id == _process.Id) continue;
                    if (!proc.HasExited)
                    {
                        OnLog?.Invoke($"[CLEANUP] Terminating orphaned llama-server process (PID {proc.Id}) to free GPU VRAM...");
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(2000);
                    }
                }
                catch { }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch { }
    }

    public async Task<bool> StartAsync(string modelPath, int gpuLayers = 99, int contextLength = 8192, CancellationToken ct = default)
    {
        var primaryExe = FindLlamaServerExe();
        var ok = await StartProcessInternalAsync(primaryExe, modelPath, gpuLayers, contextLength, ct);
        if (!ok && gpuLayers > 0)
        {
            var cpuExe = FindCpuServerExe();
            if (cpuExe != null && !string.Equals(cpuExe, primaryExe, StringComparison.OrdinalIgnoreCase))
            {
                OnLog?.Invoke("[AUTO-FALLBACK] GPU runner initialization failed. Falling back to high-performance CPU runner...");
                ok = await StartProcessInternalAsync(cpuExe, modelPath, gpuLayers: 0, contextLength, ct);
            }
        }
        return ok;
    }

    private void ParseEngineLogForLayers(string line)
    {
        // Example line from llama.cpp: "load_tensors: offloaded 49/49 layers to GPU"
        var idx = line.IndexOf("offloaded ", StringComparison.OrdinalIgnoreCase);
        if (idx >= 0)
        {
            var sub = line[(idx + "offloaded ".Length)..];
            var layersIdx = sub.IndexOf(" layers", StringComparison.OrdinalIgnoreCase);
            if (layersIdx > 0)
            {
                var ratio = sub[..layersIdx].Trim();
                OffloadedLayersReport = $"{ratio} Layers (CUDA)";
            }
        }
    }

    private async Task<bool> StartProcessInternalAsync(string? exePath, string modelPath, int gpuLayers, int contextLength, CancellationToken ct)
    {
        Stop();

        if (!File.Exists(modelPath))
        {
            OnLog?.Invoke($"[ERROR] Model file not found: {modelPath}");
            return false;
        }

        if (exePath == null || !File.Exists(exePath))
        {
            OnLog?.Invoke("[ERROR] llama-server.exe binary not found. Please verify engine files.");
            return false;
        }

        _currentModelPath = modelPath;
        _currentGpuLayers = gpuLayers;
        _currentContextLength = contextLength;
        OffloadedLayersReport = gpuLayers > 0 ? $"{gpuLayers} Layers (CUDA)" : "0 Layers (CPU)";

        var args = gpuLayers > 0
            ? $"-m \"{modelPath}\" -ngl {gpuLayers} -c {contextLength} --port {_serverPort} --host 127.0.0.1 -fa on -ctk q8_0 -ctv q8_0"
            : $"-m \"{modelPath}\" -c {contextLength} --port {_serverPort} --host 127.0.0.1";

        OnLog?.Invoke($"[STARTING ENGINE] {Path.GetFileName(exePath)} with args: {args}");

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = args,
            WorkingDirectory = Path.GetDirectoryName(exePath),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        lock (_lock)
        {
            _process = new Process { StartInfo = psi, EnableRaisingEvents = true };

            _process.OutputDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    ParseEngineLogForLayers(e.Data);
                    OnLog?.Invoke(e.Data);
                }
            };

            _process.ErrorDataReceived += (_, e) =>
            {
                if (!string.IsNullOrEmpty(e.Data))
                {
                    ParseEngineLogForLayers(e.Data);
                    OnLog?.Invoke(e.Data);
                }
            };

            try
            {
                _process.Start();
                if (_jobHandle != IntPtr.Zero && RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                {
                    try { AssignProcessToJobObject(_jobHandle, _process.Handle); } catch { }
                }
                _process.BeginOutputReadLine();
                _process.BeginErrorReadLine();
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[CRITICAL] Failed to spawn llama-server: {ex.Message}");
                _process = null;
                return false;
            }
        }

        // Wait up to 90 seconds for health check (large 14B Q6_K models ~12GB can take 30-60s to read from disk on first load)
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        var healthUrl = $"http://127.0.0.1:{_serverPort}/health";

        for (int i = 0; i < 180; i++)
        {
            if (ct.IsCancellationRequested || !IsRunning)
            {
                Stop();
                return false;
            }

            try
            {
                var resp = await client.GetAsync(healthUrl, ct);
                if (resp.IsSuccessStatusCode)
                {
                    OnLog?.Invoke($"[ONLINE] Model loaded successfully: {Path.GetFileName(modelPath)} ({OffloadedLayersReport})");
                    return true;
                }
            }
            catch
            {
                // Process is still initializing model in VRAM
            }

            await Task.Delay(500, ct);
        }

        OnLog?.Invoke("[WARNING] Model initialization timed out after 90 seconds.");
        return IsRunning;
    }

    public void Stop()
    {
        lock (_lock)
        {
            if (_process != null)
            {
                try
                {
                    if (!_process.HasExited)
                    {
                        OnLog?.Invoke("[SHUTDOWN] Stopping local LLM engine...");
                        _process.Kill(entireProcessTree: true);
                        _process.WaitForExit(3000);
                    }
                }
                catch
                {
                }
                finally
                {
                    _process.Dispose();
                    _process = null;
                }
            }
            _currentModelPath = null;
        }
        KillOrphanedLlamaProcesses();
    }

    private static string? FindLlamaServerExe()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "Engine", "llama-server.exe"),
            Path.Combine(AppContext.BaseDirectory, "llama-server.exe")
        };

        foreach (var c in candidates)
        {
            if (File.Exists(c))
            {
                return c;
            }
        }

        return null;
    }

    private static string? FindCpuServerExe() => FindLlamaServerExe();

    public void Dispose()
    {
        Stop();
        if (_jobHandle != IntPtr.Zero)
        {
            try { CloseHandle(_jobHandle); } catch { }
            _jobHandle = IntPtr.Zero;
        }
        GC.SuppressFinalize(this);
    }

    // ─── Win32 Job Object P/Invoke (Guarantees child termination on parent exit) ───
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    private const int JobObjectExtendedLimitInformation = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll")]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
