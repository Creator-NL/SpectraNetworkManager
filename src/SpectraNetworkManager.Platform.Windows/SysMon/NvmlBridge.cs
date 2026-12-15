using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace SpectraNetworkManager.Platform.Windows.SysMon;

[SupportedOSPlatform("windows")]
internal sealed class NvmlBridge : IDisposable
{
    private static readonly Lazy<NvmlBridge> _instance = new(() => new NvmlBridge());
    public static NvmlBridge Instance => _instance.Value;

    private IntPtr _hModule = IntPtr.Zero;
    private bool _initialized;
    private readonly object _lock = new();

    private NvmlInitDelegate? _nvmlInit;
    private NvmlShutdownDelegate? _nvmlShutdown;
    private NvmlGetCountDelegate? _nvmlGetCount;
    private NvmlGetHandleDelegate? _nvmlGetHandle;
    private NvmlGetNameDelegate? _nvmlGetName;
    private NvmlGetMemoryDelegate? _nvmlGetMemory;
    private NvmlGetUtilDelegate? _nvmlGetUtil;
    private NvmlGetTempDelegate? _nvmlGetTemp;
    private NvmlGetProcessesDelegate? _nvmlGetGraphicsProcesses;
    private NvmlGetProcessesDelegate? _nvmlGetComputeProcesses;

    [StructLayout(LayoutKind.Sequential)]
    public struct NvmlMemory
    {
        public ulong Total;
        public ulong Free;
        public ulong Used;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct NvmlUtilization
    {
        public uint Gpu;
        public uint Memory;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct NvmlProcessInfo
    {
        public uint Pid;
        public ulong UsedGpuMemory;
        public uint GpuInstanceId;
        public uint ComputeInstanceId;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlInitDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlShutdownDelegate();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetCountDelegate(out uint count);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetHandleDelegate(uint index, out IntPtr device);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetNameDelegate(IntPtr device, StringBuilder name, uint length);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetMemoryDelegate(IntPtr device, out NvmlMemory memory);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetUtilDelegate(IntPtr device, out NvmlUtilization util);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetTempDelegate(IntPtr device, int sensorType, out uint temp);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int NvmlGetProcessesDelegate(IntPtr device, ref uint infoCount, [In, Out] NvmlProcessInfo[] infos);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "LoadLibraryW")]
    private static extern IntPtr LoadLibrary(string lpFileName);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi, BestFitMapping = false, ThrowOnUnmappableChar = true, ExactSpelling = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, [MarshalAs(UnmanagedType.LPStr)] string procName);

    public sealed record GpuTelemetryData
    {
        public string ModelName { get; init; } = string.Empty;
        public ulong TotalBytes { get; init; }
        public ulong UsedBytes { get; init; }
        public ulong FreeBytes { get; init; }
        public uint? TemperatureCelsius { get; init; }
        public uint? GpuUtilizationPercent { get; init; }
        public uint? MemoryUtilizationPercent { get; init; }
        public HashSet<int> ActiveGpuProcessIds { get; init; } = new();
        public Dictionary<int, ulong> ProcessUsedBytes { get; init; } = new();
    }

    public bool IsAvailable
    {
        get
        {
            EnsureInitialized();
            return _initialized;
        }
    }

    private void EnsureInitialized()
    {
        if (_initialized || _hModule != IntPtr.Zero) return;

        lock (_lock)
        {
            if (_initialized || _hModule != IntPtr.Zero) return;

            try
            {
                _hModule = LoadLibrary("nvml.dll");
                if (_hModule == IntPtr.Zero) return;

                var pInit = GetProcAddress(_hModule, "nvmlInit_v2");
                if (pInit == IntPtr.Zero) pInit = GetProcAddress(_hModule, "nvmlInit");

                var pShutdown = GetProcAddress(_hModule, "nvmlShutdown");
                var pGetCount = GetProcAddress(_hModule, "nvmlDeviceGetCount_v2");
                if (pGetCount == IntPtr.Zero) pGetCount = GetProcAddress(_hModule, "nvmlDeviceGetCount");

                var pGetHandle = GetProcAddress(_hModule, "nvmlDeviceGetHandleByIndex_v2");
                if (pGetHandle == IntPtr.Zero) pGetHandle = GetProcAddress(_hModule, "nvmlDeviceGetHandleByIndex");

                var pGetName = GetProcAddress(_hModule, "nvmlDeviceGetName");
                var pGetMemory = GetProcAddress(_hModule, "nvmlDeviceGetMemoryInfo");
                var pGetUtil = GetProcAddress(_hModule, "nvmlDeviceGetUtilizationRates");
                var pGetTemp = GetProcAddress(_hModule, "nvmlDeviceGetTemperature");

                var pGetGraphics = GetProcAddress(_hModule, "nvmlDeviceGetGraphicsRunningProcesses_v2");
                if (pGetGraphics == IntPtr.Zero) pGetGraphics = GetProcAddress(_hModule, "nvmlDeviceGetGraphicsRunningProcesses");

                var pGetCompute = GetProcAddress(_hModule, "nvmlDeviceGetComputeRunningProcesses_v2");
                if (pGetCompute == IntPtr.Zero) pGetCompute = GetProcAddress(_hModule, "nvmlDeviceGetComputeRunningProcesses");

                if (pInit == IntPtr.Zero || pGetMemory == IntPtr.Zero || pGetHandle == IntPtr.Zero)
                {
                    return;
                }

                _nvmlInit = Marshal.GetDelegateForFunctionPointer<NvmlInitDelegate>(pInit);
                if (pShutdown != IntPtr.Zero) _nvmlShutdown = Marshal.GetDelegateForFunctionPointer<NvmlShutdownDelegate>(pShutdown);
                if (pGetCount != IntPtr.Zero) _nvmlGetCount = Marshal.GetDelegateForFunctionPointer<NvmlGetCountDelegate>(pGetCount);
                _nvmlGetHandle = Marshal.GetDelegateForFunctionPointer<NvmlGetHandleDelegate>(pGetHandle);
                if (pGetName != IntPtr.Zero) _nvmlGetName = Marshal.GetDelegateForFunctionPointer<NvmlGetNameDelegate>(pGetName);
                _nvmlGetMemory = Marshal.GetDelegateForFunctionPointer<NvmlGetMemoryDelegate>(pGetMemory);
                if (pGetUtil != IntPtr.Zero) _nvmlGetUtil = Marshal.GetDelegateForFunctionPointer<NvmlGetUtilDelegate>(pGetUtil);
                if (pGetTemp != IntPtr.Zero) _nvmlGetTemp = Marshal.GetDelegateForFunctionPointer<NvmlGetTempDelegate>(pGetTemp);
                if (pGetGraphics != IntPtr.Zero) _nvmlGetGraphicsProcesses = Marshal.GetDelegateForFunctionPointer<NvmlGetProcessesDelegate>(pGetGraphics);
                if (pGetCompute != IntPtr.Zero) _nvmlGetComputeProcesses = Marshal.GetDelegateForFunctionPointer<NvmlGetProcessesDelegate>(pGetCompute);

                int ret = _nvmlInit();
                if (ret == 0) // NVML_SUCCESS
                {
                    _initialized = true;
                }
            }
            catch
            {
                _initialized = false;
            }
        }
    }

    public bool TryGetTelemetry(out GpuTelemetryData? telemetry)
    {
        telemetry = null;
        EnsureInitialized();
        if (!_initialized || _nvmlGetHandle == null || _nvmlGetMemory == null) return false;

        lock (_lock)
        {
            try
            {
                if (_nvmlGetHandle(0, out var device) != 0) return false;

                string name = "NVIDIA GPU";
                if (_nvmlGetName != null)
                {
                    var sb = new StringBuilder(128);
                    if (_nvmlGetName(device, sb, 128) == 0)
                    {
                        name = sb.ToString();
                    }
                }

                if (_nvmlGetMemory(device, out var mem) != 0) return false;

                uint? tempVal = null;
                if (_nvmlGetTemp != null && _nvmlGetTemp(device, 0, out uint temp) == 0)
                {
                    tempVal = temp;
                }

                uint? gpuUtil = null;
                uint? memUtil = null;
                if (_nvmlGetUtil != null && _nvmlGetUtil(device, out var util) == 0)
                {
                    gpuUtil = util.Gpu;
                    memUtil = util.Memory;
                }

                var activePids = new HashSet<int>();
                var processUsedBytes = new Dictionary<int, ulong>();
                void CollectNvmlProcesses(NvmlGetProcessesDelegate? getter)
                {
                    if (getter == null) return;
                    uint count = 128;
                    var procs = new NvmlProcessInfo[count];
                    if (getter(device, ref count, procs) == 0)
                    {
                        for (int i = 0; i < count; i++)
                        {
                            if (procs[i].Pid > 0 && procs[i].Pid < 1_000_000)
                            {
                                int pid = (int)procs[i].Pid;
                                activePids.Add(pid);
                                ulong usedMem = procs[i].UsedGpuMemory;
                                if (usedMem != ulong.MaxValue && usedMem > 0)
                                {
                                    processUsedBytes[pid] = processUsedBytes.TryGetValue(pid, out ulong prev)
                                        ? Math.Max(prev, usedMem)
                                        : usedMem;
                                }
                            }
                        }
                    }
                }

                CollectNvmlProcesses(_nvmlGetGraphicsProcesses);
                CollectNvmlProcesses(_nvmlGetComputeProcesses);

                telemetry = new GpuTelemetryData
                {
                    ModelName = name,
                    TotalBytes = mem.Total,
                    UsedBytes = mem.Used,
                    FreeBytes = mem.Free,
                    TemperatureCelsius = tempVal,
                    GpuUtilizationPercent = gpuUtil,
                    MemoryUtilizationPercent = memUtil,
                    ActiveGpuProcessIds = activePids,
                    ProcessUsedBytes = processUsedBytes
                };
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_initialized && _nvmlShutdown != null)
            {
                try { _nvmlShutdown(); } catch { }
                _initialized = false;
            }
        }
    }
}
