namespace SpectraNetworkManager.Core.SysMon;

public interface ISysMonProvider
{
    CpuMetrics GetCpuMetrics();
    MemoryMetrics GetMemoryMetrics();
    VramMetrics GetVramMetrics();
    ProcessDetailedInfo GetProcessDetailedInfo(int processId, string processName);
    MemoryTweakStatus GetMemoryTweaks();
    bool SetMemoryTweak(string tweakName, bool enabled);
    MemoryPurgeResult TrimWorkingSets();
    MemoryPurgeResult TrimProcess(int processId);
    MemoryPurgeResult TrimProcessGroup(string processName);
    MemoryPurgeResult PurgeStandbyList();
    MemoryPurgeResult FlushModifiedPages();
    MemoryPurgeResult ReclaimGpuMemory();
}
