using SpectraNetworkManager.Core.SysMon;
using Xunit;

namespace SpectraNetworkManager.Tests;

public class SysMonTests
{
    [Fact]
    public void CpuMetrics_DefaultInitialization_SetsReasonableValues()
    {
        var cpu = new CpuMetrics
        {
            TotalCpuPercent = 14.5f,
            ProcessorName = "Test Processor",
            Architecture = "x64",
            LogicalCores = 16,
            PhysicalCores = 8,
            ProcessCount = 150,
            ThreadCount = 2000,
            HandleCount = 50000,
            TopProcesses = new List<ProcessCpuItem>
            {
                new() { ProcessId = 100, ProcessName = "test.exe", CpuPercent = 12.3f, WorkingSetMb = 450.0 }
            }
        };

        Assert.Equal(14.5f, cpu.TotalCpuPercent);
        Assert.Equal("Test Processor", cpu.ProcessorName);
        Assert.Equal("x64", cpu.Architecture);
        Assert.Equal(16, cpu.LogicalCores);
        Assert.Equal(8, cpu.PhysicalCores);
        Assert.Single(cpu.TopProcesses);
        Assert.Equal("test.exe", cpu.TopProcesses[0].ProcessName);
    }

    [Fact]
    public void MemoryMetrics_Initialization_CalculatesUsageCorrectly()
    {
        ulong total = 32UL * 1024 * 1024 * 1024; // 32 GB
        ulong avail = 16UL * 1024 * 1024 * 1024; // 16 GB
        ulong used = total - avail;
        float percent = (float)((double)used / total * 100.0);

        var mem = new MemoryMetrics
        {
            TotalPhysicalBytes = total,
            AvailablePhysicalBytes = avail,
            UsedPhysicalBytes = used,
            PhysicalUsedPercent = percent,
            StandbyCacheBytes = 8UL * 1024 * 1024 * 1024,
            TotalCommitLimitBytes = 36UL * 1024 * 1024 * 1024,
            CommittedBytes = 18UL * 1024 * 1024 * 1024,
            CommitUsedPercent = 50.0f
        };

        Assert.Equal(total, mem.TotalPhysicalBytes);
        Assert.Equal(avail, mem.AvailablePhysicalBytes);
        Assert.Equal(used, mem.UsedPhysicalBytes);
        Assert.Equal(50.0f, mem.PhysicalUsedPercent);
        Assert.Equal(8UL * 1024 * 1024 * 1024, mem.StandbyCacheBytes);
    }

    [Fact]
    public void VramMetrics_Initialization_SupportsGpuTelemetryAndCategories()
    {
        ulong totalVram = 16UL * 1024 * 1024 * 1024; // 16 GB
        ulong usedVram = 2UL * 1024 * 1024 * 1024;  // 2 GB
        ulong freeVram = totalVram - usedVram;

        var vram = new VramMetrics
        {
            GpuName = "NVIDIA GeForce RTX 4080",
            DedicatedVideoMemoryBytes = totalVram,
            DedicatedUsedBytes = usedVram,
            DedicatedFreeBytes = freeVram,
            DedicatedUsedPercent = (float)((double)usedVram / totalVram * 100.0),
            TopVramProcesses = new List<ProcessVramItem>
            {
                new() { ProcessId = 1234, ProcessName = "dwm", Category = "Desktop Compositor (DWM)", WorkingSetMb = 850.0, IsGpuCandidate = true },
                new() { ProcessId = 5678, ProcessName = "discord", Category = "Electron / CEF App", WorkingSetMb = 320.0, IsGpuCandidate = true }
            }
        };

        Assert.Equal("NVIDIA GeForce RTX 4080", vram.GpuName);
        Assert.Equal(totalVram, vram.DedicatedVideoMemoryBytes);
        Assert.Equal(usedVram, vram.DedicatedUsedBytes);
        Assert.Equal(freeVram, vram.DedicatedFreeBytes);
        Assert.Equal(2, vram.TopVramProcesses.Count);
        Assert.Equal("Desktop Compositor (DWM)", vram.TopVramProcesses[0].Category);
    }

    [Fact]
    public void MemoryPurgeResult_EncapsulatesActionResult()
    {
        var result = new MemoryPurgeResult
        {
            ActionName = "Flush Standby Cache",
            Success = true,
            Message = "Standby Cache purged into Free RAM.",
            ProcessesAffected = 0,
            ReclaimedMb = 4120.5
        };

        Assert.True(result.Success);
        Assert.Equal("Flush Standby Cache", result.ActionName);
        Assert.Contains("purged", result.Message);
        Assert.Equal(4120.5, result.ReclaimedMb);
    }

    [Fact]
    public void MemoryMetrics_AccountingAndGroupedApps_WorkCorrectly()
    {
        var grouped = new List<ProcessCpuItem>
        {
            new() { ProcessId = 2132, ProcessName = "Discord", WorkingSetMb = 820.0, PrivateCommitMb = 760.0, InstanceCount = 4, GroupWorkingSetMb = 820.0 },
            new() { ProcessId = 5000, ProcessName = "chrome", WorkingSetMb = 1450.0, PrivateCommitMb = 1320.0, InstanceCount = 12, GroupWorkingSetMb = 1450.0 }
        };

        var mem = new MemoryMetrics
        {
            TotalPhysicalBytes = 48UL * 1024 * 1024 * 1024,
            UsedPhysicalBytes = 6400UL * 1024 * 1024,
            TotalProcessWorkingSetBytes = 4200UL * 1024 * 1024,
            KernelAndDriverOverheadBytes = 2200UL * 1024 * 1024,
            GroupedRamProcesses = grouped
        };

        Assert.Equal(2, mem.GroupedRamProcesses.Count);
        Assert.Equal(4, mem.GroupedRamProcesses[0].InstanceCount);
        Assert.Contains("820 MB (4x)", mem.GroupedRamProcesses[0].DisplayInstanceSummary);
        Assert.True(mem.KernelAndDriverOverheadBytes > 0);
    }

    [Fact]
    public void ProcessDetailedInfo_CapturesInspectorDiagnostics()
    {
        var info = new ProcessDetailedInfo
        {
            ProcessId = 2132,
            ProcessName = "Discord",
            ExecutablePath = @"C:\Users\Test\AppData\Local\Discord\Discord.exe",
            Category = "Electron / CEF App",
            InstanceCount = 4,
            GroupWorkingSetMb = 820.5,
            LoadedKeyModules = "Chromium / Electron  •  DirectX Graphics",
            InsightNote = "Multi-process Electron app."
        };

        Assert.Equal("Discord", info.ProcessName);
        Assert.Equal(4, info.InstanceCount);
        Assert.Contains("DirectX", info.LoadedKeyModules);
    }

    [Fact]
    public void SysMonFormatting_AutoScalesMbGbAndTb()
    {
        Assert.Equal($"{5.4:F1} MB", SysMonFormatting.FormatMemoryMb(5.4));
        Assert.Equal($"{56.6:F0} MB", SysMonFormatting.FormatMemoryMb(56.6));
        Assert.Equal($"{2.50:F2} GB", SysMonFormatting.FormatMemoryMb(2560.0));
        Assert.Equal($"{2.01:F2} TB", SysMonFormatting.FormatMemoryMb(2104094.0));
    }

    [Fact]
    public void SysMonTreeBuilder_GpuAndRamStartCollapsedAndExpandGroups()
    {
        var gpuItems = new List<ProcessVramItem>
        {
            new() { ProcessId = 100, ProcessName = "Discord", VramDedicatedMb = 120, VramSharedMb = 10, Category = "Electron / CEF App", IsGpuCandidate = true },
            new() { ProcessId = 101, ProcessName = "Discord", VramDedicatedMb = 0, VramSharedMb = 5, Category = "Electron / CEF App", IsGpuCandidate = true },
            new() { ProcessId = 200, ProcessName = "dwm", VramDedicatedMb = 340, VramSharedMb = 20, Category = "Desktop Compositor (DWM)", IsGpuCandidate = true }
        };

        var gpuCollapsed = SysMonTreeBuilder.BuildGpuTreeRows(gpuItems, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(2, gpuCollapsed.Count);
        Assert.Equal("dwm", gpuCollapsed[0].ProcessName);
        Assert.False(gpuCollapsed[0].IsGroupHeader);
        Assert.True(gpuCollapsed[1].IsGroupHeader);
        Assert.Equal("2x", gpuCollapsed[1].DisplayPid);
        Assert.Equal(120, gpuCollapsed[1].VramDedicatedMb);
        Assert.Equal(15, gpuCollapsed[1].VramSharedMb);

        var gpuExpanded = SysMonTreeBuilder.BuildGpuTreeRows(gpuItems, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Discord" });
        Assert.Equal(4, gpuExpanded.Count);
        Assert.True(gpuExpanded[1].IsExpanded);
        Assert.True(gpuExpanded[2].IsChildRow);
        Assert.True(gpuExpanded[3].IsChildRow);
        Assert.Equal(100, gpuExpanded[2].ProcessId);
        Assert.Equal(101, gpuExpanded[3].ProcessId);
        Assert.Contains("├─", gpuExpanded[2].DisplayProcessName);
        Assert.Contains("└─", gpuExpanded[3].DisplayProcessName);

        var ramItems = new List<ProcessCpuItem>
        {
            new() { ProcessId = 301, ProcessName = "firefox", WorkingSetMb = 450, PrivateCommitMb = 400 },
            new() { ProcessId = 302, ProcessName = "firefox", WorkingSetMb = 150, PrivateCommitMb = 100 },
            new() { ProcessId = 401, ProcessName = "language_server", WorkingSetMb = 700, PrivateCommitMb = 650 }
        };

        var ramCollapsed = SysMonTreeBuilder.BuildRamTreeRows(ramItems, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        Assert.Equal(2, ramCollapsed.Count);
        Assert.Equal("language_server", ramCollapsed[0].ProcessName);
        Assert.True(ramCollapsed[1].IsGroupHeader);
        Assert.Equal(600, ramCollapsed[1].WorkingSetMb);
        Assert.Equal(500, ramCollapsed[1].PrivateCommitMb);
    }

    [Fact]
    public void SysMonTreeBuilder_AndProcessInspector_TrackGpuResidentCommitAndBudget()
    {
        var gpuItems = new List<ProcessVramItem>
        {
            new() { ProcessId = 10, ProcessName = "firefox", VramDedicatedMb = 71.1, VramDedicatedCommitMb = 95.4, VramSharedMb = 12.0, VramBudgetMb = 15284.0, Category = "GPU Web Browser" },
            new() { ProcessId = 11, ProcessName = "firefox", VramDedicatedMb = 0.0, VramDedicatedCommitMb = 14.6, VramSharedMb = 3.0, VramBudgetMb = 15284.0, Category = "GPU Web Browser" }
        };

        var rows = SysMonTreeBuilder.BuildGpuTreeRows(gpuItems, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        Assert.Single(rows);
        Assert.True(rows[0].IsGroupHeader);
        Assert.Equal(71.1, rows[0].VramDedicatedMb);
        Assert.Equal(110.0, rows[0].VramDedicatedCommitMb);
        Assert.Equal(15.0, rows[0].VramSharedMb);
        Assert.Equal("71 MB", rows[0].DisplayVramDedicated);
        Assert.Equal("110 MB", rows[0].DisplayVramCommit);

        var inspector = new ProcessDetailedInfo
        {
            ProcessId = 10,
            ProcessName = "firefox",
            HasGpuContext = true,
            GpuDedicatedResidentMb = 71.1,
            GpuDedicatedCommitMb = 95.4,
            GpuSharedResidentMb = 12.0,
            GpuSharedCommitMb = 14.2,
            GpuLocalBudgetMb = 15284.0,
            AdapterAvailableReservationMb = 7770.0
        };

        Assert.True(inspector.HasGpuContext);
        Assert.Equal(95.4, inspector.GpuDedicatedCommitMb);
        Assert.Equal(15284.0, inspector.GpuLocalBudgetMb);
        Assert.Equal(7770.0, inspector.AdapterAvailableReservationMb);
    }
}
