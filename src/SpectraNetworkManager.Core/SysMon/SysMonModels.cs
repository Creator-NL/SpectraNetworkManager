namespace SpectraNetworkManager.Core.SysMon;

public sealed record CpuMetrics
{
    public float TotalCpuPercent { get; init; }
    public string ProcessorName { get; init; } = "Unknown CPU";
    public string Architecture { get; init; } = "x64";
    public int LogicalCores { get; init; } = Environment.ProcessorCount;
    public int PhysicalCores { get; init; } = Environment.ProcessorCount;
    public int ProcessCount { get; init; }
    public int ThreadCount { get; init; }
    public long HandleCount { get; init; }
    public float VisibleTopCpuSumPercent { get; init; }
    public float AllProcessesCpuSumPercent { get; init; }
    public int VisibleProcessCount { get; init; }
    public IReadOnlyList<ProcessCpuItem> TopProcesses { get; init; } = Array.Empty<ProcessCpuItem>();
}

public sealed record ProcessCpuItem
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public float CpuPercent { get; init; }
    public double WorkingSetMb { get; init; }
    public double PrivateCommitMb { get; init; }
    public double PeakWorkingSetMb { get; init; }
    public int ThreadCount { get; init; }
    public int HandleCount { get; init; }
    public string BasePriority { get; init; } = "Normal";
    public int InstanceCount { get; init; } = 1;
    public double GroupWorkingSetMb { get; init; }
    public double GroupCommitMb { get; init; }
    public string Category { get; init; } = "General Application";
    public string DisplayInstanceSummary => InstanceCount > 1 ? $"{GroupWorkingSetMb:F0} MB ({InstanceCount}x)" : $"{WorkingSetMb:F0} MB (1x)";
}

public sealed record MemoryMetrics
{
    public ulong TotalPhysicalBytes { get; init; }
    public ulong AvailablePhysicalBytes { get; init; }
    public ulong UsedPhysicalBytes { get; init; }
    public float PhysicalUsedPercent { get; init; }
    public ulong StandbyCacheBytes { get; init; }
    public ulong TotalCommitLimitBytes { get; init; }
    public ulong CommittedBytes { get; init; }
    public float CommitUsedPercent { get; init; }
    public ulong PagedPoolBytes { get; init; }
    public ulong NonPagedPoolBytes { get; init; }
    public ulong TotalProcessWorkingSetBytes { get; init; }
    public ulong KernelAndDriverOverheadBytes { get; init; }
    public IReadOnlyList<ProcessCpuItem> TopRamProcesses { get; init; } = Array.Empty<ProcessCpuItem>();
    public IReadOnlyList<ProcessCpuItem> GroupedRamProcesses { get; init; } = Array.Empty<ProcessCpuItem>();
}

public sealed record VramMetrics
{
    public string GpuName { get; init; } = "Generic GPU";
    public ulong DedicatedVideoMemoryBytes { get; init; }
    public ulong DedicatedUsedBytes { get; init; }
    public ulong DedicatedFreeBytes { get; init; }
    public float DedicatedUsedPercent { get; init; }
    public ulong SharedSystemMemoryBytes { get; init; }
    public ulong SharedUsedBytes { get; init; }
    public ulong AdapterLocalBudgetBytes { get; init; }
    public ulong AdapterAvailableForReservationBytes { get; init; }
    public ulong AdapterCurrentReservationBytes { get; init; }
    public uint? TemperatureCelsius { get; init; }
    public uint? GpuUtilizationPercent { get; init; }
    public uint? MemoryUtilizationPercent { get; init; }
    public IReadOnlyList<ProcessVramItem> TopVramProcesses { get; init; } = Array.Empty<ProcessVramItem>();
}

public sealed record ProcessVramItem
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public double WorkingSetMb { get; init; }
    public double PrivateCommitMb { get; init; }
    public double VramDedicatedMb { get; init; }
    public double VramDedicatedCommitMb { get; init; }
    public double VramSharedMb { get; init; }
    public double VramSharedCommitMb { get; init; }
    public double VramBudgetMb { get; init; }
    public double VramTotalMb => Math.Round(VramDedicatedMb + VramSharedMb, 1);
    public bool IsGpuCandidate { get; init; }
    public string Category { get; init; } = "General App";
    public int ThreadCount { get; init; }
    public int HandleCount { get; init; }
    public int InstanceCount { get; init; } = 1;
    public double GroupWorkingSetMb { get; init; }
    public double GroupVramDedicatedMb { get; init; }
    public double GroupVramDedicatedCommitMb { get; init; }
    public double GroupVramSharedMb { get; init; }
}

public sealed record SysMonTreeRowItem
{
    public string RowKey { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string DisplayPid { get; init; } = string.Empty;
    public string DisplayProcessName { get; init; } = string.Empty;
    public string TreeGlyph { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public double VramDedicatedMb { get; init; }
    public double VramDedicatedCommitMb { get; init; }
    public double VramSharedMb { get; init; }
    public double WorkingSetMb { get; init; }
    public double PrivateCommitMb { get; init; }
    public bool IsGroupHeader { get; init; }
    public bool IsChildRow { get; init; }
    public bool IsExpanded { get; init; }
    public int InstanceCount { get; init; } = 1;

    public string DisplayVramDedicated => FormatSubMb(VramDedicatedMb);
    public string DisplayVramCommit => FormatSubMb(VramDedicatedCommitMb);
    public string DisplayVramShared => FormatSubMb(VramSharedMb);

    private static string FormatSubMb(double mb)
    {
        if (mb >= 1.0) return $"{mb:F0} MB";
        if (mb >= 0.05) return $"{mb:F1} MB";
        return "0 MB";
    }
}

public static class SysMonFormatting
{
    /// <summary>
    /// Formats a memory size given in MiB using an auto-scaled unit (MB, GB, or TB).
    /// </summary>
    public static string FormatMemoryMb(double mb)
    {
        if (mb >= 1024.0 * 1024.0)
        {
            return $"{mb / (1024.0 * 1024.0):F2} TB";
        }

        if (mb >= 1024.0)
        {
            return $"{mb / 1024.0:F2} GB";
        }

        if (mb >= 10.0)
        {
            return $"{mb:F0} MB";
        }

        return $"{mb:F1} MB";
    }
}

public static class SysMonTreeBuilder
{
    /// <summary>
    /// Projects flat per-process GPU telemetry into a collapsible tree list where
    /// multi-instance applications start collapsed unless present in <paramref name="expandedGroups"/>.
    /// </summary>
    public static List<SysMonTreeRowItem> BuildGpuTreeRows(
        IReadOnlyList<ProcessVramItem> processes,
        IReadOnlySet<string> expandedGroups)
    {
        return BuildTreeCore(
            processes,
            expandedGroups,
            p => p.ProcessId,
            p => p.ProcessName,
            p => p.Category,
            p => p.VramDedicatedMb,
            p => p.VramDedicatedCommitMb,
            p => p.VramSharedMb,
            p => p.WorkingSetMb,
            p => p.PrivateCommitMb,
            p => p.VramDedicatedMb + p.VramDedicatedCommitMb + p.VramSharedMb > 0.05,
            sortByVramFirst: true);
    }

    /// <summary>
    /// Projects flat per-process RAM telemetry into a collapsible tree list where
    /// multi-instance applications start collapsed unless present in <paramref name="expandedGroups"/>.
    /// </summary>
    public static List<SysMonTreeRowItem> BuildRamTreeRows(
        IReadOnlyList<ProcessCpuItem> processes,
        IReadOnlySet<string> expandedGroups)
    {
        return BuildTreeCore(
            processes,
            expandedGroups,
            p => p.ProcessId,
            p => p.ProcessName,
            p => p.Category,
            _ => 0.0,
            _ => 0.0,
            _ => 0.0,
            p => p.WorkingSetMb,
            p => p.PrivateCommitMb,
            _ => false,
            sortByVramFirst: false);
    }

    private static List<SysMonTreeRowItem> BuildTreeCore<T>(
        IReadOnlyList<T> items,
        IReadOnlySet<string> expandedGroups,
        Func<T, int> getPid,
        Func<T, string> getName,
        Func<T, string> getCategory,
        Func<T, double> getDedVram,
        Func<T, double> getDedCommitVram,
        Func<T, double> getSharedVram,
        Func<T, double> getWorkingSet,
        Func<T, double> getCommit,
        Func<T, bool> hasGpuAlloc,
        bool sortByVramFirst)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(expandedGroups);

        var rows = new List<SysMonTreeRowItem>(items.Count);
        var groups = items
            .GroupBy(getName, StringComparer.OrdinalIgnoreCase)
            .Select(g =>
            {
                var children = sortByVramFirst
                    ? g.OrderByDescending(getDedVram).ThenByDescending(getDedCommitVram).ThenByDescending(getSharedVram).ThenByDescending(getWorkingSet).ToList()
                    : g.OrderByDescending(getWorkingSet).ThenByDescending(getCommit).ToList();
                var primary = children[0];
                return new
                {
                    Key = getName(primary),
                    Primary = primary,
                    Children = children,
                    TotalDed = Math.Round(children.Sum(getDedVram), 1),
                    TotalDedCommit = Math.Round(children.Sum(getDedCommitVram), 1),
                    TotalShared = Math.Round(children.Sum(getSharedVram), 1),
                    TotalWs = Math.Round(children.Sum(getWorkingSet), 1),
                    TotalCommit = Math.Round(children.Sum(getCommit), 1),
                    HasAlloc = children.Any(hasGpuAlloc)
                };
            });

        var orderedGroups = sortByVramFirst
            ? groups
                .OrderByDescending(g => g.HasAlloc)
                .ThenByDescending(g => g.TotalDed)
                .ThenByDescending(g => g.TotalDedCommit)
                .ThenByDescending(g => g.TotalShared)
                .ThenByDescending(g => g.TotalWs)
            : groups
                .OrderByDescending(g => g.TotalWs)
                .ThenByDescending(g => g.TotalCommit);

        foreach (var grp in orderedGroups)
        {
            int count = grp.Children.Count;
            if (count > 1)
            {
                bool isExpanded = expandedGroups.Contains(grp.Key);
                rows.Add(new SysMonTreeRowItem
                {
                    RowKey = $"group:{grp.Key}",
                    ProcessId = getPid(grp.Primary),
                    ProcessName = grp.Key,
                    DisplayPid = $"{count}x",
                    DisplayProcessName = $"{grp.Key} ({count}x)",
                    TreeGlyph = isExpanded ? "▾" : "▸",
                    Category = getCategory(grp.Primary),
                    VramDedicatedMb = grp.TotalDed,
                    VramDedicatedCommitMb = grp.TotalDedCommit,
                    VramSharedMb = grp.TotalShared,
                    WorkingSetMb = grp.TotalWs,
                    PrivateCommitMb = grp.TotalCommit,
                    IsGroupHeader = true,
                    IsChildRow = false,
                    IsExpanded = isExpanded,
                    InstanceCount = count
                });

                if (isExpanded)
                {
                    for (int i = 0; i < count; i++)
                    {
                        var child = grp.Children[i];
                        string branch = i == count - 1 ? "└─" : "├─";
                        rows.Add(new SysMonTreeRowItem
                        {
                            RowKey = $"pid:{getPid(child)}",
                            ProcessId = getPid(child),
                            ProcessName = getName(child),
                            DisplayPid = getPid(child).ToString(),
                            DisplayProcessName = $"  {branch} {getName(child)}",
                            TreeGlyph = string.Empty,
                            Category = getCategory(child),
                            VramDedicatedMb = getDedVram(child),
                            VramDedicatedCommitMb = getDedCommitVram(child),
                            VramSharedMb = getSharedVram(child),
                            WorkingSetMb = getWorkingSet(child),
                            PrivateCommitMb = getCommit(child),
                            IsGroupHeader = false,
                            IsChildRow = true,
                            IsExpanded = false,
                            InstanceCount = count
                        });
                    }
                }
            }
            else
            {
                var single = grp.Primary;
                rows.Add(new SysMonTreeRowItem
                {
                    RowKey = $"single:{getPid(single)}",
                    ProcessId = getPid(single),
                    ProcessName = getName(single),
                    DisplayPid = getPid(single).ToString(),
                    DisplayProcessName = getName(single),
                    TreeGlyph = string.Empty,
                    Category = getCategory(single),
                    VramDedicatedMb = getDedVram(single),
                    VramDedicatedCommitMb = getDedCommitVram(single),
                    VramSharedMb = getSharedVram(single),
                    WorkingSetMb = getWorkingSet(single),
                    PrivateCommitMb = getCommit(single),
                    IsGroupHeader = false,
                    IsChildRow = false,
                    IsExpanded = false,
                    InstanceCount = 1
                });
            }
        }

        return rows;
    }
}

public sealed record ProcessDetailedInfo
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ExecutablePath { get; init; } = "System / Protected Process";
    public string FileDescription { get; init; } = string.Empty;
    public string CompanyName { get; init; } = string.Empty;
    public string Category { get; init; } = "General Application";
    public string BasePriority { get; init; } = "Normal";
    public int SessionId { get; init; }
    public string StartTimeText { get; init; } = "--";
    public string TotalCpuTimeText { get; init; } = "--";
    public float CpuPercent { get; init; }
    public double WorkingSetMb { get; init; }
    public double PeakWorkingSetMb { get; init; }
    public double PrivateCommitMb { get; init; }
    public double VirtualMemoryMb { get; init; }
    public int ThreadCount { get; init; }
    public int HandleCount { get; init; }
    public int InstanceCount { get; init; } = 1;
    public double GroupWorkingSetMb { get; init; }
    public double GroupCommitMb { get; init; }
    public int GroupThreadCount { get; init; }
    public bool HasGpuContext { get; init; }
    public double GpuDedicatedResidentMb { get; init; }
    public double GpuDedicatedCommitMb { get; init; }
    public double GpuSharedResidentMb { get; init; }
    public double GpuSharedCommitMb { get; init; }
    public double GpuLocalBudgetMb { get; init; }
    public double AdapterAvailableReservationMb { get; init; }
    public string LoadedKeyModules { get; init; } = string.Empty;
    public string InsightNote { get; init; } = string.Empty;
}

public sealed record MemoryTweakStatus
{
    public bool AlwaysUnloadDll { get; init; }
    public bool DisablePagingExecutive { get; init; }
    public bool LargeSystemCache { get; init; }
    public bool ClearPageFileAtShutdown { get; init; }
}

public sealed record MemoryPurgeResult
{
    public string ActionName { get; init; } = string.Empty;
    public bool Success { get; init; }
    public string Message { get; init; } = string.Empty;
    public int ProcessesAffected { get; init; }
    public double ReclaimedMb { get; init; }
}
