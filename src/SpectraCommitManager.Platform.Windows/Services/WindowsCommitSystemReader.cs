using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Platform.Windows.Native;

namespace SpectraCommitManager.Platform.Windows.Services;

public sealed class WindowsCommitSystemReader : ICommitSystemReader
{
    public CommitSystemSummary Read()
    {
        var info = new NativeCommitMethods.PERFORMANCE_INFORMATION
        {
            cb = (uint)Marshal.SizeOf<NativeCommitMethods.PERFORMANCE_INFORMATION>(),
        };

        if (!NativeCommitMethods.GetPerformanceInfo(ref info, info.cb))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        ulong page = info.PageSize;
        ulong total = (ulong)info.CommitTotal * page;
        ulong limit = (ulong)info.CommitLimit * page;
        ulong physTotal = (ulong)info.PhysicalTotal * page;
        ulong physAvail = (ulong)info.PhysicalAvailable * page;

        return new CommitSystemSummary
        {
            CommitTotalBytes = total,
            CommitLimitBytes = limit,
            CommitPeakBytes = (ulong)info.CommitPeak * page,
            CommitUsedPercent = limit == 0 ? 0 : total * 100.0 / limit,
            PhysicalTotalBytes = physTotal,
            PhysicalUsedBytes = physTotal > physAvail ? physTotal - physAvail : 0,
            MemCompressionWorkingSetBytes = ReadMemCompression(),
            PageSizeBytes = (uint)Math.Max(4096, (int)page),
        };
    }

    private static ulong ReadMemCompression()
    {
        foreach (string name in new[] { "Memory Compression", "MemCompression" })
        {
            Process[] list = Process.GetProcessesByName(name);
            try
            {
                if (list.Length > 0)
                {
                    return (ulong)Math.Max(0, list[0].WorkingSet64);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
            {
                // Protected / unreadable
            }
            finally
            {
                foreach (Process p in list)
                {
                    p.Dispose();
                }
            }
        }

        return 0;
    }
}
