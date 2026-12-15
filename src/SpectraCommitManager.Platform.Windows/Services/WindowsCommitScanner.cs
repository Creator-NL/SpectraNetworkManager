using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Platform.Windows.Native;
using static SpectraCommitManager.Platform.Windows.Native.NativeCommitMethods;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Commit X-Ray scanner. Strictly read-only (VirtualQueryEx + QueryWorkingSetEx).
/// Optional Phase 9 Zero-Page scan reads ONLY hot resident pages (never cold/paged memory) up to a hard byte cap.
/// </summary>
public sealed class WindowsCommitScanner : ICommitScanner
{
    private const int BatchPages = 8192;
    private const int TopCount = 15;
    private const ulong MaxAddress = 0x00007FFFFFFEFFFFUL;

    public Task<CommitXRayReport> ScanAsync(
        int processId,
        bool includeZeroPageScan = false,
        ulong maxZeroScanBytes = 64UL * 1024 * 1024,
        CancellationToken cancellationToken = default) =>
        Task.Run(() => Scan(processId, includeZeroPageScan, maxZeroScanBytes, cancellationToken), cancellationToken);

    private static unsafe CommitXRayReport Scan(
        int pid,
        bool includeZeroPageScan,
        ulong maxZeroScanBytes,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        string name = TryGetName(pid);
        DateTime now = DateTime.UtcNow;

        GetSystemInfo(out SYSTEM_INFO sysInfo);
        uint pageSize = Math.Max(4096U, sysInfo.dwPageSize);
        ulong maxAddr = (ulong)sysInfo.lpMaximumApplicationAddress > 0
            ? (ulong)sysInfo.lpMaximumApplicationAddress
            : MaxAddress;

        uint access = PROCESS_QUERY_INFORMATION | (includeZeroPageScan ? PROCESS_VM_READ : 0);
        using SafeProcessHandle? handle = ProcessHandles.Open(pid, access, out int error);
        if (handle is null)
        {
            return new CommitXRayReport
            {
                ProcessId = pid,
                ProcessName = name,
                ScannedAtUtc = now,
                ScanDurationMs = sw.Elapsed.TotalMilliseconds,
                ErrorMessage = error == 5
                    ? "Access denied (protected / PPL process or insufficient privilege)."
                    : $"OpenProcess failed (Win32 error {error}).",
            };
        }

        var regions = new List<MemoryRegionItem>();
        var buffer = new PSAPI_WORKING_SET_EX_INFORMATION[BatchPages];
        ulong privateTotal = 0, hot = 0, cold = 0, mapped = 0, image = 0;
        ulong zeroScannedTotal = 0;
        ulong zeroWastedTotal = 0;
        bool zeroScanCapped = false;
        int failedBatches = 0;
        nuint address = 0;
        nuint mbiSize = (nuint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        byte[]? pageScratch = includeZeroPageScan ? new byte[pageSize] : null;

        while ((ulong)address < maxAddr)
        {
            ct.ThrowIfCancellationRequested();
            if (VirtualQueryEx(handle, address, out MEMORY_BASIC_INFORMATION mbi, mbiSize) == 0 || mbi.RegionSize == 0)
            {
                break;
            }

            if (mbi.State == MEM_COMMIT)
            {
                ulong size = mbi.RegionSize;
                if (mbi.Type == MEM_PRIVATE)
                {
                    RegionProtection prot = MapProtection(mbi.Protect);
                    bool canReadZero = includeZeroPageScan
                                       && pageScratch is not null
                                       && !prot.HasFlag(RegionProtection.NoAccess)
                                       && !prot.HasFlag(RegionProtection.Guard)
                                       && zeroScannedTotal < maxZeroScanBytes;

                    var res = InspectRegionResidency(
                        handle, mbi.BaseAddress, size, pageSize, buffer,
                        canReadZero ? pageScratch : null,
                        maxZeroScanBytes - zeroScannedTotal,
                        ct);

                    if (!res.Ok) failedBatches++;
                    if (res.HitCap) zeroScanCapped = true;

                    zeroScannedTotal += res.ZeroBytesInspected;
                    zeroWastedTotal += res.ZeroWastedBytes;

                    privateTotal += size;
                    hot += res.ResidentBytes;
                    cold += res.NotResidentBytes;

                    double? zeroRatio = res.ZeroBytesInspected > 0
                        ? (double)res.ZeroWastedBytes / res.ZeroBytesInspected
                        : null;

                    regions.Add(new MemoryRegionItem
                    {
                        BaseAddress = mbi.BaseAddress,
                        SizeBytes = size,
                        Kind = RegionKind.Private,
                        Protection = prot,
                        ResidentBytes = res.ResidentBytes,
                        NotResidentBytes = res.NotResidentBytes,
                        ZeroPageRatio = zeroRatio,
                    });
                }
                else if (mbi.Type == MEM_MAPPED)
                {
                    mapped += size;
                }
                else if (mbi.Type == MEM_IMAGE)
                {
                    image += size;
                }
            }

            nuint next = mbi.BaseAddress + mbi.RegionSize;
            if (next <= address) break;
            address = next;
        }

        sw.Stop();
        return new CommitXRayReport
        {
            ProcessId = pid,
            ProcessName = name,
            ScannedAtUtc = now,
            ScanDurationMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1),
            TotalPrivateCommitBytes = privateTotal,
            HotResidentPrivateBytes = hot,
            NotResidentPrivateBytes = cold,
            MappedCommitBytes = mapped,
            ImageCommitBytes = image,
            PrivateRegionCount = regions.Count,
            ZeroPageScanExecuted = includeZeroPageScan,
            ZeroPageScanCapped = zeroScanCapped,
            EstimatedZeroWastedBytes = includeZeroPageScan ? zeroWastedTotal : null,
            TopRegions = regions.OrderByDescending(r => r.SizeBytes).Take(TopCount).ToList(),
            ErrorMessage = failedBatches > 0 ? $"Partial scan: residency query failed in {failedBatches} region(s)." : null,
        };
    }

    private readonly record struct RegionScanResult(
        ulong ResidentBytes,
        ulong NotResidentBytes,
        ulong ZeroBytesInspected,
        ulong ZeroWastedBytes,
        bool HitCap,
        bool Ok);

    private static unsafe RegionScanResult InspectRegionResidency(
        SafeProcessHandle handle,
        nuint baseAddress,
        ulong size,
        uint pageSize,
        PSAPI_WORKING_SET_EX_INFORMATION[] buffer,
        byte[]? zeroScratch,
        ulong remainingZeroBudget,
        CancellationToken ct)
    {
        ulong totalPages = size / pageSize;
        ulong residentPages = 0;
        ulong zeroBytesInspected = 0;
        ulong zeroWastedBytes = 0;
        bool hitCap = false;
        ulong done = 0;
        bool ok = true;

        while (done < totalPages)
        {
            int n = (int)Math.Min(BatchPages, totalPages - done);
            for (int i = 0; i < n; i++)
            {
                buffer[i].VirtualAddress = baseAddress + (nuint)((done + (ulong)i) * pageSize);
            }

            fixed (PSAPI_WORKING_SET_EX_INFORMATION* p = buffer)
            {
                if (!QueryWorkingSetEx(handle, p, (uint)(n * sizeof(PSAPI_WORKING_SET_EX_INFORMATION))))
                {
                    ok = false;
                    break;
                }
            }

            for (int i = 0; i < n; i++)
            {
                bool isResident = (buffer[i].VirtualAttributes & 1) != 0;
                if (!isResident) continue;
                residentPages++;

                // Strictly scan ONLY resident (Valid == 1) pages so compressed/pagefile pages are never faulted in!
                if (zeroScratch is not null)
                {
                    if (zeroBytesInspected + pageSize > remainingZeroBudget)
                    {
                        hitCap = true;
                        continue;
                    }

                    fixed (byte* pBuf = zeroScratch)
                    {
                        if (ReadProcessMemory(handle, buffer[i].VirtualAddress, pBuf, pageSize, out nuint read) && read == pageSize)
                        {
                            zeroBytesInspected += pageSize;
                            if (IsAllZero(zeroScratch))
                            {
                                zeroWastedBytes += pageSize;
                            }
                        }
                    }
                }
            }

            done += (ulong)n;
            ct.ThrowIfCancellationRequested();
        }

        ulong residentBytes = residentPages * pageSize;
        ulong notResidentBytes = (totalPages - residentPages) * pageSize;
        return new RegionScanResult(residentBytes, notResidentBytes, zeroBytesInspected, zeroWastedBytes, hitCap, ok);
    }

    private static bool IsAllZero(byte[] page) => page.AsSpan().IndexOfAnyExcept((byte)0) < 0;

    private static RegionProtection MapProtection(uint protect)
    {
        RegionProtection result = (protect & 0xFF) switch
        {
            0x01 => RegionProtection.NoAccess,
            0x02 => RegionProtection.Read,
            0x04 => RegionProtection.Read | RegionProtection.Write,
            0x08 => RegionProtection.Read | RegionProtection.WriteCopy,
            0x10 => RegionProtection.Execute,
            0x20 => RegionProtection.Execute | RegionProtection.Read,
            0x40 => RegionProtection.Execute | RegionProtection.Read | RegionProtection.Write,
            0x80 => RegionProtection.Execute | RegionProtection.Read | RegionProtection.WriteCopy,
            _ => RegionProtection.None,
        };

        if ((protect & 0x100) != 0) result |= RegionProtection.Guard;
        return result;
    }

    private static string TryGetName(int pid)
    {
        try
        {
            using Process p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return "?";
        }
    }
}
