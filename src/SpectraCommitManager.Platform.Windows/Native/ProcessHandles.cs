using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace SpectraCommitManager.Platform.Windows.Native;

internal sealed class SafeSnapshotHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeSnapshotHandle(nint handle) : base(true) => SetHandle(handle);

    protected override bool ReleaseHandle() => NativeCommitMethods.CloseHandle(handle);
}

internal sealed class SafeJobObjectHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeJobObjectHandle(nint handle) : base(true) => SetHandle(handle);

    protected override bool ReleaseHandle() => NativeCommitMethods.CloseHandle(handle);
}

internal static class ProcessHandles
{
    /// <summary>Opens a process with minimal requested rights. Always closes cleanly via SafeProcessHandle.</summary>
    public static SafeProcessHandle? Open(int processId, uint access, out int win32Error)
    {
        nint raw = NativeCommitMethods.OpenProcess(access, false, processId);
        if (raw == 0)
        {
            win32Error = Marshal.GetLastPInvokeError();
            return null;
        }

        win32Error = 0;
        return new SafeProcessHandle(raw, true);
    }

    public static SafeSnapshotHandle? OpenProcessSnapshot(out int win32Error)
    {
        nint raw = NativeCommitMethods.CreateToolhelp32Snapshot(NativeCommitMethods.TH32CS_SNAPPROCESS, 0);
        if (raw == 0 || raw == -1)
        {
            win32Error = Marshal.GetLastPInvokeError();
            return null;
        }

        win32Error = 0;
        return new SafeSnapshotHandle(raw);
    }
}
