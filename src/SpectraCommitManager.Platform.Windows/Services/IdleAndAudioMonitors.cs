using System.Diagnostics;
using System.Runtime.InteropServices;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Platform.Windows.Native;

namespace SpectraCommitManager.Platform.Windows.Services;

/// <summary>
/// Generic Windows user-activity, fullscreen-game, and Core Audio active-session monitor.
/// Never kills or interrupts active calls/audio streams or fullscreen games.
/// </summary>
public sealed class WindowsUserActivityMonitor : IUserActivityMonitor
{
    public TimeSpan GetUserIdleDuration()
    {
        var lii = new NativeCommitMethods.LASTINPUTINFO
        {
            cbSize = (uint)Marshal.SizeOf<NativeCommitMethods.LASTINPUTINFO>(),
        };

        if (!NativeCommitMethods.GetLastInputInfo(ref lii))
        {
            return TimeSpan.Zero;
        }

        uint tickNow = unchecked((uint)Environment.TickCount64);
        uint elapsedMs = unchecked(tickNow - lii.dwTime);
        return TimeSpan.FromMilliseconds(elapsedMs);
    }

    public bool IsFullscreenOrGameActive()
    {
        try
        {
            int hr = NativeCommitMethods.SHQueryUserNotificationState(out NativeCommitMethods.QUERY_USER_NOTIFICATION_STATE state);
            if (hr != 0) return false;

            return state is NativeCommitMethods.QUERY_USER_NOTIFICATION_STATE.QUNS_BUSY
                or NativeCommitMethods.QUERY_USER_NOTIFICATION_STATE.QUNS_RUNNING_D3D_FULL_SCREEN
                or NativeCommitMethods.QUERY_USER_NOTIFICATION_STATE.QUNS_PRESENTATION_MODE;
        }
        catch
        {
            return false;
        }
    }

    public IReadOnlyCollection<string> GetActiveAudioProcessNames()
    {
        var active = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IMMDeviceEnumerator? enumerator = null;
        IMMDevice? device = null;
        IAudioSessionManager2? mgr = null;
        IAudioSessionEnumerator? sessionEnum = null;

        try
        {
            Type? enumType = Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E"));
            if (enumType is null) return active;

            enumerator = Activator.CreateInstance(enumType) as IMMDeviceEnumerator;
            if (enumerator is null) return active;

            // Inspect both default Render (eRender = 0, eMultimedia = 1) and Capture (eCapture = 1, eCommunications = 2)
            CollectEndpointActiveProcesses(enumerator, dataFlow: 0, role: 1, active, ref device, ref mgr, ref sessionEnum);
            CollectEndpointActiveProcesses(enumerator, dataFlow: 1, role: 2, active, ref device, ref mgr, ref sessionEnum);
        }
        catch
        {
            // Core Audio unavailable (e.g. headless VM / no audio endpoint) -> fail open safely (return whatever resolved)
        }
        finally
        {
            ReleaseCom(sessionEnum);
            ReleaseCom(mgr);
            ReleaseCom(device);
            ReleaseCom(enumerator);
        }

        return active;
    }

    private static void CollectEndpointActiveProcesses(
        IMMDeviceEnumerator enumerator,
        int dataFlow,
        int role,
        HashSet<string> active,
        ref IMMDevice? device,
        ref IAudioSessionManager2? mgr,
        ref IAudioSessionEnumerator? sessionEnum)
    {
        ReleaseCom(sessionEnum); sessionEnum = null;
        ReleaseCom(mgr); mgr = null;
        ReleaseCom(device); device = null;

        if (enumerator.GetDefaultAudioEndpoint(dataFlow, role, out device) != 0 || device is null) return;

        Guid iidMgr2 = typeof(IAudioSessionManager2).GUID;
        if (device.Activate(ref iidMgr2, 23 /* CLSCTX_ALL */, 0, out object? rawMgr) != 0 || rawMgr is not IAudioSessionManager2 manager2)
        {
            return;
        }
        mgr = manager2;

        if (mgr.GetSessionEnumerator(out sessionEnum) != 0 || sessionEnum is null) return;
        if (sessionEnum.GetCount(out int count) != 0 || count <= 0) return;

        for (int i = 0; i < count; i++)
        {
            IAudioSessionControl? ctl = null;
            try
            {
                if (sessionEnum.GetSession(i, out ctl) != 0 || ctl is null) continue;
                if (ctl.GetState(out int state) != 0 || state != 1 /* AudioSessionStateActive */) continue;

                if (ctl is IAudioSessionControl2 ctl2 && ctl2.GetProcessId(out uint pid) == 0 && pid > 4)
                {
                    try
                    {
                        using Process proc = Process.GetProcessById((int)pid);
                        string norm = SafetyRules.NormalizeName(proc.ProcessName);
                        if (!string.IsNullOrWhiteSpace(norm)) active.Add(norm);
                    }
                    catch { }
                }
            }
            finally
            {
                ReleaseCom(ctl);
            }
        }
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj is not null && Marshal.IsComObject(obj))
        {
            try { Marshal.FinalReleaseComObject(obj); } catch { }
        }
    }

    // ---- Core Audio COM Interfaces (exact Win32 vtable order) -------------------------

    [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDeviceEnumerator
    {
        [PreserveSig] int EnumAudioEndpoints(int dataFlow, uint dwStateMask, out nint ppDevices);
        [PreserveSig] int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice? ppEndpoint);
        [PreserveSig] int GetDevice([MarshalAs(UnmanagedType.LPWStr)] string pwstrId, out IMMDevice ppDevice);
        [PreserveSig] int RegisterEndpointNotificationCallback(nint pClient);
        [PreserveSig] int UnregisterEndpointNotificationCallback(nint pClient);
    }

    [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IMMDevice
    {
        [PreserveSig] int Activate(ref Guid iid, uint dwClsCtx, nint pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object? ppInterface);
    }

    [ComImport, Guid("77AA99A0-1BD6-484F-8BC7-2C654C9A9B6F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionManager2
    {
        // IAudioSessionManager methods first
        [PreserveSig] int GetAudioSessionControl(nint AudioSessionGuid, uint StreamFlags, out nint SessionControl);
        [PreserveSig] int GetSimpleAudioVolume(nint AudioSessionGuid, uint StreamFlags, out nint AudioVolume);
        // IAudioSessionManager2 methods
        [PreserveSig] int GetSessionEnumerator(out IAudioSessionEnumerator? SessionEnum);
    }

    [ComImport, Guid("E2F5BB11-0570-40CA-ACDD-3AA01277DEE8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionEnumerator
    {
        [PreserveSig] int GetCount(out int SessionCount);
        [PreserveSig] int GetSession(int SessionCount, out IAudioSessionControl? Session);
    }

    [ComImport, Guid("F4B1A599-7266-4319-A8CA-E70ACB11E8CD"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionControl
    {
        [PreserveSig] int GetState(out int pRetVal);
        [PreserveSig] int GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);
        [PreserveSig] int GetIconPath([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int SetIconPath([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);
        [PreserveSig] int GetGroupingParam(out Guid pRetVal);
        [PreserveSig] int SetGroupingParam(ref Guid Override, ref Guid EventContext);
        [PreserveSig] int RegisterAudioSessionNotification(nint NewNotifications);
        [PreserveSig] int UnregisterAudioSessionNotification(nint NewNotifications);
    }

    [ComImport, Guid("BFB7FF88-7239-4FC9-8FA2-07C950BE9C6D"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IAudioSessionControl2
    {
        // Must repeat IAudioSessionControl slots in exact vtable order
        [PreserveSig] int GetState(out int pRetVal);
        [PreserveSig] int GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);
        [PreserveSig] int GetIconPath([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int SetIconPath([MarshalAs(UnmanagedType.LPWStr)] string Value, ref Guid EventContext);
        [PreserveSig] int GetGroupingParam(out Guid pRetVal);
        [PreserveSig] int SetGroupingParam(ref Guid Override, ref Guid EventContext);
        [PreserveSig] int RegisterAudioSessionNotification(nint NewNotifications);
        [PreserveSig] int UnregisterAudioSessionNotification(nint NewNotifications);
        // IAudioSessionControl2 slots
        [PreserveSig] int GetSessionIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int GetSessionInstanceIdentifier([MarshalAs(UnmanagedType.LPWStr)] out string pRetVal);
        [PreserveSig] int GetProcessId(out uint pRetVal);
    }
}
