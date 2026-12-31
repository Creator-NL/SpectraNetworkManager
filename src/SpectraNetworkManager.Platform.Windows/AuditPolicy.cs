using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SpectraNetworkManager.Platform.Windows;

public enum AuditPolicyState
{
    Unknown = 0,
    Disabled = 1,
    Enabled = 2
}

/// <summary>
/// Queries, enables, and disables Windows' audit of BLOCKED connections ("Filtering Platform Connection", failures only),
/// which is where SpectraNetworkManager learns what strict mode blocked. Uses the subcategory GUID so it works identically
/// across every Windows display language. Needs Administrator.
/// </summary>
[SupportedOSPlatform("windows")]
public static class AuditPolicy
{
    /// <summary>Audit Filtering Platform Connection.</summary>
    public const string FilteringPlatformConnectionGuid = "{0CCE9226-69AE-11D9-BED3-505054503030}";

    private static readonly Guid FilteringPlatformConnectionSubcategory = new(FilteringPlatformConnectionGuid);
    private const uint PolicyAuditEventFailure = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct AuditPolicyInformation
    {
        public Guid AuditSubCategoryGuid;
        public uint AuditingInformation;
        public Guid AuditCategoryGuid;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AuditQuerySystemPolicy(
        [In] Guid[] pSubCategoryGuids,
        uint policyCount,
        out IntPtr ppAuditPolicy);

    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);

    /// <summary>
    /// Queries Windows directly via AuditQuerySystemPolicy (locale-independent, zero process spawn)
    /// to determine whether blocked-connection failure auditing is currently enabled.
    /// </summary>
    public static AuditPolicyState QueryBlockedConnectionAuditing()
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            var guids = new[] { FilteringPlatformConnectionSubcategory };
            if (!AuditQuerySystemPolicy(guids, 1, out buffer) || buffer == IntPtr.Zero)
            {
                return AuditPolicyState.Unknown;
            }

            var info = Marshal.PtrToStructure<AuditPolicyInformation>(buffer);
            bool failureEnabled = (info.AuditingInformation & PolicyAuditEventFailure) != 0;
            return failureEnabled ? AuditPolicyState.Enabled : AuditPolicyState.Disabled;
        }
        catch
        {
            return AuditPolicyState.Unknown;
        }
        finally
        {
            if (buffer != IntPtr.Zero)
            {
                try { AuditFree(buffer); } catch { }
            }
        }
    }

    public static (bool Ok, string Output) EnableBlockedConnectionAuditing() =>
        RunAuditPolFailureSetting(enable: true);

    public static (bool Ok, string Output) DisableBlockedConnectionAuditing() =>
        RunAuditPolFailureSetting(enable: false);

    private static (bool Ok, string Output) RunAuditPolFailureSetting(bool enable)
    {
        var psi = new ProcessStartInfo("auditpol.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("/set");
        psi.ArgumentList.Add("/subcategory:" + FilteringPlatformConnectionGuid);
        psi.ArgumentList.Add(enable ? "/failure:enable" : "/failure:disable");

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Could not start auditpol.exe");
        string output = proc.StandardOutput.ReadToEnd() + proc.StandardError.ReadToEnd();
        proc.WaitForExit();
        return (proc.ExitCode == 0, output.Trim());
    }
}
