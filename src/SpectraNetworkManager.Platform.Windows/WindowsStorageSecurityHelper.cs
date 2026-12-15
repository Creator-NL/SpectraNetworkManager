using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Platform.Windows;

/// <summary>
/// Ensures %ProgramData%\SpectraNetworkManager (and existing files inside it) allows Modify access
/// for BUILTIN\Users when created or updated by an elevated UI or LocalSystem Engine service.
/// Prevents SQLite WAL/SHM and settings files from becoming read-only for standard desktop users.
/// </summary>
public static class WindowsStorageSecurityHelper
{
    public static void EnsureSharedDataPermissions(string? directoryPath = null)
    {
        if (!OperatingSystem.IsWindows())
            return;

        string targetDir = !string.IsNullOrWhiteSpace(directoryPath)
            ? directoryPath
            : EngineStoragePaths.CommonBaseDirectory;

        EnsureSharedDataPermissionsWindows(targetDir);
    }

    [SupportedOSPlatform("windows")]
    private static void EnsureSharedDataPermissionsWindows(string targetDir)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            bool isElevated = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            if (!isElevated)
                return;

            Directory.CreateDirectory(targetDir);

            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            EnsureDirectoryModifyRule(targetDir, usersSid);

            foreach (string subDir in new[] { Path.Combine(targetDir, "logs"), Path.Combine(targetDir, "blocklists") })
            {
                if (Directory.Exists(subDir))
                    EnsureDirectoryModifyRule(subDir, usersSid);
            }

            foreach (string file in Directory.EnumerateFiles(targetDir, "*", SearchOption.AllDirectories))
            {
                EnsureFileModifyRule(file, usersSid);
            }
        }
        catch (Exception ex)
        {
            RotatingFileLogger.LogWarn($"Failed to verify shared storage permissions on '{targetDir}': {ex.Message}");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void EnsureDirectoryModifyRule(string dirPath, SecurityIdentifier usersSid)
    {
        try
        {
            var dirInfo = new DirectoryInfo(dirPath);
            DirectorySecurity security = dirInfo.GetAccessControl();
            if (HasUsersModifyAccess(security, usersSid, requireInheritance: true))
                return;

            security.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
        }
    }

    [SupportedOSPlatform("windows")]
    private static void EnsureFileModifyRule(string filePath, SecurityIdentifier usersSid)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            if ((fileInfo.Attributes & FileAttributes.ReadOnly) != 0)
                fileInfo.Attributes &= ~FileAttributes.ReadOnly;

            FileSecurity security = fileInfo.GetAccessControl();
            if (HasUsersModifyAccess(security, usersSid, requireInheritance: false))
                return;

            security.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Modify,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
        }
    }

    [SupportedOSPlatform("windows")]
    private static bool HasUsersModifyAccess(FileSystemSecurity security, SecurityIdentifier usersSid, bool requireInheritance)
    {
        const InheritanceFlags expectedInherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        foreach (AuthorizationRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule is not FileSystemAccessRule fsRule)
                continue;

            if (fsRule.AccessControlType != AccessControlType.Allow || fsRule.IdentityReference != usersSid)
                continue;

            if ((fsRule.FileSystemRights & FileSystemRights.Modify) != FileSystemRights.Modify)
                continue;

            if (requireInheritance && (fsRule.InheritanceFlags & expectedInherit) != expectedInherit)
                continue;

            return true;
        }

        return false;
    }
}
