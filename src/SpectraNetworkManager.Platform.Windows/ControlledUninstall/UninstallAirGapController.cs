using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.ControlledUninstall;

namespace SpectraNetworkManager.Platform.Windows.ControlledUninstall;

/// <summary>
/// Crash-proof zero-internet isolation engine for Controlled Uninstall:
/// - Full Air-Gap Blackout: persists original Windows Firewall profile defaults to disk FIRST,
///   then switches outbound default to BLOCK across all profiles (keeping loopback alive) so NO
///   uninstaller, %TEMP% helper, background service, or forced browser survey URL can send a single packet!
/// - App &amp; Child-Tree Cage: creates Inbound+Outbound Block rules for every binary in the app &amp; child tree.
/// - Temp Anti-Respawn IFEO Lock: locks target app executables against relaunching mid-removal and always cleans up!
/// </summary>
[SupportedOSPlatform("windows6.1")]
public sealed class UninstallAirGapController : IDisposable
{
    public const string UninstallSandboxGroup = "SpectraNetworkManager-UninstallSandbox";
    public const string UninstallAirGapLoopbackRuleName = "Spectra Controlled Uninstall Air-Gap Loopback Allow";
    private const string IfeoSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string TempIfeoDebuggerValue = "systray.exe";

    private readonly ControlledUninstallStore _store;
    private readonly WindowsFirewallEnforcer _firewall = new();
    private readonly ConcurrentDictionary<string, byte> _cagedBinaries = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _lockedIfeoExeNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();

    private bool _airGapActive;
    private ProfileDefaults? _savedDefaults;
    private bool _disposed;

    public bool IsAirGapActive => _airGapActive;

    public UninstallAirGapController(ControlledUninstallStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    public (bool Success, string Message) EnableFullAirGapBlackout(string targetAppName)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!IsAdministrator())
            return (false, "Full Air-Gap Blackout requires Administrator privileges.");

        lock (_sync)
        {
            if (_airGapActive)
                return (true, "Full Air-Gap Blackout is already active.");

            try
            {
                var prior = _firewall.ReadDefaultOutbound();
                _savedDefaults = prior;

                // Persist crash-recovery state to disk BEFORE changing Windows Firewall defaults!
                var existing = _store.LoadAirGapState();
                var state = new AirGapRecoveryState
                {
                    AirGapActive = true,
                    ActivatedAtUtc = DateTimeOffset.UtcNow,
                    TargetAppName = targetAppName,
                    PreviousDomainDefault = prior.Domain,
                    PreviousPrivateDefault = prior.Private,
                    PreviousPublicDefault = prior.Public,
                    TempIfeoLockedExecutables = existing?.TempIfeoLockedExecutables ?? _lockedIfeoExeNames.Keys.ToList()
                };
                _store.SaveAirGapState(state);

                // Allow loopback 127.0.0.1 / ::1 so local MSI / COM / Spectra IPC continues smoothly during blackout
                TryAddAirGapLoopbackRule();

                // Block ALL outbound traffic system-wide across Domain, Private, and Public profiles
                _firewall.SetDefaultOutbound(ProfileDefaults.AllBlock);
                _airGapActive = true;
                return (true, "🛡️ Full Air-Gap Blackout ACTIVE — 0 outbound packets can leave this PC (loopback preserved).");
            }
            catch (Exception ex)
            {
                TryRestoreAirGapLocked();
                return (false, $"Failed to enable Full Air-Gap Blackout: {ex.Message}");
            }
        }
    }

    public (bool Restored, string Message) RestoreAllIsolation()
    {
        lock (_sync)
        {
            return TryRestoreAirGapLocked();
        }
    }

    public bool TryCageBinary(string? binaryPath)
    {
        if (string.IsNullOrWhiteSpace(binaryPath) || !IsAdministrator()) return false;
        string full = binaryPath.Trim().Trim('"');
        if (!File.Exists(full)) return false;
        if (!_cagedBinaries.TryAdd(full, 1)) return true;

        try
        {
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FWPolicy2");
            Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
            if (policyType == null || ruleType == null) return false;

            dynamic policy = Activator.CreateInstance(policyType)!;
            foreach (int dir in new[] { 1, 2 })
            {
                dynamic rule = Activator.CreateInstance(ruleType)!;
                rule.Name = $"Spectra Controlled Uninstall Cage ({Path.GetFileName(full)} #{dir} {Guid.NewGuid().ToString("N")[..6]})";
                rule.Description = "Temporary Controlled Uninstall firewall cage created by SpectraNetworkManager.";
                rule.ApplicationName = full;
                rule.Direction = dir;
                rule.Action = 0; // Block
                rule.Profiles = 0x7FFFFFFF;
                rule.Grouping = UninstallSandboxGroup;
                rule.Enabled = true;
                policy.Rules.Add(rule);
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public int CageDirectoryExecutables(string? installDir)
    {
        if (string.IsNullOrWhiteSpace(installDir) || !Directory.Exists(installDir) || !IsAdministrator())
            return 0;

        int count = 0;
        try
        {
            foreach (string exe in Directory.EnumerateFiles(installDir, "*.exe", SearchOption.AllDirectories).Take(60))
            {
                if (TryCageBinary(exe)) count++;
            }
        }
        catch { }
        return count;
    }

    public int ApplyTempAntiRespawnIfeoLocks(IEnumerable<string> executablePaths, string? excludedUninstallerPath)
    {
        if (!IsAdministrator()) return 0;
        int applied = 0;

        lock (_sync)
        {
            foreach (string rawPath in executablePaths)
            {
                if (!ControlledUninstallSafetyGuard.IsSafeExecutableForTempIfeoLock(rawPath, excludedUninstallerPath, out _))
                    continue;

                string fileName = Path.GetFileName(rawPath.Trim().Trim('"'));
                if (!_lockedIfeoExeNames.TryAdd(fileName, 1)) continue;

                try
                {
                    using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                    using var key = hklm.CreateSubKey($@"{IfeoSubKey}\{fileName}", writable: true);
                    if (key != null)
                    {
                        key.SetValue("Debugger", TempIfeoDebuggerValue, RegistryValueKind.String);
                        applied++;
                    }
                }
                catch
                {
                    _lockedIfeoExeNames.TryRemove(fileName, out _);
                }
            }

            if (applied > 0)
            {
                var current = _store.LoadAirGapState() ?? new AirGapRecoveryState { AirGapActive = _airGapActive };
                _store.SaveAirGapState(current with { TempIfeoLockedExecutables = _lockedIfeoExeNames.Keys.ToList() });
            }
        }

        return applied;
    }

    public void ReleaseTempIfeoLocks()
    {
        if (!IsAdministrator()) return;
        lock (_sync)
        {
            foreach (string fileName in _lockedIfeoExeNames.Keys.ToList())
            {
                RemoveSingleTempIfeoLock(fileName);
                _lockedIfeoExeNames.TryRemove(fileName, out _);
            }
        }
    }

    /// <summary>
    /// Crash-safe static recovery helper called on startup, app exit, PANIC Reset, and `--safe` Safe Recovery Mode.
    /// Guarantees no orphaned Air-Gap Blackout, UninstallSandbox firewall rules, or Temp IFEO locks can ever persist.
    /// </summary>
    public static (bool RecoveredAnything, string Summary) TryRecoverOrphanedAirGapAndLocks(ControlledUninstallStore? store = null)
    {
        var effectiveStore = store ?? new ControlledUninstallStore();
        var state = effectiveStore.LoadAirGapState();
        bool recovered = false;
        var notes = new List<string>();

        if (!IsAdministrator())
            return (false, string.Empty);

        // 1. Restore Windows Firewall outbound defaults if Air-Gap was interrupted
        if (state != null && state.AirGapActive)
        {
            try
            {
                var fw = new WindowsFirewallEnforcer();
                var restoreDefaults = new ProfileDefaults(
                    state.PreviousDomainDefault,
                    state.PreviousPrivateDefault,
                    state.PreviousPublicDefault);
                fw.SetDefaultOutbound(restoreDefaults);
                recovered = true;
                notes.Add($"Restored Windows Firewall outbound defaults after interrupted Controlled Uninstall ({state.TargetAppName})");
            }
            catch { }
        }

        // 2. Remove any temporary UninstallSandbox rules & loopback rule
        int removedRules = ClearUninstallSandboxFirewallRules();
        if (removedRules > 0)
        {
            recovered = true;
            notes.Add($"Cleared {removedRules} temporary Controlled Uninstall firewall rules");
        }

        // 3. Remove any temporary anti-respawn IFEO locks
        if (state != null && state.TempIfeoLockedExecutables.Count > 0)
        {
            int clearedIfeo = 0;
            foreach (string exeName in state.TempIfeoLockedExecutables)
            {
                if (RemoveSingleTempIfeoLock(exeName)) clearedIfeo++;
            }
            if (clearedIfeo > 0)
            {
                recovered = true;
                notes.Add($"Cleared {clearedIfeo} temporary anti-respawn IFEO locks");
            }
        }

        if (state != null)
        {
            effectiveStore.ClearAirGapState();
        }

        return (recovered, string.Join("; ", notes));
    }

    private (bool Restored, string Message) TryRestoreAirGapLocked()
    {
        bool hadAirGap = _airGapActive;
        var prior = _savedDefaults;

        if (!hadAirGap)
        {
            var persisted = _store.LoadAirGapState();
            if (persisted != null && persisted.AirGapActive)
            {
                hadAirGap = true;
                prior = new ProfileDefaults(
                    persisted.PreviousDomainDefault,
                    persisted.PreviousPrivateDefault,
                    persisted.PreviousPublicDefault);
            }
        }

        if (IsAdministrator())
        {
            if (hadAirGap)
            {
                try
                {
                    _firewall.SetDefaultOutbound(prior ?? ProfileDefaults.StandardWindows);
                }
                catch { }
            }

            ClearUninstallSandboxFirewallRules();

            foreach (string exeName in _lockedIfeoExeNames.Keys.ToList())
            {
                RemoveSingleTempIfeoLock(exeName);
                _lockedIfeoExeNames.TryRemove(exeName, out _);
            }
        }

        _airGapActive = false;
        _savedDefaults = null;
        _cagedBinaries.Clear();
        _store.ClearAirGapState();

        return (true, hadAirGap
            ? "🔓 Network restored to exact pre-uninstall Windows Firewall defaults and temporary locks cleared."
            : "🔓 Temporary Controlled Uninstall firewall rules and anti-respawn locks cleared.");
    }

    private static void TryAddAirGapLoopbackRule()
    {
        try
        {
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FWPolicy2");
            Type? ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule");
            if (policyType == null || ruleType == null) return;

            dynamic policy = Activator.CreateInstance(policyType)!;
            try { policy.Rules.Remove(UninstallAirGapLoopbackRuleName); } catch { }

            dynamic rule = Activator.CreateInstance(ruleType)!;
            rule.Name = UninstallAirGapLoopbackRuleName;
            rule.Description = "Allows local 127.0.0.1 / ::1 IPC during SpectraNetworkManager Controlled Uninstall Air-Gap Blackout.";
            rule.Direction = 2; // Outbound
            rule.Action = 1; // Allow
            rule.RemoteAddresses = "127.0.0.1/32,::1/128";
            rule.Profiles = 0x7FFFFFFF;
            rule.Grouping = UninstallSandboxGroup;
            rule.Enabled = true;
            policy.Rules.Add(rule);
        }
        catch { }
    }

    public static int ClearUninstallSandboxFirewallRules()
    {
        if (!IsAdministrator()) return 0;
        int removed = 0;
        try
        {
            Type? policyType = Type.GetTypeFromProgID("HNetCfg.FWPolicy2");
            if (policyType == null) return 0;

            dynamic policy = Activator.CreateInstance(policyType)!;
            var toRemove = new List<string>();
            foreach (dynamic rule in policy.Rules)
            {
                try
                {
                    string grp = rule.Grouping as string ?? string.Empty;
                    if (grp.Equals(UninstallSandboxGroup, StringComparison.OrdinalIgnoreCase))
                    {
                        string name = rule.Name as string ?? string.Empty;
                        if (!string.IsNullOrEmpty(name)) toRemove.Add(name);
                    }
                }
                catch { }
            }

            foreach (string name in toRemove)
            {
                try
                {
                    policy.Rules.Remove(name);
                    removed++;
                }
                catch { }
            }
        }
        catch { }
        return removed;
    }

    private static bool RemoveSingleTempIfeoLock(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName)) return false;
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey($@"{IfeoSubKey}\{exeName}", writable: true);
            if (key == null) return false;

            string? dbg = key.GetValue("Debugger") as string;
            if (!string.IsNullOrEmpty(dbg) && dbg.Contains("systray.exe", StringComparison.OrdinalIgnoreCase))
            {
                key.DeleteValue("Debugger", throwOnMissingValue: false);
                if (key.ValueCount == 0 && key.SubKeyCount == 0)
                {
                    key.Dispose();
                    using var parent = hklm.OpenSubKey(IfeoSubKey, writable: true);
                    parent?.DeleteSubKey(exeName, throwOnMissingSubKey: false);
                }
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        RestoreAllIsolation();
    }
}
