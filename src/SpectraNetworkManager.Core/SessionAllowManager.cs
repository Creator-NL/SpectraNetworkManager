using System.Text.Json;

namespace SpectraNetworkManager.Core;

public enum SessionAllowMode
{
    UntilProcessExits = 0,
    Timed = 1
}

/// <summary>
/// A temporary, non-permanent network allow permission granted either for the current run of an executable
/// (auto-revoked shortly after all its processes close) or for a fixed countdown duration.
/// </summary>
public sealed record SessionAllowEntry(
    string Path,
    string Name,
    SessionAllowMode Mode,
    DateTimeOffset GrantedAtUtc,
    DateTimeOffset? ExpiresAtUtc,
    bool FirewallRuleCreated,
    bool SeenRunning,
    DateTimeOffset? LastRunningUtc)
{
    public bool IsTimed => Mode == SessionAllowMode.Timed && ExpiresAtUtc.HasValue;

    public string FormatModeLabel(DateTimeOffset nowUtc)
    {
        if (Mode == SessionAllowMode.UntilProcessExits)
            return "Until program closes";

        if (!ExpiresAtUtc.HasValue)
            return "Temporary";

        var rem = ExpiresAtUtc.Value - nowUtc;
        if (rem <= TimeSpan.Zero)
            return "Expiring...";

        if (rem.TotalHours >= 1)
            return $"{(int)rem.TotalHours}h {rem.Minutes:D2}m left";
        if (rem.TotalMinutes >= 1)
            return $"{(int)rem.TotalMinutes}m {rem.Seconds:D2}s left";
        return $"{Math.Max(1, (int)Math.Ceiling(rem.TotalSeconds))}s left";
    }

    public string FormatVerdict(DateTimeOffset nowUtc) =>
        Mode == SessionAllowMode.UntilProcessExits
            ? "⏱ Allowed (this session)"
            : $"⏳ Allowed ({FormatModeLabel(nowUtc)})";
}

/// <summary>
/// Tracks ephemeral per-executable Allow permissions in memory (never written to rules.json),
/// while persisting active firewall-rule paths to a lightweight crash-recovery sidecar so orphaned
/// temporary rules are always cleaned up after an unexpected reboot or crash.
/// </summary>
public sealed class SessionAllowManager
{
    public static readonly TimeSpan DefaultExitGrace = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan DefaultInitialLaunchGrace = TimeSpan.FromSeconds(10);

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly string? _recoveryFilePath;
    private readonly Dictionary<string, SessionAllowEntry> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public SessionAllowManager(string? recoveryFilePath = null)
    {
        _recoveryFilePath = recoveryFilePath;
    }

    public int Count
    {
        get
        {
            lock (_lock) return _entries.Count;
        }
    }

    /// <summary>
    /// Reads and clears any orphaned temporary firewall-allow paths left on disk from an earlier crash or hard reboot.
    /// </summary>
    public IReadOnlyList<string> TakeOrphanedRecoveryPaths()
    {
        if (string.IsNullOrWhiteSpace(_recoveryFilePath) || !File.Exists(_recoveryFilePath))
            return Array.Empty<string>();

        try
        {
            var list = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(_recoveryFilePath), Json)
                       ?? new List<string>();
            DeleteRecoveryFileQuietly();
            return list
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch
        {
            DeleteRecoveryFileQuietly();
            return Array.Empty<string>();
        }
    }

    public SessionAllowEntry Grant(
        string path,
        string name,
        TimeSpan? duration,
        bool firewallRuleCreated,
        bool isCurrentlyRunning = false,
        DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("Executable path cannot be empty.", nameof(path));

        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var mode = duration is { TotalSeconds: > 0 } ? SessionAllowMode.Timed : SessionAllowMode.UntilProcessExits;
        DateTimeOffset? expiresAt = mode == SessionAllowMode.Timed ? now + duration!.Value : null;

        string fallbackName = path.Trim().TrimEnd('\\', '/');
        int sep = fallbackName.LastIndexOfAny(['\\', '/']);
        if (sep >= 0 && sep + 1 < fallbackName.Length) fallbackName = fallbackName[(sep + 1)..];

        var entry = new SessionAllowEntry(
            Path: path,
            Name: string.IsNullOrWhiteSpace(name) ? fallbackName : name,
            Mode: mode,
            GrantedAtUtc: now,
            ExpiresAtUtc: expiresAt,
            FirewallRuleCreated: firewallRuleCreated,
            SeenRunning: isCurrentlyRunning,
            LastRunningUtc: isCurrentlyRunning ? now : null);

        lock (_lock)
        {
            if (_entries.TryGetValue(path, out var existing) && existing.FirewallRuleCreated)
            {
                entry = entry with { FirewallRuleCreated = true };
            }
            _entries[path] = entry;
            SaveRecoverySidecarLocked();
        }

        return entry;
    }

    public SessionAllowEntry? TryGetActive(string? path, DateTimeOffset? nowUtc = null)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        lock (_lock)
        {
            if (!_entries.TryGetValue(path, out var entry)) return null;
            if (entry.IsTimed && entry.ExpiresAtUtc!.Value <= now) return null;
            return entry;
        }
    }

    public IReadOnlyList<SessionAllowEntry> Snapshot()
    {
        lock (_lock)
        {
            return _entries.Values
                .OrderBy(e => e.GrantedAtUtc)
                .ToList();
        }
    }

    public SessionAllowEntry? Revoke(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        lock (_lock)
        {
            if (!_entries.Remove(path, out var removed)) return null;
            SaveRecoverySidecarLocked();
            return removed;
        }
    }

    public IReadOnlyList<SessionAllowEntry> RevokeAll()
    {
        lock (_lock)
        {
            var removed = _entries.Values.ToList();
            _entries.Clear();
            SaveRecoverySidecarLocked();
            return removed;
        }
    }

    /// <summary>
    /// Updates running state for all active entries and returns any entries whose timer expired
    /// or whose executable has closed past the grace period.
    /// </summary>
    public IReadOnlyList<(SessionAllowEntry Entry, string Reason)> EvaluateExpirations(
        IReadOnlySet<string> runningExePaths,
        DateTimeOffset nowUtc,
        TimeSpan? exitGrace = null,
        TimeSpan? initialLaunchGrace = null)
    {
        var graceAfterExit = exitGrace ?? DefaultExitGrace;
        var graceInitial = initialLaunchGrace ?? DefaultInitialLaunchGrace;
        var expired = new List<(SessionAllowEntry Entry, string Reason)>();

        lock (_lock)
        {
            if (_entries.Count == 0) return expired;

            var keys = _entries.Keys.ToList();
            bool modified = false;

            foreach (var key in keys)
            {
                var e = _entries[key];

                if (e.Mode == SessionAllowMode.Timed)
                {
                    if (e.ExpiresAtUtc.HasValue && nowUtc >= e.ExpiresAtUtc.Value)
                    {
                        _entries.Remove(key);
                        expired.Add((e, "timed allow expired"));
                        modified = true;
                    }
                    continue;
                }

                // UntilProcessExits mode
                bool runningNow = runningExePaths.Contains(e.Path);
                if (runningNow)
                {
                    if (!e.SeenRunning || !e.LastRunningUtc.HasValue || (nowUtc - e.LastRunningUtc.Value).TotalSeconds >= 1)
                    {
                        _entries[key] = e with { SeenRunning = true, LastRunningUtc = nowUtc };
                    }
                }
                else if (e.SeenRunning)
                {
                    var lastSeen = e.LastRunningUtc ?? e.GrantedAtUtc;
                    if (nowUtc - lastSeen >= graceAfterExit)
                    {
                        _entries.Remove(key);
                        expired.Add((e, "program closed"));
                        modified = true;
                    }
                }
                else
                {
                    if (nowUtc - e.GrantedAtUtc >= graceInitial)
                    {
                        _entries.Remove(key);
                        expired.Add((e, "program no longer running"));
                        modified = true;
                    }
                }
            }

            if (modified)
            {
                SaveRecoverySidecarLocked();
            }
        }

        return expired;
    }

    private void SaveRecoverySidecarLocked()
    {
        if (string.IsNullOrWhiteSpace(_recoveryFilePath)) return;

        try
        {
            var fwPaths = _entries.Values
                .Where(e => e.FirewallRuleCreated)
                .Select(e => e.Path)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (fwPaths.Count == 0)
            {
                DeleteRecoveryFileQuietly();
                return;
            }

            string? dir = System.IO.Path.GetDirectoryName(_recoveryFilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(_recoveryFilePath, JsonSerializer.Serialize(fwPaths, Json));
        }
        catch
        {
            // Non-fatal best-effort crash recovery sidecar
        }
    }

    private void DeleteRecoveryFileQuietly()
    {
        if (string.IsNullOrWhiteSpace(_recoveryFilePath)) return;
        try
        {
            if (File.Exists(_recoveryFilePath)) File.Delete(_recoveryFilePath);
        }
        catch { }
    }
}
