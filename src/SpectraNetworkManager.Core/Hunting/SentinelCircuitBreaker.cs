namespace SpectraNetworkManager.Core.Hunting;

/// <summary>
/// Rate-limiting circuit breaker & immutable OS Shield for autonomous containment actions.
/// Prevents false-positive cascades (e.g. during OS updates) by auto-tripping into
/// Assisted Guardian mode if more than N containment actions fire within a short window.
/// </summary>
public sealed class SentinelCircuitBreaker
{
    private readonly Queue<DateTimeOffset> _recentContainments = new();
    private readonly object _lock = new();

    public bool IsTripped { get; private set; }
    public string? TripReason { get; private set; }
    public DateTimeOffset? TrippedAtUtc { get; private set; }

    public bool TryAllowContainment(
        DateTimeOffset nowUtc,
        int maxActions,
        int windowSeconds,
        out string blockReason)
    {
        maxActions = Math.Max(1, maxActions);
        windowSeconds = Math.Max(5, windowSeconds);

        lock (_lock)
        {
            if (IsTripped)
            {
                blockReason = TripReason ?? "Circuit breaker tripped; autonomous containment paused until reset.";
                return false;
            }

            PruneOldLocked(nowUtc, TimeSpan.FromSeconds(windowSeconds));
            if (_recentContainments.Count >= maxActions)
            {
                IsTripped = true;
                TrippedAtUtc = nowUtc;
                TripReason = $"Safety Circuit Breaker tripped: {maxActions} autonomous containments occurred within {windowSeconds}s. Downgraded to Assisted Guardian.";
                blockReason = TripReason;
                return false;
            }

            blockReason = string.Empty;
            return true;
        }
    }

    public void RecordContainment(DateTimeOffset nowUtc, int windowSeconds = 30)
    {
        lock (_lock)
        {
            PruneOldLocked(nowUtc, TimeSpan.FromSeconds(Math.Max(5, windowSeconds)));
            _recentContainments.Enqueue(nowUtc);
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            _recentContainments.Clear();
            IsTripped = false;
            TripReason = null;
            TrippedAtUtc = null;
        }
    }

    public static bool IsProtectedTarget(
        string? processName,
        string? executablePath,
        SignatureInfo? signature,
        bool isNameMasquerade,
        out string shieldReason)
    {
        // A binary impersonating a Windows name from outside Windows/System32 is NOT protected!
        if (isNameMasquerade)
        {
            shieldReason = string.Empty;
            return false;
        }

        string fileName = !string.IsNullOrWhiteSpace(executablePath)
            ? BehaviorBaselineStore.ExtractFileNameCrossPlatform(executablePath)
            : (processName ?? string.Empty).Trim();

        if (!string.IsNullOrWhiteSpace(fileName) &&
            ProtectedPrograms.DisallowedExecutionLockoutBinaries.Contains(fileName))
        {
            shieldReason = $"Protected runtime/system component '{fileName}' cannot be auto-suspended or quarantined.";
            return true;
        }

        if (!string.IsNullOrWhiteSpace(executablePath) &&
            ProtectedPrograms.IsProtected(executablePath, signature, out string protectedReason))
        {
            shieldReason = protectedReason;
            return true;
        }

        shieldReason = string.Empty;
        return false;
    }

    private void PruneOldLocked(DateTimeOffset nowUtc, TimeSpan window)
    {
        while (_recentContainments.Count > 0 && nowUtc - _recentContainments.Peek() > window)
        {
            _recentContainments.Dequeue();
        }
    }
}
