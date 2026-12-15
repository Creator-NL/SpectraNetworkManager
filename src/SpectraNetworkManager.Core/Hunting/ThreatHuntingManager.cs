using System.Collections.Concurrent;
using System.Net;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Core.Hunting;

/// <summary>
/// Central coordinator uniting C2 Beaconing detection, live DNS DGA entropy scoring/blocking,
/// and Geo-Fencing / ASN threat triggers with deduplicated alerting and persistent rules.
/// </summary>
public sealed class ThreatHuntingManager
{
    private readonly ThreatHuntingStore _store;
    private readonly IpIntelligenceService _ipIntel;
    private readonly ConcurrentQueue<DgaFinding> _dgaFindings = new();
    private readonly ConcurrentQueue<GeoFenceHit> _geoHits = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentDgaNotifyUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _recentGeoNotifyUtc = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _settingsLock = new();

    private long _totalDgaAnalyzed;
    private long _totalDgaFlagged;
    private long _totalDgaBlocked;
    private long _totalGeoHits;

    public ThreatHuntingManager(IpIntelligenceService ipIntel, ThreatHuntingStore? store = null)
    {
        _ipIntel = ipIntel ?? throw new ArgumentNullException(nameof(ipIntel));
        _store = store ?? new ThreatHuntingStore();
        Settings = _store.Load();
    }

    public ThreatHuntingSettings Settings { get; private set; }
    public BeaconingDetector Beaconing { get; } = new();

    public long TotalDgaAnalyzed => Interlocked.Read(ref _totalDgaAnalyzed);
    public long TotalDgaFlagged => Interlocked.Read(ref _totalDgaFlagged);
    public long TotalDgaBlocked => Interlocked.Read(ref _totalDgaBlocked);
    public long TotalGeoHits => Interlocked.Read(ref _totalGeoHits);

    public event Action<DgaFinding>? DgaAlertRaised;
    public event Action<GeoFenceHit>? GeoAlertRaised;

    public void SaveSettings()
    {
        lock (_settingsLock)
        {
            _store.Save(Settings);
        }
    }

    public IReadOnlyList<DgaFinding> GetRecentDgaFindings(int maxItems = 250) =>
        _dgaFindings.Reverse().Take(maxItems).ToList();

    public IReadOnlyList<GeoFenceHit> GetRecentGeoHits(int maxItems = 250) =>
        _geoHits.Reverse().Take(maxItems).ToList();

    public void ClearFindings()
    {
        while (_dgaFindings.TryDequeue(out _)) { }
        while (_geoHits.TryDequeue(out _)) { }
        _recentDgaNotifyUtc.Clear();
        _recentGeoNotifyUtc.Clear();
        Beaconing.Clear();
        Interlocked.Exchange(ref _totalDgaFlagged, 0);
        Interlocked.Exchange(ref _totalDgaBlocked, 0);
        Interlocked.Exchange(ref _totalGeoHits, 0);
    }

    /// <summary>
    /// Evaluates a DNS domain query for DGA entropy anomalies. Intended for use directly inside <see cref="DnsServer"/>.
    /// Honors explicit Allow overrides and configured false-positive whitelist.
    /// </summary>
    public FilterDecision? EvaluateDnsDomain(string domain, IPAddress clientIp, bool isExplicitlyAllowed)
    {
        ThreatHuntingSettings cfg;
        bool isWhitelisted;
        lock (_settingsLock)
        {
            cfg = Settings;
            if (!cfg.DgaDetectorEnabled) return null;
            string cleanDomain = DomainFilter.Normalize(domain);
            isWhitelisted = isExplicitlyAllowed ||
                            cfg.AllowedDgaDomains.Any(a => a.Equals(cleanDomain, StringComparison.OrdinalIgnoreCase));
        }

        Interlocked.Increment(ref _totalDgaAnalyzed);
        if (isWhitelisted) return null;

        var analysis = DgaDetector.Analyze(domain, clientIp.ToString(), "Analyzed", cfg.DgaScoreThreshold);
        if (analysis.Verdict == DgaVerdict.Clean)
            return null;

        bool shouldBlock = cfg.DgaAutoBlockEnabled && analysis.Score >= cfg.DgaScoreThreshold;
        string actionTaken = shouldBlock ? "Auto-Blocked DNS" : "Flagged Only";
        var finding = analysis with { ActionTaken = actionTaken };

        Interlocked.Increment(ref _totalDgaFlagged);
        if (shouldBlock) Interlocked.Increment(ref _totalDgaBlocked);

        var now = DateTimeOffset.UtcNow;
        bool isFreshNotification = ShouldNotify(_recentDgaNotifyUtc, finding.Domain, now, TimeSpan.FromSeconds(45));
        if (isFreshNotification)
        {
            _dgaFindings.Enqueue(finding);
            while (_dgaFindings.Count > 300 && _dgaFindings.TryDequeue(out _)) { }
            DgaAlertRaised?.Invoke(finding);
        }

        return shouldBlock
            ? new FilterDecision(FilterAction.Blocked, $"🔤 DGA Detector (Entropy {finding.Entropy:F2}, Score {finding.Score:F0})")
            : null;
    }

    /// <summary>
    /// Checks whether a public remote IP matches any active Geo-Fence Country, ASN, or CIDR rule.
    /// </summary>
    public GeoFenceHit? EvaluateEndpoint(IPAddress? remoteIp, int remotePort, string processName, int pid)
    {
        if (remoteIp is null) return null;
        var cleanIp = remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp;

        ThreatHuntingSettings cfg;
        List<GeoFenceRule> rules;
        lock (_settingsLock)
        {
            cfg = Settings;
            if (!cfg.GeoFencingEnabled || cfg.GeoRules.Count == 0) return null;
            rules = cfg.GeoRules.Where(r => r.Enabled).ToList();
        }

        if (rules.Count == 0) return null;
        var intel = _ipIntel.Inspect(cleanIp);
        if (intel.IsPrivateOrLocal) return null;

        // Explicit Allow GeoFence rules take precedence over Block/Alert rules
        foreach (var allow in rules)
        {
            if (allow.Action == GeoFenceAction.Allow && allow.Matches(cleanIp, intel))
                return null;
        }

        GeoFenceRule? matched = null;
        foreach (var rule in rules)
        {
            if (rule.Action != GeoFenceAction.Allow && rule.Matches(cleanIp, intel))
            {
                matched = rule;
                break;
            }
        }

        if (matched is null) return null;

        var now = DateTimeOffset.UtcNow;
        var hit = new GeoFenceHit(
            now,
            string.IsNullOrWhiteSpace(processName) ? "Unknown" : processName,
            pid,
            cleanIp.ToString(),
            remotePort,
            intel.CountryCode,
            intel.Asn,
            intel.Organization,
            string.IsNullOrWhiteSpace(matched.DisplayName) ? $"{matched.RuleType}: {matched.TargetValue}" : matched.DisplayName,
            matched.Action,
            matched.Action == GeoFenceAction.Block && matched.EnforceFirewall);

        string dedupKey = $"{matched.Id}|{hit.RemoteIp}|{pid}";
        if (ShouldNotify(_recentGeoNotifyUtc, dedupKey, now, TimeSpan.FromMinutes(2)))
        {
            Interlocked.Increment(ref _totalGeoHits);
            _geoHits.Enqueue(hit);
            while (_geoHits.Count > 250 && _geoHits.TryDequeue(out _)) { }
            GeoAlertRaised?.Invoke(hit);
        }

        return hit;
    }

    public IReadOnlyList<BeaconingAlert> EvaluateBeaconing()
    {
        ThreatHuntingSettings cfg;
        HashSet<string> suppressed;
        lock (_settingsLock)
        {
            cfg = Settings;
            if (!cfg.BeaconingDetectorEnabled) return Array.Empty<BeaconingAlert>();
            suppressed = new HashSet<string>(cfg.SuppressedBeaconIds, StringComparer.OrdinalIgnoreCase);
        }

        return Beaconing.EvaluateAll(cfg.BeaconingMinSamples, cfg.BeaconingMaxJitterPercent, suppressed);
    }

    public void AddOrUpdateGeoRule(GeoFenceRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        lock (_settingsLock)
        {
            Settings.GeoRules.RemoveAll(r =>
                r.Id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase) ||
                (r.RuleType.Equals(rule.RuleType, StringComparison.OrdinalIgnoreCase) &&
                 r.TargetValue.Equals(rule.TargetValue, StringComparison.OrdinalIgnoreCase)));
            Settings.GeoRules.Add(rule);
            _store.Save(Settings);
        }
    }

    public void RemoveGeoRule(string ruleId)
    {
        lock (_settingsLock)
        {
            Settings.GeoRules.RemoveAll(r => r.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
            _store.Save(Settings);
        }
    }

    public void AllowDgaDomain(string domain)
    {
        string norm = DomainFilter.Normalize(domain);
        if (norm.Length == 0) return;
        lock (_settingsLock)
        {
            if (!Settings.AllowedDgaDomains.Any(d => d.Equals(norm, StringComparison.OrdinalIgnoreCase)))
            {
                Settings.AllowedDgaDomains.Add(norm);
                _store.Save(Settings);
            }
        }
    }

    public void SuppressBeaconFlow(string flowId)
    {
        if (string.IsNullOrWhiteSpace(flowId)) return;
        lock (_settingsLock)
        {
            if (!Settings.SuppressedBeaconIds.Contains(flowId, StringComparer.OrdinalIgnoreCase))
            {
                Settings.SuppressedBeaconIds.Add(flowId);
                _store.Save(Settings);
            }
        }
    }

    private static bool ShouldNotify(ConcurrentDictionary<string, DateTimeOffset> cache, string key, DateTimeOffset now, TimeSpan cooldown)
    {
        if (cache.TryGetValue(key, out var last) && now - last < cooldown)
            return false;

        cache[key] = now;
        if (cache.Count > 1500)
        {
            var cutoff = now - cooldown;
            foreach (var kv in cache)
            {
                if (kv.Value < cutoff)
                    cache.TryRemove(kv.Key, out _);
            }
        }
        return true;
    }
}
