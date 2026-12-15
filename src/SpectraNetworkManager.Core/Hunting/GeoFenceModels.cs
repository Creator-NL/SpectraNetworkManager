using System.Net;
using System.Text.Json;

namespace SpectraNetworkManager.Core.Hunting;

public enum GeoFenceAction
{
    Block = 0,
    AlertOnly = 1,
    Allow = 2
}

public sealed class GeoFenceRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string RuleType { get; set; } = "Country"; // Country | ASN | CIDR
    public string TargetValue { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public GeoFenceAction Action { get; set; } = GeoFenceAction.Block;
    public bool Enabled { get; set; } = true;
    public bool EnforceFirewall { get; set; } = true;
    public string Notes { get; set; } = "";

    public string RuleTypeBadge => RuleType.ToUpperInvariant() switch
    {
        "COUNTRY" => "🌍 COUNTRY",
        "ASN" => "🏢 ASN",
        _ => "🕸️ CIDR"
    };

    public string ActionDisplay => Action switch
    {
        GeoFenceAction.Block => EnforceFirewall ? "🧱 BLOCK (Firewall)" : "🚨 BLOCK ALERT",
        GeoFenceAction.Allow => "🛡️ ALLOW",
        _ => "👁️ ALERT ONLY"
    };

    public IReadOnlyList<string> ResolveCidrs(IpIntelligenceService? ipIntel = null)
    {
        string target = (TargetValue ?? "").Trim();
        if (target.Length == 0) return Array.Empty<string>();

        if (RuleType.Equals("CIDR", StringComparison.OrdinalIgnoreCase))
        {
            if (IPNetwork.TryParse(target, out var net))
                return new[] { $"{net.BaseAddress}/{net.PrefixLength}" };
            if (IPAddress.TryParse(target, out var single))
                return new[] { single.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? $"{single}/32" : $"{single}/128" };
            return Array.Empty<string>();
        }

        if (RuleType.Equals("ASN", StringComparison.OrdinalIgnoreCase))
        {
            return IpIntelligenceService.GetKnownCidrsForAsn(target);
        }

        // Country code
        var builtIn = IpIntelligenceService.GetKnownCidrsForCountry(target);
        if (ipIntel is null) return builtIn;

        var extra = ipIntel.GetImportedCidrsForCountry(target, maxCidrs: 160);
        if (extra.Count == 0) return builtIn;

        return builtIn.Concat(extra).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public bool Matches(IPAddress address, IpIntelligenceInfo info)
    {
        if (!Enabled) return false;
        string target = (TargetValue ?? "").Trim();
        if (target.Length == 0) return false;

        if (RuleType.Equals("Country", StringComparison.OrdinalIgnoreCase))
        {
            return !string.IsNullOrWhiteSpace(info.CountryCode) &&
                   info.CountryCode.Equals(target, StringComparison.OrdinalIgnoreCase);
        }

        if (RuleType.Equals("ASN", StringComparison.OrdinalIgnoreCase))
        {
            string normTarget = target.StartsWith("AS", StringComparison.OrdinalIgnoreCase) || target.Equals("TOR", StringComparison.OrdinalIgnoreCase) || target.Equals("TOR_EXITS", StringComparison.OrdinalIgnoreCase)
                ? target
                : "AS" + target;

            if (target.Equals("TOR_EXITS", StringComparison.OrdinalIgnoreCase) || target.Equals("TOR", StringComparison.OrdinalIgnoreCase))
            {
                return info.Asn.Equals("TOR", StringComparison.OrdinalIgnoreCase) ||
                       info.CountryCode.Equals("TOR", StringComparison.OrdinalIgnoreCase);
            }

            return !string.IsNullOrWhiteSpace(info.Asn) &&
                   info.Asn.Equals(normTarget, StringComparison.OrdinalIgnoreCase);
        }

        // CIDR or IP match
        if (IPNetwork.TryParse(target, out var net))
            return net.Contains(address);
        if (IPAddress.TryParse(target, out var single))
            return single.Equals(address);

        return false;
    }
}

public sealed record GeoFenceHit(
    DateTimeOffset DetectedAtUtc,
    string ProcessName,
    int ProcessId,
    string RemoteIp,
    int RemotePort,
    string CountryCode,
    string Asn,
    string Organization,
    string MatchedRuleName,
    GeoFenceAction Action,
    bool BlockedInFirewall)
{
    public string TimeDisplay => DetectedAtUtc.ToLocalTime().ToString("HH:mm:ss");
    public string GeoDisplay => !string.IsNullOrWhiteSpace(CountryCode)
        ? $"{CountryCode} · {Organization}{(string.IsNullOrWhiteSpace(Asn) ? "" : $" ({Asn})")}"
        : Organization;
    public string OutcomeBadge => BlockedInFirewall
        ? "🧱 FIREWALL BLOCKED"
        : Action == GeoFenceAction.Block ? "🚨 FLAGGED" : "👁️ ALERTED";
}

public sealed class ThreatHuntingSettings
{
    public bool DgaDetectorEnabled { get; set; } = true;
    public bool DgaAutoBlockEnabled { get; set; }
    public int DgaScoreThreshold { get; set; } = 72;
    public bool BeaconingDetectorEnabled { get; set; } = true;
    public int BeaconingMinSamples { get; set; } = 5;
    public double BeaconingMaxJitterPercent { get; set; } = 22.0;
    public bool GeoFencingEnabled { get; set; } = true;
    public List<GeoFenceRule> GeoRules { get; set; } = new();
    public List<string> SuppressedBeaconIds { get; set; } = new();
    public List<string> AllowedDgaDomains { get; set; } = new();
}

public sealed class ThreatHuntingStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly object _lock = new();

    public ThreatHuntingStore(string? filePath = null)
    {
        FilePath = filePath ?? EngineStoragePaths.ThreatHuntingPath;
    }

    public string FilePath { get; }

    public ThreatHuntingSettings Load()
    {
        lock (_lock)
        {
            try
            {
                if (!File.Exists(FilePath)) return new ThreatHuntingSettings();
                string json = File.ReadAllText(FilePath);
                var loaded = JsonSerializer.Deserialize<ThreatHuntingSettings>(json, JsonOptions);
                if (loaded is null) return new ThreatHuntingSettings();
                loaded.GeoRules ??= new List<GeoFenceRule>();
                loaded.SuppressedBeaconIds ??= new List<string>();
                loaded.AllowedDgaDomains ??= new List<string>();
                return loaded;
            }
            catch
            {
                return new ThreatHuntingSettings();
            }
        }
    }

    public void Save(ThreatHuntingSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        lock (_lock)
        {
            string? dir = Path.GetDirectoryName(FilePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = FilePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOptions));
            File.Move(tmp, FilePath, overwrite: true);
        }
    }
}
