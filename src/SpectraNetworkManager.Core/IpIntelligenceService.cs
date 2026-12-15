using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace SpectraNetworkManager.Core;

public sealed record IpIntelligenceInfo(
    string Ip,
    string CountryCode,
    string CountryName,
    string Asn,
    string Organization,
    string ScopeCategory,
    bool IsPrivateOrLocal)
{
    public string Category => ScopeCategory;
    public bool IsPublicRoutable => !IsPrivateOrLocal;

    public string ShortDisplay
    {
        get
        {
            if (IsPrivateOrLocal) return ScopeCategory;
            if (!string.IsNullOrWhiteSpace(CountryCode) && !string.IsNullOrWhiteSpace(Organization))
            {
                string asnPart = !string.IsNullOrWhiteSpace(Asn) ? $" ({Asn})" : "";
                return $"{CountryCode} · {Organization}{asnPart}";
            }
            if (!string.IsNullOrWhiteSpace(Organization))
                return !string.IsNullOrWhiteSpace(Asn) ? $"{Organization} ({Asn})" : Organization;
            if (!string.IsNullOrWhiteSpace(CountryCode))
                return $"{CountryCode} · {CountryName}";
            return ScopeCategory;
        }
    }
}

/// <summary>
/// Provides instant offline IP classification, well-known ASN/Organization mapping,
/// and cached remote IP threat lookup URLs (AbuseIPDB, Shodan, VirusTotal).
/// </summary>
public sealed class IpIntelligenceService
{
    public sealed record KnownPrefix(IPNetwork Network, string CountryCode, string CountryName, string Asn, string Organization, string Category)
    {
        public string Cidr => $"{Network.BaseAddress}/{Network.PrefixLength}";
    }

    private sealed record ImportedIpRange(uint StartHostOrder, uint EndHostOrder, string CountryCode, string CountryName, string Asn, string Organization);

    private static readonly List<KnownPrefix> KnownPrefixes = BuildKnownPrefixes();
    private static readonly List<KnownPrefix> CountryAndRiskPrefixes = BuildHighRiskCountryAndAsnPrefixes();

    private readonly ConcurrentDictionary<string, IpIntelligenceInfo> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, IpIntelligenceInfo> _externalCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<ImportedIpRange> _importedRanges = new();
    private readonly object _sync = new();

    public IpIntelligenceService()
    {
        LoadPersistentCache();
        TryLoadDefaultCsv();
    }

    public int ImportedRangeCount
    {
        get { lock (_sync) return _importedRanges.Count; }
    }

    public IpIntelligenceInfo Analyze(IPAddress? address) => Inspect(address);

    public IpIntelligenceInfo Inspect(IPAddress? address)
    {
        if (address is null)
            return new IpIntelligenceInfo("*", "", "", "", "Unspecified", "Local / Unbound", true);

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();

        string key = address.ToString();
        if (_externalCache.TryGetValue(key, out var enriched))
            return enriched;

        if (_cache.TryGetValue(key, out var cached))
            return cached;

        var info = ClassifyOffline(address, key);

        if (!info.IsPrivateOrLocal && string.IsNullOrEmpty(info.CountryCode) && address.AddressFamily == AddressFamily.InterNetwork)
        {
            var imported = LookupImportedRange(address);
            if (imported is not null)
            {
                info = new IpIntelligenceInfo(
                    key,
                    imported.CountryCode,
                    imported.CountryName,
                    imported.Asn,
                    imported.Organization,
                    "GeoIP Database",
                    false);
            }
        }

        _cache[key] = info;
        return info;
    }

    /// <summary>Records externally resolved Country/ASN intelligence for a public IP and invalidates cached classification.</summary>
    public void RecordExternalIntel(IpIntelligenceInfo info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (string.IsNullOrWhiteSpace(info.Ip)) return;
        _externalCache[info.Ip] = info;
        _cache[info.Ip] = info;
    }

    public void SavePersistentCache(string? path = null)
    {
        try
        {
            string target = path ?? EngineStoragePaths.IpIntelCachePath;
            string? dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var snapshot = _externalCache.Values.Take(5000).ToList();
            File.WriteAllText(target, JsonSerializer.Serialize(snapshot));
        }
        catch { }
    }

    private void LoadPersistentCache(string? path = null)
    {
        try
        {
            string target = path ?? EngineStoragePaths.IpIntelCachePath;
            if (!File.Exists(target)) return;
            var items = JsonSerializer.Deserialize<List<IpIntelligenceInfo>>(File.ReadAllText(target));
            if (items is null) return;
            foreach (var item in items)
            {
                if (!string.IsNullOrWhiteSpace(item.Ip))
                    _externalCache[item.Ip] = item;
            }
        }
        catch { }
    }

    private void TryLoadDefaultCsv()
    {
        try
        {
            string csvPath = Path.Combine(EngineStoragePaths.BaseDirectory, "geoip-country.csv");
            if (File.Exists(csvPath))
                ImportGeoIpCsv(csvPath);
        }
        catch { }
    }

    /// <summary>
    /// Imports an IPv4 GeoIP CSV file (supports CIDR `1.2.3.0/24,CC,Country[,ASN,Org]` or range `startIp,endIp,CC[,Country]`).
    /// </summary>
    public int ImportGeoIpCsv(string csvPath)
    {
        if (string.IsNullOrWhiteSpace(csvPath) || !File.Exists(csvPath))
            return 0;

        var parsed = new List<ImportedIpRange>();
        foreach (var rawLine in File.ReadLines(csvPath))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            var cols = line.Split(',');
            if (cols.Length < 2) continue;

            string col0 = cols[0].Trim().Trim('"');
            string col1 = cols[1].Trim().Trim('"');

            if (IPNetwork.TryParse(col0, out var cidrNet) && cidrNet.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
            {
                uint start = ToHostOrderUInt32(cidrNet.BaseAddress);
                uint mask = cidrNet.PrefixLength == 0 ? 0u : (~0u << (32 - cidrNet.PrefixLength));
                uint end = start | ~mask;
                string cc = col1.ToUpperInvariant();
                if (cc.Length != 2) continue;
                string country = cols.Length > 2 ? cols[2].Trim().Trim('"') : cc;
                string asn = cols.Length > 3 ? cols[3].Trim().Trim('"') : "";
                string org = cols.Length > 4 ? cols[4].Trim().Trim('"') : country;
                parsed.Add(new ImportedIpRange(start, end, cc, country, asn, org));
            }
            else if (cols.Length >= 3 &&
                     IPAddress.TryParse(col0, out var startIp) && startIp.AddressFamily == AddressFamily.InterNetwork &&
                     IPAddress.TryParse(col1, out var endIp) && endIp.AddressFamily == AddressFamily.InterNetwork)
            {
                uint start = ToHostOrderUInt32(startIp);
                uint end = ToHostOrderUInt32(endIp);
                if (end < start) continue;
                string cc = cols[2].Trim().Trim('"').ToUpperInvariant();
                if (cc.Length != 2) continue;
                string country = cols.Length > 3 ? cols[3].Trim().Trim('"') : cc;
                string asn = cols.Length > 4 ? cols[4].Trim().Trim('"') : "";
                string org = cols.Length > 5 ? cols[5].Trim().Trim('"') : country;
                parsed.Add(new ImportedIpRange(start, end, cc, country, asn, org));
            }
        }

        parsed.Sort(static (a, b) => a.StartHostOrder.CompareTo(b.StartHostOrder));
        lock (_sync)
        {
            _importedRanges.Clear();
            _importedRanges.AddRange(parsed);
        }
        _cache.Clear();
        return parsed.Count;
    }

    public static IReadOnlyList<string> GetKnownCidrsForCountry(string countryCode)
    {
        if (string.IsNullOrWhiteSpace(countryCode)) return Array.Empty<string>();
        string cc = countryCode.Trim().ToUpperInvariant();
        return KnownPrefixes.Concat(CountryAndRiskPrefixes)
            .Where(p => p.CountryCode.Equals(cc, StringComparison.OrdinalIgnoreCase))
            .Select(p => p.Cidr)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<string> GetKnownCidrsForAsn(string asnOrTag)
    {
        if (string.IsNullOrWhiteSpace(asnOrTag)) return Array.Empty<string>();
        string key = asnOrTag.Trim().ToUpperInvariant();
        if (!key.StartsWith("AS", StringComparison.Ordinal) && key != "TOR" && key != "TOR_EXITS" && int.TryParse(key, out _))
            key = "AS" + key;

        return KnownPrefixes.Concat(CountryAndRiskPrefixes)
            .Where(p =>
                p.Asn.Equals(key, StringComparison.OrdinalIgnoreCase) ||
                ((key == "TOR" || key == "TOR_EXITS") && p.Category.Contains("Tor Exit", StringComparison.OrdinalIgnoreCase)))
            .Select(p => p.Cidr)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public IReadOnlyList<string> GetImportedCidrsForCountry(string countryCode, int maxCidrs = 120)
    {
        if (string.IsNullOrWhiteSpace(countryCode)) return Array.Empty<string>();
        string cc = countryCode.Trim().ToUpperInvariant();
        var list = new List<string>();
        lock (_sync)
        {
            foreach (var r in _importedRanges)
            {
                if (!r.CountryCode.Equals(cc, StringComparison.OrdinalIgnoreCase)) continue;
                list.AddRange(RangeToCidrs(r.StartHostOrder, r.EndHostOrder));
                if (list.Count >= maxCidrs) break;
            }
        }
        return list;
    }

    private ImportedIpRange? LookupImportedRange(IPAddress ipv4)
    {
        uint val = ToHostOrderUInt32(ipv4);
        lock (_sync)
        {
            int lo = 0, hi = _importedRanges.Count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                var item = _importedRanges[mid];
                if (val < item.StartHostOrder) hi = mid - 1;
                else if (val > item.EndHostOrder) lo = mid + 1;
                else return item;
            }
        }
        return null;
    }

    private static uint ToHostOrderUInt32(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static IEnumerable<string> RangeToCidrs(uint start, uint end)
    {
        while (start <= end)
        {
            byte maxSize = 32;
            while (maxSize > 0)
            {
                uint mask = ~((1u << (32 - (maxSize - 1))) - 1);
                if ((start & mask) != start) break;
                maxSize--;
            }

            double x = Math.Log2(end - start + 1.0);
            byte maxDiff = (byte)(32 - (byte)Math.Floor(x));
            if (maxSize < maxDiff) maxSize = maxDiff;

            uint netBytes = start;
            var ip = new IPAddress(new[] { (byte)(netBytes >> 24), (byte)(netBytes >> 16), (byte)(netBytes >> 8), (byte)netBytes });
            yield return $"{ip}/{maxSize}";

            uint blockSize = maxSize == 0 ? uint.MaxValue : (1u << (32 - maxSize));
            if (start > uint.MaxValue - blockSize) break;
            start += blockSize;
        }
    }

    public static string GetAbuseIpDbUrl(IPAddress address)
    {
        var clean = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return $"https://www.abuseipdb.com/check/{Uri.EscapeDataString(clean.ToString())}";
    }

    public static string GetAbuseIpDbUrl(string ipText) =>
        $"https://www.abuseipdb.com/check/{Uri.EscapeDataString((ipText ?? "").Trim())}";

    public static string GetShodanUrl(IPAddress address)
    {
        var clean = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return $"https://www.shodan.io/host/{Uri.EscapeDataString(clean.ToString())}";
    }

    public static string GetShodanUrl(string ipText) =>
        $"https://www.shodan.io/host/{Uri.EscapeDataString((ipText ?? "").Trim())}";

    public static bool IsPublicInternetIp(IPAddress? address)
    {
        if (address is null) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        return !ClassifyOffline(address, address.ToString()).IsPrivateOrLocal;
    }

    private static IpIntelligenceInfo ClassifyOffline(IPAddress address, string ipText)
    {
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
        {
            return new IpIntelligenceInfo(ipText, "LOCAL", "This PC", "Loopback", "Localhost (This PC)", "Local Loopback", true);
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = address.GetAddressBytes();
            // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
            if (b[0] == 10 ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                (b[0] == 192 && b[1] == 168))
            {
                return new IpIntelligenceInfo(ipText, "LAN", "Local Network", "RFC1918", "Home / Private LAN", "Local Network (LAN)", true);
            }

            // 169.254.0.0/16 Link-local
            if (b[0] == 169 && b[1] == 254)
            {
                return new IpIntelligenceInfo(ipText, "LINK", "Link-Local", "APIPA", "Link-Local Auto-IP", "Link-Local", true);
            }

            // 100.64.0.0/10 CGNAT / Tailscale
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
            {
                return new IpIntelligenceInfo(ipText, "VPN", "Carrier NAT / VPN", "RFC6598", "Tailscale / CGNAT Mesh", "VPN / CGNAT", true);
            }

            // 224.0.0.0/4 Multicast & 255.255.255.255 Broadcast
            if (b[0] >= 224)
            {
                return new IpIntelligenceInfo(ipText, "LAN", "Local Broadcast", "Multicast", "LAN Discovery / Multicast", "LAN Multicast", true);
            }
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6SiteLocal)
            {
                return new IpIntelligenceInfo(ipText, "LAN", "Local IPv6", "Link-Local", "Local Network (IPv6)", "Local Network (IPv6)", true);
            }

            if (address.IsIPv6Multicast)
            {
                return new IpIntelligenceInfo(ipText, "LAN", "IPv6 Multicast", "Multicast", "LAN Discovery (IPv6)", "LAN Multicast", true);
            }

            byte[] b = address.GetAddressBytes();
            // fc00::/7 Unique Local Address (ULA)
            if ((b[0] & 0xFE) == 0xFC)
            {
                return new IpIntelligenceInfo(ipText, "LAN", "Private IPv6", "ULA", "Home / Private LAN (IPv6)", "Local Network (LAN)", true);
            }
        }

        foreach (var prefix in KnownPrefixes)
        {
            if (prefix.Network.Contains(address))
            {
                return new IpIntelligenceInfo(
                    ipText,
                    prefix.CountryCode,
                    prefix.CountryName,
                    prefix.Asn,
                    prefix.Organization,
                    prefix.Category,
                    false);
            }
        }

        foreach (var prefix in CountryAndRiskPrefixes)
        {
            if (prefix.Network.Contains(address))
            {
                return new IpIntelligenceInfo(
                    ipText,
                    prefix.CountryCode,
                    prefix.CountryName,
                    prefix.Asn,
                    prefix.Organization,
                    prefix.Category,
                    false);
            }
        }

        return new IpIntelligenceInfo(ipText, "", "Public Internet", "", "Public Internet Host", "Public Internet", false);
    }

    private static List<KnownPrefix> BuildKnownPrefixes()
    {
        var list = new List<KnownPrefix>();
        void Add(string cidr, string cc, string country, string asn, string org, string cat)
        {
            if (IPNetwork.TryParse(cidr, out var net))
                list.Add(new KnownPrefix(net, cc, country, asn, org, cat));
        }

        // Cloudflare DNS & Edge CDN
        Add("1.1.1.0/24", "US", "United States", "AS13335", "Cloudflare DNS", "DNS / Edge CDN");
        Add("1.0.0.0/24", "US", "United States", "AS13335", "Cloudflare DNS", "DNS / Edge CDN");
        Add("104.16.0.0/12", "US", "United States", "AS13335", "Cloudflare, Inc.", "Global CDN / Security");
        Add("172.64.0.0/13", "US", "United States", "AS13335", "Cloudflare, Inc.", "Global CDN / Security");
        Add("162.158.0.0/15", "US", "United States", "AS13335", "Cloudflare, Inc.", "Global CDN / Security");
        Add("188.114.96.0/20", "US", "United States", "AS13335", "Cloudflare, Inc.", "Global CDN / Security");
        Add("2606:4700::/32", "US", "United States", "AS13335", "Cloudflare, Inc.", "Global CDN / Security");

        // Quad9 DNS
        Add("9.9.9.0/24", "CH", "Switzerland", "AS19281", "Quad9 Security DNS", "Security DNS Resolver");
        Add("149.112.112.0/24", "CH", "Switzerland", "AS19281", "Quad9 Security DNS", "Security DNS Resolver");
        Add("2620:fe::/48", "CH", "Switzerland", "AS19281", "Quad9 Security DNS", "Security DNS Resolver");

        // Google DNS & Cloud / YouTube
        Add("8.8.8.0/24", "US", "United States", "AS15169", "Google Public DNS", "DNS Resolver");
        Add("8.8.4.0/24", "US", "United States", "AS15169", "Google Public DNS", "DNS Resolver");
        Add("142.250.0.0/15", "US", "United States", "AS15169", "Google LLC", "Web / Media Infrastructure");
        Add("172.217.0.0/16", "US", "United States", "AS15169", "Google LLC", "Web / Media Infrastructure");
        Add("216.58.192.0/19", "US", "United States", "AS15169", "Google LLC", "Web / Media Infrastructure");
        Add("74.125.0.0/16", "US", "United States", "AS15169", "Google LLC", "Web / Media Infrastructure");
        Add("34.0.0.0/9", "US", "United States", "AS15169", "Google Cloud", "Cloud Infrastructure");
        Add("35.184.0.0/13", "US", "United States", "AS15169", "Google Cloud", "Cloud Infrastructure");
        Add("2001:4860::/32", "US", "United States", "AS15169", "Google LLC", "Web / Media Infrastructure");

        // Microsoft / Azure / Windows Update
        Add("20.0.0.0/8", "US", "United States", "AS8075", "Microsoft Azure", "Cloud / OS Services");
        Add("13.64.0.0/11", "US", "United States", "AS8075", "Microsoft Corporation", "Cloud / OS Services");
        Add("13.96.0.0/13", "US", "United States", "AS8075", "Microsoft Corporation", "Cloud / OS Services");
        Add("13.104.0.0/14", "US", "United States", "AS8075", "Microsoft Corporation", "Cloud / OS Services");
        Add("40.64.0.0/10", "US", "United States", "AS8075", "Microsoft Corporation", "Cloud / OS Services");
        Add("51.104.0.0/13", "EU", "Europe", "AS8075", "Microsoft Azure Europe", "Cloud / OS Services");
        Add("52.96.0.0/12", "US", "United States", "AS8075", "Microsoft 365", "Cloud / OS Services");
        Add("2603:1000::/24", "US", "United States", "AS8075", "Microsoft Corporation", "Cloud / OS Services");

        // GitHub
        Add("140.82.112.0/20", "US", "United States", "AS36459", "GitHub, Inc.", "Developer Platform");
        Add("185.199.108.0/22", "US", "United States", "AS54113", "GitHub Pages / Fastly", "CDN / Developer Platform");

        // Fastly CDN
        Add("151.101.0.0/16", "US", "United States", "AS54113", "Fastly CDN", "Global CDN");
        Add("199.232.0.0/16", "US", "United States", "AS54113", "Fastly CDN", "Global CDN");

        // Amazon AWS / CloudFront
        Add("3.0.0.0/9", "US", "United States", "AS16509", "Amazon AWS", "Cloud / CDN");
        Add("18.128.0.0/9", "US", "United States", "AS16509", "Amazon AWS", "Cloud / CDN");
        Add("52.0.0.0/10", "US", "United States", "AS16509", "Amazon AWS", "Cloud / CDN");
        Add("54.64.0.0/11", "US", "United States", "AS16509", "Amazon AWS", "Cloud / CDN");
        Add("13.32.0.0/15", "US", "United States", "AS16509", "Amazon CloudFront", "Global CDN");
        Add("13.224.0.0/14", "US", "United States", "AS16509", "Amazon CloudFront", "Global CDN");
        Add("99.84.0.0/16", "US", "United States", "AS16509", "Amazon CloudFront", "Global CDN");

        // Akamai CDN
        Add("23.0.0.0/12", "US", "United States", "AS20940", "Akamai Technologies", "Global CDN");
        Add("104.64.0.0/10", "US", "United States", "AS20940", "Akamai Technologies", "Global CDN");

        // Valve / Steam Gaming Network
        Add("155.133.224.0/19", "EU", "Europe / US", "AS32590", "Valve Corporation (Steam)", "Gaming Infrastructure");
        Add("162.254.192.0/21", "US", "United States", "AS32590", "Valve Corporation (Steam)", "Gaming Infrastructure");
        Add("185.25.180.0/22", "EU", "Europe", "AS32590", "Valve Corporation (Steam)", "Gaming Infrastructure");

        // Meta / Facebook / WhatsApp
        Add("157.240.0.0/16", "US", "United States", "AS32934", "Meta Platforms, Inc.", "Social Media");
        Add("31.13.64.0/18", "IE", "Ireland", "AS32934", "Meta Platforms, Inc.", "Social Media");

        // Apple Inc.
        Add("17.0.0.0/8", "US", "United States", "AS714", "Apple Inc.", "OS / Cloud Services");

        return list;
    }

    private static List<KnownPrefix> BuildHighRiskCountryAndAsnPrefixes()
    {
        var list = new List<KnownPrefix>();
        void Add(string cidr, string cc, string country, string asn, string org, string cat)
        {
            if (IPNetwork.TryParse(cidr, out var net))
                list.Add(new KnownPrefix(net, cc, country, asn, org, cat));
        }

        // Known Tor Exit / Relay Infrastructure
        foreach (var cidr in new[]
        {
            "185.220.100.0/22", "185.220.101.0/24", "185.220.102.0/24", "185.220.103.0/24",
            "109.70.100.0/24", "171.25.193.0/24", "192.42.116.0/24", "199.249.230.0/24",
            "204.85.191.0/24", "51.15.43.205/32", "185.100.87.0/24"
        })
        {
            Add(cidr, "TOR", "Tor Anonymizer Network", "TOR", "Tor Exit / Relay Network", "Tor Exit Node");
        }

        // High-Risk Bulletproof / Abused Hosting ASNs
        foreach (var cidr in new[] { "45.135.232.0/22", "45.140.146.0/23", "185.246.128.0/22", "194.26.135.0/24", "194.36.178.0/24", "91.219.236.0/22" })
            Add(cidr, "NL", "Bulletproof VPS", "AS44477", "Stark Industries Solutions", "High-Risk VPS Hoster");

        foreach (var cidr in new[] { "89.44.0.0/16", "146.70.0.0/16", "185.107.56.0/22", "194.110.114.0/23", "37.120.192.0/18", "193.27.14.0/24" })
            Add(cidr, "RO", "Romania / Transit", "AS9009", "M247 Europe SRL", "Transit / VPN Hosting");

        foreach (var cidr in new[] { "46.249.32.0/19", "109.201.132.0/22", "185.62.188.0/22", "188.208.0.0/16" })
            Add(cidr, "NL", "Netherlands Hosting", "AS49981", "WorldStream B.V.", "VPS Hosting");

        // KP - North Korea (Star Joint Venture)
        Add("175.45.176.0/22", "KP", "North Korea", "AS131279", "Star Joint Venture Co.", "Geo-Region KP");

        // RU - Russia (Major Telecom & Hosting Blocks)
        foreach (var cidr in new[]
        {
            "5.8.0.0/16", "5.16.0.0/14", "5.128.0.0/13", "5.136.0.0/13", "31.130.0.0/15", "37.144.0.0/13",
            "46.0.0.0/14", "46.138.0.0/15", "46.146.0.0/15", "46.188.0.0/16", "77.37.128.0/17",
            "77.88.0.0/18", "78.24.0.0/15", "78.36.0.0/15", "78.106.0.0/15", "79.139.128.0/17",
            "83.149.0.0/16", "85.140.0.0/15", "87.226.0.0/16", "87.250.224.0/19", "89.178.0.0/15",
            "91.76.0.0/14", "91.192.0.0/16", "93.158.128.0/18", "94.25.0.0/16", "95.24.0.0/13",
            "95.165.0.0/16", "109.188.0.0/15", "176.59.0.0/16", "178.49.0.0/16", "178.64.0.0/13",
            "178.140.0.0/15", "185.11.60.0/22", "188.162.0.0/15", "212.1.224.0/19", "213.87.0.0/16",
            "217.69.128.0/19"
        })
        {
            Add(cidr, "RU", "Russia", "AS12389", "Rostelecom / RU Space", "Geo-Region RU");
        }

        // CN - China (Major ChinaNet, CMNET, Unicom Allocations)
        foreach (var cidr in new[]
        {
            "1.12.0.0/14", "1.24.0.0/13", "1.56.0.0/13", "1.80.0.0/13", "1.180.0.0/14", "14.16.0.0/12",
            "14.128.0.0/12", "27.8.0.0/13", "27.16.0.0/12", "36.32.0.0/13", "36.40.0.0/13", "36.96.0.0/12",
            "39.64.0.0/11", "42.48.0.0/12", "42.192.0.0/12", "47.92.0.0/14", "49.64.0.0/11", "58.16.0.0/13",
            "58.32.0.0/11", "59.32.0.0/11", "60.0.0.0/11", "61.128.0.0/10", "101.0.0.0/11", "106.0.0.0/10",
            "110.80.0.0/12", "111.0.0.0/10", "112.0.0.0/10", "113.0.0.0/10", "114.64.0.0/10", "115.192.0.0/10",
            "116.0.0.0/10", "117.0.0.0/10", "118.64.0.0/10", "119.0.0.0/10", "120.0.0.0/10", "121.0.0.0/10",
            "122.64.0.0/10", "123.0.0.0/10", "124.64.0.0/10", "125.32.0.0/11", "180.96.0.0/11",
            "182.128.0.0/11", "183.0.0.0/10", "202.96.0.0/12", "218.0.0.0/10", "219.128.0.0/11",
            "220.160.0.0/11", "221.192.0.0/10", "222.128.0.0/10", "223.64.0.0/11"
        })
        {
            Add(cidr, "CN", "China", "AS4134", "ChinaNet / CN Space", "Geo-Region CN");
        }

        // IR - Iran (Major Allocations)
        foreach (var cidr in new[]
        {
            "2.144.0.0/14", "2.176.0.0/12", "5.22.0.0/17", "5.52.0.0/16", "5.106.0.0/16", "5.112.0.0/12",
            "5.160.0.0/13", "5.200.0.0/14", "31.2.128.0/17", "31.14.64.0/18", "31.56.0.0/13", "37.98.0.0/16",
            "37.137.0.0/16", "37.156.0.0/16", "37.254.0.0/15", "46.32.0.0/16", "46.100.0.0/15", "46.209.0.0/16",
            "78.38.0.0/15", "79.127.0.0/16", "80.191.0.0/16", "85.15.0.0/16", "85.133.128.0/17", "89.165.0.0/16",
            "91.98.0.0/15", "91.240.0.0/16", "185.4.28.0/22", "185.105.184.0/22", "185.143.232.0/22"
        })
        {
            Add(cidr, "IR", "Iran", "AS48159", "TIC / IR Space", "Geo-Region IR");
        }

        // BY - Belarus (Beltelecom)
        foreach (var cidr in new[]
        {
            "37.214.0.0/15", "46.53.128.0/17", "82.209.192.0/18", "86.57.128.0/17", "93.84.0.0/15",
            "93.125.0.0/16", "178.120.0.0/13", "194.158.192.0/19"
        })
        {
            Add(cidr, "BY", "Belarus", "AS6697", "Beltelecom / BY Space", "Geo-Region BY");
        }

        return list;
    }
}
