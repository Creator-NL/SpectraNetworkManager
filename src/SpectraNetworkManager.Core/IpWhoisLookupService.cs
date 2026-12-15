using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace SpectraNetworkManager.Core;

public sealed record IpWhoisResult(
    string Ip,
    string Organization,
    string NetworkName,
    string CountryCode,
    string CidrOrRange,
    string Registry,
    string Description,
    string Source,
    DateTimeOffset RetrievedAtUtc,
    bool IsPrivateOrLocal = false,
    bool IsLiveRdap = false)
{
    public string FormatCompactSummary(string? reverseDns = null)
    {
        if (IsPrivateOrLocal)
        {
            return !string.IsNullOrWhiteSpace(reverseDns)
                ? $"{Organization} ({reverseDns})"
                : Organization;
        }

        var parts = new List<string>();
        string orgDisplay = !string.IsNullOrWhiteSpace(Organization)
            ? Organization
            : !string.IsNullOrWhiteSpace(NetworkName)
                ? NetworkName
                : "Unknown Owner";

        if (!string.IsNullOrWhiteSpace(NetworkName) &&
            !orgDisplay.Contains(NetworkName, StringComparison.OrdinalIgnoreCase))
        {
            orgDisplay = $"{orgDisplay} ({NetworkName})";
        }
        parts.Add(orgDisplay);

        if (!string.IsNullOrWhiteSpace(CountryCode))
            parts.Add(CountryCode);

        if (!string.IsNullOrWhiteSpace(CidrOrRange))
            parts.Add(CidrOrRange);

        if (!string.IsNullOrWhiteSpace(Registry))
            parts.Add(Registry);
        else if (!IsLiveRdap && !string.IsNullOrWhiteSpace(Source))
            parts.Add(Source);

        return string.Join(" • ", parts);
    }

    public string FormatDetailedReport(string? reverseDns = null)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"IP Address   : {Ip}");
        if (!string.IsNullOrWhiteSpace(reverseDns))
            sb.AppendLine($"Reverse DNS  : {reverseDns}");
        sb.AppendLine($"Organization : {(string.IsNullOrWhiteSpace(Organization) ? "(not listed)" : Organization)}");
        if (!string.IsNullOrWhiteSpace(NetworkName))
            sb.AppendLine($"NetName      : {NetworkName}");
        if (!string.IsNullOrWhiteSpace(CountryCode))
            sb.AppendLine($"Country      : {CountryCode}");
        if (!string.IsNullOrWhiteSpace(CidrOrRange))
            sb.AppendLine($"CIDR / Range : {CidrOrRange}");
        if (!string.IsNullOrWhiteSpace(Registry))
            sb.AppendLine($"Registry/RIR : {Registry}");
        if (!string.IsNullOrWhiteSpace(Description))
            sb.AppendLine($"Description  : {Description}");
        sb.AppendLine($"Source       : {Source}");
        sb.Append($"RDAP URL     : https://rdap.org/ip/{Ip}");
        return sb.ToString();
    }
}

/// <summary>
/// Non-blocking, cached IP WHOIS / RDAP owner lookup service used to identify who owns
/// a remote IP shown in Network Prompts and connection inspectors.
/// Falls back instantaneously to local <see cref="IpIntelligenceService"/> classifications when offline.
/// </summary>
public sealed class IpWhoisLookupService
{
    private static readonly HttpClient SharedHttp = CreateDefaultHttpClient();

    private readonly ConcurrentDictionary<string, IpWhoisResult> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<IPAddress, CancellationToken, Task<string?>> _rdapFetcher;
    private readonly TimeSpan _timeout;

    public IpWhoisLookupService(
        Func<IPAddress, CancellationToken, Task<string?>>? rdapFetcher = null,
        TimeSpan? timeout = null)
    {
        _rdapFetcher = rdapFetcher ?? FetchRdapJsonAsync;
        _timeout = timeout ?? TimeSpan.FromSeconds(3.5);
    }

    private static HttpClient CreateDefaultHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(5)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SpectraNetworkManager/2.6");
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/rdap+json"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return client;
    }

    public IpWhoisResult? TryGetCached(IPAddress? ip)
    {
        if (ip is null) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        return _cache.TryGetValue(ip.ToString(), out var cached) ? cached : null;
    }

    public IpWhoisResult LookupOfflineFallback(
        IPAddress? rawIp,
        IpIntelligenceService? intel = null,
        string? reverseDns = null)
    {
        if (rawIp is null)
        {
            return new IpWhoisResult(
                "*", "No remote IP", "", "", "", "", "No external remote endpoint detected.", "Local", DateTimeOffset.UtcNow, IsPrivateOrLocal: true);
        }

        var ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
        string key = ip.ToString();

        if (_cache.TryGetValue(key, out var cached))
            return cached;

        var info = intel?.Inspect(ip);
        if (Display.IsLocalAddress(ip) || info is { IsPrivateOrLocal: true })
        {
            return new IpWhoisResult(
                key,
                info?.ScopeCategory ?? "Private / Local Network",
                "LOCAL",
                "",
                "",
                "Local",
                info?.Organization ?? "Internal or loopback address",
                "Offline",
                DateTimeOffset.UtcNow,
                IsPrivateOrLocal: true);
        }

        if (info is not null && (!string.IsNullOrWhiteSpace(info.Organization) || !string.IsNullOrWhiteSpace(info.CountryCode)))
        {
            string org = !string.IsNullOrWhiteSpace(info.Organization) ? info.Organization : info.CountryName;
            return new IpWhoisResult(
                key,
                org,
                info.Asn,
                info.CountryCode,
                "",
                "",
                info.ScopeCategory,
                "Offline Intel",
                DateTimeOffset.UtcNow);
        }

        return new IpWhoisResult(
            key,
            !string.IsNullOrWhiteSpace(reverseDns) ? reverseDns : "Public IP (WHOIS pending)",
            "",
            "",
            "",
            "",
            "",
            "Offline",
            DateTimeOffset.UtcNow);
    }

    public async Task<IpWhoisResult> LookupAsync(
        IPAddress rawIp,
        IpIntelligenceService? intel = null,
        string? reverseDns = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(rawIp);
        var ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
        string key = ip.ToString();

        if (_cache.TryGetValue(key, out var cached))
            return cached;

        var fallback = LookupOfflineFallback(ip, intel, reverseDns);
        if (fallback.IsPrivateOrLocal)
        {
            _cache[key] = fallback;
            return fallback;
        }

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_timeout);

            string? json = await _rdapFetcher(ip, timeoutCts.Token).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(json))
            {
                var parsed = ParseRdapJson(key, json);
                if (parsed is not null)
                {
                    // Merge known ASN from offline intel if RDAP omitted it
                    if (string.IsNullOrWhiteSpace(parsed.NetworkName) && !string.IsNullOrWhiteSpace(fallback.NetworkName))
                    {
                        parsed = parsed with { NetworkName = fallback.NetworkName };
                    }
                    _cache[key] = parsed;

                    if (intel is not null && !string.IsNullOrWhiteSpace(parsed.Organization))
                    {
                        var existing = intel.Inspect(ip);
                        intel.RecordExternalIntel(new IpIntelligenceInfo(
                            key,
                            !string.IsNullOrWhiteSpace(parsed.CountryCode) ? parsed.CountryCode : existing.CountryCode,
                            !string.IsNullOrWhiteSpace(parsed.CountryCode) ? parsed.CountryCode : existing.CountryName,
                            existing.Asn,
                            parsed.Organization,
                            !string.IsNullOrWhiteSpace(parsed.Registry) ? $"RDAP ({parsed.Registry})" : "RDAP WHOIS",
                            false));
                    }

                    return parsed;
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Keep prompt responsive offline or if RDAP times out
        }

        string offlineOrg = !string.IsNullOrWhiteSpace(fallback.Organization) &&
                            !fallback.Organization.StartsWith("Public IP", StringComparison.OrdinalIgnoreCase)
            ? fallback.Organization
            : !string.IsNullOrWhiteSpace(reverseDns)
                ? reverseDns
                : "Public IP (WHOIS offline / unavailable)";

        return fallback with
        {
            Organization = offlineOrg,
            Source = fallback.Source == "Offline" ? "Offline" : fallback.Source
        };
    }

    internal static IpWhoisResult? ParseRdapJson(string ip, string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;

            string netName = GetStringProp(root, "name");
            string country = GetStringProp(root, "country");
            string handle = GetStringProp(root, "handle");
            string port43 = GetStringProp(root, "port43");
            string cidr = ExtractCidrOrRange(root);
            string registry = DetectRirFromPort43OrLinks(root, port43);
            string desc = ExtractRemarks(root);

            var orgCandidates = new List<(int Priority, string Name)>();
            CollectEntityNames(root, orgCandidates, depth: 0);

            string org = orgCandidates
                .OrderByDescending(c => c.Priority)
                .Select(c => c.Name)
                .FirstOrDefault(n => !string.IsNullOrWhiteSpace(n)) ?? "";

            if (string.IsNullOrWhiteSpace(org))
                org = !string.IsNullOrWhiteSpace(desc) ? desc : netName;
            if (string.IsNullOrWhiteSpace(org) && string.IsNullOrWhiteSpace(netName) && string.IsNullOrWhiteSpace(cidr))
                return null;

            if (string.IsNullOrWhiteSpace(netName) && !string.IsNullOrWhiteSpace(handle))
                netName = handle;

            return new IpWhoisResult(
                ip,
                org.Trim(),
                netName.Trim(),
                country.Trim().ToUpperInvariant(),
                cidr.Trim(),
                registry,
                desc.Trim(),
                string.IsNullOrWhiteSpace(registry) ? "RDAP WHOIS" : $"RDAP • {registry}",
                DateTimeOffset.UtcNow,
                IsPrivateOrLocal: false,
                IsLiveRdap: true);
        }
        catch
        {
            return null;
        }
    }

    private static async Task<string?> FetchRdapJsonAsync(IPAddress ip, CancellationToken ct)
    {
        string url = $"https://rdap.org/ip/{Uri.EscapeDataString(ip.ToString())}";
        using var resp = await SharedHttp.GetAsync(url, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode) return null;
        return await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
    }

    private static string GetStringProp(JsonElement el, string propName)
    {
        return el.TryGetProperty(propName, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? ""
            : "";
    }

    private static string ExtractCidrOrRange(JsonElement root)
    {
        if (root.TryGetProperty("cidr0_cidrs", out var cidrsEl) && cidrsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in cidrsEl.EnumerateArray())
            {
                string prefix = GetStringProp(item, "v4prefix");
                if (string.IsNullOrWhiteSpace(prefix))
                    prefix = GetStringProp(item, "v6prefix");
                if (!string.IsNullOrWhiteSpace(prefix) && item.TryGetProperty("length", out var lenEl) && lenEl.TryGetInt32(out int len))
                    return $"{prefix}/{len}";
            }
        }

        string start = GetStringProp(root, "startAddress");
        string end = GetStringProp(root, "endAddress");
        if (!string.IsNullOrWhiteSpace(start) && !string.IsNullOrWhiteSpace(end))
            return $"{start} - {end}";
        return GetStringProp(root, "handle");
    }

    private static string DetectRirFromPort43OrLinks(JsonElement root, string port43)
    {
        string combined = port43;
        if (string.IsNullOrWhiteSpace(combined) && root.TryGetProperty("links", out var links) && links.ValueKind == JsonValueKind.Array)
        {
            foreach (var link in links.EnumerateArray())
            {
                string href = GetStringProp(link, "href");
                if (!string.IsNullOrWhiteSpace(href))
                {
                    combined = href;
                    break;
                }
            }
        }

        if (combined.Contains("arin", StringComparison.OrdinalIgnoreCase)) return "ARIN";
        if (combined.Contains("ripe", StringComparison.OrdinalIgnoreCase)) return "RIPE";
        if (combined.Contains("apnic", StringComparison.OrdinalIgnoreCase)) return "APNIC";
        if (combined.Contains("lacnic", StringComparison.OrdinalIgnoreCase)) return "LACNIC";
        if (combined.Contains("afrinic", StringComparison.OrdinalIgnoreCase)) return "AFRINIC";
        return "";
    }

    private static string ExtractRemarks(JsonElement root)
    {
        if (!root.TryGetProperty("remarks", out var remarks) || remarks.ValueKind != JsonValueKind.Array)
            return "";

        foreach (var remark in remarks.EnumerateArray())
        {
            if (remark.TryGetProperty("description", out var descArr) && descArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var d in descArr.EnumerateArray())
                {
                    if (d.ValueKind == JsonValueKind.String)
                    {
                        string? line = d.GetString();
                        if (!string.IsNullOrWhiteSpace(line))
                            return line.Trim();
                    }
                }
            }
        }
        return "";
    }

    private static void CollectEntityNames(JsonElement parent, List<(int Priority, string Name)> results, int depth)
    {
        if (depth > 3) return;
        if (!parent.TryGetProperty("entities", out var entities) || entities.ValueKind != JsonValueKind.Array)
            return;

        foreach (var entity in entities.EnumerateArray())
        {
            int roleBonus = 0;
            if (entity.TryGetProperty("roles", out var rolesEl) && rolesEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var r in rolesEl.EnumerateArray())
                {
                    string role = r.GetString() ?? "";
                    if (role.Equals("registrant", StringComparison.OrdinalIgnoreCase)) roleBonus = Math.Max(roleBonus, 40);
                    else if (role.Equals("administrative", StringComparison.OrdinalIgnoreCase)) roleBonus = Math.Max(roleBonus, 20);
                    else if (role.Equals("technical", StringComparison.OrdinalIgnoreCase)) roleBonus = Math.Max(roleBonus, 10);
                    else if (role.Equals("abuse", StringComparison.OrdinalIgnoreCase)) roleBonus = Math.Max(roleBonus, 1);
                }
            }

            if (entity.TryGetProperty("vcardArray", out var vcard) &&
                vcard.ValueKind == JsonValueKind.Array &&
                vcard.GetArrayLength() >= 2 &&
                vcard[1].ValueKind == JsonValueKind.Array)
            {
                foreach (var prop in vcard[1].EnumerateArray())
                {
                    if (prop.ValueKind != JsonValueKind.Array || prop.GetArrayLength() < 4) continue;
                    string propName = prop[0].GetString() ?? "";
                    string propVal = prop[3].ValueKind == JsonValueKind.String ? (prop[3].GetString() ?? "") : "";
                    if (string.IsNullOrWhiteSpace(propVal)) continue;

                    if (propName.Equals("org", StringComparison.OrdinalIgnoreCase))
                        results.Add((100 + roleBonus - depth * 5, propVal.Trim()));
                    else if (propName.Equals("fn", StringComparison.OrdinalIgnoreCase))
                        results.Add((50 + roleBonus - depth * 5, propVal.Trim()));
                }
            }

            CollectEntityNames(entity, results, depth + 1);
        }
    }
}
