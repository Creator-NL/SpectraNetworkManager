using System.Net;
using System.Net.Http;
using System.Text.Json;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Platform.Windows.Hunting;

/// <summary>
/// On-demand public IP GeoIP &amp; ASN lookup helper (only executed when explicitly requested by the user).
/// Queries public RDAP / ip-api metadata for unknown public IPs and caches results locally in <see cref="IpIntelligenceService"/>.
/// </summary>
public sealed class IpEnrichmentClient
{
    private static readonly HttpClient SharedHttp = new()
    {
        Timeout = TimeSpan.FromSeconds(4)
    };

    public async Task<int> EnrichUnknownIpsAsync(
        IpIntelligenceService intelService,
        IEnumerable<IPAddress> candidates,
        int maxLookups = 15,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(intelService);
        ArgumentNullException.ThrowIfNull(candidates);

        var targets = new List<IPAddress>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var raw in candidates)
        {
            if (raw is null) continue;
            var ip = raw.IsIPv4MappedToIPv6 ? raw.MapToIPv4() : raw;
            if (!seen.Add(ip.ToString())) continue;

            var existing = intelService.Inspect(ip);
            if (!existing.IsPrivateOrLocal && string.IsNullOrWhiteSpace(existing.CountryCode))
            {
                targets.Add(ip);
                if (targets.Count >= maxLookups) break;
            }
        }

        if (targets.Count == 0) return 0;

        int updated = 0;
        foreach (var ip in targets)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                string url = $"http://ip-api.com/json/{Uri.EscapeDataString(ip.ToString())}?fields=status,countryCode,country,as,org,isp";
                using var resp = await SharedHttp.GetAsync(url, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) continue;

                string json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                if (!root.TryGetProperty("status", out var statusEl) || statusEl.GetString() != "success")
                    continue;

                string cc = root.TryGetProperty("countryCode", out var ccEl) ? (ccEl.GetString() ?? "") : "";
                string country = root.TryGetProperty("country", out var cEl) ? (cEl.GetString() ?? cc) : cc;
                string rawAs = root.TryGetProperty("as", out var asEl) ? (asEl.GetString() ?? "") : "";
                string asn = ExtractAsnNumber(rawAs);
                string org = root.TryGetProperty("org", out var orgEl) ? (orgEl.GetString() ?? "") : "";
                if (string.IsNullOrWhiteSpace(org) && root.TryGetProperty("isp", out var ispEl))
                    org = ispEl.GetString() ?? "";
                if (string.IsNullOrWhiteSpace(org)) org = country;

                var info = new IpIntelligenceInfo(ip.ToString(), cc, country, asn, org, "Enriched GeoIP/ASN", false);
                intelService.RecordExternalIntel(info);
                updated++;
            }
            catch (OperationCanceledException) { throw; }
            catch { }
        }

        if (updated > 0)
        {
            intelService.SavePersistentCache();
        }
        return updated;
    }

    private static string ExtractAsnNumber(string rawAs)
    {
        if (string.IsNullOrWhiteSpace(rawAs)) return "";
        int space = rawAs.IndexOf(' ');
        string token = space > 0 ? rawAs[..space] : rawAs;
        return token.StartsWith("AS", StringComparison.OrdinalIgnoreCase) ? token.ToUpperInvariant() : "";
    }
}
