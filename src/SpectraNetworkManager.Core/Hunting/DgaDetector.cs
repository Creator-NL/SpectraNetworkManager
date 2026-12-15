using System.Net;
using System.Text;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Core.Hunting;

public enum DgaVerdict
{
    Clean = 0,
    Suspicious = 1,
    HighConfidenceDga = 2
}

public sealed record DgaFinding(
    string Domain,
    string AnalyzedLabel,
    double Entropy,
    double VowelRatio,
    double DigitRatio,
    int MaxConsonantRun,
    double Score,
    DgaVerdict Verdict,
    string ActionTaken,
    string ReasonSummary,
    string ClientIp,
    DateTimeOffset DetectedAtUtc)
{
    public string VerdictBadge => Verdict switch
    {
        DgaVerdict.HighConfidenceDga => "🔴 HIGH DGA",
        DgaVerdict.Suspicious => "🟠 SUSPICIOUS DGA",
        _ => "🟢 CLEAN"
    };

    public string TimeDisplay => DetectedAtUtc.ToLocalTime().ToString("HH:mm:ss");
}

/// <summary>
/// Real-time Domain Generation Algorithm (DGA) entropy and linguistic anomaly detector.
/// Identifies algorithmically generated malware C2 domains while filtering out common CDNs, UUIDs, and local hostnames.
/// </summary>
public static class DgaDetector
{
    private static readonly string[] SafeInfraSuffixes =
    [
        "amazonaws.com", "cloudfront.net", "akamaized.net", "akamaihd.net", "akamai.net", "edgesuite.net",
        "azureedge.net", "azurewebsites.net", "trafficmanager.net", "windowsupdate.com", "microsoft.com",
        "msn.com", "live.com", "office.com", "office365.com", "googleusercontent.com", "ggpht.com",
        "googlevideo.com", "google.com", "gstatic.com", "googleapis.com", "youtube.com", "ytimg.com",
        "cloudflare.com", "cloudflareinsights.com", "github.com", "githubusercontent.com", "githubassets.com",
        "fastly.net", "fbcdn.net", "facebook.com", "instagram.com", "whatsapp.net", "discord.com",
        "discordapp.net", "discord.gg", "spotify.com", "scdn.co", "apple.com", "icloud.com", "mzstatic.com",
        "steamstatic.com", "steampowered.com", "steamcommunity.com", "tiktokcdn.com", "nvidia.com",
        "mozilla.org", "mozilla.net", "ubuntu.com", "debian.org", "wikipedia.org", "wikimedia.org"
    ];

    private static readonly HashSet<string> HighRiskDgaTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "top", "xyz", "club", "biz", "su", "tk", "pw", "ws", "cc", "work", "click", "buzz", "ru", "info", "cn", "gq", "ml", "cf"
    };

    private static readonly HashSet<string> LocalNonRoutableTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "local", "lan", "home", "internal", "corp", "arpa", "localhost", "localdomain", "intranet"
    };

    public static DgaFinding Analyze(string domain, string clientIp = "", string actionTaken = "Analyzed", int highConfidenceThreshold = 72)
    {
        var now = DateTimeOffset.UtcNow;
        string clean = DomainFilter.Normalize(domain);
        if (clean.Length == 0 || IPAddress.TryParse(clean, out _))
        {
            return CleanResult(clean, "", clientIp, actionTaken, "Empty or raw IP literal", now);
        }

        var parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return CleanResult(clean, clean, clientIp, actionTaken, "Single-label hostname", now);
        }

        string tld = parts[^1];
        if (LocalNonRoutableTlds.Contains(tld) || parts.Any(p => p.StartsWith('_')))
        {
            return CleanResult(clean, clean, clientIp, actionTaken, "Local discovery / SRV record", now);
        }

        // Skip trusted major infrastructure/CDN suffixes where randomized shard tokens are normal
        foreach (var suffix in SafeInfraSuffixes)
        {
            if (clean.Equals(suffix, StringComparison.OrdinalIgnoreCase) ||
                clean.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase))
            {
                return CleanResult(clean, suffix, clientIp, actionTaken, "Known CDN / platform infrastructure", now);
            }
        }

        string rootDomain = DomainIntelligence.GetRootDomain(clean);
        var rootParts = rootDomain.Split('.', StringSplitOptions.RemoveEmptyEntries);
        string sldLabel = rootParts.Length > 0 ? rootParts[0] : parts[0];

        // Choose longest suspicious label: primary SLD usually carries malware DGA seed, unless a very long random subdomain appears
        // (excluding multi-label structured key-value telemetry hierarchies like idt-*.loc-*.chk-*.res-*.dur-*.v1.dc-telemetry.net).
        bool isStructuredTelemetryHierarchy = parts.Length >= 5 && parts.Count(static p => p.Contains('-')) >= 3;
        string targetLabel = sldLabel;
        if (!isStructuredTelemetryHierarchy &&
            parts.Length >= 3 &&
            parts[0].Length >= 16 &&
            !IsBenignServicePrefix(parts[0]) &&
            ComputeEntropy(StripHyphens(parts[0])) > ComputeEntropy(StripHyphens(sldLabel)))
        {
            targetLabel = parts[0];
        }

        string core = StripHyphens(targetLabel);
        if (core.Length < 7)
        {
            return CleanResult(clean, targetLabel, clientIp, actionTaken, "Short brand label (< 7 chars)", now);
        }

        // Skip standard RFC 4122 UUID labels or pure hex hashes on long infra subdomains
        if (IsUuidLike(targetLabel))
        {
            return CleanResult(clean, targetLabel, clientIp, actionTaken, "Standard UUID token", now);
        }

        // Skip internationalized punycode IDN headers as prefix alone inflates consonant streak
        if (targetLabel.StartsWith("xn--", StringComparison.OrdinalIgnoreCase))
        {
            return CleanResult(clean, targetLabel, clientIp, actionTaken, "IDN punycode label", now);
        }

        double entropy = ComputeEntropy(core);
        int letters = 0;
        int vowels = 0;
        int digits = 0;
        int consonantRun = 0;
        int maxConsonantRun = 0;
        int transitions = 0;
        bool? prevWasDigit = null;

        foreach (char c in core)
        {
            bool isDigit = c >= '0' && c <= '9';
            bool isLetter = c >= 'a' && c <= 'z';

            if (isDigit || isLetter)
            {
                if (prevWasDigit.HasValue && prevWasDigit.Value != isDigit)
                    transitions++;
                prevWasDigit = isDigit;
            }

            if (isDigit)
            {
                digits++;
                consonantRun = 0;
            }
            else if (isLetter)
            {
                letters++;
                if (IsVowel(c))
                {
                    vowels++;
                    consonantRun = 0;
                }
                else
                {
                    consonantRun++;
                    if (consonantRun > maxConsonantRun)
                        maxConsonantRun = consonantRun;
                }
            }
        }

        double vowelRatio = letters > 0 ? (double)vowels / letters : 0.0;
        double digitRatio = core.Length > 0 ? (double)digits / core.Length : 0.0;
        double uniqueRatio = (double)core.Distinct().Count() / core.Length;

        double score = 0;
        var reasons = new List<string>(5);

        // 1. Shannon Entropy contribution (natural English/Dutch ~2.6-3.2; DGA typically > 3.55)
        if (entropy >= 3.85)
        {
            score += 36;
            reasons.Add($"very high entropy ({entropy:F2} bits)");
        }
        else if (entropy >= 3.45)
        {
            score += 24;
            reasons.Add($"elevated entropy ({entropy:F2} bits)");
        }
        else if (entropy >= 3.15 && core.Length >= 10)
        {
            score += 12;
        }

        // 2. Vowel starvation (DGA strings often collapse pronounceability)
        if (letters >= 6 && vowelRatio <= 0.14)
        {
            score += 28;
            reasons.Add($"scarce vowels ({vowelRatio * 100:F0}%)");
        }
        else if (letters >= 6 && vowelRatio <= 0.23)
        {
            score += 15;
            reasons.Add($"low vowel ratio ({vowelRatio * 100:F0}%)");
        }

        // 3. Long unpronounceable consonant streak
        if (maxConsonantRun >= 6)
        {
            score += 26;
            reasons.Add($"{maxConsonantRun}-consonant cluster");
        }
        else if (maxConsonantRun == 5 && vowelRatio < 0.30)
        {
            score += 14;
            reasons.Add("5-consonant cluster");
        }

        // 4. Interleaved digits & letters (e.g. "k8m2x9q4") vs trailing version suffix ("app2025")
        if (transitions >= 3 && digitRatio >= 0.15)
        {
            score += 24;
            reasons.Add($"mixed digit/char entropy ({digits} digits)");
        }
        else if (digitRatio >= 0.40 && core.Length >= 8)
        {
            score += 16;
            reasons.Add($"high digit density ({digitRatio * 100:F0}%)");
        }

        // 5. Long non-hyphenated high character diversity
        if (core.Length >= 14 && !targetLabel.Contains('-') && uniqueRatio >= 0.72 && vowelRatio < 0.34)
        {
            score += 14;
            reasons.Add($"dense pseudo-random label ({core.Length} chars)");
        }

        // 6. High-risk disposable TLD modifier only when primary DGA heuristics are already elevated
        if (score >= 30 && HighRiskDgaTlds.Contains(tld))
        {
            score += 10;
            reasons.Add($"abused TLD (.{tld})");
        }

        // Natural readability relief if plenty of normal vowels and no consonant clusters/mixed digits
        if (vowelRatio >= 0.36 && maxConsonantRun <= 3 && transitions <= 1)
        {
            score = Math.Max(0, score - 12);
        }

        score = Math.Clamp(Math.Round(score, 1), 0, 100);
        int effectiveHigh = Math.Clamp(highConfidenceThreshold, 50, 95);
        int suspiciousThreshold = Math.Max(35, effectiveHigh - 24);

        var verdict = score >= effectiveHigh
            ? DgaVerdict.HighConfidenceDga
            : score >= suspiciousThreshold
                ? DgaVerdict.Suspicious
                : DgaVerdict.Clean;

        string summary = reasons.Count > 0
            ? string.Join(", ", reasons)
            : "Normal lexical distribution";

        return new DgaFinding(
            clean,
            targetLabel,
            Math.Round(entropy, 2),
            Math.Round(vowelRatio, 2),
            Math.Round(digitRatio, 2),
            maxConsonantRun,
            score,
            verdict,
            actionTaken,
            summary,
            clientIp,
            now);
    }

    private static DgaFinding CleanResult(string domain, string label, string clientIp, string action, string reason, DateTimeOffset ts) =>
        new(domain, label, 0, 0, 0, 0, 0, DgaVerdict.Clean, action, reason, clientIp, ts);

    private static bool IsVowel(char c) => c is 'a' or 'e' or 'i' or 'o' or 'u' or 'y';

    private static string StripHyphens(string input)
    {
        if (!input.Contains('-')) return input;
        var sb = new StringBuilder(input.Length);
        foreach (char c in input)
        {
            if (c != '-') sb.Append(c);
        }
        return sb.ToString();
    }

    private static bool IsUuidLike(string label)
    {
        if (label.Length == 32 && label.All(Uri.IsHexDigit)) return true;
        return Guid.TryParse(label, out _);
    }

    private static bool IsBenignServicePrefix(string sub) =>
        sub.StartsWith("cdn", StringComparison.OrdinalIgnoreCase) ||
        sub.StartsWith("static", StringComparison.OrdinalIgnoreCase) ||
        sub.StartsWith("assets", StringComparison.OrdinalIgnoreCase) ||
        sub.StartsWith("mail", StringComparison.OrdinalIgnoreCase);

    internal static double ComputeEntropy(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        Span<int> counts = stackalloc int[128];
        int total = 0;
        foreach (char ch in text)
        {
            if (ch < 128)
            {
                counts[ch]++;
                total++;
            }
        }
        if (total == 0) return 0;

        double entropy = 0.0;
        for (int i = 0; i < counts.Length; i++)
        {
            if (counts[i] == 0) continue;
            double p = (double)counts[i] / total;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
