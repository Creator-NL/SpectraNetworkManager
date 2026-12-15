using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SpectraNetworkManager.Core.BrowserGuard;

namespace SpectraNetworkManager.Core.Ai;

public enum AdElementClassification
{
    CosmeticAd,
    SponsoredFeed,
    AntiAdblockOverlay,
    TrackerWidget,
    BenignOrUnknown
}

public sealed class AdDiagnosticBundle
{
    public string PageUrl { get; set; } = "";
    public string Domain { get; set; } = "";
    public string PageTitle { get; set; } = "";
    public string ElementTag { get; set; } = "";
    public string ElementId { get; set; } = "";
    public List<string> ElementClasses { get; set; } = new();
    public Dictionary<string, string> ElementAttributes { get; set; } = new();
    public string ElementHtmlSnippet { get; set; } = "";
    public string SelectorHint { get; set; } = "";
    public List<string> AncestorPath { get; set; } = new();
    public string ComputedPosition { get; set; } = "";
    public string ComputedZIndex { get; set; } = "";
    public string BodyOverflow { get; set; } = "";
    public string HtmlOverflow { get; set; } = "";
    public string BodyPointerEvents { get; set; } = "";
    public bool FullscreenBackdropDetected { get; set; }
    public List<string> ThirdPartyUrls { get; set; } = new();
    public List<string> ScriptUrls { get; set; } = new();
}

public sealed record AdCountermeasureResult(
    AdElementClassification Classification,
    string RuleTitle,
    string CssSelector,
    string NetworkBlockDomain,
    string NetworkBlockPattern,
    bool RestoreBodyScroll,
    string EngineUsed,
    string IdentifiedSummary,
    string ActionTakenSummary,
    string LayoutRepairSummary,
    string CosmeticRuleId = "",
    string NetworkRuleId = "",
    string InvestigationId = "");

/// <summary>
/// Dual AI + deterministic heuristic analyzer for browser elements captured by Spectra Browser Guard.
/// Supports local SpectraGravity / Ollama models, cloud Google Gemini API, and offline structural fallback,
/// generating validated non-fragile CSS selectors, safe 3rd-party network blocks, and scroll-lock repairs.
/// </summary>
public static partial class AdCountermeasureInvestigator
{
    private static readonly HttpClient LocalOllamaFallbackHttp = new() { Timeout = TimeSpan.FromSeconds(15) };

    private static readonly HashSet<string> UnsafeBareSelectors = new(StringComparer.OrdinalIgnoreCase)
    {
        "*", "html", "body", "head", "div", "span", "p", "a", "img", "ul", "li", "ol",
        "section", "article", "main", "header", "footer", "nav", "aside", "form", "input", "button"
    };

    private static readonly string[] SemanticAdKeywords =
    [
        "adblock", "anti-adblock", "antiadblock", "paywall", "sponsor", "sponsored", "promo",
        "promoted", "advert", "ad-slot", "adslot", "ad_slot", "ad-banner", "adbanner",
        "ad-container", "adcontainer", "ad-wrapper", "newsletter", "interstitial", "nag",
        "popup", "modal", "backdrop", "overlay", "consent", "banner", "commercial", "NativeAd",
        "taboola", "outbrain", "mgid", "prebid", "gpt-ad", "dfp", "adsbox"
    ];

    private static readonly string[] AdNetworkKeywords =
    [
        "adservice", "adserver", "ads.", "ad.", "pagead", "doubleclick", "googlesyndication",
        "googleadservices", "taboola", "outbrain", "criteo", "pubmatic", "rubiconproject",
        "openx", "appnexus", "adnxs", "mgid", "revcontent", "blockadblock", "fuckadblock",
        "getadmiral", "admiral", "detectadblock", "ad-delivery", "tracking", "tracker", "beacon",
        "telemetry", "analytics", "sponsor"
    ];

    private static readonly string[] ProtectedInfraRoots =
    [
        "googleapis.com", "gstatic.com", "googleusercontent.com", "cloudflare.com",
        "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com", "jquery.com", "github.com",
        "microsoft.com", "apple.com", "mozilla.org", "w3.org"
    ];

    [GeneratedRegex(@"^(css-|sc-|jss\d+|_+[a-z0-9]{4,}|[a-z]{1,3}-[a-f0-9]{5,}|[a-f0-9]{8,})$", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex ObfuscatedClassRegex();

    [GeneratedRegex(@"(https?://[a-z0-9.-]+(?:/[^\s""'<>]*)?)", RegexOptions.IgnoreCase | RegexOptions.Compiled)]
    private static partial Regex UrlExtractRegex();

    public static async Task<AdCountermeasureResult> InvestigateAsync(
        AdDiagnosticBundle bundle,
        AppSettings? settings = null,
        OllamaClient? ollamaClient = null,
        Func<string, string, CancellationToken, Task<string?>>? customLlmDelegate = null,
        string? customEngineLabel = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        settings ??= new AppSettings();
        string pageDomain = ExtractHost(bundle.Domain, bundle.PageUrl);
        var heuristic = SynthesizeHeuristic(bundle, pageDomain);

        // Always sanitize untrusted webpage DOM strings before prompting any LLM
        string promptSystem = BuildLlmSystemPrompt();
        string promptUser = BuildSanitizedUserPrompt(bundle, pageDomain);

        string? rawJson = null;
        string engineUsed = "Deterministic Structural Analyzer";

        if (customLlmDelegate != null)
        {
            rawJson = await customLlmDelegate(promptSystem, promptUser, ct).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(rawJson))
                engineUsed = string.IsNullOrWhiteSpace(customEngineLabel) ? "Custom AI Model" : customEngineLabel;
        }
        else
        {
            string pref = (settings.AiProviderPreference ?? "Auto").Trim();
            bool hasGeminiKey = !string.IsNullOrWhiteSpace(settings.GeminiApiKey);

            if (pref.Equals("Gemini", StringComparison.OrdinalIgnoreCase) && hasGeminiKey)
            {
                rawJson = await GeminiApiClient.GenerateJsonCompletionAsync(
                    promptSystem, promptUser, settings.GeminiApiKey, settings.GeminiModel, ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(rawJson))
                    engineUsed = $"Cloud Gemini ({settings.GeminiModel})";
            }

            if (string.IsNullOrWhiteSpace(rawJson) && !pref.Equals("Gemini", StringComparison.OrdinalIgnoreCase))
            {
                var localClient = ollamaClient ?? new OllamaClient(settings.OllamaEndpoint, settings.OllamaModel);
                if (await localClient.IsAvailableAsync(ct).ConfigureAwait(false))
                {
                    rawJson = await localClient.GenerateChatCompletionAsync(
                        promptSystem, promptUser, settings.OllamaModel, ct).ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(rawJson))
                        engineUsed = $"Local SpectraGravity ({settings.OllamaModel})";
                }
                else
                {
                    rawJson = await TryQueryStandardLocalOllamaAsync(promptSystem, promptUser, ct).ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(rawJson))
                        engineUsed = "Local Ollama (/api/chat)";
                }
            }

            if (string.IsNullOrWhiteSpace(rawJson) && hasGeminiKey && !pref.Equals("Local", StringComparison.OrdinalIgnoreCase))
            {
                rawJson = await GeminiApiClient.GenerateJsonCompletionAsync(
                    promptSystem, promptUser, settings.GeminiApiKey, settings.GeminiModel, ct).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(rawJson))
                    engineUsed = $"Cloud Gemini ({settings.GeminiModel})";
            }
        }

        if (!string.IsNullOrWhiteSpace(rawJson) && TryParseAndValidateAiJson(rawJson, bundle, pageDomain, heuristic, out var parsed))
        {
            return BuildFinalResult(
                parsed.Classification,
                parsed.RuleTitle,
                parsed.CssSelector,
                parsed.NetworkBlockDomain,
                parsed.RestoreBodyScroll,
                engineUsed,
                parsed.Explanation,
                pageDomain,
                bundle);
        }

        return BuildFinalResult(
            heuristic.Classification,
            heuristic.RuleTitle,
            heuristic.CssSelector,
            heuristic.NetworkBlockDomain,
            heuristic.RestoreBodyScroll,
            engineUsed,
            heuristic.Explanation,
            pageDomain,
            bundle);
    }

    public static async Task<AdCountermeasureResult> InvestigateAndApplyAsync(
        AdDiagnosticBundle bundle,
        BrowserGuardManager guardManager,
        AppSettings? settings = null,
        OllamaClient? ollamaClient = null,
        Func<string, string, CancellationToken, Task<string?>>? customLlmDelegate = null,
        string? customEngineLabel = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(guardManager);

        var result = await InvestigateAsync(bundle, settings, ollamaClient, customLlmDelegate, customEngineLabel, ct).ConfigureAwait(false);
        string domain = ExtractHost(bundle.Domain, bundle.PageUrl);
        if (string.IsNullOrWhiteSpace(domain)) domain = "unknown-site";

        string cosmeticId = "";
        if (!string.IsNullOrWhiteSpace(result.CssSelector))
        {
            cosmeticId = guardManager.AddAiCosmeticRule(
                domain,
                result.RuleTitle,
                result.CssSelector,
                result.RestoreBodyScroll,
                result.IdentifiedSummary);
        }

        string networkId = "";
        if (!string.IsNullOrWhiteSpace(result.NetworkBlockDomain))
        {
            networkId = guardManager.AddAiNetworkRule(
                domain,
                result.NetworkBlockDomain,
                result.IdentifiedSummary);
        }

        var record = new AdInvestigationRecord
        {
            PageUrl = PromptSanitizer.Sanitize(bundle.PageUrl, 512),
            Domain = domain,
            PageTitle = PromptSanitizer.Sanitize(bundle.PageTitle, 180),
            ElementSummary = BuildElementShortLabel(bundle),
            Classification = result.Classification.ToString(),
            CssSelector = result.CssSelector,
            NetworkBlockDomain = result.NetworkBlockDomain,
            RestoreBodyScroll = result.RestoreBodyScroll,
            IdentifiedSummary = result.IdentifiedSummary,
            ActionTakenSummary = result.ActionTakenSummary,
            LayoutRepairSummary = result.LayoutRepairSummary,
            EngineUsed = result.EngineUsed,
            CosmeticRuleId = cosmeticId,
            NetworkRuleId = networkId,
            TimestampUtc = DateTime.UtcNow
        };
        guardManager.RecordAiInvestigation(record);

        return result with
        {
            CosmeticRuleId = cosmeticId,
            NetworkRuleId = networkId,
            InvestigationId = record.Id
        };
    }

    // ---- Validation & Safety Gates ----------------------------------------------------------

    public static bool IsSafeCssSelector(string? selector)
    {
        if (string.IsNullOrWhiteSpace(selector)) return false;
        string s = selector.Trim();
        if (s.Length is < 2 or > 220) return false;

        if (s.Contains('{') || s.Contains('}') || s.Contains('<') || s.Contains('>') && !ContainsDirectChildCombinatorSafely(s) ||
            s.Contains(';') || s.Contains('@') || s.Contains("/*") ||
            s.Contains("expression(", StringComparison.OrdinalIgnoreCase) ||
            s.Contains("javascript:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Reject if any comma-separated branch is just a generic container tag or universal wildcard
        foreach (string part in s.Split(','))
        {
            string trimmed = part.Trim();
            if (trimmed.Length < 2) return false;
            if (UnsafeBareSelectors.Contains(trimmed)) return false;
            if (trimmed.StartsWith("body ", StringComparison.OrdinalIgnoreCase) && trimmed.Length < 10) return false;
        }

        return true;
    }

    private static bool ContainsDirectChildCombinatorSafely(string s)
    {
        // Permit CSS combinator ` > ` only inside ASCII selector syntax (never `<script>` HTML tags)
        return !s.Contains('<');
    }

    public static bool IsSafeThirdPartyDomain(string? candidateDomain, string pageDomain)
    {
        if (string.IsNullOrWhiteSpace(candidateDomain)) return false;
        string cand = ExtractHost(candidateDomain, null);
        if (string.IsNullOrWhiteSpace(cand) || !cand.Contains('.', StringComparison.Ordinal)) return false;
        if (cand.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return false;
        if (System.Net.IPAddress.TryParse(cand, out _)) return false;

        string pageRoot = GetRootDomain(pageDomain);
        string candRoot = GetRootDomain(cand);
        if (!string.IsNullOrWhiteSpace(pageRoot) &&
            string.Equals(pageRoot, candRoot, StringComparison.OrdinalIgnoreCase))
        {
            // Never block first-party domain as a blanket network rule
            return false;
        }

        foreach (string protectedRoot in ProtectedInfraRoots)
        {
            if (cand.Equals(protectedRoot, StringComparison.OrdinalIgnoreCase) ||
                cand.EndsWith("." + protectedRoot, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static string GetRootDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return "";
        string h = ExtractHost(host, null);
        string[] parts = h.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length <= 2) return h;
        return $"{parts[^2]}.{parts[^1]}";
    }

    // ---- Heuristic Pre-Analyzer & Selector Synthesis ----------------------------------------

    private sealed record CandidateAnalysis(
        AdElementClassification Classification,
        string RuleTitle,
        string CssSelector,
        string NetworkBlockDomain,
        bool RestoreBodyScroll,
        string Explanation);

    private static CandidateAnalysis SynthesizeHeuristic(AdDiagnosticBundle bundle, string pageDomain)
    {
        bool scrollLocked = HasScrollLock(bundle);
        bool highOverlay = IsHighZIndexOverlay(bundle);
        string allText = BuildCombinedSearchText(bundle);

        AdElementClassification cls;
        if (ContainsAny(allText, ["adblock", "anti-adblock", "disable adblocker", "turn off your ad", "whitelist", "paywall", "subscribe-modal", "interstitial"]) ||
            ((scrollLocked || highOverlay) && ContainsAny(allText, ["overlay", "backdrop", "modal", "wall", "blocker"])))
        {
            cls = AdElementClassification.AntiAdblockOverlay;
        }
        else if (ContainsAny(allText, ["sponsored", "gesponsord", "promoted", "promo-tile", "native-ad", "in-feed"]))
        {
            cls = AdElementClassification.SponsoredFeed;
        }
        else if (ContainsAny(allText, ["analytics", "telemetry", "tracker", "pixel", "beacon"]))
        {
            cls = AdElementClassification.TrackerWidget;
        }
        else
        {
            cls = AdElementClassification.CosmeticAd;
        }

        string selector = SynthesizeResilientCssSelector(bundle, cls);
        string thirdParty = ExtractSuspiciousThirdPartyDomain(bundle, pageDomain);

        string title = cls switch
        {
            AdElementClassification.AntiAdblockOverlay => $"Neutralize Anti-Adblock Overlay on {pageDomain}",
            AdElementClassification.SponsoredFeed => $"Hide Sponsored Feed Tile on {pageDomain}",
            AdElementClassification.TrackerWidget => $"Block Tracking Widget on {pageDomain}",
            _ => $"Hide Promotional Ad Container on {pageDomain}"
        };

        string desc = cls switch
        {
            AdElementClassification.AntiAdblockOverlay => string.IsNullOrWhiteSpace(thirdParty)
                ? $"Detected anti-adblock / paywall modal overlay on {pageDomain}."
                : $"Detected anti-adblock / paywall overlay on {pageDomain} with 3rd-party script from {thirdParty}.",
            AdElementClassification.SponsoredFeed => $"Detected sponsored / promoted feed container on {pageDomain}.",
            AdElementClassification.TrackerWidget => $"Detected third-party tracking widget on {pageDomain}.",
            _ => string.IsNullOrWhiteSpace(thirdParty)
                ? $"Detected obfuscated promotional ad container on {pageDomain}."
                : $"Detected promotional ad container served via {thirdParty} on {pageDomain}."
        };

        return new CandidateAnalysis(cls, title, selector, thirdParty, scrollLocked, desc);
    }

    public static string SynthesizeResilientCssSelector(AdDiagnosticBundle bundle, AdElementClassification cls)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        string tag = string.IsNullOrWhiteSpace(bundle.ElementTag) ? "div" : bundle.ElementTag.Trim().ToLowerInvariant();
        if (!Regex.IsMatch(tag, @"^[a-z0-9-]+$")) tag = "div";

        // 1. Structural :has() pattern if element contains a promotional/ad anchor URL
        if (!string.IsNullOrWhiteSpace(bundle.ElementHtmlSnippet))
        {
            foreach (Match m in UrlExtractRegex().Matches(bundle.ElementHtmlSnippet))
            {
                string u = m.Value.ToLowerInvariant();
                if (u.Contains("doubleclick", StringComparison.Ordinal) ||
                    u.Contains("adservice", StringComparison.Ordinal) ||
                    u.Contains("/ad/", StringComparison.Ordinal) ||
                    u.Contains("sponsor", StringComparison.Ordinal))
                {
                    string? semanticCls = FindBestSemanticClass(bundle);
                    string keyword = u.Contains("sponsor", StringComparison.Ordinal) ? "sponsor" :
                                     u.Contains("adservice", StringComparison.Ordinal) ? "adservice" : "ad";
                    if (!string.IsNullOrEmpty(semanticCls))
                    {
                        string sel = $"{tag}[class*='{CssEscapeAttr(semanticCls)}']:has(a[href*='{keyword}'])";
                        if (IsSafeCssSelector(sel)) return sel;
                    }
                }
            }
        }

        // 2. Semantic ID (skip auto-generated hashes/numbers)
        if (!string.IsNullOrWhiteSpace(bundle.ElementId) &&
            !ObfuscatedClassRegex().IsMatch(bundle.ElementId) &&
            !Regex.IsMatch(bundle.ElementId, @"\d{4,}"))
        {
            string idClean = Regex.Replace(bundle.ElementId.Trim(), @"[^a-zA-Z0-9_-]", "");
            if (idClean.Length >= 3)
            {
                string byId = $"#{idClean}";
                if (IsSafeCssSelector(byId)) return byId;
            }
        }

        // 3. Semantic attribute pairs (data-ad-*, data-testid, aria-label)
        foreach (var (attr, val) in bundle.ElementAttributes)
        {
            string al = attr.Trim().ToLowerInvariant();
            string vl = val?.Trim() ?? "";
            if (al.StartsWith("data-ad", StringComparison.Ordinal) && al.Length <= 40)
            {
                string sel = string.IsNullOrEmpty(vl) || vl.Length > 40
                    ? $"{tag}[{al}]"
                    : $"{tag}[{al}*='{CssEscapeAttr(vl)}']";
                if (IsSafeCssSelector(sel)) return sel;
            }

            if ((al == "data-testid" || al == "aria-label" || al == "role") &&
                ContainsAny(vl, SemanticAdKeywords) && vl.Length <= 60)
            {
                string token = ExtractAdKeyword(vl) ?? vl[..Math.Min(vl.Length, 24)];
                string sel = $"{tag}[{al}*='{CssEscapeAttr(token)}']";
                if (IsSafeCssSelector(sel)) return sel;
            }
        }

        // 4. Non-fragile class substring selector (`[class*="sponsored-tile"]`)
        string? bestClass = FindBestSemanticClass(bundle);
        if (!string.IsNullOrEmpty(bestClass))
        {
            string sub = ExtractSemanticTokenFromClass(bestClass);
            string sel = sub.Length < bestClass.Length
                ? $"{tag}[class*='{CssEscapeAttr(sub)}']"
                : $"{tag}.{Regex.Replace(bestClass, @"[^a-zA-Z0-9_-]", "")}";
            if (IsSafeCssSelector(sel)) return sel;
        }

        // 5. Fallback selectorHint cleaned up (remove nth-of-type / fragile hash classes if possible)
        if (!string.IsNullOrWhiteSpace(bundle.SelectorHint) && IsSafeCssSelector(bundle.SelectorHint))
            return bundle.SelectorHint.Trim();

        // 6. Overlay safety fallback when scroll-locked high z-index modal picked without semantic classes
        if (cls == AdElementClassification.AntiAdblockOverlay &&
            string.Equals(bundle.ComputedPosition, "fixed", StringComparison.OrdinalIgnoreCase))
        {
            return $"{tag}[style*='z-index'][style*='fixed']";
        }

        return "";
    }

    private static string? FindBestSemanticClass(AdDiagnosticBundle bundle)
    {
        if (bundle.ElementClasses.Count == 0) return null;

        // First prefer classes directly matching ad/overlay semantics
        foreach (string c in bundle.ElementClasses)
        {
            if (string.IsNullOrWhiteSpace(c) || ObfuscatedClassRegex().IsMatch(c)) continue;
            if (ContainsAny(c, SemanticAdKeywords)) return c.Trim();
        }

        // Otherwise first non-obfuscated descriptive class (>= 4 chars)
        foreach (string c in bundle.ElementClasses)
        {
            string trimmed = c.Trim();
            if (trimmed.Length >= 4 && !ObfuscatedClassRegex().IsMatch(trimmed) && Regex.IsMatch(trimmed, @"^[a-zA-Z_-][a-zA-Z0-9_-]+$"))
                return trimmed;
        }

        return null;
    }

    private static string ExtractSemanticTokenFromClass(string cls)
    {
        foreach (string kw in SemanticAdKeywords)
        {
            int idx = cls.IndexOf(kw, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0) return cls.Substring(idx, Math.Min(cls.Length - idx, Math.Max(kw.Length, 14)));
        }
        return cls;
    }

    private static string ExtractSuspiciousThirdPartyDomain(AdDiagnosticBundle bundle, string pageDomain)
    {
        var candidates = new List<string>();
        candidates.AddRange(bundle.ScriptUrls);
        candidates.AddRange(bundle.ThirdPartyUrls);

        foreach (string rawUrl in candidates)
        {
            string host = ExtractHost(rawUrl, null);
            if (!IsSafeThirdPartyDomain(host, pageDomain)) continue;
            if (ContainsAny(rawUrl, AdNetworkKeywords))
                return host;
        }

        if (!string.IsNullOrWhiteSpace(bundle.ElementHtmlSnippet))
        {
            foreach (Match m in UrlExtractRegex().Matches(bundle.ElementHtmlSnippet))
            {
                string host = ExtractHost(m.Value, null);
                if (IsSafeThirdPartyDomain(host, pageDomain) && ContainsAny(m.Value, AdNetworkKeywords))
                    return host;
            }
        }

        return "";
    }

    // ---- Prompt Construction & LLM Response Parsing ----------------------------------------

    private static string BuildLlmSystemPrompt()
    {
        return """
You are Spectra AI's Ad & Countermeasure Investigator.
Inspect the sanitized browser DOM telemetry below and classify whether the picked element is a cosmetic ad, sponsored feed tile, anti-adblock overlay, or tracking widget.
Return STRICT JSON ONLY matching this exact schema (no markdown wrapping):
{
  "classification": "CosmeticAd" | "SponsoredFeed" | "AntiAdblockOverlay" | "TrackerWidget" | "BenignOrUnknown",
  "ruleTitle": "short human-readable rule title",
  "cssSelector": "resilient CSS selector avoiding random hash classes and never targeting *, html, body, div, main",
  "networkBlockDomain": "third-party ad/tracker hostname only (EMPTY STRING if none; NEVER the first-party site)",
  "restoreBodyScroll": true or false,
  "explanation": "1 concise sentence explaining what the element and script are doing"
}
""";
    }

    private static string BuildSanitizedUserPrompt(AdDiagnosticBundle bundle, string pageDomain)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Page Domain: {PromptSanitizer.Sanitize(pageDomain, 128)}");
        sb.AppendLine($"Page Title: {PromptSanitizer.Sanitize(bundle.PageTitle, 140)}");
        sb.AppendLine($"Target Tag: {PromptSanitizer.Sanitize(bundle.ElementTag, 32)}, Id: {PromptSanitizer.Sanitize(bundle.ElementId, 64)}");
        if (bundle.ElementClasses.Count > 0)
            sb.AppendLine($"Classes: {PromptSanitizer.Sanitize(string.Join(" ", bundle.ElementClasses), 240)}");
        if (bundle.AncestorPath.Count > 0)
            sb.AppendLine($"DOM Ancestry: {PromptSanitizer.Sanitize(string.Join(" > ", bundle.AncestorPath), 260)}");
        sb.AppendLine($"Computed Style: position={PromptSanitizer.Sanitize(bundle.ComputedPosition, 24)}, z-index={PromptSanitizer.Sanitize(bundle.ComputedZIndex, 16)}, fullscreenBackdrop={bundle.FullscreenBackdropDetected}");
        sb.AppendLine($"Page Scroll State: body.overflow={PromptSanitizer.Sanitize(bundle.BodyOverflow, 24)}, html.overflow={PromptSanitizer.Sanitize(bundle.HtmlOverflow, 24)}, body.pointerEvents={PromptSanitizer.Sanitize(bundle.BodyPointerEvents, 24)}");

        if (bundle.ScriptUrls.Count > 0)
        {
            sb.AppendLine("External Script URLs:");
            foreach (string s in bundle.ScriptUrls.Take(12))
                sb.AppendLine($"- {PromptSanitizer.Sanitize(s, 180)}");
        }

        if (bundle.ThirdPartyUrls.Count > 0)
        {
            sb.AppendLine("Recent Network Resource URLs:");
            foreach (string u in bundle.ThirdPartyUrls.Take(12))
                sb.AppendLine($"- {PromptSanitizer.Sanitize(u, 180)}");
        }

        if (!string.IsNullOrWhiteSpace(bundle.ElementHtmlSnippet))
            sb.AppendLine($"Sanitized Element Snippet: {PromptSanitizer.Sanitize(bundle.ElementHtmlSnippet, 420)}");

        return sb.ToString();
    }

    private static bool TryParseAndValidateAiJson(
        string rawReply,
        AdDiagnosticBundle bundle,
        string pageDomain,
        CandidateAnalysis heuristicFallback,
        out CandidateAnalysis validated)
    {
        validated = heuristicFallback;
        try
        {
            string json = StripMarkdownFences(rawReply);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            string clsStr = root.TryGetProperty("classification", out var cp) ? cp.GetString() ?? "" : "";
            AdElementClassification cls = clsStr.Trim().ToLowerInvariant() switch
            {
                "antiadblockoverlay" or "anti_adblock" or "antiadblock" => AdElementClassification.AntiAdblockOverlay,
                "sponsoredfeed" or "sponsored" => AdElementClassification.SponsoredFeed,
                "trackerwidget" or "tracker" => AdElementClassification.TrackerWidget,
                "benignorunknown" or "benign" => AdElementClassification.BenignOrUnknown,
                _ => heuristicFallback.Classification
            };

            string aiCss = root.TryGetProperty("cssSelector", out var cssP) ? cssP.GetString()?.Trim() ?? "" : "";
            string finalCss = IsSafeCssSelector(aiCss) ? aiCss : heuristicFallback.CssSelector;

            string aiDomain = root.TryGetProperty("networkBlockDomain", out var domP) ? domP.GetString()?.Trim() ?? "" : "";
            string finalNetDomain = IsSafeThirdPartyDomain(aiDomain, pageDomain)
                ? ExtractHost(aiDomain, null)
                : heuristicFallback.NetworkBlockDomain;

            bool aiRestore = root.TryGetProperty("restoreBodyScroll", out var rbP) && rbP.ValueKind == JsonValueKind.True;
            bool finalRestore = aiRestore || heuristicFallback.RestoreBodyScroll;

            string aiTitle = root.TryGetProperty("ruleTitle", out var tp) ? PromptSanitizer.Sanitize(tp.GetString(), 110) : "";
            if (string.IsNullOrWhiteSpace(aiTitle)) aiTitle = heuristicFallback.RuleTitle;

            string aiExpl = root.TryGetProperty("explanation", out var ep) ? PromptSanitizer.Sanitize(ep.GetString(), 260) : "";
            if (string.IsNullOrWhiteSpace(aiExpl)) aiExpl = heuristicFallback.Explanation;

            validated = new CandidateAnalysis(cls, aiTitle, finalCss, finalNetDomain, finalRestore, aiExpl);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static AdCountermeasureResult BuildFinalResult(
        AdElementClassification classification,
        string title,
        string cssSelector,
        string netDomain,
        bool restoreScroll,
        string engineUsed,
        string explanation,
        string pageDomain,
        AdDiagnosticBundle bundle)
    {
        string netPattern = string.IsNullOrWhiteSpace(netDomain) ? "" : $"*://*.{netDomain}/*";

        var actions = new List<string>();
        if (!string.IsNullOrWhiteSpace(cssSelector))
            actions.Add($"Generated CSS filter `{cssSelector}`");
        if (!string.IsNullOrWhiteSpace(netDomain))
            actions.Add($"Blocked 3rd-party network domain `{netDomain}`");
        string actionSummary = actions.Count > 0
            ? string.Join(" and ", actions)
            : "Logged diagnostic observation (no unsafe selector created)";

        string layoutRepair = restoreScroll
            ? "Restored page scrolling by clearing `overflow: hidden` / `pointer-events` lock from `<body>` & `<html>`"
            : "No body scroll lock detected";

        string identified = string.IsNullOrWhiteSpace(explanation)
            ? $"Detected {classification} on {pageDomain} ({BuildElementShortLabel(bundle)})"
            : explanation;

        return new AdCountermeasureResult(
            classification,
            title,
            cssSelector,
            netDomain,
            netPattern,
            restoreScroll,
            engineUsed,
            identified,
            actionSummary,
            layoutRepair);
    }

    private static async Task<string?> TryQueryStandardLocalOllamaAsync(string systemPrompt, string userPrompt, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(4));

            var payload = new
            {
                model = "llama3.2",
                stream = false,
                format = "json",
                messages = new[]
                {
                    new { role = "system", content = systemPrompt },
                    new { role = "user", content = userPrompt }
                }
            };
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await LocalOllamaFallbackHttp.PostAsync("http://127.0.0.1:11434/api/chat", content, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return null;

            string json = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("message", out var msg) &&
                msg.TryGetProperty("content", out var cp))
            {
                return cp.GetString();
            }
        }
        catch { /* Ollama :11434 optional fallback */ }
        return null;
    }

    // ---- Helpers ----------------------------------------------------------------------------

    private static bool HasScrollLock(AdDiagnosticBundle b) =>
        b.BodyOverflow.Contains("hidden", StringComparison.OrdinalIgnoreCase) ||
        b.HtmlOverflow.Contains("hidden", StringComparison.OrdinalIgnoreCase) ||
        b.BodyPointerEvents.Equals("none", StringComparison.OrdinalIgnoreCase) ||
        b.FullscreenBackdropDetected;

    private static bool IsHighZIndexOverlay(AdDiagnosticBundle b)
    {
        if (!b.ComputedPosition.Equals("fixed", StringComparison.OrdinalIgnoreCase) &&
            !b.ComputedPosition.Equals("sticky", StringComparison.OrdinalIgnoreCase))
            return false;

        return int.TryParse(b.ComputedZIndex, NumberStyles.Integer, CultureInfo.InvariantCulture, out int z) && z >= 999;
    }

    private static string BuildCombinedSearchText(AdDiagnosticBundle b)
    {
        var sb = new StringBuilder();
        sb.Append(b.ElementId).Append(' ');
        sb.AppendJoin(' ', b.ElementClasses).Append(' ');
        foreach (var kv in b.ElementAttributes)
            sb.Append(kv.Key).Append('=').Append(kv.Value).Append(' ');
        sb.Append(b.ElementHtmlSnippet).Append(' ');
        sb.AppendJoin(' ', b.AncestorPath);
        return sb.ToString();
    }

    private static string BuildElementShortLabel(AdDiagnosticBundle b)
    {
        string tag = string.IsNullOrWhiteSpace(b.ElementTag) ? "el" : b.ElementTag.ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(b.ElementId)) return $"<{tag}#{b.ElementId}>";
        if (b.ElementClasses.Count > 0) return $"<{tag}.{b.ElementClasses[0]}>";
        return $"<{tag}>";
    }

    private static bool ContainsAny(string text, IEnumerable<string> terms)
    {
        foreach (string term in terms)
        {
            if (text.Contains(term, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string? ExtractAdKeyword(string text)
    {
        foreach (string kw in SemanticAdKeywords)
        {
            if (text.Contains(kw, StringComparison.OrdinalIgnoreCase)) return kw.ToLowerInvariant();
        }
        return null;
    }

    private static string CssEscapeAttr(string value) =>
        value.Replace("'", "", StringComparison.Ordinal).Replace("\\", "", StringComparison.Ordinal).Trim();

    private static string ExtractHost(string? hostOrUrl, string? fallbackUrl)
    {
        string cand = string.IsNullOrWhiteSpace(hostOrUrl) ? (fallbackUrl ?? "") : hostOrUrl;
        if (string.IsNullOrWhiteSpace(cand)) return "";
        cand = cand.Trim();
        if (Uri.TryCreate(cand.Contains("://", StringComparison.Ordinal) ? cand : $"https://{cand}", UriKind.Absolute, out var u))
            return u.Host.ToLowerInvariant().Trim('.');
        return cand.ToLowerInvariant().Trim('.');
    }

    private static string StripMarkdownFences(string text)
    {
        string t = text.Trim();
        if (t.StartsWith("```", StringComparison.Ordinal))
        {
            int firstNl = t.IndexOf('\n');
            if (firstNl >= 0) t = t[(firstNl + 1)..];
            int lastFence = t.LastIndexOf("```", StringComparison.Ordinal);
            if (lastFence >= 0) t = t[..lastFence];
        }
        return t.Trim();
    }
}
