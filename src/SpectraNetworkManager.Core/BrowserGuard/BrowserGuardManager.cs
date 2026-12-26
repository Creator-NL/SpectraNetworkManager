using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using SpectraNetworkManager.Core.Ai;

namespace SpectraNetworkManager.Core.BrowserGuard;

public sealed record BrowserGuardDuplicateGroup(
    BrowserGuardRule KeptRule,
    IReadOnlyList<BrowserGuardRule> Duplicates);

/// <summary>
/// Manages browser URL, media, and video blocking policies, and synchronizes them with
/// the Spectra Browser Guard Manifest V3 browser extension via Native Messaging IPC.
/// </summary>
public sealed class BrowserGuardManager
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private readonly string _configFilePath;
    private readonly object _lock = new();

    public BrowserGuardConfig Config { get; private set; } = new();

    public event Action? RulesChanged;
    public event Action<ElementPickerBlockRequest>? ElementPickerRequestReceived;

    public BrowserGuardManager(string? configPath = null)
    {
        _configFilePath = configPath ?? EngineStoragePaths.BrowserGuardRulesPath;
        Load();
    }

    public void Load()
    {
        lock (_lock)
        {
            try
            {
                if (File.Exists(_configFilePath))
                {
                    string json = File.ReadAllText(_configFilePath);
                    var cfg = JsonSerializer.Deserialize<BrowserGuardConfig>(json);
                    if (cfg != null)
                    {
                        Config = cfg;
                        EnsureBuiltInRules();
                        Config.BlockYouTubeShorts = Config.BlockYouTubeShorts && Config.CustomRules.Any(r => r.Id.Equals("yt-shorts", StringComparison.OrdinalIgnoreCase) && r.Enabled);
                        Config.BlockYouTubeVideoStreams = Config.BlockYouTubeVideoStreams && Config.CustomRules.Any(r => r.Id.Equals("yt-video-stream", StringComparison.OrdinalIgnoreCase) && r.Enabled);
                        Config.BlockSocialVideoFeeds = Config.BlockSocialVideoFeeds && Config.CustomRules.Any(r => r.Id.Equals("tiktok-feed", StringComparison.OrdinalIgnoreCase) && r.Enabled);
                        if (HealPollutedDomainOnUrlRulesLocked())
                        {
                            WriteConfigLocked();
                        }
                        return;
                    }
                }
            }
            catch
            {
                // Fall back to default
            }

            Config = new BrowserGuardConfig();
            EnsureBuiltInRules();
            Save();
        }
    }

    private bool HealPollutedDomainOnUrlRulesLocked()
    {
        bool changed = false;
        foreach (var rule in Config.CustomRules)
        {
            // URL-pattern rules (e.g. picked YouTube videos) must never store a broad Domain,
            // because the browser extension treats rule.domain as a whole-site block.
            if (!string.IsNullOrWhiteSpace(rule.Pattern)
                && !string.IsNullOrWhiteSpace(rule.Domain)
                && string.IsNullOrWhiteSpace(rule.CssSelector))
            {
                rule.Domain = "";
                changed = true;
            }
        }
        return changed;
    }

    private void WriteConfigLocked()
    {
        try
        {
            string dir = Path.GetDirectoryName(_configFilePath)!;
            if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(Config, JsonOpts);
            File.WriteAllText(_configFilePath, json);
        }
        catch
        {
            // Best effort
        }
    }

    public void Save()
    {
        lock (_lock)
        {
            WriteConfigLocked();
        }

        RulesChanged?.Invoke();
    }

    public void EnsureBuiltInRules()
    {
        var builtIns = GetDefaultBuiltInRules();
        foreach (var bi in builtIns)
        {
            if (Config.CustomRules.All(r => r.Id != bi.Id))
            {
                Config.CustomRules.Insert(0, bi);
            }
        }
    }

    public static List<BrowserGuardRule> GetDefaultBuiltInRules()
    {
        return new List<BrowserGuardRule>
        {
            new()
            {
                Id = "yt-shorts",
                Title = "Block YouTube Shorts",
                Pattern = "*://*.youtube.com/shorts/*",
                Description = "Blocks YouTube Shorts feeds and short-form video reels.",
                Action = GuardAction.Block,
                ResourceType = "main_frame",
                Enabled = false,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-video-stream",
                Title = "Block Video Delivery Streams (googlevideo)",
                Pattern = "*://*.googlevideo.com/videoplayback*",
                Description = "Blocks raw YouTube video stream segments (stops video playback completely).",
                Action = GuardAction.Block,
                ResourceType = "media",
                Enabled = false,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-ads",
                Title = "Block YouTube Ad Delivery Beacons",
                Pattern = "*://*.youtube.com/api/stats/ads*",
                Description = "Blocks in-player YouTube ad statistics and telemetry pings.",
                Action = GuardAction.Block,
                ResourceType = "xmlhttprequest",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-pagead",
                Title = "Block YouTube PageAd & Pre-Roll Requests",
                Pattern = "*://*.youtube.com/pagead/*",
                Description = "Blocks YouTube pre-roll, banner, and masthead ad payloads.",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-midroll",
                Title = "Block YouTube Mid-Roll Ad Fetchers",
                Pattern = "*://*.youtube.com/get_midroll_*",
                Description = "Blocks YouTube mid-roll ad break scheduling and injection.",
                Action = GuardAction.Block,
                ResourceType = "xmlhttprequest",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-ptracking",
                Title = "Block YouTube Ad Playback Tracking",
                Pattern = "*://*.youtube.com/ptracking*",
                Description = "Blocks YouTube ad impression and ptracking telemetry.",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-doubleclick",
                Title = "Block Google DoubleClick Video Ad Server",
                Pattern = "*://*.doubleclick.net/*",
                Description = "Blocks DoubleClick pre-roll and embedded YouTube video ad serving.",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-googlesyndication",
                Title = "Block Google Syndication Companion Ads",
                Pattern = "*://*.googlesyndication.com/*",
                Description = "Blocks YouTube sidebar companion ads and overlay banners.",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "yt-googleadservices",
                Title = "Block Google AdServices Scripts",
                Pattern = "*://*.googleadservices.com/*",
                Description = "Blocks Google AdServices conversion and video ad scripts.",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = true
            },
            new()
            {
                Id = "tiktok-feed",
                Title = "Block TikTok Video Feeds",
                Pattern = "*://*.tiktokcdn.com/*video*",
                Description = "Blocks short-form video playback delivery on TikTok web.",
                Action = GuardAction.Block,
                ResourceType = "media",
                Enabled = false,
                IsBuiltIn = true
            },
            new()
            {
                Id = "ig-reels",
                Title = "Block Instagram Reels",
                Pattern = "*://*.instagram.com/reels/*",
                Description = "Blocks Instagram Reels video page navigation.",
                Action = GuardAction.Block,
                ResourceType = "main_frame",
                Enabled = false,
                IsBuiltIn = true
            }
        };
    }

    private static readonly System.Text.RegularExpressions.Regex YouTubeVideoRegex = new(
        @"(?:v=|\/embed\/|\/shorts\/|youtu\.be\/|\/v\/)([a-zA-Z0-9_-]{11})",
        System.Text.RegularExpressions.RegexOptions.Compiled,
        TimeSpan.FromSeconds(1));

    private static readonly Regex YouTubeCreatorUrlRegex = new(
        @"(?:youtube\.com|youtu\.be)\/(?<kind>@|channel\/|c\/|user\/)(?<id>[A-Za-z0-9._%\-]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromSeconds(1));

    private static readonly Regex BareCreatorHandleRegex = new(
        @"^@(?<id>[A-Za-z0-9._\-]{2,60})$",
        RegexOptions.Compiled,
        TimeSpan.FromSeconds(1));

    public static bool TryExtractYouTubeVideoId(string input, out string videoId)
    {
        videoId = "";
        if (string.IsNullOrWhiteSpace(input)) return false;
        var m = YouTubeVideoRegex.Match(input);
        if (m.Success)
        {
            videoId = m.Groups[1].Value;
            return true;
        }
        return false;
    }

    /// <summary>
    /// Detects a YouTube Creator handle (@Handle), Channel ID (/channel/UC...), or legacy channel slug (/c/..., /user/...).
    /// Returns normalized creatorLabel (e.g. "@AsmonTV" or "UC...") and canonical pathPrefix (e.g. "@AsmonTV" or "channel/UC...").
    /// </summary>
    public static bool TryExtractYouTubeCreator(
        string? input,
        out string creatorLabel,
        out string canonicalPathPrefix,
        out bool isChannelId)
    {
        creatorLabel = "";
        canonicalPathPrefix = "";
        isChannelId = false;

        if (string.IsNullOrWhiteSpace(input)) return false;
        string trimmed = input.Trim().TrimEnd('*').TrimEnd('/');
        if (TryExtractYouTubeVideoId(trimmed, out _)) return false;

        var bare = BareCreatorHandleRegex.Match(trimmed);
        if (bare.Success)
        {
            string handleId = bare.Groups["id"].Value;
            creatorLabel = "@" + handleId;
            canonicalPathPrefix = "@" + handleId;
            return true;
        }

        var urlMatch = YouTubeCreatorUrlRegex.Match(trimmed);
        if (urlMatch.Success)
        {
            string kind = urlMatch.Groups["kind"].Value;
            string rawId = Uri.UnescapeDataString(urlMatch.Groups["id"].Value).TrimEnd('*');
            if (string.IsNullOrWhiteSpace(rawId)) return false;

            if (kind == "@")
            {
                creatorLabel = "@" + rawId;
                canonicalPathPrefix = "@" + rawId;
                return true;
            }
            if (kind.Equals("channel/", StringComparison.OrdinalIgnoreCase))
            {
                creatorLabel = rawId;
                canonicalPathPrefix = "channel/" + rawId;
                isChannelId = true;
                return true;
            }
            if (kind.Equals("c/", StringComparison.OrdinalIgnoreCase))
            {
                creatorLabel = "@" + rawId;
                canonicalPathPrefix = "c/" + rawId;
                return true;
            }
            if (kind.Equals("user/", StringComparison.OrdinalIgnoreCase))
            {
                creatorLabel = "@" + rawId;
                canonicalPathPrefix = "user/" + rawId;
                return true;
            }
        }

        return false;
    }

    public static string NormalizePattern(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return "";
        string p = pattern.Trim();
        if (TryExtractYouTubeVideoId(p, out string videoId))
        {
            return $"*://*.youtube.com/watch*v={videoId}*";
        }
        if (TryExtractYouTubeCreator(p, out _, out string creatorPathPrefix, out _))
        {
            return $"*://*.youtube.com/{creatorPathPrefix}*";
        }
        if (!p.Contains("://", StringComparison.Ordinal) && !p.StartsWith('*') && !p.StartsWith("||", StringComparison.Ordinal))
        {
            if (p.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
                p = string.Concat("*://*.", p.AsSpan(4), p.EndsWith('*') ? "" : "/*");
            else
                p = string.Concat("*://*.", p, p.EndsWith('*') ? "" : "/*");
        }
        return p;
    }

    public static string ToDnrUrlFilter(string pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return "*";
        string p = pattern.Trim();
        if (p.StartsWith("*://*.", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(6));
        }
        if (p.StartsWith("*://", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(4));
        }
        if (p.StartsWith("https://www.", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(12));
        }
        if (p.StartsWith("http://www.", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(11));
        }
        if (p.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(8));
        }
        if (p.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            return string.Concat("||", p.AsSpan(7));
        }
        return p;
    }

    public void AddRule(string title, string pattern, string description, GuardAction action = GuardAction.Block, string resourceType = "all")
    {
        lock (_lock)
        {
            string cleanPattern = NormalizePattern(pattern);
            string finalTitle = title?.Trim() ?? "";

            string creatorHandle = "";
            string creatorChannelId = "";
            string creatorName = "";
            string resolvedResourceType = string.IsNullOrWhiteSpace(resourceType) ? "all" : resourceType.Trim();

            if (TryExtractYouTubeVideoId(pattern, out string videoId))
            {
                if (string.IsNullOrWhiteSpace(finalTitle) || finalTitle.Equals(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    finalTitle = $"Block YouTube Video: {videoId}";
                }
                if (string.IsNullOrWhiteSpace(description) || description.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    description = $"Blocks playback and navigation for YouTube video ID {videoId}.";
                }
            }
            else if (TryExtractYouTubeCreator(pattern, out string creatorLabel, out _, out bool isChanId))
            {
                if (isChanId)
                    creatorChannelId = creatorLabel;
                else
                    creatorHandle = creatorLabel.ToLowerInvariant();

                creatorName = creatorLabel.TrimStart('@');
                if (resolvedResourceType.Equals("all", StringComparison.OrdinalIgnoreCase))
                    resolvedResourceType = "creator";

                if (string.IsNullOrWhiteSpace(finalTitle) || finalTitle.Equals(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    finalTitle = $"👤 Block YouTube Creator: {creatorLabel}";
                }
                if (string.IsNullOrWhiteSpace(description) || description.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    description = $"Blocks all videos, Shorts, search results, watch playback, and channel pages from YouTube creator {creatorLabel}.";
                }
            }
            else if (string.IsNullOrWhiteSpace(finalTitle))
            {
                finalTitle = cleanPattern;
            }

            string nowIso = DateTime.UtcNow.ToString("O");
            var candidate = new BrowserGuardRule
            {
                Title = finalTitle,
                Pattern = cleanPattern,
                Description = string.IsNullOrWhiteSpace(description) ? $"Custom rule for {cleanPattern}" : description.Trim(),
                Action = action,
                ResourceType = resolvedResourceType,
                CreatorHandle = creatorHandle,
                CreatorChannelId = creatorChannelId,
                CreatorName = creatorName,
                Source = "User",
                CreatedAtIso = nowIso,
                Enabled = true,
                IsBuiltIn = false
            };

            string key = BuildDuplicateKey(candidate);
            var existing = Config.CustomRules.FirstOrDefault(r => BuildDuplicateKey(r) == key);
            if (existing != null)
            {
                existing.Enabled = true;
                if (IsGenericRuleTitle(existing.Title) && !IsGenericRuleTitle(candidate.Title))
                    existing.Title = candidate.Title;
                if (string.IsNullOrWhiteSpace(existing.CreatedAtIso))
                    existing.CreatedAtIso = nowIso;
                Save();
                return;
            }

            Config.CustomRules.Add(candidate);
            Save();
        }
    }

    public bool RemoveRule(string id)
    {
        lock (_lock)
        {
            var r = Config.CustomRules.FirstOrDefault(x => x.Id == id);
            if (r == null || r.IsBuiltIn) return false;
            Config.CustomRules.Remove(r);
            Save();
            return true;
        }
    }

    public bool ToggleRule(string id, bool enabled)
    {
        lock (_lock)
        {
            var r = Config.CustomRules.FirstOrDefault(x => x.Id == id);
            if (r == null) return false;
            r.Enabled = enabled;
            if (id.Equals("yt-shorts", StringComparison.OrdinalIgnoreCase))
            {
                Config.BlockYouTubeShorts = enabled;
            }
            else if (id.Equals("yt-video-stream", StringComparison.OrdinalIgnoreCase))
            {
                Config.BlockYouTubeVideoStreams = enabled;
            }
            else if (id.Equals("tiktok-feed", StringComparison.OrdinalIgnoreCase))
            {
                Config.BlockSocialVideoFeeds = enabled;
            }
            Save();
            return true;
        }
    }

    public void ToggleYouTubeAdRules(bool enabled)
    {
        lock (_lock)
        {
            Config.BlockYouTubeAds = enabled;
            var ytAdIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "yt-ads", "yt-pagead", "yt-midroll", "yt-ptracking",
                "yt-doubleclick", "yt-googlesyndication", "yt-googleadservices"
            };
            foreach (var r in Config.CustomRules.Where(x => ytAdIds.Contains(x.Id)))
            {
                r.Enabled = enabled;
            }
            Save();
        }
    }

    public bool HandleElementPickerRequest(
        string url,
        string title,
        string domain,
        out string ruleId,
        string? creatorHandle = null,
        string? creatorChannelId = null,
        string? creatorName = null)
    {
        lock (_lock)
        {
            ruleId = "";
            string effectiveInput = !string.IsNullOrWhiteSpace(url)
                ? url
                : (!string.IsNullOrWhiteSpace(creatorHandle) ? creatorHandle : (creatorChannelId != null ? $"https://www.youtube.com/channel/{creatorChannelId}" : ""));
            if (string.IsNullOrWhiteSpace(effectiveInput)) return false;

            string pattern = NormalizePattern(effectiveInput);
            string finalTitle = SanitizePickerTitle(title);
            string desc;
            string resolvedCreatorHandle = creatorHandle?.Trim() ?? "";
            string resolvedChannelId = creatorChannelId?.Trim() ?? "";
            string resolvedCreatorName = creatorName?.Trim() ?? "";
            string resolvedResourceType = "all";

            if (!string.IsNullOrWhiteSpace(resolvedCreatorHandle) && !resolvedCreatorHandle.StartsWith('@'))
            {
                resolvedCreatorHandle = "@" + resolvedCreatorHandle;
            }

            bool isCreatorPick = !string.IsNullOrWhiteSpace(resolvedCreatorHandle)
                              || !string.IsNullOrWhiteSpace(resolvedChannelId)
                              || TryExtractYouTubeCreator(effectiveInput, out _, out _, out _);

            if (isCreatorPick)
            {
                bool urlAlreadyIsCreator = TryExtractYouTubeCreator(effectiveInput, out string parsedLabel, out string parsedPrefix, out bool parsedIsChanId);
                if (urlAlreadyIsCreator)
                {
                    if (parsedIsChanId && string.IsNullOrWhiteSpace(resolvedChannelId))
                        resolvedChannelId = parsedLabel;
                    else if (!parsedIsChanId && string.IsNullOrWhiteSpace(resolvedCreatorHandle))
                        resolvedCreatorHandle = parsedLabel;

                    pattern = $"*://*.youtube.com/{parsedPrefix}*";
                }
                else if (!string.IsNullOrWhiteSpace(resolvedCreatorHandle))
                {
                    pattern = NormalizePattern($"https://www.youtube.com/{resolvedCreatorHandle}");
                }
                else if (!string.IsNullOrWhiteSpace(resolvedChannelId))
                {
                    pattern = NormalizePattern($"https://www.youtube.com/channel/{resolvedChannelId}");
                }

                if (!string.IsNullOrWhiteSpace(resolvedCreatorHandle))
                {
                    resolvedCreatorHandle = resolvedCreatorHandle.ToLowerInvariant();
                }

                string displayLabel = !string.IsNullOrWhiteSpace(resolvedCreatorName)
                    ? (!string.IsNullOrWhiteSpace(resolvedCreatorHandle) && !resolvedCreatorName.Contains('@', StringComparison.Ordinal)
                        ? $"{resolvedCreatorName} ({resolvedCreatorHandle})"
                        : resolvedCreatorName)
                    : (!string.IsNullOrWhiteSpace(resolvedCreatorHandle) ? resolvedCreatorHandle : resolvedChannelId);

                if (string.IsNullOrWhiteSpace(finalTitle) ||
                    finalTitle.Equals(effectiveInput, StringComparison.OrdinalIgnoreCase) ||
                    !finalTitle.Contains("Creator", StringComparison.OrdinalIgnoreCase))
                {
                    finalTitle = $"👤 Block YouTube Creator: {displayLabel}";
                }

                resolvedResourceType = "creator";
                desc = $"Selected via Browser Guard Creator Picker on {DateTime.Now:g}. Hides and blocks all videos, Shorts, feeds, and channel pages from {displayLabel}.";
            }
            else if (TryExtractYouTubeVideoId(effectiveInput, out string videoId))
            {
                if (string.IsNullOrWhiteSpace(finalTitle) || finalTitle.Equals(effectiveInput, StringComparison.OrdinalIgnoreCase))
                {
                    finalTitle = $"Block YouTube Video: {videoId}";
                }
                desc = $"Selected via Browser Guard Element Picker on {DateTime.Now:g}. Blocks YouTube video {videoId}.";
            }
            else
            {
                if (string.IsNullOrWhiteSpace(finalTitle))
                    finalTitle = !string.IsNullOrWhiteSpace(domain) ? $"Block Element on {domain}" : $"Block {pattern}";
                desc = $"Selected via Browser Guard Element Picker on {DateTime.Now:g}. Intercepts {pattern}.";
            }

            if (Config.AutoApproveElementPickerBlocks)
            {
                string nowIso = DateTime.UtcNow.ToString("O");
                var candidate = new BrowserGuardRule
                {
                    Id = "picker-" + Guid.NewGuid().ToString("N")[..8],
                    Title = finalTitle,
                    Pattern = pattern,
                    // Never store Domain on a URL/video/creator pattern rule: rule.domain means whole-site block in the extension.
                    Domain = string.IsNullOrWhiteSpace(pattern) ? NormalizeDomain(domain) : "",
                    CreatorHandle = resolvedCreatorHandle,
                    CreatorChannelId = resolvedChannelId,
                    CreatorName = resolvedCreatorName,
                    Description = desc,
                    Source = "Picker",
                    CreatedAtIso = nowIso,
                    Action = GuardAction.Block,
                    ResourceType = resolvedResourceType,
                    Enabled = true,
                    IsBuiltIn = false
                };

                string key = BuildDuplicateKey(candidate);
                var existing = Config.CustomRules.FirstOrDefault(r => BuildDuplicateKey(r) == key);
                if (existing != null)
                {
                    existing.Enabled = true;
                    if (!string.IsNullOrWhiteSpace(resolvedCreatorHandle) && string.IsNullOrWhiteSpace(existing.CreatorHandle))
                        existing.CreatorHandle = resolvedCreatorHandle;
                    if (!string.IsNullOrWhiteSpace(resolvedChannelId) && string.IsNullOrWhiteSpace(existing.CreatorChannelId))
                        existing.CreatorChannelId = resolvedChannelId;
                    if (!string.IsNullOrWhiteSpace(resolvedCreatorName) && string.IsNullOrWhiteSpace(existing.CreatorName))
                        existing.CreatorName = resolvedCreatorName;
                    if (IsGenericRuleTitle(existing.Title) && !IsGenericRuleTitle(candidate.Title))
                        existing.Title = candidate.Title;
                    if (string.IsNullOrWhiteSpace(existing.CreatedAtIso))
                        existing.CreatedAtIso = nowIso;
                    ruleId = existing.Id;
                    Save();
                    return true;
                }

                Config.CustomRules.Add(candidate);
                ruleId = candidate.Id;
                Save();
                return true;
            }
            else
            {
                var pending = new ElementPickerBlockRequest
                {
                    Id = "req-" + Guid.NewGuid().ToString("N")[..8],
                    Url = effectiveInput,
                    Pattern = pattern,
                    Title = finalTitle,
                    Domain = domain,
                    CreatorHandle = resolvedCreatorHandle,
                    CreatorChannelId = resolvedChannelId,
                    CreatorName = resolvedCreatorName,
                    Description = desc,
                    Timestamp = DateTime.UtcNow
                };
                Config.PendingBlockRequests.Insert(0, pending);
                Save();
                ElementPickerRequestReceived?.Invoke(pending);
                return false;
            }
        }
    }

    public void ApprovePendingRequest(string id)
    {
        lock (_lock)
        {
            var req = Config.PendingBlockRequests.FirstOrDefault(x => x.Id == id);
            if (req == null) return;
            Config.PendingBlockRequests.Remove(req);

            AddOrMergePickerRuleLocked(req);
            Save();
        }
    }

    public void DismissPendingRequest(string id)
    {
        lock (_lock)
        {
            Config.PendingBlockRequests.RemoveAll(x => x.Id == id);
            Save();
        }
    }

    public void ApproveAllPendingRequests()
    {
        lock (_lock)
        {
            foreach (var req in Config.PendingBlockRequests)
            {
                AddOrMergePickerRuleLocked(req);
            }
            Config.PendingBlockRequests.Clear();
            Save();
        }
    }

    private void AddOrMergePickerRuleLocked(ElementPickerBlockRequest req)
    {
        string stampIso = (req.Timestamp == default ? DateTime.UtcNow : req.Timestamp.ToUniversalTime()).ToString("O");
        string pattern = NormalizePattern(req.Pattern);
        bool isCreator = !string.IsNullOrWhiteSpace(req.CreatorHandle)
                      || !string.IsNullOrWhiteSpace(req.CreatorChannelId)
                      || TryExtractYouTubeCreator(pattern, out _, out _, out _);

        string cHandle = req.CreatorHandle;
        string cChanId = req.CreatorChannelId;
        if (isCreator && string.IsNullOrWhiteSpace(cHandle) && string.IsNullOrWhiteSpace(cChanId) &&
            TryExtractYouTubeCreator(pattern, out string parsedLabel, out _, out bool parsedIsChan))
        {
            if (parsedIsChan) cChanId = parsedLabel;
            else cHandle = parsedLabel.ToLowerInvariant();
        }

        var candidate = new BrowserGuardRule
        {
            Id = "picker-" + Guid.NewGuid().ToString("N")[..8],
            Title = SanitizePickerTitle(req.Title),
            Pattern = pattern,
            Domain = string.IsNullOrWhiteSpace(pattern) ? NormalizeDomain(req.Domain) : "",
            CreatorHandle = cHandle,
            CreatorChannelId = cChanId,
            CreatorName = req.CreatorName,
            Description = req.Description,
            Source = "Picker",
            CreatedAtIso = stampIso,
            Action = GuardAction.Block,
            ResourceType = isCreator ? "creator" : "all",
            Enabled = true,
            IsBuiltIn = false
        };

        string key = BuildDuplicateKey(candidate);
        var existing = Config.CustomRules.FirstOrDefault(r => BuildDuplicateKey(r) == key);
        if (existing != null)
        {
            existing.Enabled = true;
            if (IsGenericRuleTitle(existing.Title) && !IsGenericRuleTitle(candidate.Title))
                existing.Title = candidate.Title;
            if (string.IsNullOrWhiteSpace(existing.CreatedAtIso))
                existing.CreatedAtIso = stampIso;
            return;
        }

        Config.CustomRules.Add(candidate);
    }

    private static readonly Regex LegacyPickerDateRegex = new(
        @"Element Picker on\s+(.+?)(?:\.\s+|$)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase,
        TimeSpan.FromSeconds(1));

    public static bool TryParseRuleCreatedAt(BrowserGuardRule? rule, out DateTime localTime)
    {
        localTime = default;
        if (rule == null) return false;

        if (!string.IsNullOrWhiteSpace(rule.CreatedAtIso) &&
            DateTimeOffset.TryParse(rule.CreatedAtIso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto))
        {
            localTime = dto.LocalDateTime;
            return true;
        }

        if (!string.IsNullOrWhiteSpace(rule.Description))
        {
            var m = LegacyPickerDateRegex.Match(rule.Description);
            if (m.Success)
            {
                string raw = m.Groups[1].Value.Trim().TrimEnd('.');
                if (DateTime.TryParse(raw, CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal, out var parsed) ||
                    DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out parsed))
                {
                    localTime = parsed;
                    return true;
                }
            }
        }

        return false;
    }

    public static string BuildDuplicateKey(BrowserGuardRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        string normPattern = string.IsNullOrWhiteSpace(rule.Pattern)
            ? ""
            : NormalizePattern(rule.Pattern).ToLowerInvariant();
        string normCss = (rule.CssSelector ?? "").Trim();
        string normDomain = string.IsNullOrWhiteSpace(rule.Pattern) ? NormalizeDomain(rule.Domain) : "";
        string resType = string.IsNullOrWhiteSpace(rule.ResourceType) ? "all" : rule.ResourceType.Trim().ToLowerInvariant();
        if (resType == "creator") resType = "all";
        return $"{rule.Action}|{resType}|{normPattern}|{normDomain}|{normCss}";
    }

    private static bool IsGenericRuleTitle(string? title)
    {
        if (string.IsNullOrWhiteSpace(title)) return true;
        string t = title.Trim();
        return t.Equals("video", StringComparison.OrdinalIgnoreCase) ||
               t.Equals("element", StringComparison.OrdinalIgnoreCase) ||
               t.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
               t.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
               t.StartsWith("*://", StringComparison.OrdinalIgnoreCase) ||
               t.StartsWith("Block YouTube Video:", StringComparison.OrdinalIgnoreCase);
    }

    public IReadOnlyList<BrowserGuardDuplicateGroup> FindDuplicateGroups()
    {
        lock (_lock)
        {
            return FindDuplicateGroupsLocked();
        }
    }

    public int RemoveDuplicates()
    {
        lock (_lock)
        {
            var groups = FindDuplicateGroupsLocked();
            if (groups.Count == 0) return 0;

            int removed = 0;
            foreach (var group in groups)
            {
                var keep = group.KeptRule;
                foreach (var dup in group.Duplicates)
                {
                    if (dup.IsBuiltIn) continue;

                    if (IsGenericRuleTitle(keep.Title) && !IsGenericRuleTitle(dup.Title))
                        keep.Title = dup.Title;
                    if (string.IsNullOrWhiteSpace(keep.CreatedAtIso) && !string.IsNullOrWhiteSpace(dup.CreatedAtIso))
                        keep.CreatedAtIso = dup.CreatedAtIso;
                    if (dup.Enabled && !keep.Enabled && !keep.IsBuiltIn)
                        keep.Enabled = true;

                    if (Config.CustomRules.Remove(dup))
                        removed++;
                }
            }

            if (removed > 0)
            {
                Save();
            }
            return removed;
        }
    }

    private List<BrowserGuardDuplicateGroup> FindDuplicateGroupsLocked()
    {
        var result = new List<BrowserGuardDuplicateGroup>();
        var grouped = Config.CustomRules
            .Where(r => !string.IsNullOrWhiteSpace(r.Pattern) || !string.IsNullOrWhiteSpace(r.CssSelector))
            .GroupBy(BuildDuplicateKey, StringComparer.Ordinal);

        foreach (var g in grouped)
        {
            var list = g.ToList();
            if (list.Count < 2) continue;

            var ordered = list
                .OrderByDescending(r => r.IsBuiltIn)
                .ThenByDescending(r => r.Enabled)
                .ThenByDescending(r => !IsGenericRuleTitle(r.Title))
                .ThenByDescending(r => TryParseRuleCreatedAt(r, out var dt) ? dt.Ticks : 0L)
                .ToList();

            var keep = ordered[0];
            var dups = ordered.Skip(1).Where(r => !r.IsBuiltIn).ToList();
            if (dups.Count > 0)
            {
                result.Add(new BrowserGuardDuplicateGroup(keep, dups));
            }
        }

        return result;
    }

    public void DismissAllPendingRequests()
    {
        lock (_lock)
        {
            Config.PendingBlockRequests.Clear();
            Save();
        }
    }

    public string AddAiCosmeticRule(
        string domain,
        string title,
        string cssSelector,
        bool restoreBodyScroll,
        string reasoningSummary)
    {
        lock (_lock)
        {
            string cleanDomain = NormalizeDomain(domain);
            string cleanSel = cssSelector?.Trim() ?? "";
            string nowIso = DateTime.UtcNow.ToString("O");
            string stamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);

            var existing = Config.CustomRules.FirstOrDefault(r =>
                string.Equals(r.Source, "AI", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.Domain, cleanDomain, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(r.CssSelector, cleanSel, StringComparison.Ordinal));

            if (existing != null)
            {
                existing.Enabled = true;
                existing.RestoreBodyScroll = existing.RestoreBodyScroll || restoreBodyScroll;
                if (!string.IsNullOrWhiteSpace(title)) existing.Title = title.Trim();
                existing.AiReasoningSummary = reasoningSummary;
                existing.CreatedAtIso = nowIso;
                existing.Description = $"AI-generated for {cleanDomain} on {stamp}: {reasoningSummary}";
                Save();
                return existing.Id;
            }

            var rule = new BrowserGuardRule
            {
                Id = "ai-css-" + Guid.NewGuid().ToString("N")[..8],
                Title = string.IsNullOrWhiteSpace(title) ? $"AI Hide Ad on {cleanDomain}" : title.Trim(),
                Pattern = "",
                Domain = cleanDomain,
                CssSelector = cleanSel,
                RestoreBodyScroll = restoreBodyScroll,
                Source = "AI",
                AiReasoningSummary = reasoningSummary,
                CreatedAtIso = nowIso,
                Description = $"AI-generated for {cleanDomain} on {stamp}: {reasoningSummary}",
                Action = GuardAction.Block,
                ResourceType = "cosmetic",
                Enabled = true,
                IsBuiltIn = false
            };
            Config.CustomRules.Insert(0, rule);
            Save();
            return rule.Id;
        }
    }

    public string AddAiNetworkRule(string domain, string targetNetworkDomain, string reasoningSummary)
    {
        lock (_lock)
        {
            string cleanTarget = NormalizeDomain(targetNetworkDomain);
            string cleanSourceDomain = NormalizeDomain(domain);
            if (string.IsNullOrWhiteSpace(cleanTarget)) return "";

            string pattern = $"*://*.{cleanTarget}/*";
            string nowIso = DateTime.UtcNow.ToString("O");
            string stamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture);

            var existing = Config.CustomRules.FirstOrDefault(r =>
                string.Equals(r.Pattern, pattern, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                existing.Enabled = true;
                Save();
                return existing.Id;
            }

            var rule = new BrowserGuardRule
            {
                Id = "ai-net-" + Guid.NewGuid().ToString("N")[..8],
                Title = $"AI Block Ad/Tracker Network: {cleanTarget}",
                Pattern = pattern,
                Domain = cleanTarget,
                Source = "AI",
                AiReasoningSummary = reasoningSummary,
                CreatedAtIso = nowIso,
                Description = $"AI-generated for {cleanSourceDomain} on {stamp}: Blocks 3rd-party endpoint {cleanTarget}. {reasoningSummary}",
                Action = GuardAction.Block,
                ResourceType = "all",
                Enabled = true,
                IsBuiltIn = false
            };
            Config.CustomRules.Insert(0, rule);
            Save();
            return rule.Id;
        }
    }

    public void RecordAiInvestigation(AdInvestigationRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_lock)
        {
            Config.RecentAdInvestigations ??= new List<AdInvestigationRecord>();
            Config.RecentAdInvestigations.Insert(0, record);
            if (Config.RecentAdInvestigations.Count > 25)
                Config.RecentAdInvestigations.RemoveRange(25, Config.RecentAdInvestigations.Count - 25);
            Save();
        }
    }

    private static string SanitizePickerTitle(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string cleaned = raw.Replace('\r', ' ').Replace('\n', ' ').Replace('\t', ' ').Trim();
        int noiseIdx = cleaned.IndexOf("Tap to unmute", StringComparison.OrdinalIgnoreCase);
        if (noiseIdx > 0)
        {
            cleaned = cleaned[..noiseIdx].Trim();
        }
        cleaned = Regex.Replace(cleaned, @"\s{2,}", " ");
        if (cleaned.Length > 120)
        {
            cleaned = cleaned[..117].TrimEnd() + "...";
        }
        return cleaned;
    }

    private static string NormalizeDomain(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string d = raw.Trim().ToLowerInvariant();
        if (Uri.TryCreate(d.Contains("://", StringComparison.Ordinal) ? d : $"https://{d}", UriKind.Absolute, out var uri))
        {
            d = uri.Host;
        }
        return d.Trim().Trim('.');
    }

    /// <summary>
    /// Compiles active rules into Manifest V3 declarativeNetRequest dynamic rule JSON objects.
    /// Compatible with Chrome, Edge, and Firefox (v113+).
    /// </summary>
    public string ExportMv3DynamicRulesJson()
    {
        lock (_lock)
        {
            var rulesList = new List<object>();
            int ruleId = 1;

            if (Config.ExtensionEnabled)
            {
                foreach (var rule in Config.CustomRules.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern)))
                {
                    var resourceTypes = GetMv3ResourceTypes(rule.ResourceType);
                    var ruleObj = new Dictionary<string, object>
                    {
                        ["id"] = ruleId++,
                        ["priority"] = 1,
                        ["action"] = new Dictionary<string, string>
                        {
                            ["type"] = rule.Action == GuardAction.Block ? "block" : "allow"
                        },
                        ["condition"] = new Dictionary<string, object>
                        {
                            ["urlFilter"] = ToDnrUrlFilter(rule.Pattern),
                            ["resourceTypes"] = resourceTypes
                        }
                    };
                    rulesList.Add(ruleObj);
                }
            }

            return JsonSerializer.Serialize(rulesList, JsonOpts);
        }
    }

    private static string[] GetMv3ResourceTypes(string resourceType)
    {
        return (resourceType?.ToLowerInvariant()) switch
        {
            "media" => new[] { "media" },
            "sub_frame" => new[] { "sub_frame" },
            "xmlhttprequest" => new[] { "xmlhttprequest" },
            "script" => new[] { "script" },
            "main_frame" => new[] { "main_frame" },
            _ => new[] { "main_frame", "sub_frame", "media", "xmlhttprequest", "image", "script", "stylesheet", "font", "ping", "websocket", "other" }
        };
    }
}
