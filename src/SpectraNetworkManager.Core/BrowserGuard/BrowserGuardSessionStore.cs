using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core.BrowserGuard;

/// <summary>
/// Represents a single timestamped event captured by Spectra Browser Guard's
/// live Diagnostic Session Flight Recorder (phase transition, ad detection, action, anomaly, or bookmark).
/// </summary>
public sealed class BrowserGuardSessionEvent
{
    [JsonPropertyName("tsUtc")]
    public string TsUtc { get; set; } = "";

    [JsonPropertyName("elapsedMs")]
    public long ElapsedMs { get; set; }

    [JsonPropertyName("videoId")]
    public string VideoId { get; set; } = "";

    [JsonPropertyName("phase")]
    public string Phase { get; set; } = "IDLE";

    [JsonPropertyName("eventType")]
    public string EventType { get; set; } = "INFO";

    [JsonPropertyName("action")]
    public string Action { get; set; } = "";

    [JsonPropertyName("details")]
    public Dictionary<string, JsonElement>? Details { get; set; }

    [JsonIgnore]
    public string ElapsedDisplay
    {
        get
        {
            var ts = TimeSpan.FromMilliseconds(Math.Max(0, ElapsedMs));
            return $"{(int)ts.TotalMinutes:00}:{ts.Seconds:00}.{ts.Milliseconds / 100}";
        }
    }

    [JsonIgnore]
    public string DetailsCompact
    {
        get
        {
            if (Details is null || Details.Count == 0) return "";
            var parts = new List<string>(Details.Count);
            foreach (var kv in Details)
            {
                string val = kv.Value.ValueKind == JsonValueKind.String
                    ? kv.Value.GetString() ?? ""
                    : kv.Value.GetRawText();
                if (val.Length > 120) val = val[..117] + "...";
                parts.Add($"{kv.Key}={val}");
            }
            return string.Join(" | ", parts);
        }
    }
}

/// <summary>
/// Represents a complete multi-video diagnostic recording session transmitted from
/// Spectra Browser Guard over Native Messaging and stored persistently on disk.
/// </summary>
public sealed class BrowserGuardDiagnosticSession
{
    [JsonPropertyName("sessionId")]
    public string SessionId { get; set; } = "";

    [JsonIgnore]
    public string FileName { get; set; } = "";

    [JsonIgnore]
    public string FilePath { get; set; } = "";

    [JsonPropertyName("extensionVersion")]
    public string ExtensionVersion { get; set; } = "2.6.5";

    [JsonPropertyName("browserUserAgent")]
    public string BrowserUserAgent { get; set; } = "";

    [JsonPropertyName("startedAtUtc")]
    public string StartedAtUtc { get; set; } = "";

    [JsonPropertyName("endedAtUtc")]
    public string EndedAtUtc { get; set; } = "";

    [JsonPropertyName("durationSeconds")]
    public int DurationSeconds { get; set; }

    [JsonPropertyName("videosWatched")]
    public List<string> VideosWatched { get; set; } = new();

    [JsonPropertyName("adsDetected")]
    public int AdsDetected { get; set; }

    [JsonPropertyName("anomaliesDetected")]
    public int AnomaliesDetected { get; set; }

    [JsonPropertyName("userBookmarks")]
    public int UserBookmarks { get; set; }

    [JsonPropertyName("eventCount")]
    public int EventCount { get; set; }

    [JsonPropertyName("events")]
    public List<BrowserGuardSessionEvent> Events { get; set; } = new();

    [JsonIgnore]
    public string StartedLocalDisplay
    {
        get
        {
            if (DateTime.TryParse(StartedAtUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt))
            {
                return dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            }
            return StartedAtUtc;
        }
    }

    [JsonIgnore]
    public string DurationDisplay
    {
        get
        {
            var ts = TimeSpan.FromSeconds(Math.Max(0, DurationSeconds));
            return ts.TotalHours >= 1
                ? $"{(int)ts.TotalHours}:{ts.Minutes:00}:{ts.Seconds:00}"
                : $"{ts.Minutes:00}:{ts.Seconds:00}";
        }
    }

    [JsonIgnore]
    public string HealthStatusDisplay =>
        AnomaliesDetected > 0
            ? $"⚠️ {AnomaliesDetected} anomal{(AnomaliesDetected == 1 ? "y" : "ies")}"
            : "✅ Clean";

    [JsonIgnore]
    public int VideosCount => VideosWatched?.Count ?? 0;
}

/// <summary>
/// Persists, loads, deletes, and formats Spectra Browser Guard diagnostic recording sessions
/// stored inside `%ProgramData%\SpectraNetworkManager\browser-sessions\`.
/// </summary>
public sealed class BrowserGuardSessionStore
{
    private static readonly JsonSerializerOptions WriteOpts = new() { WriteIndented = true };
    private static readonly JsonSerializerOptions ReadOpts = new() { PropertyNameCaseInsensitive = true };

    private readonly string _directory;

    public string SessionsDirectory => _directory;

    public BrowserGuardSessionStore(string? directory = null)
    {
        _directory = string.IsNullOrWhiteSpace(directory)
            ? EngineStoragePaths.BrowserSessionsDirectory
            : directory;
        try
        {
            if (!Directory.Exists(_directory))
                Directory.CreateDirectory(_directory);
        }
        catch { }
    }

    /// <summary>
    /// Saves a recorded diagnostic session JSON file to disk and normalizes summary counts.
    /// </summary>
    public BrowserGuardDiagnosticSession SaveSession(BrowserGuardDiagnosticSession session)
    {
        if (session is null) throw new ArgumentNullException(nameof(session));

        if (!Directory.Exists(_directory))
            Directory.CreateDirectory(_directory);

        if (string.IsNullOrWhiteSpace(session.SessionId))
        {
            session.SessionId = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid().ToString("N")[..6]}";
        }

        session.Events ??= new List<BrowserGuardSessionEvent>();
        session.VideosWatched ??= new List<string>();

        if (session.EventCount <= 0) session.EventCount = session.Events.Count;
        if (session.VideosWatched.Count == 0)
        {
            session.VideosWatched = session.Events
                .Where(e => !string.IsNullOrWhiteSpace(e.VideoId))
                .Select(e => e.VideoId)
                .Distinct(StringComparer.Ordinal)
                .ToList();
        }
        if (session.AdsDetected <= 0)
            session.AdsDetected = session.Events.Count(e => string.Equals(e.EventType, "AD_DETECTED", StringComparison.OrdinalIgnoreCase));
        if (session.AnomaliesDetected <= 0)
            session.AnomaliesDetected = session.Events.Count(e => string.Equals(e.EventType, "ANOMALY_AUTO_DETECTED", StringComparison.OrdinalIgnoreCase));
        if (session.UserBookmarks <= 0)
            session.UserBookmarks = session.Events.Count(e => string.Equals(e.EventType, "USER_BOOKMARK", StringComparison.OrdinalIgnoreCase));

        string safeId = SanitizeFileToken(session.SessionId);
        string fileName = $"session-{safeId}.json";
        string fullPath = Path.Combine(_directory, fileName);

        string json = JsonSerializer.Serialize(session, WriteOpts);
        File.WriteAllText(fullPath, json, Encoding.UTF8);

        session.FileName = fileName;
        session.FilePath = fullPath;
        return session;
    }

    /// <summary>
    /// Loads all stored diagnostic sessions ordered newest-first.
    /// </summary>
    public List<BrowserGuardDiagnosticSession> LoadAllSessions(int maxSessions = 100)
    {
        var results = new List<BrowserGuardDiagnosticSession>();
        if (!Directory.Exists(_directory)) return results;

        var files = Directory.GetFiles(_directory, "session-*.json")
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .Take(Math.Max(1, maxSessions));

        foreach (string path in files)
        {
            try
            {
                string json = File.ReadAllText(path, Encoding.UTF8);
                var session = JsonSerializer.Deserialize<BrowserGuardDiagnosticSession>(json, ReadOpts);
                if (session is null) continue;
                session.FileName = Path.GetFileName(path);
                session.FilePath = path;
                session.Events ??= new List<BrowserGuardSessionEvent>();
                session.VideosWatched ??= new List<string>();
                results.Add(session);
            }
            catch
            {
                // Ignore corrupted/partial JSON files
            }
        }

        return results;
    }

    /// <summary>
    /// Permanently deletes a recorded session file by session ID or file name.
    /// </summary>
    public bool DeleteSession(string sessionIdOrFileName)
    {
        if (string.IsNullOrWhiteSpace(sessionIdOrFileName) || !Directory.Exists(_directory))
            return false;

        string safe = Path.GetFileName(sessionIdOrFileName);
        string directPath = Path.Combine(_directory, safe);
        if (File.Exists(directPath))
        {
            File.Delete(directPath);
            return true;
        }

        string byIdPath = Path.Combine(_directory, $"session-{SanitizeFileToken(sessionIdOrFileName)}.json");
        if (File.Exists(byIdPath))
        {
            File.Delete(byIdPath);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Formats a clean, compact Markdown report for clipboard export or pasting into Antigravity / AI.
    /// </summary>
    public static string FormatCompactMarkdownReport(BrowserGuardDiagnosticSession session, int maxTimelineEvents = 140)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"## 📼 Spectra Browser Guard Diagnostic Session `{session.SessionId}`");
        sb.AppendLine($"- **Started:** {session.StartedLocalDisplay} | **Duration:** `{session.DurationDisplay}` | **Extension:** `v{session.ExtensionVersion}`");
        sb.AppendLine($"- **Videos Watched ({session.VideosCount}):** {(session.VideosCount > 0 ? string.Join(", ", session.VideosWatched) : "none")}");
        sb.AppendLine($"- **Totals:** `{session.EventCount}` events | `{session.AdsDetected}` ads detected | `{session.AnomaliesDetected}` auto-anomalies | `{session.UserBookmarks}` user bookmarks");
        if (!string.IsNullOrWhiteSpace(session.BrowserUserAgent))
        {
            sb.AppendLine($"- **Browser:** `{session.BrowserUserAgent}`");
        }
        sb.AppendLine();

        var flagged = session.Events
            .Where(e =>
                string.Equals(e.EventType, "ANOMALY_AUTO_DETECTED", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(e.EventType, "USER_BOOKMARK", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (flagged.Count > 0)
        {
            sb.AppendLine("### 🚩 Highlighted Bookmarks & Auto-Detected Anomalies");
            foreach (var ev in flagged)
            {
                string icon = string.Equals(ev.EventType, "USER_BOOKMARK", StringComparison.OrdinalIgnoreCase) ? "🚩" : "⚠️";
                sb.AppendLine($"- `{ev.ElapsedDisplay}` {icon} **[{ev.Phase}] {ev.EventType}** `{ev.Action}` (vid=`{ev.VideoId}`) {ev.DetailsCompact}");
            }
            sb.AppendLine();
        }

        sb.AppendLine("### ⏱️ Event Timeline");
        sb.AppendLine("| Time | Phase | Video | Type | Action | Details |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- |");
        foreach (var ev in session.Events.Take(Math.Max(1, maxTimelineEvents)))
        {
            string details = ev.DetailsCompact.Replace("|", "/");
            sb.AppendLine($"| `{ev.ElapsedDisplay}` | `{ev.Phase}` | `{ev.VideoId}` | `{ev.EventType}` | `{ev.Action}` | {details} |");
        }

        if (session.Events.Count > maxTimelineEvents)
        {
            sb.AppendLine($"\n*(Showing first {maxTimelineEvents} of {session.Events.Count} events — full JSON saved in `{session.FileName}`)*");
        }

        return sb.ToString();
    }

    /// <summary>
    /// Builds a structured analysis prompt for Spectra AI across one or more recorded sessions.
    /// </summary>
    public static string BuildSpectraAiPrompt(IReadOnlyList<BrowserGuardDiagnosticSession> sessions)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Analyze the following Spectra Browser Guard YouTube diagnostic session log(s).");
        sb.AppendLine("Explain what happened in the START, MIDDLE, and END phases, diagnose any anomalies or user-bookmarked moments, and recommend exact fixes for our isolated phase handlers (04-phase-start-handler.js, 05-phase-middle-handler.js, 06-phase-end-handler.js):");
        sb.AppendLine();

        int perSessionCap = sessions.Count > 1 ? 60 : 120;
        foreach (var s in sessions)
        {
            sb.AppendLine(FormatCompactMarkdownReport(s, perSessionCap));
            sb.AppendLine("---");
        }

        return sb.ToString();
    }

    private static string SanitizeFileToken(string raw)
    {
        var sb = new StringBuilder(raw.Length);
        foreach (char ch in raw)
        {
            if (char.IsLetterOrDigit(ch) || ch == '-' || ch == '_')
                sb.Append(ch);
        }
        return sb.Length > 0 ? sb.ToString() : DateTime.UtcNow.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
    }
}
