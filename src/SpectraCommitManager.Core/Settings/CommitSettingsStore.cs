using System.Text.Json;
using System.Text.Json.Serialization;
using SpectraCommitManager.Core.Interfaces;
using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Settings;

public static class CommitStoragePaths
{
    public static string BaseDirectory
    {
        get
        {
            string dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SpectraCommitManager");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string SettingsPath => Path.Combine(BaseDirectory, "settings.json");
    public static string ProfilesPath => Path.Combine(BaseDirectory, "profiles.json");
    public static string ObservationsPath => Path.Combine(BaseDirectory, "observations.json");
    public static string ActionLogPath => Path.Combine(BaseDirectory, "action-log.jsonl");
    public static string ReportsDirectory
    {
        get
        {
            string dir = Path.Combine(BaseDirectory, "reports");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }
}

public sealed class CommitSettingsStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _path;

    public CommitSettingsStore(string? path = null)
    {
        _path = path ?? CommitStoragePaths.SettingsPath;
        Settings = Load();
    }

    public CommitSettings Settings { get; private set; }
    public bool WasCorruptedRecovered { get; private set; }

    public void Save(CommitSettings updated)
    {
        ArgumentNullException.ThrowIfNull(updated);
        string? dir = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        string temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(updated, JsonOpts));
        File.Move(temp, _path, overwrite: true);
        Settings = updated;
    }

    private CommitSettings Load()
    {
        if (!File.Exists(_path)) return new CommitSettings();
        try
        {
            return JsonSerializer.Deserialize<CommitSettings>(File.ReadAllText(_path), JsonOpts) ?? new CommitSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            WasCorruptedRecovered = true;
            try { File.Move(_path, _path + ".bad", overwrite: true); } catch { /* best-effort backup */ }
            return new CommitSettings();
        }
    }
}

public sealed class JsonlActionLogger : IActionLogger
{
    private static readonly JsonSerializerOptions CompactJsonOpts = new()
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _logPath;
    private readonly object _sync = new();

    public JsonlActionLogger(string? logPath = null)
    {
        _logPath = logPath ?? CommitStoragePaths.ActionLogPath;
    }

    public void Append(CommitActionResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        lock (_sync)
        {
            string? dir = Path.GetDirectoryName(_logPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string line = JsonSerializer.Serialize(result, CompactJsonOpts) + Environment.NewLine;
            File.AppendAllText(_logPath, line);
        }
    }

    public IReadOnlyList<CommitActionResult> ReadRecent(int maxCount = 200)
    {
        lock (_sync)
        {
            if (!File.Exists(_logPath)) return Array.Empty<CommitActionResult>();
            var list = new List<CommitActionResult>();
            foreach (string line in File.ReadLines(_logPath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var item = JsonSerializer.Deserialize<CommitActionResult>(line, CompactJsonOpts);
                    if (item is not null) list.Add(item);
                }
                catch (JsonException)
                {
                    // Skip malformed partial lines safely
                }
            }

            list.Reverse();
            return list.Count > maxCount ? list.GetRange(0, maxCount) : list;
        }
    }
}
