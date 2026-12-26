using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core.ControlledInstall;

/// <summary>
/// Thread-safe persistent storage vault for Controlled Install manifests.
/// Stores a fast index.json summary table alongside individual &lt;id&gt;.json forensic manifests.
/// </summary>
public sealed class ControlledInstallStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _directory;
    private readonly string _indexPath;
    private readonly object _lock = new();
    private List<ControlledInstallSummary> _summaries = [];

    public ControlledInstallStore(string? directory = null)
    {
        _directory = directory ?? EngineStoragePaths.ControlledInstallsDirectory;
        if (!Directory.Exists(_directory))
        {
            try { Directory.CreateDirectory(_directory); } catch { }
        }
        _indexPath = Path.Combine(_directory, "index.json");
        LoadIndex();
    }

    public string StorageDirectory => _directory;

    public IReadOnlyList<ControlledInstallSummary> GetSummaries()
    {
        lock (_lock)
        {
            return _summaries
                .OrderByDescending(s => s.CompletedAtUtc)
                .ToList();
        }
    }

    public ControlledInstallManifest? LoadManifest(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        string safeId = SanitizeId(id);
        string path = Path.Combine(_directory, $"{safeId}.json");

        lock (_lock)
        {
            if (!File.Exists(path)) return null;
            try
            {
                string json = File.ReadAllText(path);
                return JsonSerializer.Deserialize<ControlledInstallManifest>(json, JsonOpts);
            }
            catch
            {
                return null;
            }
        }
    }

    public void SaveManifest(ControlledInstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (string.IsNullOrWhiteSpace(manifest.Id))
        {
            manifest.Id = "inst-" + Guid.NewGuid().ToString("N")[..10];
        }

        string safeId = SanitizeId(manifest.Id);
        manifest.Id = safeId;
        string manifestPath = Path.Combine(_directory, $"{safeId}.json");

        lock (_lock)
        {
            if (!Directory.Exists(_directory))
            {
                Directory.CreateDirectory(_directory);
            }

            string payload = JsonSerializer.Serialize(manifest, JsonOpts);
            WriteAtomic(manifestPath, payload);

            var summary = manifest.ToSummary();
            int existingIdx = _summaries.FindIndex(s => s.Id.Equals(safeId, StringComparison.OrdinalIgnoreCase));
            if (existingIdx >= 0)
            {
                _summaries[existingIdx] = summary;
            }
            else
            {
                _summaries.Insert(0, summary);
            }

            SaveIndexLocked();
        }
    }

    public bool DeleteManifest(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        string safeId = SanitizeId(id);
        string manifestPath = Path.Combine(_directory, $"{safeId}.json");

        lock (_lock)
        {
            int removed = _summaries.RemoveAll(s => s.Id.Equals(safeId, StringComparison.OrdinalIgnoreCase));
            try
            {
                if (File.Exists(manifestPath))
                {
                    File.Delete(manifestPath);
                    removed++;
                }
            }
            catch { }

            if (removed > 0)
            {
                SaveIndexLocked();
                return true;
            }
            return false;
        }
    }

    private void LoadIndex()
    {
        lock (_lock)
        {
            if (File.Exists(_indexPath))
            {
                try
                {
                    var loaded = JsonSerializer.Deserialize<List<ControlledInstallSummary>>(File.ReadAllText(_indexPath), JsonOpts);
                    if (loaded != null)
                    {
                        _summaries = loaded;
                        return;
                    }
                }
                catch { }
            }

            // Rebuild index if index.json was missing or corrupted
            _summaries = [];
            if (!Directory.Exists(_directory)) return;
            try
            {
                foreach (string file in Directory.GetFiles(_directory, "inst-*.json"))
                {
                    try
                    {
                        var m = JsonSerializer.Deserialize<ControlledInstallManifest>(File.ReadAllText(file), JsonOpts);
                        if (m != null)
                        {
                            _summaries.Add(m.ToSummary());
                        }
                    }
                    catch { }
                }
                if (_summaries.Count > 0)
                {
                    SaveIndexLocked();
                }
            }
            catch { }
        }
    }

    private void SaveIndexLocked()
    {
        try
        {
            string json = JsonSerializer.Serialize(_summaries, JsonOpts);
            WriteAtomic(_indexPath, json);
        }
        catch { }
    }

    private static void WriteAtomic(string path, string content)
    {
        string tmp = $"{path}.{Environment.ProcessId}.tmp";
        try
        {
            File.WriteAllText(tmp, content);
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            File.WriteAllText(path, content);
        }
    }

    private static string SanitizeId(string id)
    {
        var chars = id.Trim().Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_').ToArray();
        return chars.Length > 0 ? new string(chars) : "inst-" + Guid.NewGuid().ToString("N")[..10];
    }
}
