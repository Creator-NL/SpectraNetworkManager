using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core.ControlledUninstall;

/// <summary>
/// Thread-safe persistent JSON store for Controlled Uninstall forensic reports
/// and crash-safe Air-Gap recovery state (`controlled-uninstall-airgap.json`).
/// </summary>
public sealed class ControlledUninstallStore
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _directory;
    private readonly string _airGapStatePath;
    private readonly object _sync = new();

    public string DirectoryPath => _directory;
    public string AirGapStatePath => _airGapStatePath;

    public ControlledUninstallStore(string? customDirectory = null, string? customAirGapStatePath = null)
    {
        _directory = string.IsNullOrWhiteSpace(customDirectory)
            ? EngineStoragePaths.ControlledUninstallsDirectory
            : customDirectory;

        _airGapStatePath = string.IsNullOrWhiteSpace(customAirGapStatePath)
            ? (string.IsNullOrWhiteSpace(customDirectory)
                ? EngineStoragePaths.ControlledUninstallAirGapStatePath
                : Path.Combine(_directory, "controlled-uninstall-airgap.json"))
            : customAirGapStatePath;

        try
        {
            if (!Directory.Exists(_directory))
                Directory.CreateDirectory(_directory);
        }
        catch { }
    }

    public void Save(ControlledUninstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        if (string.IsNullOrWhiteSpace(manifest.Id))
            manifest.Id = "uninst-" + Guid.NewGuid().ToString("N")[..10];

        lock (_sync)
        {
            if (!Directory.Exists(_directory))
                Directory.CreateDirectory(_directory);

            string path = GetManifestPath(manifest.Id);
            string tmp = path + ".tmp";
            string json = JsonSerializer.Serialize(manifest, JsonOpts);
            File.WriteAllText(tmp, json);
            File.Move(tmp, path, overwrite: true);
        }
    }

    public ControlledUninstallManifest? Load(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return null;
        lock (_sync)
        {
            string path = GetManifestPath(id);
            if (!File.Exists(path)) return null;
            try
            {
                string json = File.ReadAllText(path);
                return JsonSerializer.Deserialize<ControlledUninstallManifest>(json, JsonOpts);
            }
            catch
            {
                return null;
            }
        }
    }

    public List<ControlledUninstallSummary> ListSummaries()
    {
        lock (_sync)
        {
            var list = new List<ControlledUninstallSummary>();
            if (!Directory.Exists(_directory)) return list;

            foreach (string file in Directory.EnumerateFiles(_directory, "uninst-*.json"))
            {
                try
                {
                    string json = File.ReadAllText(file);
                    var m = JsonSerializer.Deserialize<ControlledUninstallManifest>(json, JsonOpts);
                    if (m != null) list.Add(m.ToSummary());
                }
                catch { }
            }

            return list.OrderByDescending(x => x.StartedAtUtc).ToList();
        }
    }

    public bool Delete(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        lock (_sync)
        {
            string path = GetManifestPath(id);
            if (!File.Exists(path)) return false;
            try
            {
                File.Delete(path);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    public string ExportJson(ControlledUninstallManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        return JsonSerializer.Serialize(manifest, JsonOpts);
    }

    public void SaveAirGapState(AirGapRecoveryState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        lock (_sync)
        {
            string? dir = Path.GetDirectoryName(_airGapStatePath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                Directory.CreateDirectory(dir);

            string tmp = _airGapStatePath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(state, JsonOpts));
            File.Move(tmp, _airGapStatePath, overwrite: true);
        }
    }

    public AirGapRecoveryState? LoadAirGapState()
    {
        lock (_sync)
        {
            if (!File.Exists(_airGapStatePath)) return null;
            try
            {
                return JsonSerializer.Deserialize<AirGapRecoveryState>(File.ReadAllText(_airGapStatePath), JsonOpts);
            }
            catch
            {
                return null;
            }
        }
    }

    public void ClearAirGapState()
    {
        lock (_sync)
        {
            try
            {
                if (File.Exists(_airGapStatePath))
                    File.Delete(_airGapStatePath);
            }
            catch { }
        }
    }

    private string GetManifestPath(string id)
    {
        string safe = string.Concat(id.Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_'));
        if (string.IsNullOrWhiteSpace(safe)) safe = "uninst-" + Guid.NewGuid().ToString("N")[..8];
        if (!safe.StartsWith("uninst-", StringComparison.OrdinalIgnoreCase)) safe = "uninst-" + safe;
        return Path.Combine(_directory, safe + ".json");
    }
}
