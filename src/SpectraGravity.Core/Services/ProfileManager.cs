using System.Text.Json;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models;

namespace SpectraGravity.Core.Services;

public class ProfileManager : IProfileManager
{
    private readonly string _profilesDirectory;
    private readonly JsonSerializerOptions _jsonOptions = new() { WriteIndented = true };

    public string ProfilesDirectory => _profilesDirectory;

    public ProfileManager(string? customPath = null)
    {
        if (!string.IsNullOrWhiteSpace(customPath))
        {
            _profilesDirectory = customPath;
        }
        else
        {
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            _profilesDirectory = Path.Combine(appData, "SpectraGravity", "Settings");
        }

        Directory.CreateDirectory(_profilesDirectory);
        EnsureDefaultProfilesExist();
    }

    public IReadOnlyList<string> GetProfileNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Spectra System",
            "Creative",
            "Precise"
        };

        if (Directory.Exists(_profilesDirectory))
        {
            var files = Directory.GetFiles(_profilesDirectory, "*.json");
            foreach (var f in files)
            {
                var name = Path.GetFileNameWithoutExtension(f);
                if (!string.IsNullOrWhiteSpace(name))
                {
                    names.Add(name);
                }
            }
        }

        return names.ToList();
    }

    public AISettings? LoadProfile(string name)
    {
        var filePath = Path.Combine(_profilesDirectory, $"{name}.json");
        if (File.Exists(filePath))
        {
            try
            {
                var json = File.ReadAllText(filePath);
                var settings = JsonSerializer.Deserialize<AISettings>(json, _jsonOptions);
                if (settings != null)
                {
                    settings.ActiveProfileName = name;
                    if (settings.GpuLayers == 33)
                    {
                        settings.GpuLayers = 99;
                        SaveProfile(name, settings);
                    }
                    return settings;
                }
            }
            catch
            {
                // Fall back to default if corrupt
            }
        }

        // Check built-in templates
        return GetBuiltInPreset(name);
    }

    public bool SaveProfile(string name, AISettings settings)
    {
        try
        {
            Directory.CreateDirectory(_profilesDirectory);
            var filePath = Path.Combine(_profilesDirectory, $"{name}.json");
            settings.ActiveProfileName = name;
            var json = JsonSerializer.Serialize(settings, _jsonOptions);
            File.WriteAllText(filePath, json);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public bool DeleteProfile(string name)
    {
        try
        {
            var filePath = Path.Combine(_profilesDirectory, $"{name}.json");
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
                return true;
            }
        }
        catch
        {
        }
        return false;
    }

    public AISettings GetDefaultSettings()
    {
        return GetBuiltInPreset("Spectra System");
    }

    private AISettings GetBuiltInPreset(string name)
    {
        return name.ToLowerInvariant() switch
        {
            "creative" => new AISettings
            {
                AIName = "Spectra Creative",
                SystemPrompt = "You are an imaginative, creative, and expressive AI assistant.",
                Temperature = 0.95,
                TopK = 50,
                TopP = 0.95,
                MaxTokens = 2048,
                ContextLength = 8192,
                ActiveProfileName = "Creative"
            },
            "precise" => new AISettings
            {
                AIName = "Spectra Precise",
                SystemPrompt = "You are a precise, deterministic, code-focused AI assistant.",
                Temperature = 0.20,
                TopK = 20,
                TopP = 0.85,
                MaxTokens = 2048,
                ContextLength = 8192,
                ActiveProfileName = "Precise"
            },
            _ => new AISettings
            {
                AIName = "Spectra System",
                SystemPrompt = "You are Spectra, an advanced neural companion and AI core. You assist the user with intelligence, precision, and empathy.",
                Temperature = 0.70,
                TopK = 40,
                TopP = 0.90,
                MaxTokens = 2048,
                ContextLength = 8192,
                ActiveProfileName = "Spectra System"
            }
        };
    }

    private void EnsureDefaultProfilesExist()
    {
        var defaultFile = Path.Combine(_profilesDirectory, "Spectra System.json");
        if (!File.Exists(defaultFile))
        {
            SaveProfile("Spectra System", GetBuiltInPreset("Spectra System"));
        }
    }
}
