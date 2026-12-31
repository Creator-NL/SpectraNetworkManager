using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraNetworkManager.Core;

public enum MinimalAiModelPolicy
{
    Disabled = 0,
    Small1BOnly = 1,
    AllowAll = 2
}

public sealed record AppSettings
{
    public bool FirstRunCompleted { get; init; }
    public bool QuickStartDontShowAgain { get; init; }
    public string InitialOperatingMode { get; init; } = "WatchOnly"; // "WatchOnly", "AskMode", "StrictMode"
    public bool AlwaysStartAsAdministrator { get; init; }
    public bool AlwaysOnTop { get; init; }
    public bool NotificationSoundEnabled { get; init; } = true;
    /// <summary>Show the "minimized to the system tray" hint (at most once per program start).</summary>
    public bool TrayHintEnabled { get; init; } = true;
    public bool InteractiveToastsEnabled { get; init; } = true;
    public bool CheckForUpdatesOnStartup { get; init; } = true;
    public bool DnsFallbackModeEnabled { get; init; }
    public DateTimeOffset? LastUpdateCheck { get; init; }
    public string Language { get; init; } = "Auto";
    public bool AiAutoInvestigateUnverified { get; init; }
    public string OllamaEndpoint { get; init; } = "http://127.0.0.1:8080";
    public string OllamaModel { get; init; } = "Qwen2.5-14B-Instruct-Q6_K.gguf";
    public string AiComputeDevice { get; init; } = "Auto"; // "Auto", "Cpu", "Gpu"
    public int SpectraGravitySleepTimeoutMinutes { get; init; } = 5;
    public bool TwoStepSentinelEnabled { get; init; }
    public string GatekeeperModel { get; init; } = "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf";
    public string AiPromptPersona { get; init; } = "Balanced";
    public string AiCustomPersonaPrompt { get; init; } = string.Empty;
    public string AiProviderPreference { get; init; } = "Auto"; // "Auto", "Local", "Gemini"
    public string GeminiApiKey { get; init; } = string.Empty;
    public string GeminiModel { get; init; } = "gemini-2.5-flash";
    public double SysMonIntervalSeconds { get; init; } = 2.0;
    public string SslKeylogFilePath { get; init; } = string.Empty;

    // Minimal / Training Mode ("Zero-VRAM & Low-Overhead Mode")
    // By default MinimalModeEnabled is false, and all heavy subsystems inside Minimal Mode default to false (OFF)
    // so activating Minimal Mode unloads GPU models (0 MB VRAM) and pauses background scanners unless checked by the user.
    public bool MinimalModeEnabled { get; init; }
    public bool MinimalAllowAiModelLoading { get; init; }
    public bool MinimalKeepSentinelDeterministicActive { get; init; }
    public bool MinimalKeepCommitMemoryXrayActive { get; init; }
    public bool MinimalKeepThreatHuntingActive { get; init; }
    public bool MinimalKeepEtwTracingActive { get; init; }
    public bool MinimalKeepSysMonPollingActive { get; init; }
    public bool MinimalKeepFastUiPollingActive { get; init; }
    public bool MinimalAutoEnableOnHeavyTraining { get; init; }
    public bool MinimalAllowOnlySmall1BModel { get; init; }
    public bool MinimalManualOverridePaused { get; init; }

    // Persisted UI Window Geometry & Layout Preferences
    public double? WindowLeft { get; init; }
    public double? WindowTop { get; init; }
    public double? WindowWidth { get; init; }
    public double? WindowHeight { get; init; }
    public bool WindowMaximized { get; init; }
    public bool DnsSidebarCollapsed { get; init; }
    /// <summary>Window header chrome style: "Borderless" (default), "AutoHide", or "Standard".</summary>
    public string WindowHeaderMode { get; init; } = "Borderless";

    public MinimalAiModelPolicy GetEffectiveMinimalAiPolicy()
    {
        if (!MinimalModeEnabled) return MinimalAiModelPolicy.AllowAll;
        if (MinimalAllowOnlySmall1BModel) return MinimalAiModelPolicy.Small1BOnly;
        return MinimalAllowAiModelLoading ? MinimalAiModelPolicy.AllowAll : MinimalAiModelPolicy.Disabled;
    }
}

public sealed class AppSettingsStore
{
    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string _file;

    public AppSettingsStore(string? file = null)
    {
        _file = file ?? DefaultPath;
        Settings = Load();
    }

    public static string DefaultPath => EngineStoragePaths.AppSettingsPath;

    public AppSettings Settings { get; private set; }

    public bool WasUnreadable { get; private set; }

    public void Save(AppSettings settings)
    {
        var dir = Path.GetDirectoryName(_file);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        string payload = JsonSerializer.Serialize(settings, Json);
        string temp = $"{_file}.{Environment.ProcessId}.tmp";
        try
        {
            if (File.Exists(_file))
            {
                var attrs = File.GetAttributes(_file);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(_file, attrs & ~FileAttributes.ReadOnly);
            }

            File.WriteAllText(temp, payload);
            File.Move(temp, _file, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try { if (File.Exists(temp)) File.Delete(temp); } catch { }
            File.WriteAllText(_file, payload);
        }
        Settings = settings;
    }

    private AppSettings Load()
    {
        if (!File.Exists(_file)) return new AppSettings();
        try
        {
            return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_file), Json) ?? new AppSettings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            WasUnreadable = true;
            try { File.Move(_file, _file + ".bad", overwrite: true); } catch { /* best effort */ }
            return new AppSettings();
        }
    }
}
