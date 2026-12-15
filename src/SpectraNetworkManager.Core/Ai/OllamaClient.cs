using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace SpectraNetworkManager.Core.Ai;

public sealed record SpectraGravityStatus(
    bool IsOnline,
    string EngineMode = "",
    bool IsLoaded = false,
    bool IsStandby = false,
    string StandbyModel = "",
    string ModelName = "",
    string ModelPath = "",
    int GpuLayers = 99,
    string OffloadedLayers = "",
    int ContextLength = 8192,
    bool DynamicVram = true,
    int IdleTimeoutMinutes = 5);

public sealed record SpectraGravityModelInfo(
    string Name,
    string Path,
    long SizeBytes,
    string SizeFormatted);

/// <summary>
/// Client for the closed-source Biohazard Corp SpectraGravity AI Core (native in-process llama.dll + ggml-cuda.dll)
/// exposed over http://127.0.0.1:8080/api/spectra/*.
/// Retains the OllamaClient class name for binary/source compatibility across SpectraNetworkManager.
/// </summary>
public sealed class OllamaClient
{
    private static readonly HttpClient Http = new()
    {
        // 75s timeout allows Dynamic VRAM Standby mode to auto-wake a 14B GGUF model (~4-6s) + run inference
        Timeout = TimeSpan.FromSeconds(75)
    };

    private string _endpointUrl = "http://127.0.0.1:8080";
    private string _defaultModel = "Qwen2.5-14B-Instruct-Q6_K.gguf";

    public string EndpointUrl
    {
        get => _endpointUrl;
        set => _endpointUrl = NormalizeEndpoint(value);
    }

    public string DefaultModel
    {
        get => _defaultModel;
        set => _defaultModel = NormalizeModelName(value);
    }

    public OllamaClient(string? endpointUrl = null, string? defaultModel = null)
    {
        if (!string.IsNullOrWhiteSpace(endpointUrl))
            EndpointUrl = endpointUrl;
        if (!string.IsNullOrWhiteSpace(defaultModel))
            DefaultModel = defaultModel;
    }

    private static string NormalizeEndpoint(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
            return "http://127.0.0.1:8080";

        string trimmed = url.Trim().TrimEnd('/');
        // Upgrade legacy :11434 endpoints to SpectraGravity native :8080
        if (trimmed.EndsWith(":11434", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed[..^6] + ":8080";
        }
        return trimmed;
    }

    private static string NormalizeModelName(string? model)
    {
        if (string.IsNullOrWhiteSpace(model) ||
            model.Equals("qwen2.5:7b", StringComparison.OrdinalIgnoreCase) ||
            model.Equals("None", StringComparison.OrdinalIgnoreCase))
        {
            var localModels = DiscoverDiskGgufModels();
            var preferred = localModels.FirstOrDefault(m => m.Name.Contains("Qwen2.5-14B", StringComparison.OrdinalIgnoreCase))
                            ?? (localModels.Count > 0 ? localModels[0] : null);
            return preferred?.Name ?? "Qwen2.5-14B-Instruct-Q6_K.gguf";
        }
        return model.Trim();
    }

    public async Task<SpectraGravityStatus> GetStatusAsync(CancellationToken ct = default)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromMilliseconds(1800));

            using var req = new HttpRequestMessage(HttpMethod.Get, $"{EndpointUrl}/api/spectra/status");
            using var resp = await Http.SendAsync(req, cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return new SpectraGravityStatus(false);

            string json = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            string engineMode = root.TryGetProperty("engineMode", out var em) ? em.GetString() ?? "" : "Native In-Process (llama.dll + ggml-cuda.dll)";
            bool isLoaded = root.TryGetProperty("isLoaded", out var il) && il.ValueKind == JsonValueKind.True;
            bool isStandby = root.TryGetProperty("isStandby", out var ist) && ist.ValueKind == JsonValueKind.True;
            string standbyModel = root.TryGetProperty("standbyModel", out var sm) ? sm.GetString() ?? "" : "";
            string modelName = root.TryGetProperty("modelName", out var mn) ? mn.GetString() ?? "" : "";
            string modelPath = root.TryGetProperty("modelPath", out var mp) ? mp.GetString() ?? "" : "";
            int gpuLayers = root.TryGetProperty("gpuLayers", out var gl) && gl.TryGetInt32(out int glVal) ? glVal : 99;
            string offloaded = root.TryGetProperty("offloadedLayers", out var ol) ? ol.GetString() ?? "" : "";
            int ctxLen = root.TryGetProperty("contextLength", out var cl) && cl.TryGetInt32(out int clVal) ? clVal : 8192;
            bool dynVram = !root.TryGetProperty("dynamicVram", out var dv) || dv.ValueKind == JsonValueKind.True;
            int idleMin = root.TryGetProperty("idleTimeoutMinutes", out var itm) && itm.TryGetInt32(out int itmVal) ? itmVal : 5;

            return new SpectraGravityStatus(
                IsOnline: true,
                EngineMode: engineMode,
                IsLoaded: isLoaded,
                IsStandby: isStandby,
                StandbyModel: standbyModel,
                ModelName: modelName,
                ModelPath: modelPath,
                GpuLayers: gpuLayers,
                OffloadedLayers: offloaded,
                ContextLength: ctxLen,
                DynamicVram: dynVram,
                IdleTimeoutMinutes: idleMin);
        }
        catch
        {
            return new SpectraGravityStatus(false);
        }
    }

    public async Task<bool> IsAvailableAsync(CancellationToken ct = default)
    {
        var status = await GetStatusAsync(ct).ConfigureAwait(false);
        return status.IsOnline;
    }

    public async Task<IReadOnlyList<SpectraGravityModelInfo>> GetLocalGgufModelsAsync(CancellationToken ct = default)
    {
        var models = new List<SpectraGravityModelInfo>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(3));

            using var resp = await Http.GetAsync($"{EndpointUrl}/api/spectra/models", cts.Token).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                string json = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                using var doc = JsonDocument.Parse(json);
                if (doc.RootElement.TryGetProperty("models", out var modelsProp) && modelsProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var m in modelsProp.EnumerateArray())
                    {
                        string name = m.TryGetProperty("name", out var nProp) ? nProp.GetString() ?? "" : "";
                        string path = m.TryGetProperty("path", out var pProp) ? pProp.GetString() ?? "" : "";
                        long sizeBytes = m.TryGetProperty("sizeBytes", out var sbProp) && sbProp.TryGetInt64(out long sbVal) ? sbVal : 0L;
                        string sizeFmt = m.TryGetProperty("sizeFormatted", out var sfProp) ? sfProp.GetString() ?? "" : "";

                        if (!string.IsNullOrWhiteSpace(name) && seenNames.Add(name))
                        {
                            models.Add(new SpectraGravityModelInfo(name, path, sizeBytes, sizeFmt));
                        }
                    }
                }
            }
        }
        catch
        {
            // Fall through to local disk scan if SpectraGravity server is offline
        }

        foreach (var diskModel in DiscoverDiskGgufModels())
        {
            if (seenNames.Add(diskModel.Name))
            {
                models.Add(diskModel);
            }
        }

        return models;
    }

    public async Task<IReadOnlyList<string>> GetAvailableModelsAsync(CancellationToken ct = default)
    {
        var models = await GetLocalGgufModelsAsync(ct).ConfigureAwait(false);
        return models.Select(m => m.Name).ToList();
    }

    public static IReadOnlyList<SpectraGravityModelInfo> DiscoverDiskGgufModels()
    {
        var results = new List<SpectraGravityModelInfo>();
        var dirs = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity", "Models"),
            @"C:\Models",
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "models"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Models")
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var dir in dirs)
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (var file in Directory.GetFiles(dir, "*.gguf", SearchOption.TopDirectoryOnly))
                {
                    string fileName = Path.GetFileName(file);
                    if (seen.Add(fileName))
                    {
                        var info = new FileInfo(file);
                        long len = info.Exists ? info.Length : 0L;
                        string fmt = $"{len / (1024.0 * 1024.0 * 1024.0):F2} GB";
                        results.Add(new SpectraGravityModelInfo(fileName, file, len, fmt));
                    }
                }
            }
            catch { }
        }
        return results;
    }

    public async Task<bool> LoadModelAsync(
        string modelNameOrPath,
        int gpuLayers = 99,
        int contextLength = 8192,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(modelNameOrPath))
            return false;

        string resolvedPath = modelNameOrPath;
        if (!File.Exists(resolvedPath))
        {
            var allModels = await GetLocalGgufModelsAsync(ct).ConfigureAwait(false);
            var match = allModels.FirstOrDefault(m =>
                m.Name.Equals(modelNameOrPath, StringComparison.OrdinalIgnoreCase) ||
                m.Path.Equals(modelNameOrPath, StringComparison.OrdinalIgnoreCase));

            if (match != null && !string.IsNullOrWhiteSpace(match.Path))
            {
                resolvedPath = match.Path.Replace('/', '\\');
            }
        }

        if (!File.Exists(resolvedPath))
            return false;

        var payload = new
        {
            modelPath = resolvedPath,
            gpuLayers = gpuLayers,
            contextLength = contextLength
        };

        string requestJson = JsonSerializer.Serialize(payload);
        using var content = new StringContent(requestJson, Encoding.UTF8, "application/json");

        try
        {
            using var resp = await Http.PostAsync($"{EndpointUrl}/api/spectra/models/load", content, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode)
            {
                DefaultModel = Path.GetFileName(resolvedPath);
                return true;
            }
        }
        catch { }

        return false;
    }

    public async Task<bool> ConfigureDynamicVramAsync(bool enabled, int timeoutMinutes, CancellationToken ct = default)
    {
        try
        {
            var payload = new
            {
                enabled = enabled && timeoutMinutes > 0,
                timeoutMinutes = timeoutMinutes
            };

            string requestJson = JsonSerializer.Serialize(payload);
            using var content = new StringContent(requestJson, Encoding.UTF8, "application/json");
            using var resp = await Http.PostAsync($"{EndpointUrl}/api/spectra/vram", content, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private async Task EnsureModelReadyAsync(string? modelOverride, CancellationToken ct)
    {
        var status = await GetStatusAsync(ct).ConfigureAwait(false);
        if (!status.IsOnline)
            return;

        string targetModel = !string.IsNullOrWhiteSpace(modelOverride) ? NormalizeModelName(modelOverride) : DefaultModel;

        // If a model is already loaded and matches (or no specific override was requested), we are ready.
        if (status.IsLoaded)
        {
            if (string.IsNullOrWhiteSpace(targetModel) ||
                status.ModelName.Equals(targetModel, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        // If SpectraGravity is in Standby mode for the target model, /api/spectra/chat will auto-wake it natively.
        if (status.IsStandby &&
            !string.IsNullOrWhiteSpace(status.StandbyModel) &&
            !status.StandbyModel.Equals("None", StringComparison.OrdinalIgnoreCase) &&
            status.StandbyModel.Equals(targetModel, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        // Otherwise, load the requested (or first available) GGUF model into SpectraGravity AI Core
        var available = await GetLocalGgufModelsAsync(ct).ConfigureAwait(false);
        var chosen = available.FirstOrDefault(m => m.Name.Equals(targetModel, StringComparison.OrdinalIgnoreCase))
                     ?? available.FirstOrDefault(m => m.Name.Contains("Qwen2.5-14B", StringComparison.OrdinalIgnoreCase))
                     ?? (available.Count > 0 ? available[0] : null);

        if (chosen != null)
        {
            await LoadModelAsync(chosen.Path, 99, 8192, ct).ConfigureAwait(false);
        }
    }

    public async Task<string?> GenerateChatCompletionAsync(
        string systemPrompt,
        string userPrompt,
        string? modelOverride = null,
        CancellationToken ct = default)
    {
        await EnsureModelReadyAsync(modelOverride, ct).ConfigureAwait(false);

        bool expectJson = systemPrompt.Contains("JSON", StringComparison.OrdinalIgnoreCase);

        var payload = new
        {
            messages = new[]
            {
                new { role = "system", content = systemPrompt },
                new { role = "user", content = userPrompt }
            },
            temperature = 0.2,
            maxTokens = 1024,
            stream = false,
            jsonFormat = expectJson
        };

        string requestJson = JsonSerializer.Serialize(payload);
        using var content = new StringContent(requestJson, Encoding.UTF8, "application/json");

        try
        {
            using var resp = await Http.PostAsync($"{EndpointUrl}/api/spectra/chat", content, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;

            string responseJson = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(responseJson);
            string? text = null;

            if (doc.RootElement.TryGetProperty("content", out var contentProp))
            {
                text = contentProp.GetString();
            }
            else if (doc.RootElement.TryGetProperty("message", out var msgProp) &&
                     msgProp.TryGetProperty("content", out var nestedContentProp))
            {
                text = nestedContentProp.GetString();
            }

            if (!string.IsNullOrWhiteSpace(text) &&
                !text.StartsWith("[SpectraGravity] No AI model is currently loaded", StringComparison.OrdinalIgnoreCase))
            {
                return text;
            }
        }
        catch
        {
            // Timeout or connection error
            return null;
        }

        return null;
    }

    public async Task<string?> AskQuestionAsync(
        string systemPrompt,
        IEnumerable<(string Role, string Content)> conversationHistory,
        string? modelOverride = null,
        CancellationToken ct = default)
    {
        await EnsureModelReadyAsync(modelOverride, ct).ConfigureAwait(false);

        var messagesList = new List<object>
        {
            new { role = "system", content = systemPrompt }
        };

        foreach (var (role, text) in conversationHistory)
        {
            messagesList.Add(new { role = role, content = text });
        }

        var payload = new
        {
            messages = messagesList,
            temperature = 0.35,
            maxTokens = 1024,
            stream = false,
            jsonFormat = false
        };

        string requestJson = JsonSerializer.Serialize(payload);
        using var content = new StringContent(requestJson, Encoding.UTF8, "application/json");

        try
        {
            using var resp = await Http.PostAsync($"{EndpointUrl}/api/spectra/chat", content, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;

            string responseJson = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(responseJson);
            string? reply = null;

            if (doc.RootElement.TryGetProperty("content", out var contentProp))
            {
                reply = contentProp.GetString();
            }
            else if (doc.RootElement.TryGetProperty("message", out var msgProp) &&
                     msgProp.TryGetProperty("content", out var nestedContentProp))
            {
                reply = nestedContentProp.GetString();
            }

            if (!string.IsNullOrWhiteSpace(reply) &&
                !reply.StartsWith("[SpectraGravity] No AI model is currently loaded", StringComparison.OrdinalIgnoreCase))
            {
                return reply;
            }
        }
        catch
        {
            return null;
        }

        return null;
    }

    public static string? FindSpectraGravityExecutablePath() =>
        FindSpectraGravityExecutablePath(AppContext.BaseDirectory);

    public static string? FindSpectraGravityExecutablePath(string baseDirectory)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(baseDirectory))
        {
            candidates.Add(Path.Combine(baseDirectory, "SpectraGravity.App.exe"));
            candidates.Add(Path.Combine(baseDirectory, "SpectraGravity", "SpectraGravity.App.exe"));

            // Support running inside Visual Studio / dotnet build output during development
            string devRelease = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "SpectraGravity.App", "bin", "Release", "net8.0-windows", "SpectraGravity.App.exe"));
            string devDebug = Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "SpectraGravity.App", "bin", "Debug", "net8.0-windows", "SpectraGravity.App.exe"));
            candidates.Add(devRelease);
            candidates.Add(devDebug);
        }

        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SpectraNetworkManager", "SpectraGravity.App.exe"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity", "SpectraGravity.App.exe"));
        candidates.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SpectraGravity", "SpectraGravity.App.exe"));

        return candidates.FirstOrDefault(File.Exists);
    }

    public static bool TryLaunchSpectraGravityApp(out string message)
    {
        string? exePath = FindSpectraGravityExecutablePath();
        if (string.IsNullOrWhiteSpace(exePath))
        {
            message = "SpectraGravity.App.exe was not found next to SpectraNetworkManager or in Program Files / LocalAppData.";
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? "",
                UseShellExecute = true
            })?.Dispose();
            message = exePath;
            return true;
        }
        catch (Exception ex)
        {
            message = ex.Message;
            return false;
        }
    }
}
