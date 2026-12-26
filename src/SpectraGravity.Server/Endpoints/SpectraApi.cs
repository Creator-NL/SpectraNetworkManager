using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models;
using SpectraGravity.Engine.Native;

namespace SpectraGravity.Server.Endpoints;

public static class SpectraApi
{
    public static void MapSpectraEndpoints(this IEndpointRouteBuilder app, ILLMEngine engine, IProfileManager profiles, IMCPRegistry mcp)
    {
        var group = app.MapGroup("/api/spectra");

        // 1. Status & Telemetry
        group.MapGet("/status", () =>
        {
            LlamaNative.EnsureLoaded();
            return Results.Ok(new
            {
                engineMode = LlamaNative.IsCudaLoaded ? "Native In-Process (llama.dll + CUDA GPU)" : "Native In-Process (llama.dll + CPU System RAM)",
                cudaAvailable = LlamaNative.IsCudaLoaded,
                isLoaded = engine.IsLoaded,
                isStandby = engine.IsStandby,
                standbyModel = engine.StandbyModelName,
                modelName = engine.CurrentModelName,
                modelPath = engine.CurrentModelPath,
                gpuLayers = engine.CurrentGpuLayers,
                offloadedLayers = engine.OffloadedLayersReport,
                lastError = engine.LastLoadError,
                contextLength = engine.CurrentContextLength,
                dynamicVram = engine.DynamicVramEnabled,
                idleTimeoutMinutes = engine.IdleTimeoutMinutes,
                toolCount = mcp.GetAllTools().Count
            });
        });

        // 2. Discover Local GGUF Models
        group.MapGet("/models", () =>
        {
            var models = DiscoverLocalGgufModels().Select(path =>
            {
                var info = new FileInfo(path);
                return new
                {
                    name = Path.GetFileName(path),
                    path = path.Replace('\\', '/'),
                    sizeBytes = info.Exists ? info.Length : 0L,
                    sizeFormatted = info.Exists ? $"{info.Length / (1024.0 * 1024.0 * 1024.0):F2} GB" : "0 GB"
                };
            }).ToList();

            return Results.Ok(new
            {
                activeModel = engine.IsLoaded ? engine.CurrentModelName : (engine.IsStandby ? engine.StandbyModelName : ""),
                isLoaded = engine.IsLoaded,
                isStandby = engine.IsStandby,
                models
            });
        });

        // 3. Profiles
        group.MapGet("/profiles", () => Results.Ok(new
        {
            profiles = profiles.GetProfileNames()
        }));

        group.MapGet("/profiles/{name}", (string name) =>
        {
            var p = profiles.LoadProfile(name);
            return p != null ? Results.Ok(p) : Results.NotFound(new { error = $"Profile '{name}' not found" });
        });

        group.MapPost("/profiles/{name}", (string name, AISettings settings) =>
        {
            var success = profiles.SaveProfile(name, settings);
            return success ? Results.Ok(new { success = true, name }) : Results.BadRequest(new { error = "Failed to save profile" });
        });

        group.MapDelete("/profiles/{name}", (string name) =>
        {
            var success = profiles.DeleteProfile(name);
            return success ? Results.Ok(new { success = true }) : Results.NotFound(new { error = "Profile not found or delete failed" });
        });

        // 4. Model Management
        group.MapPost("/models/load", async (LoadModelRequest req) =>
        {
            if (string.IsNullOrWhiteSpace(req.ModelPath))
            {
                return Results.BadRequest(new { error = "ModelPath is required" });
            }

            int effectiveGpuLayers = string.Equals(req.ComputeMode, "Cpu", StringComparison.OrdinalIgnoreCase)
                ? 0
                : req.GpuLayers;

            var success = await engine.LoadModelAsync(req.ModelPath, effectiveGpuLayers, req.ContextLength);
            return success
                ? Results.Ok(new
                {
                    success = true,
                    modelName = engine.CurrentModelName,
                    gpuLayers = engine.CurrentGpuLayers,
                    offloadedLayers = engine.OffloadedLayersReport,
                    cudaAvailable = LlamaNative.IsCudaLoaded
                })
                : Results.Problem(!string.IsNullOrWhiteSpace(engine.LastLoadError)
                    ? engine.LastLoadError
                    : "Failed to load model into native llama.dll engine.");
        });

        group.MapPost("/models/unload", async () =>
        {
            await engine.UnloadModelAsync();
            return Results.Ok(new { success = true });
        });

        group.MapPost("/abort", () =>
        {
            engine.AbortInference();
            return Results.Ok(new { success = true });
        });

        // 4b. Dynamic VRAM Standby Configuration
        group.MapPost("/vram", (VramConfigRequest req) =>
        {
            engine.ConfigureDynamicVram(req.Enabled, req.TimeoutMinutes);
            return Results.Ok(new
            {
                success = true,
                dynamicVram = engine.DynamicVramEnabled,
                idleTimeoutMinutes = engine.IdleTimeoutMinutes
            });
        });

        // 5. Native Chat Completion (Supports both Non-Streaming JSON and SSE Streaming)
        group.MapPost("/chat", async (HttpContext context, ChatRequestDto req) =>
        {
            var profileSettings = !string.IsNullOrEmpty(req.ProfileName)
                ? profiles.LoadProfile(req.ProfileName)
                : (profiles.LoadProfile("Spectra System") ?? profiles.GetDefaultSettings());

            // Auto-load or swap model on demand when requested by SpectraNetworkManager or when server is unloaded/standby
            bool forceCpu = string.Equals(req.ComputeMode, "Cpu", StringComparison.OrdinalIgnoreCase);
            int desiredGpuLayers = forceCpu ? 0 : (profileSettings?.GpuLayers ?? 99);
            int desiredCtx = profileSettings?.ContextLength > 0 ? profileSettings.ContextLength : 8192;

            string? requestedName = string.IsNullOrWhiteSpace(req.Model) ? null : Path.GetFileName(req.Model.Trim());
            bool needsModelLoad = !engine.IsLoaded ||
                (!string.IsNullOrWhiteSpace(requestedName) &&
                 !string.Equals(engine.CurrentModelName, requestedName, StringComparison.OrdinalIgnoreCase)) ||
                (forceCpu && engine.CurrentGpuLayers != 0);

            if (needsModelLoad)
            {
                string? targetPath = null;
                if (!string.IsNullOrWhiteSpace(req.Model) && File.Exists(req.Model))
                {
                    targetPath = req.Model;
                }
                else
                {
                    var localModels = DiscoverLocalGgufModels();
                    if (!string.IsNullOrWhiteSpace(requestedName))
                    {
                        targetPath = localModels.FirstOrDefault(p =>
                            string.Equals(Path.GetFileName(p), requestedName, StringComparison.OrdinalIgnoreCase));
                    }

                    targetPath ??= (!string.IsNullOrWhiteSpace(engine.StandbyModelPath) && File.Exists(engine.StandbyModelPath))
                        ? engine.StandbyModelPath
                        : (!string.IsNullOrWhiteSpace(profileSettings?.ModelPath) && File.Exists(profileSettings.ModelPath)
                            ? profileSettings.ModelPath
                            : localModels.FirstOrDefault());
                }

                if (!string.IsNullOrWhiteSpace(targetPath) && File.Exists(targetPath))
                {
                    await engine.LoadModelAsync(targetPath, desiredGpuLayers, desiredCtx, context.RequestAborted);
                }
            }

            bool stream = req.Stream ?? true;

            var llmRequest = new LLMRequest
            {
                Prompt = req.Prompt,
                Messages = req.Messages ?? new List<ChatMessage>(),
                Temperature = req.Temperature ?? profileSettings?.Temperature,
                MaxTokens = req.MaxTokens ?? profileSettings?.MaxTokens,
                JsonFormat = req.JsonFormat ?? false,
                Stream = stream
            };

            if (!stream)
            {
                var response = await engine.GenerateAsync(llmRequest, profileSettings, context.RequestAborted);
                return Results.Ok(new
                {
                    model = engine.CurrentModelName,
                    content = response.Content,
                    completionTokens = response.CompletionTokens,
                    tokensPerSecond = response.TokensPerSecond,
                    done = true
                });
            }

            context.Response.ContentType = "text/event-stream";
            context.Response.Headers.Append("Cache-Control", "no-cache");
            context.Response.Headers.Append("Connection", "keep-alive");

            await foreach (var token in engine.GenerateStreamAsync(llmRequest, profileSettings, context.RequestAborted))
            {
                var payload = JsonSerializer.Serialize(new { token });
                await context.Response.WriteAsync($"data: {payload}\n\n");
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }

            await context.Response.WriteAsync("data: [DONE]\n\n");
            await context.Response.Body.FlushAsync(context.RequestAborted);
            return Results.Empty;
        });

        // 6. Native Vector Embeddings (RAG / Semantic Memory)
        group.MapPost("/embeddings", async (HttpContext context, EmbeddingsRequestDto req) =>
        {
            if (string.IsNullOrWhiteSpace(req.Text))
                return Results.BadRequest(new { error = "Text is required" });

            var vec = await engine.GetEmbeddingsAsync(req.Text, context.RequestAborted);
            return Results.Ok(new
            {
                model = engine.CurrentModelName,
                dimension = vec.Length,
                embeddings = vec
            });
        });
    }

    internal static List<string> DiscoverLocalGgufModels()
    {
        var results = new List<string>();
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
                    if (seen.Add(file))
                        results.Add(file);
                }
            }
            catch { }
        }
        return results;
    }

    public record LoadModelRequest(string ModelPath, int GpuLayers = 99, int ContextLength = 8192, string ComputeMode = "Auto");
    public record VramConfigRequest(bool Enabled = true, int TimeoutMinutes = 5);
    public record ChatRequestDto(
        string? Prompt,
        List<ChatMessage>? Messages,
        string? ProfileName,
        double? Temperature,
        int? MaxTokens,
        bool? Stream = true,
        bool? JsonFormat = false,
        string? Model = null,
        string? ComputeMode = null);
    public record EmbeddingsRequestDto(string Text);
}
