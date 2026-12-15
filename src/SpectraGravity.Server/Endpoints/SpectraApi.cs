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
        group.MapGet("/status", () => Results.Ok(new
        {
            engineMode = LlamaNative.IsCudaLoaded ? "Native In-Process (llama.dll + CUDA GPU)" : "Native In-Process (llama.dll + CPU)",
            isLoaded = engine.IsLoaded,
            isStandby = engine.IsStandby,
            standbyModel = engine.StandbyModelName,
            modelName = engine.CurrentModelName,
            modelPath = engine.CurrentModelPath,
            gpuLayers = engine.CurrentGpuLayers,
            offloadedLayers = engine.OffloadedLayersReport,
            contextLength = engine.CurrentContextLength,
            dynamicVram = engine.DynamicVramEnabled,
            idleTimeoutMinutes = engine.IdleTimeoutMinutes,
            toolCount = mcp.GetAllTools().Count
        }));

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

            var success = await engine.LoadModelAsync(req.ModelPath, req.GpuLayers, req.ContextLength);
            return success
                ? Results.Ok(new
                {
                    success = true,
                    modelName = engine.CurrentModelName,
                    offloadedLayers = engine.OffloadedLayersReport
                })
                : Results.Problem("Failed to load model into native llama.dll engine.");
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

    public record LoadModelRequest(string ModelPath, int GpuLayers = 99, int ContextLength = 8192);
    public record VramConfigRequest(bool Enabled = true, int TimeoutMinutes = 5);
    public record ChatRequestDto(
        string? Prompt,
        List<ChatMessage>? Messages,
        string? ProfileName,
        double? Temperature,
        int? MaxTokens,
        bool? Stream = true,
        bool? JsonFormat = false);
    public record EmbeddingsRequestDto(string Text);
}
