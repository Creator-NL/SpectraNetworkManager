using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models;

namespace SpectraGravity.Server.Endpoints;

public static class OllamaAdapter
{
    public static void MapOllamaEndpoints(this IEndpointRouteBuilder app, ILLMEngine engine, IProfileManager profiles)
    {
        // Version
        app.MapGet("/api/version", () => Results.Ok(new { version = "0.5.4-spectragravity" }));

        // Tags / List Models
        app.MapGet("/api/tags", () =>
        {
            var localFiles = SpectraApi.DiscoverLocalGgufModels();
            var activeModel = engine.IsLoaded
                ? engine.CurrentModelName
                : (engine.IsStandby ? engine.StandbyModelName : null);

            var modelNames = new List<string>();
            if (!string.IsNullOrEmpty(activeModel) && activeModel != "None")
            {
                modelNames.Add(activeModel);
            }

            foreach (var f in localFiles)
            {
                var name = Path.GetFileName(f);
                if (!modelNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    modelNames.Add(name);
                }
            }

            if (modelNames.Count == 0)
            {
                modelNames.Add("spectra-default:latest");
            }

            var modelsList = modelNames.Select(m => new
            {
                name = m,
                model = m,
                modified_at = DateTime.UtcNow.ToString("o"),
                size = 4661224832L,
                digest = "sha256:spectragravitynative",
                details = new
                {
                    parent_model = "",
                    format = "gguf",
                    family = "spectra-native",
                    parameter_size = m.Contains("14B", StringComparison.OrdinalIgnoreCase) ? "14B" : "8B",
                    quantization_level = m.Contains("Q6_K", StringComparison.OrdinalIgnoreCase) ? "Q6_K" : "Q4_K_M"
                }
            }).ToArray();

            return Results.Ok(new { models = modelsList });
        });

        // Generate endpoint
        app.MapPost("/api/generate", async (HttpContext context, OllamaGenerateRequest req) =>
        {
            var defaultSettings = profiles.LoadProfile("Spectra System") ?? profiles.GetDefaultSettings();
            var llmRequest = new LLMRequest
            {
                Prompt = req.Prompt,
                Temperature = req.Options?.Temperature ?? defaultSettings.Temperature,
                MaxTokens = req.Options?.NumPredict ?? defaultSettings.MaxTokens,
                Stream = req.Stream,
                JsonFormat = IsJsonFormat(req.Format)
            };

            var modelName = engine.IsLoaded ? engine.CurrentModelName : (req.Model ?? "spectra-default");

            if (req.Stream)
            {
                context.Response.ContentType = "application/x-ndjson";

                await foreach (var token in engine.GenerateStreamAsync(llmRequest, defaultSettings, context.RequestAborted))
                {
                    var chunk = new
                    {
                        model = modelName,
                        created_at = DateTime.UtcNow.ToString("o"),
                        response = token,
                        done = false
                    };
                    await context.Response.WriteAsync(JsonSerializer.Serialize(chunk) + "\n");
                    await context.Response.Body.FlushAsync(context.RequestAborted);
                }

                var finalChunk = new
                {
                    model = modelName,
                    created_at = DateTime.UtcNow.ToString("o"),
                    response = "",
                    done = true
                };
                await context.Response.WriteAsync(JsonSerializer.Serialize(finalChunk) + "\n");
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
            else
            {
                var response = await engine.GenerateAsync(llmRequest, defaultSettings, context.RequestAborted);
                return Results.Ok(new
                {
                    model = modelName,
                    created_at = DateTime.UtcNow.ToString("o"),
                    response = response.Content,
                    done = true,
                    total_duration = 500000000L,
                    load_duration = 1000000L,
                    prompt_eval_count = response.PromptTokens,
                    eval_count = response.CompletionTokens
                });
            }

            return Results.Empty;
        });

        // Chat endpoint
        app.MapPost("/api/chat", async (HttpContext context, OllamaChatRequest req) =>
        {
            var defaultSettings = profiles.LoadProfile("Spectra System") ?? profiles.GetDefaultSettings();
            var messages = req.Messages?.Select(m => new ChatMessage
            {
                Role = m.Role ?? "user",
                Content = m.Content ?? string.Empty
            }).ToList() ?? new List<ChatMessage>();

            var llmRequest = new LLMRequest
            {
                Messages = messages,
                Temperature = req.Options?.Temperature ?? defaultSettings.Temperature,
                MaxTokens = req.Options?.NumPredict ?? defaultSettings.MaxTokens,
                Stream = req.Stream,
                JsonFormat = IsJsonFormat(req.Format)
            };

            var modelName = engine.IsLoaded ? engine.CurrentModelName : (req.Model ?? "spectra-default");

            if (req.Stream)
            {
                context.Response.ContentType = "application/x-ndjson";

                await foreach (var token in engine.GenerateStreamAsync(llmRequest, defaultSettings, context.RequestAborted))
                {
                    var chunk = new
                    {
                        model = modelName,
                        created_at = DateTime.UtcNow.ToString("o"),
                        message = new { role = "assistant", content = token },
                        done = false
                    };
                    await context.Response.WriteAsync(JsonSerializer.Serialize(chunk) + "\n");
                    await context.Response.Body.FlushAsync(context.RequestAborted);
                }

                var finalChunk = new
                {
                    model = modelName,
                    created_at = DateTime.UtcNow.ToString("o"),
                    message = new { role = "assistant", content = "" },
                    done = true
                };
                await context.Response.WriteAsync(JsonSerializer.Serialize(finalChunk) + "\n");
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
            else
            {
                var response = await engine.GenerateAsync(llmRequest, defaultSettings, context.RequestAborted);
                return Results.Ok(new
                {
                    model = modelName,
                    created_at = DateTime.UtcNow.ToString("o"),
                    message = new { role = "assistant", content = response.Content },
                    done = true
                });
            }

            return Results.Empty;
        });
    }

    private static bool IsJsonFormat(JsonElement? format)
    {
        if (!format.HasValue) return false;
        var el = format.Value;
        if (el.ValueKind == JsonValueKind.String)
        {
            return string.Equals(el.GetString(), "json", StringComparison.OrdinalIgnoreCase);
        }
        return el.ValueKind == JsonValueKind.Object;
    }

    public class OllamaGenerateRequest
    {
        [JsonPropertyName("model")] public string? Model { get; set; }
        [JsonPropertyName("prompt")] public string? Prompt { get; set; }
        [JsonPropertyName("stream")] public bool Stream { get; set; } = true;
        [JsonPropertyName("format")] public JsonElement? Format { get; set; }
        [JsonPropertyName("options")] public OllamaOptions? Options { get; set; }
    }

    public class OllamaChatRequest
    {
        [JsonPropertyName("model")] public string? Model { get; set; }
        [JsonPropertyName("messages")] public List<OllamaChatMessage>? Messages { get; set; }
        [JsonPropertyName("stream")] public bool Stream { get; set; } = true;
        [JsonPropertyName("format")] public JsonElement? Format { get; set; }
        [JsonPropertyName("options")] public OllamaOptions? Options { get; set; }
    }

    public class OllamaChatMessage
    {
        [JsonPropertyName("role")] public string? Role { get; set; }
        [JsonPropertyName("content")] public string? Content { get; set; }
    }

    public class OllamaOptions
    {
        [JsonPropertyName("temperature")] public double? Temperature { get; set; }
        [JsonPropertyName("top_k")] public int? TopK { get; set; }
        [JsonPropertyName("top_p")] public double? TopP { get; set; }
        [JsonPropertyName("num_predict")] public int? NumPredict { get; set; }
    }
}
