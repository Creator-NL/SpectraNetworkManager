using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models.MCP;

namespace SpectraGravity.Server.Endpoints;

public static class McpApi
{
    private static readonly HttpClient _httpClient = new() { Timeout = TimeSpan.FromSeconds(30) };

    public static void MapMcpEndpoints(this IEndpointRouteBuilder app, IMCPRegistry registry)
    {
        // JSON-RPC 2.0 MCP Endpoint
        app.MapPost("/mcp", async (MCPJsonRpcRequest rpc) =>
        {
            var response = await registry.HandleRpcRequestAsync(rpc);
            return Results.Ok(response);
        });

        // List Tools
        app.MapGet("/api/mcp/tools", () =>
        {
            return Results.Ok(new
            {
                tools = registry.GetAllTools().Select(t => new
                {
                    name = t.Name,
                    description = t.Description,
                    inputSchema = t.InputSchema,
                    origin = t.SourceOrigin
                })
            });
        });

        // Remote Tool Registration (e.g. from SpectraNetworkManager, SpectraCommitManager, or external tools)
        app.MapPost("/api/mcp/register", (RemoteToolRegistrationDto dto) =>
        {
            if (string.IsNullOrWhiteSpace(dto.Name))
            {
                return Results.BadRequest(new { error = "Tool name is required" });
            }

            var tool = new MCPTool
            {
                Name = dto.Name,
                Description = dto.Description ?? string.Empty,
                InputSchema = dto.InputSchema,
                SourceOrigin = dto.Origin ?? "Remote",
                Handler = async (args) =>
                {
                    if (string.IsNullOrWhiteSpace(dto.CallbackUrl))
                    {
                        return MCPToolResult.Error($"No callback URL configured for remote tool '{dto.Name}'");
                    }

                    try
                    {
                        var content = new StringContent(
                            JsonSerializer.Serialize(new { tool = dto.Name, arguments = args }),
                            System.Text.Encoding.UTF8,
                            "application/json");

                        var resp = await _httpClient.PostAsync(dto.CallbackUrl, content);
                        var responseText = await resp.Content.ReadAsStringAsync();

                        if (resp.IsSuccessStatusCode)
                        {
                            return MCPToolResult.Success(responseText);
                        }
                        else
                        {
                            return MCPToolResult.Error($"Remote tool error ({resp.StatusCode}): {responseText}");
                        }
                    }
                    catch (Exception ex)
                    {
                        return MCPToolResult.Error($"Failed to call remote tool callback: {ex.Message}");
                    }
                }
            };

            registry.RegisterTool(tool);
            return Results.Ok(new { success = true, registered = tool.Name });
        });

        // Unregister tool
        app.MapDelete("/api/mcp/tools/{name}", (string name) =>
        {
            var removed = registry.UnregisterTool(name);
            return removed ? Results.Ok(new { success = true }) : Results.NotFound(new { error = $"Tool '{name}' not found" });
        });
    }

    public class RemoteToolRegistrationDto
    {
        [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
        [JsonPropertyName("description")] public string? Description { get; set; }
        [JsonPropertyName("inputSchema")] public JsonElement InputSchema { get; set; }
        [JsonPropertyName("callbackUrl")] public string? CallbackUrl { get; set; }
        [JsonPropertyName("origin")] public string? Origin { get; set; } // e.g. "SpectraNetworkManager", "SpectraCommitManager", "Remote"
    }
}
