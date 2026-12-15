using System.Text.Json;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models.MCP;

namespace SpectraGravity.Core.Services;

public class MCPRegistry : IMCPRegistry
{
    private readonly Dictionary<string, MCPTool> _tools = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();

    public void RegisterTool(MCPTool tool)
    {
        lock (_lock)
        {
            _tools[tool.Name] = tool;
        }
    }

    public bool UnregisterTool(string toolName)
    {
        lock (_lock)
        {
            return _tools.Remove(toolName);
        }
    }

    public IReadOnlyList<MCPTool> GetAllTools()
    {
        lock (_lock)
        {
            return _tools.Values.ToList();
        }
    }

    public MCPTool? FindTool(string toolName)
    {
        lock (_lock)
        {
            return _tools.TryGetValue(toolName, out var tool) ? tool : null;
        }
    }

    public async Task<MCPToolResult> CallToolAsync(string toolName, JsonElement arguments)
    {
        MCPTool? tool;
        lock (_lock)
        {
            _tools.TryGetValue(toolName, out tool);
        }

        if (tool == null)
        {
            return MCPToolResult.Error($"Tool '{toolName}' is not registered with SpectraGravity.");
        }

        if (tool.Handler == null)
        {
            return MCPToolResult.Error($"Tool '{toolName}' has no executable handler registered.");
        }

        try
        {
            return await tool.Handler(arguments);
        }
        catch (Exception ex)
        {
            return MCPToolResult.Error($"Execution error in tool '{toolName}': {ex.Message}");
        }
    }

    public async Task<MCPJsonRpcResponse> HandleRpcRequestAsync(MCPJsonRpcRequest rpcRequest)
    {
        try
        {
            switch (rpcRequest.Method.ToLowerInvariant())
            {
                case "initialize":
                    return new MCPJsonRpcResponse
                    {
                        Id = rpcRequest.Id,
                        Result = new
                        {
                            protocolVersion = "2024-11-05",
                            capabilities = new
                            {
                                tools = new { listChanged = true },
                                resources = new { subscribe = false, listChanged = false },
                                prompts = new { listChanged = false }
                            },
                            serverInfo = new
                            {
                                name = "SpectraGravity",
                                version = "2.6.0"
                            }
                        }
                    };

                case "tools/list":
                    var tools = GetAllTools().Select(t => new
                    {
                        name = t.Name,
                        description = t.Description,
                        inputSchema = t.InputSchema
                    }).ToList();

                    return new MCPJsonRpcResponse
                    {
                        Id = rpcRequest.Id,
                        Result = new { tools }
                    };

                case "tools/call":
                    if (!rpcRequest.Params.HasValue)
                    {
                        return CreateErrorResponse(rpcRequest.Id, -32602, "Missing params for tools/call");
                    }

                    var p = rpcRequest.Params.Value;
                    if (!p.TryGetProperty("name", out var nameProp))
                    {
                        return CreateErrorResponse(rpcRequest.Id, -32602, "Missing 'name' in tools/call");
                    }

                    var name = nameProp.GetString() ?? string.Empty;
                    var args = p.TryGetProperty("arguments", out var argsProp) ? argsProp : default;

                    var callResult = await CallToolAsync(name, args);
                    return new MCPJsonRpcResponse
                    {
                        Id = rpcRequest.Id,
                        Result = callResult
                    };

                case "prompts/list":
                    return new MCPJsonRpcResponse
                    {
                        Id = rpcRequest.Id,
                        Result = new { prompts = Array.Empty<object>() }
                    };

                case "resources/list":
                    return new MCPJsonRpcResponse
                    {
                        Id = rpcRequest.Id,
                        Result = new { resources = Array.Empty<object>() }
                    };

                default:
                    return CreateErrorResponse(rpcRequest.Id, -32601, $"Method '{rpcRequest.Method}' not found.");
            }
        }
        catch (Exception ex)
        {
            return CreateErrorResponse(rpcRequest.Id, -32603, $"Internal RPC error: {ex.Message}");
        }
    }

    private static MCPJsonRpcResponse CreateErrorResponse(JsonElement? id, int code, string message) => new()
    {
        Id = id,
        Error = new MCPJsonRpcError { Code = code, Message = message }
    };
}
