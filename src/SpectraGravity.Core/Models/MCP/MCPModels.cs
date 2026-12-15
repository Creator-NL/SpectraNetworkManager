using System.Text.Json;
using System.Text.Json.Serialization;

namespace SpectraGravity.Core.Models.MCP;

public class MCPTool
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    [JsonPropertyName("inputSchema")]
    public JsonElement InputSchema { get; set; }

    [JsonIgnore]
    public Func<JsonElement, Task<MCPToolResult>>? Handler { get; set; }

    [JsonIgnore]
    public string SourceOrigin { get; set; } = "Local"; // e.g. "SpectraNetworkManager", "SpectraCommitManager", "BuiltIn"
}

public class MCPToolResult
{
    [JsonPropertyName("isError")]
    public bool IsError { get; set; }

    [JsonPropertyName("content")]
    public List<MCPContentItem> Content { get; set; } = new();

    public static MCPToolResult Success(string text) => new()
    {
        IsError = false,
        Content = new() { new() { Type = "text", Text = text } }
    };

    public static MCPToolResult Error(string message) => new()
    {
        IsError = true,
        Content = new() { new() { Type = "text", Text = message } }
    };
}

public class MCPContentItem
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "text";

    [JsonPropertyName("text")]
    public string? Text { get; set; }

    [JsonPropertyName("data")]
    public string? Data { get; set; }

    [JsonPropertyName("mimeType")]
    public string? MimeType { get; set; }
}

public class MCPJsonRpcRequest
{
    [JsonPropertyName("jsonrpc")]
    public string JsonRpc { get; set; } = "2.0";

    [JsonPropertyName("id")]
    public JsonElement? Id { get; set; }

    [JsonPropertyName("method")]
    public string Method { get; set; } = string.Empty;

    [JsonPropertyName("params")]
    public JsonElement? Params { get; set; }
}

public class MCPJsonRpcResponse
{
    [JsonPropertyName("jsonrpc")]
    public string JsonRpc { get; set; } = "2.0";

    [JsonPropertyName("id")]
    public JsonElement? Id { get; set; }

    [JsonPropertyName("result")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public object? Result { get; set; }

    [JsonPropertyName("error")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public MCPJsonRpcError? Error { get; set; }
}

public class MCPJsonRpcError
{
    [JsonPropertyName("code")]
    public int Code { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("data")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public object? Data { get; set; }
}
