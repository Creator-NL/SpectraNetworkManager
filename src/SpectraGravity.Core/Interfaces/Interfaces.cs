using SpectraGravity.Core.Models;
using SpectraGravity.Core.Models.MCP;

namespace SpectraGravity.Core.Interfaces;

public interface IProfileManager
{
    IReadOnlyList<string> GetProfileNames();
    AISettings? LoadProfile(string name);
    bool SaveProfile(string name, AISettings settings);
    bool DeleteProfile(string name);
    AISettings GetDefaultSettings();
    string ProfilesDirectory { get; }
}

public interface ILLMEngine
{
    bool IsLoaded { get; }
    bool IsStandby { get; }
    string StandbyModelPath { get; }
    string StandbyModelName { get; }
    bool DynamicVramEnabled { get; set; }
    int IdleTimeoutMinutes { get; set; }
    TimeSpan? IdleRemaining { get; }

    string CurrentModelPath { get; }
    string CurrentModelName { get; }
    int CurrentGpuLayers { get; }
    string OffloadedLayersReport { get; }
    string LastLoadError { get; }
    int CurrentContextLength { get; }

    void ConfigureDynamicVram(bool enabled, int timeoutMinutes);
    void TouchActivity();

    Task<bool> LoadModelAsync(string modelPath, int gpuLayers = 99, int contextLength = 8192, CancellationToken ct = default);
    Task<bool> UnloadModelAsync();
    void AbortInference();
    
    IAsyncEnumerable<string> GenerateStreamAsync(LLMRequest request, AISettings? settings = null, CancellationToken ct = default);
    Task<LLMResponse> GenerateAsync(LLMRequest request, AISettings? settings = null, CancellationToken ct = default);
    Task<float[]> GetEmbeddingsAsync(string text, CancellationToken ct = default);

    event Action<string> OnLogReceived;
    event Action<bool> OnStatusChanged;
}

public interface IMCPRegistry
{
    void RegisterTool(MCPTool tool);
    bool UnregisterTool(string toolName);
    IReadOnlyList<MCPTool> GetAllTools();
    MCPTool? FindTool(string toolName);
    Task<MCPToolResult> CallToolAsync(string toolName, System.Text.Json.JsonElement arguments);
    Task<MCPJsonRpcResponse> HandleRpcRequestAsync(MCPJsonRpcRequest rpcRequest);
}
