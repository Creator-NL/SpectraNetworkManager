using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text.Json;
using SpectraCommitManager.Core.Services;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models;
using SpectraGravity.Core.Models.MCP;
using SpectraGravity.Core.Services;
using SpectraGravity.Engine.Native;
using SpectraGravity.Server;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;

namespace SpectraGravity.Tests;

public sealed class ProfileManagerTests : IDisposable
{
    private readonly string _tempDir;

    public ProfileManagerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"SpectraGravityProfileTests_{Guid.NewGuid():N}");
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }

    [Fact]
    public void BuiltInProfiles_ExistWithOpenSourceDefaults()
    {
        var manager = new ProfileManager(_tempDir);
        IReadOnlyList<string> names = manager.GetProfileNames();

        Assert.Contains("Spectra System", names);
        Assert.Contains("Creative", names);
        Assert.Contains("Precise", names);

        AISettings? loaded = manager.LoadProfile("Spectra System");
        Assert.NotNull(loaded);
        Assert.Equal("User", loaded.UserName);
        Assert.Equal(99, loaded.GpuLayers);
        Assert.True(loaded.DynamicVram);
    }

    [Fact]
    public void SaveLoadDeleteProfile_RoundTripsCleanly()
    {
        var manager = new ProfileManager(_tempDir);
        var custom = new AISettings
        {
            AIName = "Local Helper",
            UserName = "Tester",
            Temperature = 0.42,
            MaxTokens = 1024,
            ContextLength = 4096,
            GpuLayers = 12,
            DynamicVram = false,
            IdleTimeoutMinutes = 15,
        };

        Assert.True(manager.SaveProfile("CustomUnit", custom));
        Assert.Contains("CustomUnit", manager.GetProfileNames());

        AISettings? roundTripped = manager.LoadProfile("CustomUnit");
        Assert.NotNull(roundTripped);
        Assert.Equal("Local Helper", roundTripped.AIName);
        Assert.Equal("Tester", roundTripped.UserName);
        Assert.Equal(0.42, roundTripped.Temperature, 2);
        Assert.Equal(1024, roundTripped.MaxTokens);
        Assert.Equal(12, roundTripped.GpuLayers);
        Assert.False(roundTripped.DynamicVram);

        Assert.True(manager.DeleteProfile("CustomUnit"));
        Assert.False(File.Exists(Path.Combine(_tempDir, "CustomUnit.json")));
    }
}

public class MCPRegistryTests
{
    [Fact]
    public async Task RegisterInitializeListAndCallTool_WorkEndToEnd()
    {
        var registry = new MCPRegistry();
        using var schemaDoc = JsonDocument.Parse("{\"type\":\"object\",\"properties\":{\"host\":{\"type\":\"string\"}}}");
        using var idDoc = JsonDocument.Parse("42");

        registry.RegisterTool(new MCPTool
        {
            Name = "ping_host",
            Description = "Echoes the target host",
            InputSchema = schemaDoc.RootElement.Clone(),
            SourceOrigin = "SpectraNetworkManager",
            Handler = args =>
            {
                string host = args.TryGetProperty("host", out JsonElement p) ? (p.GetString() ?? "") : "";
                return Task.FromResult(MCPToolResult.Success($"pong:{host}"));
            }
        });

        Assert.Single(registry.GetAllTools());
        Assert.NotNull(registry.FindTool("PING_HOST"));

        MCPJsonRpcResponse initResp = await registry.HandleRpcRequestAsync(new MCPJsonRpcRequest
        {
            Id = idDoc.RootElement.Clone(),
            Method = "initialize"
        });
        Assert.Null(initResp.Error);
        string initJson = JsonSerializer.Serialize(initResp.Result);
        Assert.Contains("SpectraGravity", initJson, StringComparison.Ordinal);
        Assert.Contains("2.6.0", initJson, StringComparison.Ordinal);

        MCPJsonRpcResponse listResp = await registry.HandleRpcRequestAsync(new MCPJsonRpcRequest
        {
            Id = idDoc.RootElement.Clone(),
            Method = "tools/list"
        });
        Assert.Null(listResp.Error);
        Assert.Contains("ping_host", JsonSerializer.Serialize(listResp.Result), StringComparison.Ordinal);

        using var callParamsDoc = JsonDocument.Parse("{\"name\":\"ping_host\",\"arguments\":{\"host\":\"localhost\"}}");
        MCPJsonRpcResponse callResp = await registry.HandleRpcRequestAsync(new MCPJsonRpcRequest
        {
            Id = idDoc.RootElement.Clone(),
            Method = "tools/call",
            Params = callParamsDoc.RootElement.Clone()
        });
        Assert.Null(callResp.Error);
        var toolResult = Assert.IsType<MCPToolResult>(callResp.Result);
        Assert.False(toolResult.IsError);
        Assert.Equal("pong:localhost", toolResult.Content[0].Text);

        MCPJsonRpcResponse missingResp = await registry.HandleRpcRequestAsync(new MCPJsonRpcRequest
        {
            Id = idDoc.RootElement.Clone(),
            Method = "unknown/method"
        });
        Assert.NotNull(missingResp.Error);
        Assert.Equal(-32601, missingResp.Error.Code);
    }
}

public class LlamaNativeTests
{
    [Fact]
    public void CandidateDirectories_AndBundledEngineDlls_LoadCleanly()
    {
        IReadOnlyList<string> dirs = LlamaNative.GetCandidateEngineDirectories();
        Assert.Equal(2, dirs.Count);
        Assert.Equal(Path.Combine(AppContext.BaseDirectory, "Engine"), dirs[0]);
        Assert.Equal(AppContext.BaseDirectory, dirs[1]);

        Assert.True(File.Exists(Path.Combine(dirs[0], "llama.dll")), "Bundled Engine\\llama.dll was not copied to output.");
        Assert.True(File.Exists(Path.Combine(dirs[0], "ggml.dll")), "Bundled Engine\\ggml.dll was not copied to output.");
        Assert.True(File.Exists(Path.Combine(dirs[0], "ggml-base.dll")), "Bundled Engine\\ggml-base.dll was not copied to output.");
        Assert.True(File.Exists(Path.Combine(dirs[0], "ggml-cpu.dll")), "Bundled Engine\\ggml-cpu.dll was not copied to output.");
        Assert.True(File.Exists(Path.Combine(dirs[0], "ggml-cuda.dll")), "Bundled Engine\\ggml-cuda.dll was not copied to output.");

        var logs = new List<string>();
        bool loaded = LlamaNative.EnsureLoaded(logs.Add);
        Assert.True(LlamaNative.IsCoreCpuDllsLoaded, string.Join(Environment.NewLine, logs));

        if (loaded)
        {
            Assert.True(LlamaNative.IsDllLoaded);
            Assert.True(File.Exists(LlamaNative.LoadedDllPath));

            string summary = LlamaNative.VerifyNativeSummary();
            Assert.Contains("IsDllLoaded: True", summary, StringComparison.Ordinal);
            Assert.Contains("ModelParams:", summary, StringComparison.Ordinal);
        }
        else
        {
            // Headless non-GPU CI runners (e.g., GitHub windows-latest) lack CUDA 13 cublas64_13.dll
            // statically linked by the bundled CUDA build of ggml.dll. Only accept that specific case.
            Assert.True(LlamaNative.IsCudaRuntimeMissing, string.Join(Environment.NewLine, logs));
        }
    }
}

public sealed class SpectraServerTests : IDisposable
{
    private readonly string _tempDir;

    public SpectraServerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"SpectraGravityServerTests_{Guid.NewGuid():N}");
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }

    [Fact]
    public async Task WebUiDirectoryAndLoopbackEndpoints_ServeExpectedResponses()
    {
        string? webUiDir = SpectraServer.FindWebUiDirectory();
        Assert.False(string.IsNullOrWhiteSpace(webUiDir));
        Assert.True(File.Exists(Path.Combine(webUiDir, "SpectraUI.html")));

        int primaryPort = GetFreeLoopbackPort();
        int ollamaPort = GetFreeLoopbackPort();

        var engine = new StubLlmEngine();
        var profiles = new ProfileManager(_tempDir);
        var mcp = new MCPRegistry();

        await using var server = new SpectraServer(engine, profiles, mcp, primaryPort, ollamaPort, webUiDir);
        await server.StartAsync();
        Assert.True(server.IsRunning);

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };

        HttpResponseMessage statusResp = await http.GetAsync(new Uri($"http://127.0.0.1:{primaryPort}/api/spectra/status"));
        statusResp.EnsureSuccessStatusCode();
        string statusJson = await statusResp.Content.ReadAsStringAsync();
        Assert.Contains("Native In-Process (llama.dll", statusJson, StringComparison.Ordinal);
        Assert.DoesNotContain("RTX 5060 Ti", statusJson, StringComparison.OrdinalIgnoreCase);

        HttpResponseMessage uiResp = await http.GetAsync(new Uri($"http://127.0.0.1:{primaryPort}/ui/SpectraUI.html"));
        uiResp.EnsureSuccessStatusCode();
        string uiHtml = await uiResp.Content.ReadAsStringAsync();
        Assert.Contains("SPECTRA", uiHtml, StringComparison.OrdinalIgnoreCase);

        HttpResponseMessage tagsResp = await http.GetAsync(new Uri($"http://127.0.0.1:{ollamaPort}/api/tags"));
        tagsResp.EnsureSuccessStatusCode();
        string tagsJson = await tagsResp.Content.ReadAsStringAsync();
        Assert.Contains("models", tagsJson, StringComparison.Ordinal);

        await server.StopAsync();
        Assert.False(server.IsRunning);
    }

    private static int GetFreeLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class StubLlmEngine : ILLMEngine
    {
        public bool IsLoaded { get; private set; }
        public bool IsStandby => false;
        public string StandbyModelPath => string.Empty;
        public string StandbyModelName => "None";
        public bool DynamicVramEnabled { get; set; } = true;
        public int IdleTimeoutMinutes { get; set; } = 5;
        public TimeSpan? IdleRemaining => null;
        public string CurrentModelPath => string.Empty;
        public string CurrentModelName => "None";
        public int CurrentGpuLayers => 99;
        public string OffloadedLayersReport => "None";
        public int CurrentContextLength => 8192;

        public event Action<string>? OnLogReceived;
        public event Action<bool>? OnStatusChanged;

        public void ConfigureDynamicVram(bool enabled, int timeoutMinutes)
        {
            DynamicVramEnabled = enabled;
            IdleTimeoutMinutes = timeoutMinutes;
        }

        public void TouchActivity()
        {
        }

        public Task<bool> LoadModelAsync(string modelPath, int gpuLayers = 99, int contextLength = 8192, CancellationToken ct = default)
        {
            IsLoaded = true;
            OnLogReceived?.Invoke($"Stub loaded {modelPath}");
            OnStatusChanged?.Invoke(true);
            return Task.FromResult(true);
        }

        public Task<bool> UnloadModelAsync()
        {
            IsLoaded = false;
            OnStatusChanged?.Invoke(false);
            return Task.FromResult(true);
        }

        public void AbortInference()
        {
        }

        public async IAsyncEnumerable<string> GenerateStreamAsync(
            LLMRequest request,
            AISettings? settings = null,
            [EnumeratorCancellation] CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            await Task.CompletedTask;
            yield return "ok";
        }

        public Task<LLMResponse> GenerateAsync(LLMRequest request, AISettings? settings = null, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(new LLMResponse { Content = "ok", Done = true });
        }

        public Task<float[]> GetEmbeddingsAsync(string text, CancellationToken ct = default)
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(Array.Empty<float>());
        }
    }
}

public sealed class SuiteDiscoveryAndSafetyTests : IDisposable
{
    private readonly string _tempDir;

    public SuiteDiscoveryAndSafetyTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"SpectraGravitySuiteTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }

    [Fact]
    public void Discovery_PrioritizesBundledSiblingBeforeSubfolder()
    {
        string subDir = Path.Combine(_tempDir, "SpectraGravity");
        Directory.CreateDirectory(subDir);
        string nestedExe = Path.Combine(subDir, "SpectraGravity.App.exe");
        File.WriteAllText(nestedExe, string.Empty);

        Assert.Equal(nestedExe, OllamaClient.FindSpectraGravityExecutablePath(_tempDir));
        Assert.Equal(nestedExe, CommitAiAdvisor.FindSpectraGravityExecutablePath(_tempDir));

        string directExe = Path.Combine(_tempDir, "SpectraGravity.App.exe");
        File.WriteAllText(directExe, string.Empty);

        Assert.Equal(directExe, OllamaClient.FindSpectraGravityExecutablePath(_tempDir));
        Assert.Equal(directExe, CommitAiAdvisor.FindSpectraGravityExecutablePath(_tempDir));
    }

    [Fact]
    public void ExecutionLockoutProtection_CoversSpectraGravityAndLlamaServer()
    {
        Assert.True(ProtectedPrograms.IsExecutionLockoutProtected(@"C:\Program Files\SpectraNetworkManager\SpectraGravity.App.exe", out _));
        Assert.True(ProtectedPrograms.IsExecutionLockoutProtected(@"C:\Program Files\SpectraNetworkManager\Engine\llama-server.exe", out _));
    }
}
