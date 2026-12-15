using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Server.Endpoints;

namespace SpectraGravity.Server;

public class SpectraServer : IAsyncDisposable
{
    private WebApplication? _app;
    private readonly ILLMEngine _engine;
    private readonly IProfileManager _profiles;
    private readonly IMCPRegistry _mcp;
    private readonly int _primaryPort;
    private readonly int _ollamaPort;
    private readonly string? _webUiDirectory;

    public int PrimaryPort => _primaryPort;
    public int OllamaPort => _ollamaPort;
    public bool IsRunning => _app != null;

    public event Action<string>? OnLog;

    public SpectraServer(
        ILLMEngine engine,
        IProfileManager profiles,
        IMCPRegistry mcp,
        int primaryPort = 8080,
        int ollamaPort = 11434,
        string? webUiDirectory = null)
    {
        _engine = engine;
        _profiles = profiles;
        _mcp = mcp;
        _primaryPort = primaryPort;
        _ollamaPort = ollamaPort;
        _webUiDirectory = webUiDirectory ?? FindWebUiDirectory();
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        if (_app != null) return;

        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());

        builder.WebHost.UseKestrel(options =>
        {
            // Primary Spectra Port (WebUI, Spectra API, MCP)
            options.ListenLocalhost(_primaryPort);

            // Optional Ollama Compatibility Port
            try
            {
                options.ListenLocalhost(_ollamaPort);
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"[WARNING] Could not bind to Ollama port {_ollamaPort}: {ex.Message}. Primary port {_primaryPort} is still active.");
            }
        });

        builder.Services.AddRouting();
        builder.Services.AddCors(cors =>
        {
            cors.AddDefaultPolicy(policy =>
            {
                policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();
            });
        });

        builder.Logging.ClearProviders();

        _app = builder.Build();
        _app.UseCors();

        // Serve Static WebUI
        if (!string.IsNullOrEmpty(_webUiDirectory) && Directory.Exists(_webUiDirectory))
        {
            _app.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = new PhysicalFileProvider(_webUiDirectory),
                RequestPath = "/ui",
                OnPrepareResponse = ctx =>
                {
                    ctx.Context.Response.Headers.Append("Cache-Control", "no-cache, no-store, must-revalidate");
                    ctx.Context.Response.Headers.Append("Pragma", "no-cache");
                    ctx.Context.Response.Headers.Append("Expires", "0");
                }
            });

            _app.MapGet("/", () => Results.Redirect("/ui/SpectraUI.html"));
        }
        else
        {
            _app.MapGet("/", () => Results.Ok(new { message = "SpectraGravity Server Online", primaryPort = _primaryPort }));
        }

        // Map APIs
        _app.MapSpectraEndpoints(_engine, _profiles, _mcp);
        _app.MapOllamaEndpoints(_engine, _profiles);
        _app.MapMcpEndpoints(_mcp);

        await _app.StartAsync(ct);
        OnLog?.Invoke($"[SERVER STARTED] SpectraGravity running on http://127.0.0.1:{_primaryPort} and http://127.0.0.1:{_ollamaPort}");
    }

    public async Task StopAsync(CancellationToken ct = default)
    {
        if (_app != null)
        {
            OnLog?.Invoke("[SERVER STOPPING] Stopping SpectraGravity web server...");
            await _app.StopAsync(ct);
            await _app.DisposeAsync();
            _app = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        GC.SuppressFinalize(this);
    }

    public static string? FindWebUiDirectory()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "WebUI"),
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "WebUI"),
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "SpectraGravity.Server", "WebUI"))
        };

        foreach (var c in candidates)
        {
            if (Directory.Exists(c)) return c;
        }

        return null;
    }
}
