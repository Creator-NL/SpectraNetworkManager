using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Models;
using SpectraGravity.Engine.Native;

namespace SpectraGravity.Engine.Llama;

/// <summary>
/// Primary SpectraGravity AI Engine.
/// Runs inference 100% natively in-process via NativeLlamaBackend (P/Invoke into llama.dll
/// with CUDA GPU offload and automatic CPU fallback), Dynamic VRAM auto-unload, and on-demand auto-wake.
/// </summary>
public class LlamaEngine : ILLMEngine, IDisposable
{
    private readonly NativeLlamaBackend _nativeBackend;
    private readonly Timer _idleWatchdogTimer;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private DateTime _lastActivityUtc = DateTime.UtcNow;
    private int _activeGenerations;
    private int _unloadingIdle;

    private string _standbyModelPath = string.Empty;
    private int _standbyGpuLayers = 99;
    private int _standbyContextLength = 8192;
    private bool _isStandby;

    public bool IsLoaded => _nativeBackend.IsLoaded;
    public bool IsStandby => !IsLoaded && _isStandby && !string.IsNullOrEmpty(_standbyModelPath);
    public string StandbyModelPath => _standbyModelPath;
    public string StandbyModelName => string.IsNullOrEmpty(_standbyModelPath) ? "None" : Path.GetFileName(_standbyModelPath);

    public bool DynamicVramEnabled { get; set; } = true;
    public int IdleTimeoutMinutes { get; set; } = 5;

    public TimeSpan? IdleRemaining
    {
        get
        {
            if (!IsLoaded || !DynamicVramEnabled || IdleTimeoutMinutes <= 0) return null;
            if (_activeGenerations > 0) return TimeSpan.FromMinutes(IdleTimeoutMinutes);
            var elapsed = DateTime.UtcNow - _lastActivityUtc;
            var rem = TimeSpan.FromMinutes(IdleTimeoutMinutes) - elapsed;
            return rem > TimeSpan.Zero ? rem : TimeSpan.Zero;
        }
    }

    public string CurrentModelPath => _nativeBackend.CurrentModelPath;
    public string CurrentModelName => string.IsNullOrEmpty(CurrentModelPath) ? "None" : Path.GetFileName(CurrentModelPath);
    public int CurrentGpuLayers => _nativeBackend.CurrentGpuLayers;
    public string OffloadedLayersReport => _nativeBackend.OffloadedLayersReport;
    public string LastLoadError => _nativeBackend.LastLoadError;
    public int CurrentContextLength => _nativeBackend.CurrentContextLength;

    public event Action<string>? OnLogReceived;
    public event Action<bool>? OnStatusChanged;

    public LlamaEngine(int internalPort = 58231)
    {
        _nativeBackend = new NativeLlamaBackend();
        _nativeBackend.OnLogReceived += msg => OnLogReceived?.Invoke(msg);

        _idleWatchdogTimer = new Timer(CheckIdleTimeoutCallback, null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
    }

    public void ConfigureDynamicVram(bool enabled, int timeoutMinutes)
    {
        DynamicVramEnabled = enabled && timeoutMinutes > 0;
        IdleTimeoutMinutes = timeoutMinutes <= 0 ? 0 : Math.Clamp(timeoutMinutes, 1, 240);
        TouchActivity();
    }

    public void TouchActivity()
    {
        _lastActivityUtc = DateTime.UtcNow;
    }

    private void CheckIdleTimeoutCallback(object? state)
    {
        _ = CheckIdleTimeoutAsync();
    }

    private async Task CheckIdleTimeoutAsync()
    {
        if (Interlocked.CompareExchange(ref _unloadingIdle, 1, 0) != 0)
            return;

        try
        {
            if (!IsLoaded || !DynamicVramEnabled || IdleTimeoutMinutes <= 0 || Volatile.Read(ref _activeGenerations) > 0)
            {
                return;
            }

            var idleDuration = DateTime.UtcNow - _lastActivityUtc;
            if (idleDuration < TimeSpan.FromMinutes(IdleTimeoutMinutes))
            {
                return;
            }

            if (!await _lifecycleLock.WaitAsync(0).ConfigureAwait(false))
            {
                return;
            }

            try
            {
                if (!IsLoaded || !DynamicVramEnabled || IdleTimeoutMinutes <= 0 || Volatile.Read(ref _activeGenerations) > 0)
                    return;

                if ((DateTime.UtcNow - _lastActivityUtc) < TimeSpan.FromMinutes(IdleTimeoutMinutes))
                    return;

                var modelPath = CurrentModelPath;
                var modelName = CurrentModelName;
                var gpuLayers = CurrentGpuLayers;
                var ctxLen = CurrentContextLength;

                _standbyModelPath = modelPath;
                _standbyGpuLayers = gpuLayers;
                _standbyContextLength = ctxLen;
                _isStandby = true;

                await _nativeBackend.UnloadModelAsync().ConfigureAwait(false);
                OnLogReceived?.Invoke($"[DYNAMIC VRAM] Model '{modelName}' auto-unloaded after {IdleTimeoutMinutes}m of inactivity. Native GPU VRAM freed (Standby mode — will auto-wake on next prompt).");
                OnStatusChanged?.Invoke(false);
            }
            finally
            {
                _lifecycleLock.Release();
            }
        }
        catch (Exception ex)
        {
            OnLogReceived?.Invoke($"[DYNAMIC VRAM WARNING] Idle watchdog error: {ex.Message}");
        }
        finally
        {
            Interlocked.Exchange(ref _unloadingIdle, 0);
        }
    }

    public async Task<bool> LoadModelAsync(string modelPath, int gpuLayers = 99, int contextLength = 8192, CancellationToken ct = default)
    {
        TouchActivity();
        await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var success = await _nativeBackend.LoadModelAsync(modelPath, gpuLayers, contextLength, ct).ConfigureAwait(false);
            if (success)
            {
                _standbyModelPath = modelPath;
                _standbyGpuLayers = gpuLayers;
                _standbyContextLength = contextLength;
                _isStandby = false;
                TouchActivity();
            }
            OnStatusChanged?.Invoke(success);
            return success;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task<bool> UnloadModelAsync()
    {
        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _isStandby = false;
            await _nativeBackend.UnloadModelAsync().ConfigureAwait(false);
            OnStatusChanged?.Invoke(false);
            return true;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public void AbortInference()
    {
        _nativeBackend.AbortInference();
    }

    public async IAsyncEnumerable<string> GenerateStreamAsync(
        LLMRequest request,
        AISettings? settings = null,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        TouchActivity();

        // Dynamic VRAM Auto-Wake on Demand
        if (!IsLoaded && DynamicVramEnabled)
        {
            var wakeModel = !string.IsNullOrEmpty(_standbyModelPath) && File.Exists(_standbyModelPath)
                ? _standbyModelPath
                : (!string.IsNullOrEmpty(settings?.ModelPath) && File.Exists(settings.ModelPath) ? settings.ModelPath : null);

            if (!string.IsNullOrEmpty(wakeModel))
            {
                var layers = settings?.GpuLayers ?? _standbyGpuLayers;
                var ctx = settings?.ContextLength ?? _standbyContextLength;
                OnLogReceived?.Invoke($"[DYNAMIC VRAM] Prompt received in Standby — dynamically waking '{Path.GetFileName(wakeModel)}' via native llama.dll...");
                await LoadModelAsync(wakeModel, layers, ctx, ct);
            }
        }

        if (!IsLoaded)
        {
            yield return "[SpectraGravity] No AI model is currently loaded in memory. Please select and load a model in the Model Manager.";
            yield break;
        }

        Interlocked.Increment(ref _activeGenerations);
        TouchActivity();

        try
        {
            await foreach (var token in _nativeBackend.GenerateStreamAsync(request, settings, ct))
            {
                TouchActivity();
                yield return token;
            }
        }
        finally
        {
            Interlocked.Decrement(ref _activeGenerations);
            TouchActivity();
        }
    }

    public async Task<LLMResponse> GenerateAsync(LLMRequest request, AISettings? settings = null, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var sb = new StringBuilder();

        await foreach (var token in GenerateStreamAsync(request, settings, ct))
        {
            sb.Append(token);
        }

        sw.Stop();
        var content = sb.ToString();
        var words = content.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
        var estTokens = (int)(words * 1.33) + 1;
        var tps = sw.Elapsed.TotalSeconds > 0 ? estTokens / sw.Elapsed.TotalSeconds : 0;

        return new LLMResponse
        {
            Content = content,
            CompletionTokens = estTokens,
            TokensPerSecond = Math.Round(tps, 1),
            Done = true
        };
    }

    public async Task<float[]> GetEmbeddingsAsync(string text, CancellationToken ct = default)
    {
        TouchActivity();
        return await _nativeBackend.GetEmbeddingsAsync(text, ct);
    }

    public void Dispose()
    {
        try { _idleWatchdogTimer.Dispose(); } catch { }
        try { _nativeBackend.Dispose(); } catch { }
        try { _lifecycleLock.Dispose(); } catch { }
        GC.SuppressFinalize(this);
    }
}
