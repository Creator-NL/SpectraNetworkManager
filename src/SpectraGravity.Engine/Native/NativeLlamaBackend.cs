using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using SpectraGravity.Core.Models;

namespace SpectraGravity.Engine.Native;

/// <summary>
/// Direct in-process C# wrapper for llama.dll (CUDA GPU + automatic CPU fallback).
/// Provides native in-process control over model loading, KV cache, token sampling,
/// GBNF JSON grammars, and embeddings without spawning external server processes.
/// </summary>
public class NativeLlamaBackend : IDisposable
{
    private static bool _backendInitialized;
    private static readonly object _initLock = new();

    // Pinned static callback so the GC never collects the function pointer passed to llama_log_set
    private static readonly LlamaNative.ggml_log_callback PinnedLogCallback = OnNativeLlamaLog;
    private static NativeLlamaBackend? _activeInstance;

    private readonly SemaphoreSlim _contextLock = new(1, 1);
    private IntPtr _model = IntPtr.Zero;
    private IntPtr _ctx = IntPtr.Zero;
    private volatile bool _abortRequested;

    public bool IsLoaded => _model != IntPtr.Zero && _ctx != IntPtr.Zero;
    public string CurrentModelPath { get; private set; } = string.Empty;
    public int CurrentGpuLayers { get; private set; }
    public int TotalModelLayers { get; private set; }
    public int OffloadedGpuLayers { get; private set; }
    public string OffloadedLayersReport { get; private set; } = string.Empty;
    public string LastLoadError { get; private set; } = string.Empty;
    public int CurrentContextLength { get; private set; }
    public int CurrentBatchSize => _currentBatchSize;
    public int EmbeddingDimension { get; private set; }
    private int _currentBatchSize = 512;

    public event Action<string>? OnLogReceived;

    private static readonly string[] SafetyStopStrings =
    {
        "<|eot_id|>",
        "<|start_header_id|>",
        "<|im_end|>",
        "<|im_start|>",
        "<|end|>",
        "</s>",
        "<turn|>",
        "<|turn>"
    };

    private const string JsonGrammarGbnf = @"
root   ::= object
value  ::= object | array | string | number | (""true"" | ""false"" | ""null"") ws
object ::= ""{"" ws ( string "":"" ws value ( "","" ws string "":"" ws value )* )? ""}"" ws
array  ::= ""["" ws ( value ( "","" ws value )* )? ""]"" ws
string ::= ""\"""" ( [^""\\\x7F\x00-\x1F] | ""\\"" ( [""\\/bfnrt] | ""u"" [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] [0-9a-fA-F] ) )* ""\"""" ws
number ::= (""-""? ([0-9] | [1-9] [0-9]*)) (""."" [0-9]+)? ([eE] [-+]? [0-9]+)? ws
ws     ::= ([ \t\n] ws)?
";

    public NativeLlamaBackend()
    {
        _activeInstance = this;
    }

    private static void OnNativeLlamaLog(LlamaNative.ggml_log_level level, IntPtr textPtr, IntPtr userData)
    {
        if (textPtr == IntPtr.Zero) return;
        var instance = _activeInstance;
        if (instance == null) return;

        try
        {
            string? text = Marshal.PtrToStringUTF8(textPtr);
            if (string.IsNullOrWhiteSpace(text)) return;

            var trimmed = text.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed == ".") return;

            // Parse offloaded layer count from llama.cpp log: "load_tensors: offloaded 49/49 layers to GPU"
            var match = Regex.Match(trimmed, @"offloaded\s+(\d+)/(\d+)\s+layers\s+to\s+GPU", RegexOptions.IgnoreCase);
            if (match.Success &&
                int.TryParse(match.Groups[1].Value, out int offloaded) &&
                int.TryParse(match.Groups[2].Value, out int total))
            {
                instance.OffloadedGpuLayers = offloaded;
                instance.TotalModelLayers = total;
                instance.OffloadedLayersReport = offloaded > 0
                    ? $"{offloaded}/{total} layers on GPU (CUDA)"
                    : $"0/{total} layers (CPU System RAM)";
                instance.OnLogReceived?.Invoke(offloaded > 0
                    ? $"[NATIVE CUDA] Offloaded {offloaded}/{total} layers to GPU VRAM"
                    : $"[NATIVE CPU] Running all {total} layers in normal System RAM (CPU)");
                return;
            }

            if (level >= LlamaNative.ggml_log_level.GGML_LOG_LEVEL_WARN ||
                trimmed.Contains("CUDA", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("VRAM", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("load_tensors", StringComparison.OrdinalIgnoreCase) ||
                trimmed.Contains("kv_cache", StringComparison.OrdinalIgnoreCase))
            {
                instance.OnLogReceived?.Invoke($"[LLAMA.DLL] {trimmed}");
            }
        }
        catch
        {
        }
    }

    private bool EnsureBackendInitialized()
    {
        lock (_initLock)
        {
            if (_backendInitialized) return true;

            if (!LlamaNative.EnsureLoaded(msg => OnLogReceived?.Invoke(msg)))
            {
                return false;
            }

            LlamaNative.llama_log_set(PinnedLogCallback, IntPtr.Zero);
            LlamaNative.llama_backend_init();
            _backendInitialized = true;
            OnLogReceived?.Invoke($"[NATIVE ENGINE] Initialized in-process C++/CUDA backend ({Path.GetFileName(LlamaNative.LoadedDllPath)})");
            return true;
        }
    }

    public async Task<bool> LoadModelAsync(string modelPath, int gpuLayers = 99, int contextLength = 8192, CancellationToken ct = default)
    {
        if (!File.Exists(modelPath))
        {
            LastLoadError = $"Model file not found: {modelPath}";
            OnLogReceived?.Invoke($"[NATIVE ENGINE ERROR] {LastLoadError}");
            return false;
        }

        await UnloadModelAsync();

        await _contextLock.WaitAsync(ct);
        try
        {
            return await Task.Run(() => LoadModelInternal(modelPath, gpuLayers, contextLength), ct);
        }
        finally
        {
            _contextLock.Release();
        }
    }

    private unsafe bool LoadModelInternal(string modelPath, int gpuLayers, int contextLength)
    {
        LastLoadError = string.Empty;
        if (!EnsureBackendInitialized())
        {
            LastLoadError = "Native llama.dll / ggml-cpu.dll backend failed to initialize on this PC.";
            return false;
        }

        _abortRequested = false;
        OffloadedLayersReport = string.Empty;

        int requestedGpuLayers = (LlamaNative.IsCudaLoaded && gpuLayers != 0) ? gpuLayers : 0;
        bool isCpuOnly = requestedGpuLayers == 0;
        if (!LlamaNative.IsCudaLoaded && gpuLayers != 0)
        {
            OnLogReceived?.Invoke("[NATIVE ENGINE] No NVIDIA CUDA GPU detected; automatically loading model into normal System RAM (ggml-cpu.dll).");
        }
        else if (gpuLayers == 0)
        {
            OnLogReceived?.Invoke("[NATIVE ENGINE] CPU / System RAM mode selected (0 GPU VRAM layers).");
        }

        // On CPU-only laptops, cap default 8192 context to 4096 to keep KV cache RAM footprint fast and lightweight
        int effectiveRequestedCtx = (isCpuOnly && !LlamaNative.IsCudaLoaded && contextLength >= 8192)
            ? 4096
            : contextLength;

        string targetLabel = isCpuOnly ? "System RAM (CPU)" : $"GPU VRAM ({requestedGpuLayers} layers)";
        OnLogReceived?.Invoke($"[NATIVE ENGINE] Loading GGUF via llama.dll into {targetLabel}: {Path.GetFileName(modelPath)} (Context: {effectiveRequestedCtx})");

        var modelParams = LlamaNative.llama_model_default_params();
        modelParams.n_gpu_layers = isCpuOnly ? 0 : (requestedGpuLayers < 0 ? 999 : requestedGpuLayers);
        modelParams.use_mmap = 1;

        byte[] pathUtf8 = Encoding.UTF8.GetBytes(modelPath + "\0");
        fixed (byte* pPath = pathUtf8)
        {
            _model = LlamaNative.llama_model_load_from_file(pPath, modelParams);
        }

        if (_model == IntPtr.Zero)
        {
            LastLoadError = $"llama_model_load_from_file failed to map '{Path.GetFileName(modelPath)}' into {targetLabel} (check available free RAM/VRAM or GGUF integrity).";
            OnLogReceived?.Invoke($"[NATIVE ENGINE ERROR] {LastLoadError}");
            return false;
        }

        TotalModelLayers = LlamaNative.llama_model_n_layer(_model);
        EmbeddingDimension = LlamaNative.llama_model_n_embd(_model);

        int safeCtx = Math.Max(2048, effectiveRequestedCtx);
        int physCores = Math.Max(2, Environment.ProcessorCount / 2);
        int batchThreads = Math.Max(2, Environment.ProcessorCount - 1);

        var ctxParams = LlamaNative.llama_context_default_params();
        ctxParams.n_ctx = (uint)safeCtx;
        ctxParams.n_batch = isCpuOnly ? 512u : 1024u;
        ctxParams.n_ubatch = isCpuOnly ? 512u : 512u;
        ctxParams.n_threads = physCores;
        ctxParams.n_threads_batch = batchThreads;
        // Always use F16 KV cache + AUTO FlashAttention: bundled ggml-cuda.dll compiles F16 FlashAttention kernels
        // (and 0 Q8_0 FlashAttention kernels), preventing native ggml_abort() crashes during llama_decode on GPU & CPU.
        ctxParams.flash_attn_type = LlamaNative.llama_flash_attn_type.LLAMA_FLASH_ATTN_TYPE_AUTO;
        ctxParams.type_k = LlamaNative.ggml_type.GGML_TYPE_F16;
        ctxParams.type_v = LlamaNative.ggml_type.GGML_TYPE_F16;
        ctxParams.offload_kqv = isCpuOnly ? (byte)0 : (byte)1;
        ctxParams.op_offload = isCpuOnly ? (byte)0 : (byte)1;
        ctxParams.kv_unified = 1;
        ctxParams.embeddings = 0;

        _ctx = LlamaNative.llama_init_from_model(_model, ctxParams);

        // Fallback: retry with conservative context parameters (2048 ctx if VRAM/RAM is tight, FlashAttention disabled)
        if (_ctx == IntPtr.Zero)
        {
            uint retryCtx = 2048u;
            OnLogReceived?.Invoke($"[NATIVE ENGINE] Retrying context creation with conservative 2048 F16 KV cache...");
            var fallbackParams = LlamaNative.llama_context_default_params();
            fallbackParams.n_ctx = retryCtx;
            fallbackParams.n_batch = 512;
            fallbackParams.n_ubatch = 512;
            fallbackParams.n_threads = physCores;
            fallbackParams.n_threads_batch = batchThreads;
            fallbackParams.flash_attn_type = LlamaNative.llama_flash_attn_type.LLAMA_FLASH_ATTN_TYPE_DISABLED;
            fallbackParams.type_k = LlamaNative.ggml_type.GGML_TYPE_F16;
            fallbackParams.type_v = LlamaNative.ggml_type.GGML_TYPE_F16;
            fallbackParams.offload_kqv = isCpuOnly ? (byte)0 : (byte)1;
            fallbackParams.op_offload = isCpuOnly ? (byte)0 : (byte)1;
            fallbackParams.kv_unified = 1;
            _ctx = LlamaNative.llama_init_from_model(_model, fallbackParams);
        }

        if (_ctx == IntPtr.Zero)
        {
            LastLoadError = $"Failed to allocate KV cache context in {targetLabel} for '{Path.GetFileName(modelPath)}' (try a smaller 0.5B–3B GGUF model on low-RAM laptops).";
            OnLogReceived?.Invoke($"[NATIVE ENGINE ERROR] {LastLoadError}");
            LlamaNative.llama_model_free(_model);
            _model = IntPtr.Zero;
            return false;
        }

        CurrentModelPath = modelPath;
        CurrentGpuLayers = requestedGpuLayers;
        CurrentContextLength = (int)LlamaNative.llama_n_ctx(_ctx);
        uint actualBatch = LlamaNative.llama_n_batch(_ctx);
        _currentBatchSize = actualBatch >= 64 ? (int)actualBatch : 512;

        if (string.IsNullOrEmpty(OffloadedLayersReport))
        {
            int actualOffloaded = (LlamaNative.IsCudaLoaded && requestedGpuLayers > 0)
                ? Math.Min(requestedGpuLayers, TotalModelLayers)
                : 0;
            OffloadedLayersReport = actualOffloaded > 0
                ? $"{actualOffloaded}/{TotalModelLayers} layers on GPU (CUDA)"
                : $"0/{TotalModelLayers} layers (CPU System RAM)";
        }

        double sizeMb = LlamaNative.llama_model_size(_model) / (1024.0 * 1024.0);
        OnLogReceived?.Invoke($"[NATIVE ENGINE READY] Loaded '{Path.GetFileName(modelPath)}' ({sizeMb:F0} MB, {OffloadedLayersReport}, Context: {CurrentContextLength}) — Zero external server processes!");
        return true;
    }

    public async Task<bool> UnloadModelAsync()
    {
        _abortRequested = true;

        await _contextLock.WaitAsync();
        try
        {
            if (_ctx == IntPtr.Zero && _model == IntPtr.Zero)
                return true;

            var unloadedName = Path.GetFileName(CurrentModelPath);

            await Task.Run(() =>
            {
                if (_ctx != IntPtr.Zero)
                {
                    LlamaNative.llama_free(_ctx);
                    _ctx = IntPtr.Zero;
                }

                if (_model != IntPtr.Zero)
                {
                    LlamaNative.llama_model_free(_model);
                    _model = IntPtr.Zero;
                }
            });

            CurrentModelPath = string.Empty;
            OffloadedLayersReport = string.Empty;
            GC.Collect();
            OnLogReceived?.Invoke($"[NATIVE ENGINE] Unloaded '{unloadedName}' and freed native llama_context & llama_model VRAM buffers.");
            return true;
        }
        finally
        {
            _contextLock.Release();
        }
    }

    public void AbortInference()
    {
        _abortRequested = true;
    }

    public async IAsyncEnumerable<string> GenerateStreamAsync(
        LLMRequest request,
        AISettings? settings = null,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        if (!IsLoaded)
        {
            yield return "[SpectraEngine Error]: Model is not loaded.";
            yield break;
        }

        await _contextLock.WaitAsync(ct);
        IntPtr sampler = IntPtr.Zero;

        try
        {
            _abortRequested = false;

            IntPtr vocab = LlamaNative.llama_model_get_vocab(_model);
            string formattedPrompt = BuildFormattedPrompt(request, settings);

            // 1. Tokenize Prompt (ported from ULlamaModel::RunInferenceInternal)
            int[] tokens = Tokenize(vocab, formattedPrompt, addSpecial: true, parseSpecial: true);
            if (tokens.Length == 0)
            {
                yield return "[SpectraEngine Error]: Prompt tokenization returned 0 tokens.";
                yield break;
            }

            int maxNewTokens = request.MaxTokens ?? settings?.MaxTokens ?? 2048;
            int maxCtx = CurrentContextLength > 0 ? CurrentContextLength : 8192;
            int safeMaxPromptTokens = Math.Max(1024, maxCtx - maxNewTokens - 8);

            // 2. Smart Context Window Slicing (preserves System/Identity/Tools block at start + recent history at end)
            if (tokens.Length > safeMaxPromptTokens)
            {
                int systemBlockSize = Math.Min(4096, (safeMaxPromptTokens * 2) / 3);
                int historyBlockSize = safeMaxPromptTokens - systemBlockSize;

                OnLogReceived?.Invoke($"[NATIVE ENGINE] Prompt overflow ({tokens.Length} > {safeMaxPromptTokens}). Slicing middle to preserve System Identity & recent history.");

                var sliced = new int[safeMaxPromptTokens];
                Array.Copy(tokens, 0, sliced, 0, systemBlockSize);
                Array.Copy(tokens, tokens.Length - historyBlockSize, sliced, systemBlockSize, historyBlockSize);
                tokens = sliced;
            }

            // 3. Build Custom Sampler Chain (ported from ULlamaModel::LoadModel & CompleteStateless)
            sampler = CreateSamplerChain(vocab, request, settings);

            // 4. Clear KV Cache and Evaluate Prompt in Batches of 1024
            bool promptEvalOk = await Task.Run(() => EvaluatePromptBatches(tokens, ct), ct);
            if (!promptEvalOk)
            {
                yield break;
            }

            // 5. Real-time Token Generation Loop
            var stopList = new List<string>(SafetyStopStrings);
            if (request.Stop != null)
            {
                foreach (var s in request.Stop)
                {
                    if (!string.IsNullOrEmpty(s) && !stopList.Contains(s))
                        stopList.Add(s);
                }
            }

            var fullResponse = new StringBuilder();
            var pendingEmitBuffer = new StringBuilder();
            Decoder utf8Decoder = Encoding.UTF8.GetDecoder();

            for (int step = 0; step < maxNewTokens; step++)
            {
                if (_abortRequested || ct.IsCancellationRequested)
                    break;

                // Sample next token & decode on background thread
                var stepResult = await Task.Run(() => StepNextToken(sampler, vocab, utf8Decoder), ct);
                if (stepResult.IsEog || stepResult.DecodeFailed)
                    break;

                if (string.IsNullOrEmpty(stepResult.PieceText))
                    continue;

                // Clean stray control artifacts (ported from ULlamaModel::RunInferenceInternal)
                var cleanSb = new StringBuilder(stepResult.PieceText.Length);
                foreach (char c in stepResult.PieceText)
                {
                    if (c == 0xFFC4 || c == 0xFFA0 || c == 0xFEFF) continue;
                    if (c < 32 && c != '\n' && c != '\r' && c != '\t') continue;
                    cleanSb.Append(c);
                }

                string cleanPiece = cleanSb.ToString();
                if (string.IsNullOrEmpty(cleanPiece))
                    continue;

                fullResponse.Append(cleanPiece);
                pendingEmitBuffer.Append(cleanPiece);

                string currentPending = pendingEmitBuffer.ToString();

                // Check if any stop string has been completely matched
                bool hitStop = false;
                foreach (var stopStr in stopList)
                {
                    int idx = currentPending.IndexOf(stopStr, StringComparison.Ordinal);
                    if (idx >= 0)
                    {
                        string beforeStop = currentPending[..idx];
                        if (!string.IsNullOrEmpty(beforeStop))
                        {
                            yield return beforeStop;
                        }
                        pendingEmitBuffer.Clear();
                        hitStop = true;
                        break;
                    }
                }

                if (hitStop)
                    break;

                // Repetition / Header Loop Guard (ported from ULlamaModel::RunInferenceInternal)
                if (fullResponse.Length > 100)
                {
                    string tail = fullResponse.ToString(fullResponse.Length - 100, 100);
                    if (tail.Contains("<|start_header_id|>user", StringComparison.Ordinal) ||
                        tail.Contains("<|im_start|>user", StringComparison.Ordinal))
                    {
                        pendingEmitBuffer.Clear();
                        break;
                    }
                }

                // Hold back emission if currentPending ends with a partial prefix of a safety stop token (e.g., "<" or "<|")
                bool mightBePartialStop = false;
                foreach (var stopStr in stopList)
                {
                    int maxCheck = Math.Min(currentPending.Length, stopStr.Length - 1);
                    for (int len = 1; len <= maxCheck; len++)
                    {
                        if (currentPending.AsSpan(currentPending.Length - len).SequenceEqual(stopStr.AsSpan(0, len)))
                        {
                            mightBePartialStop = true;
                            break;
                        }
                    }
                    if (mightBePartialStop) break;
                }

                if (!mightBePartialStop)
                {
                    yield return currentPending;
                    pendingEmitBuffer.Clear();
                }
            }

            if (pendingEmitBuffer.Length > 0)
            {
                yield return pendingEmitBuffer.ToString();
            }
        }
        finally
        {
            if (sampler != IntPtr.Zero)
            {
                LlamaNative.llama_sampler_free(sampler);
            }
            _contextLock.Release();
        }
    }

    private readonly record struct TokenStepResult(bool IsEog, bool DecodeFailed, string PieceText);

    private unsafe IntPtr CreateSamplerChain(IntPtr vocab, LLMRequest request, AISettings? settings)
    {
        float temp = (float)(request.Temperature ?? settings?.Temperature ?? 0.70);
        int topK = settings?.TopK ?? 40;
        float topP = (float)(settings?.TopP ?? 0.90);
        float minP = (float)(settings?.MinP ?? 0.05);
        float repeatPenalty = (float)(settings?.RepeatPenalty ?? 1.10);

        var samplerParams = LlamaNative.llama_sampler_chain_default_params();
        IntPtr sampler = LlamaNative.llama_sampler_chain_init(samplerParams);

        if (repeatPenalty > 1.0f)
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_penalties(64, repeatPenalty, 0.0f, 0.0f));
        }
        if (topK > 0)
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_top_k(topK));
        }
        if (topP < 1.0f)
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_top_p(topP, 1));
        }
        if (minP > 0.0f)
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_min_p(minP, 1));
        }
        LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_temp(temp));

        // Optional GBNF JSON Grammar Enforcement (for SpectraNetworkManager & structured tool outputs)
        if (request.JsonFormat)
        {
            byte[] grammarBytes = Encoding.UTF8.GetBytes(JsonGrammarGbnf + "\0");
            byte[] rootBytes = Encoding.UTF8.GetBytes("root\0");
            fixed (byte* pGrammar = grammarBytes)
            fixed (byte* pRoot = rootBytes)
            {
                IntPtr grammarSampler = LlamaNative.llama_sampler_init_grammar(vocab, pGrammar, pRoot);
                if (grammarSampler != IntPtr.Zero)
                {
                    LlamaNative.llama_sampler_chain_add(sampler, grammarSampler);
                }
            }
        }

        if (temp <= 0.01f)
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_greedy());
        }
        else
        {
            LlamaNative.llama_sampler_chain_add(sampler, LlamaNative.llama_sampler_init_dist(LlamaNative.LLAMA_DEFAULT_SEED));
        }

        return sampler;
    }

    private unsafe bool EvaluatePromptBatches(int[] tokens, CancellationToken ct)
    {
        IntPtr mem = LlamaNative.llama_get_memory(_ctx);
        LlamaNative.llama_memory_clear(mem, true);

        int batchLimit = Math.Clamp(_currentBatchSize, 64, 512);
        fixed (int* pTokens = tokens)
        {
            for (int i = 0; i < tokens.Length; i += batchLimit)
            {
                if (_abortRequested || ct.IsCancellationRequested)
                    return false;

                int chunkLen = Math.Min(tokens.Length - i, batchLimit);
                var batch = new LlamaNative.llama_batch
                {
                    n_tokens = chunkLen,
                    token = pTokens + i,
                    embd = null,
                    pos = null,
                    n_seq_id = null,
                    seq_id = null,
                    logits = null
                };

                if (LlamaNative.llama_decode(_ctx, batch) != 0)
                {
                    OnLogReceived?.Invoke($"[NATIVE ENGINE ERROR] llama_decode failed on prompt chunk at index {i}.");
                    return false;
                }
            }
        }
        return true;
    }

    private unsafe TokenStepResult StepNextToken(IntPtr sampler, IntPtr vocab, Decoder utf8Decoder)
    {
        // Note: llama_sampler_sample automatically calls llama_sampler_accept internally!
        int tokenId = LlamaNative.llama_sampler_sample(sampler, _ctx, -1);

        if (LlamaNative.llama_vocab_is_eog(vocab, tokenId))
        {
            return new TokenStepResult(true, false, string.Empty);
        }

        byte* pieceBuf = stackalloc byte[256];
        int byteLen = LlamaNative.llama_token_to_piece(vocab, tokenId, pieceBuf, 255, 0, true);
        string decodedPiece = string.Empty;
        if (byteLen > 0)
        {
            int charCount = utf8Decoder.GetCharCount(new ReadOnlySpan<byte>(pieceBuf, byteLen), flush: false);
            if (charCount > 0)
            {
                Span<char> chars = stackalloc char[charCount];
                utf8Decoder.GetChars(new ReadOnlySpan<byte>(pieceBuf, byteLen), chars, flush: false);
                decodedPiece = new string(chars);
            }
        }
        else if (byteLen < 0 && byteLen > -16384)
        {
            int needed = -byteLen;
            byte[] largeBuf = new byte[needed + 1];
            fixed (byte* pLarge = largeBuf)
            {
                int retryLen = LlamaNative.llama_token_to_piece(vocab, tokenId, pLarge, largeBuf.Length, 0, true);
                if (retryLen > 0)
                {
                    int charCount = utf8Decoder.GetCharCount(new ReadOnlySpan<byte>(pLarge, retryLen), flush: false);
                    if (charCount > 0)
                    {
                        char[] chars = new char[charCount];
                        utf8Decoder.GetChars(new ReadOnlySpan<byte>(pLarge, retryLen), chars, flush: false);
                        decodedPiece = new string(chars);
                    }
                }
            }
        }

        sbyte logitsFlag = 1;
        var nextBatch = new LlamaNative.llama_batch
        {
            n_tokens = 1,
            token = &tokenId,
            embd = null,
            pos = null,
            n_seq_id = null,
            seq_id = null,
            logits = &logitsFlag
        };

        bool failed = LlamaNative.llama_decode(_ctx, nextBatch) != 0;
        return new TokenStepResult(false, failed, decodedPiece);
    }

    /// <summary>
    /// Computes native vector embeddings on the GPU using llama_get_embeddings (ported from ULlamaModel::GetEmbeddings).
    /// </summary>
    public async Task<float[]> GetEmbeddingsAsync(string text, CancellationToken ct = default)
    {
        if (!IsLoaded || string.IsNullOrWhiteSpace(text))
            return Array.Empty<float>();

        await _contextLock.WaitAsync(ct);
        try
        {
            return await Task.Run(() => ComputeEmbeddingsInternal(text), ct);
        }
        finally
        {
            _contextLock.Release();
        }
    }

    private unsafe float[] ComputeEmbeddingsInternal(string text)
    {
        IntPtr vocab = LlamaNative.llama_model_get_vocab(_model);
        int[] tokens = Tokenize(vocab, text, addSpecial: true, parseSpecial: true);
        if (tokens.Length == 0)
            return Array.Empty<float>();

        int maxCtx = CurrentContextLength > 0 ? CurrentContextLength : 8192;
        if (tokens.Length > maxCtx)
        {
            Array.Resize(ref tokens, maxCtx);
        }

        LlamaNative.llama_set_embeddings(_ctx, true);
        try
        {
            IntPtr mem = LlamaNative.llama_get_memory(_ctx);
            LlamaNative.llama_memory_clear(mem, true);

            int batchLimit = Math.Clamp(_currentBatchSize, 64, 512);
            fixed (int* pTokens = tokens)
            {
                for (int i = 0; i < tokens.Length; i += batchLimit)
                {
                    int chunkLen = Math.Min(tokens.Length - i, batchLimit);
                    var batch = new LlamaNative.llama_batch
                    {
                        n_tokens = chunkLen,
                        token = pTokens + i,
                        logits = null
                    };

                    if (LlamaNative.llama_decode(_ctx, batch) != 0)
                        return Array.Empty<float>();
                }
            }

            float* embdPtr = LlamaNative.llama_get_embeddings(_ctx);
            if (embdPtr == null)
                return Array.Empty<float>();

            int dim = LlamaNative.llama_model_n_embd(_model);
            var result = new float[dim];
            Marshal.Copy((IntPtr)embdPtr, result, 0, dim);
            return result;
        }
        finally
        {
            LlamaNative.llama_set_embeddings(_ctx, false);
        }
    }

    private static unsafe int[] Tokenize(IntPtr vocab, string text, bool addSpecial, bool parseSpecial)
    {
        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        fixed (byte* pText = utf8)
        {
            int required = LlamaNative.llama_tokenize(vocab, pText, utf8.Length, null, 0, addSpecial, parseSpecial);
            if (required == int.MinValue || required == 0)
                return Array.Empty<int>();

            if (required < 0)
                required = -required;

            int[] tokens = new int[required];
            fixed (int* pTokens = tokens)
            {
                int actual = LlamaNative.llama_tokenize(vocab, pText, utf8.Length, pTokens, tokens.Length, addSpecial, parseSpecial);
                if (actual < 0)
                    return Array.Empty<int>();
                if (actual < tokens.Length)
                    Array.Resize(ref tokens, actual);
                return tokens;
            }
        }
    }

    /// <summary>
    /// Normalizes chat message sequences so native GGUF Jinja/Llama-3/ChatML templates always receive
    /// at most one top-level system prompt followed by strictly alternating user/assistant turns.
    /// </summary>
    public static List<ChatMessage> SanitizeChatMessages(IEnumerable<ChatMessage> rawMessages)
    {
        var systemParts = new List<string>();
        var turns = new List<ChatMessage>();

        foreach (var msg in rawMessages)
        {
            if (msg == null || string.IsNullOrWhiteSpace(msg.Content))
                continue;

            string role = (msg.Role ?? "user").Trim().ToLowerInvariant();
            string content = msg.Content.Trim();

            if (role == "system")
            {
                systemParts.Add(content);
                continue;
            }

            if (role != "assistant" && role != "user")
            {
                role = "user";
            }

            // Ignore leading assistant UI greeting/status banners before the first actual user turn
            if (turns.Count == 0 && role == "assistant")
            {
                continue;
            }

            if (turns.Count > 0 && string.Equals(turns[^1].Role, role, StringComparison.OrdinalIgnoreCase))
            {
                turns[^1] = new ChatMessage
                {
                    Role = role,
                    Content = turns[^1].Content + "\n\n" + content
                };
            }
            else
            {
                turns.Add(new ChatMessage { Role = role, Content = content });
            }
        }

        // Ensure the final message before generation is from 'user'
        while (turns.Count > 0 && string.Equals(turns[^1].Role, "assistant", StringComparison.OrdinalIgnoreCase))
        {
            turns.RemoveAt(turns.Count - 1);
        }

        var result = new List<ChatMessage>(turns.Count + 1);
        if (systemParts.Count > 0)
        {
            result.Add(new ChatMessage
            {
                Role = "system",
                Content = string.Join("\n\n", systemParts)
            });
        }

        if (turns.Count == 0)
        {
            result.Add(new ChatMessage { Role = "user", Content = "Hello." });
        }
        else
        {
            result.AddRange(turns);
        }

        return result;
    }

    /// <summary>
    /// Formats chat messages into the exact model template (ported from ULlamaModel::BuildPrompt).
    /// Supports ChatML (Qwen), Gemma, Mistral, and Llama-3.
    /// </summary>
    private string BuildFormattedPrompt(LLMRequest request, AISettings? settings)
    {
        var rawMessages = new List<ChatMessage>();

        bool callerHasSystem = request.Messages.Any(m =>
            string.Equals(m.Role, "system", StringComparison.OrdinalIgnoreCase));

        if (!callerHasSystem && !string.IsNullOrWhiteSpace(settings?.SystemPrompt))
        {
            string sysText = settings.SystemPrompt;
            if (!string.IsNullOrWhiteSpace(settings.EnvironmentContext))
            {
                sysText += "\n\nEnvironment Context:\n" + settings.EnvironmentContext;
            }
            rawMessages.Add(new ChatMessage { Role = "system", Content = sysText });
        }

        if (request.Messages.Count > 0)
        {
            rawMessages.AddRange(request.Messages);
        }
        else if (!string.IsNullOrEmpty(request.Prompt))
        {
            rawMessages.Add(new ChatMessage { Role = "user", Content = request.Prompt });
        }

        var messages = SanitizeChatMessages(rawMessages);

        // First try native GGUF llama_chat_apply_template if available
        string? nativeFormatted = TryFormatWithNativeTemplate(messages);
        if (!string.IsNullOrEmpty(nativeFormatted))
        {
            return nativeFormatted;
        }

        // Fallback to ULlamaModel::BuildPrompt multi-architecture formatter
        string modelLower = CurrentModelPath.ToLowerInvariant();
        bool isChatMl = modelLower.Contains("qwen") || modelLower.Contains("chatml") || modelLower.Contains("yi-") || modelLower.Contains("deepseek");
        bool isGemma = modelLower.Contains("gemma");
        bool isMistral = modelLower.Contains("mistral") || modelLower.Contains("mixtral");

        var sb = new StringBuilder();

        if (isChatMl)
        {
            foreach (var m in messages)
            {
                sb.Append("<|im_start|>").Append(m.Role).Append('\n').Append(m.Content).Append("<|im_end|>\n");
            }
            sb.Append("<|im_start|>assistant\n");
        }
        else if (isGemma)
        {
            foreach (var m in messages)
            {
                string role = string.Equals(m.Role, "assistant", StringComparison.OrdinalIgnoreCase) ? "model" : m.Role;
                sb.Append("<|turn>").Append(role).Append('\n').Append(m.Content).Append("<turn|>\n");
            }
            sb.Append("<|turn>model\n");
        }
        else if (isMistral)
        {
            string sys = messages.FirstOrDefault(m => m.Role == "system")?.Content ?? "";
            sb.Append("[INST] ");
            if (!string.IsNullOrEmpty(sys))
            {
                sb.Append(sys).Append("\n\n");
            }
            foreach (var m in messages.Where(m => m.Role != "system"))
            {
                if (m.Role == "user")
                    sb.Append(m.Content).Append(" [/INST]");
                else
                    sb.Append(m.Content).Append("</s> [INST] ");
            }
        }
        else
        {
            // Default to Llama 3 formatting
            foreach (var m in messages)
            {
                sb.Append("<|start_header_id|>").Append(m.Role).Append("<|end_header_id|>\n\n")
                  .Append(m.Content).Append("<|eot_id|>");
            }
            sb.Append("<|start_header_id|>assistant<|end_header_id|>\n\n");
        }

        return sb.ToString();
    }

    private unsafe string? TryFormatWithNativeTemplate(List<ChatMessage> messages)
    {
        if (_model == IntPtr.Zero || messages.Count == 0)
            return null;

        IntPtr tmplPtr = LlamaNative.llama_model_chat_template(_model, null);
        if (tmplPtr == IntPtr.Zero)
            return null;

        var roleHandles = new List<GCHandle>(messages.Count);
        var contentHandles = new List<GCHandle>(messages.Count);

        try
        {
            var nativeMsgs = new LlamaNative.llama_chat_message[messages.Count];
            int totalChars = 0;

            for (int i = 0; i < messages.Count; i++)
            {
                byte[] rBytes = Encoding.UTF8.GetBytes((messages[i].Role ?? "user") + "\0");
                byte[] cBytes = Encoding.UTF8.GetBytes((messages[i].Content ?? "") + "\0");
                totalChars += rBytes.Length + cBytes.Length;

                var rHandle = GCHandle.Alloc(rBytes, GCHandleType.Pinned);
                var cHandle = GCHandle.Alloc(cBytes, GCHandleType.Pinned);
                roleHandles.Add(rHandle);
                contentHandles.Add(cHandle);

                nativeMsgs[i].role = (byte*)rHandle.AddrOfPinnedObject();
                nativeMsgs[i].content = (byte*)cHandle.AddrOfPinnedObject();
            }

            int bufSize = Math.Max(2048, totalChars * 2 + 256);
            byte[] outBuf = new byte[bufSize];

            fixed (LlamaNative.llama_chat_message* pMsgs = nativeMsgs)
            fixed (byte* pOut = outBuf)
            {
                int resLen = LlamaNative.llama_chat_apply_template(
                    (byte*)tmplPtr,
                    pMsgs,
                    (nuint)messages.Count,
                    add_ass: true,
                    pOut,
                    outBuf.Length);

                if (resLen < 0)
                    return null;

                if (resLen > outBuf.Length)
                {
                    outBuf = new byte[resLen + 64];
                    fixed (byte* pOut2 = outBuf)
                    {
                        resLen = LlamaNative.llama_chat_apply_template(
                            (byte*)tmplPtr,
                            pMsgs,
                            (nuint)messages.Count,
                            add_ass: true,
                            pOut2,
                            outBuf.Length);
                    }
                }

                if (resLen <= 0 || resLen > outBuf.Length)
                    return null;

                return Encoding.UTF8.GetString(outBuf, 0, resLen);
            }
        }
        catch
        {
            return null;
        }
        finally
        {
            foreach (var h in roleHandles) if (h.IsAllocated) h.Free();
            foreach (var h in contentHandles) if (h.IsAllocated) h.Free();
        }
    }

    public void Dispose()
    {
        try
        {
            UnloadModelAsync().GetAwaiter().GetResult();
        }
        catch { }
        _contextLock.Dispose();
        GC.SuppressFinalize(this);
    }
}
