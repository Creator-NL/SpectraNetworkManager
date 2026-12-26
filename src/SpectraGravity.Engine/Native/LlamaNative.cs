using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace SpectraGravity.Engine.Native;

[SuppressMessage("Naming", "CA1707:Identifiers should not contain underscores", Justification = "Matches native llama.cpp C ABI symbol names")]
[SuppressMessage("Naming", "CA1712:Do not prefix enum values with type name", Justification = "Matches native llama.cpp C ABI enum constants")]
public static unsafe class LlamaNative
{
    public const string DllName = "llama.dll";
    public const uint LLAMA_DEFAULT_SEED = 0xFFFFFFFF;
    public const int LLAMA_TOKEN_NULL = -1;

    private static IntPtr _llamaHandle = IntPtr.Zero;
    private static IntPtr _mtmdHandle = IntPtr.Zero;
    private static bool _resolverRegistered;
    private static readonly object _loadLock = new();

    public static bool IsDllLoaded => _llamaHandle != IntPtr.Zero;
    public static bool IsCudaLoaded { get; private set; }
    public static bool IsCoreCpuDllsLoaded { get; private set; }
    public static bool IsCudaRuntimeMissing { get; private set; }
    public static string LoadedDllPath { get; private set; } = string.Empty;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetDllDirectoryW(string lpPathName);

    public static IReadOnlyList<string> GetCandidateEngineDirectories() =>
    [
        Path.Combine(AppContext.BaseDirectory, "Engine"),
        AppContext.BaseDirectory
    ];

    public static bool EnsureLoaded(Action<string>? logger = null)
    {
        lock (_loadLock)
        {
            if (_llamaHandle != IntPtr.Zero)
                return true;

            if (!_resolverRegistered)
            {
                NativeLibrary.SetDllImportResolver(typeof(LlamaNative).Assembly, ResolveDllImport);
                _resolverRegistered = true;
            }

            foreach (var dir in GetCandidateEngineDirectories())
            {
                var llamaPath = Path.Combine(dir, "llama.dll");
                if (!File.Exists(llamaPath))
                    continue;

                try
                {
                    SetDllDirectoryW(dir);

                    // 0. Pre-load bundled MSVC C++ & OpenMP redistributables first so ggml-cpu.dll / llama.dll
                    //    load cleanly on fresh laptops that do not have Visual C++ OpenMP Redistributable installed.
                    var vcRuntimeDlls = new[]
                    {
                        "vcruntime140.dll",
                        "vcruntime140_1.dll",
                        "msvcp140.dll",
                        "msvcp140_1.dll",
                        "msvcp140_2.dll",
                        "vcomp140.dll"
                    };
                    foreach (var rtDll in vcRuntimeDlls)
                    {
                        var rtPath = Path.Combine(dir, rtDll);
                        if (File.Exists(rtPath))
                        {
                            NativeLibrary.TryLoad(rtPath, out _);
                        }
                    }

                    // 1. Pre-load core ggml dependencies in strict order
                    bool baseLoaded = false;
                    bool cpuLoaded = false;
                    bool cudaSkipped = false;
                    bool ggmlLoaded = false;
                    var priorityDlls = new[] { "ggml-base.dll", "ggml-cpu.dll", "ggml-cuda.dll", "ggml-vulkan.dll", "ggml.dll" };
                    foreach (var pDll in priorityDlls)
                    {
                        var pPath = Path.Combine(dir, pDll);
                        if (!File.Exists(pPath))
                            continue;

                        if (NativeLibrary.TryLoad(pPath, out _))
                        {
                            if (pDll.Equals("ggml-base.dll", StringComparison.OrdinalIgnoreCase))
                                baseLoaded = true;
                            else if (pDll.Equals("ggml-cpu.dll", StringComparison.OrdinalIgnoreCase))
                                cpuLoaded = true;
                            else if (pDll.Equals("ggml-cuda.dll", StringComparison.OrdinalIgnoreCase))
                                IsCudaLoaded = true;
                            else if (pDll.Equals("ggml.dll", StringComparison.OrdinalIgnoreCase))
                                ggmlLoaded = true;

                            logger?.Invoke($"[NATIVE DLL] Pre-loaded dependency: {pDll}");
                        }
                        else if (pDll.Equals("ggml-cuda.dll", StringComparison.OrdinalIgnoreCase))
                        {
                            cudaSkipped = true;
                            logger?.Invoke("[NATIVE DLL INFO] CUDA backend skipped (CUDA 13 runtime or NVIDIA driver unavailable); falling back to CPU (ggml-cpu.dll).");
                        }
                        else if (pDll.Equals("ggml.dll", StringComparison.OrdinalIgnoreCase) && cudaSkipped && baseLoaded && cpuLoaded)
                        {
                            IsCudaRuntimeMissing = true;
                            logger?.Invoke("[NATIVE DLL INFO] Bundled ggml.dll statically links ggml-cuda.dll (CUDA 13 / cublas64_13.dll), which is unavailable on this host.");
                        }
                    }

                    if (baseLoaded && cpuLoaded)
                    {
                        IsCoreCpuDllsLoaded = true;
                    }

                    // 2. Pre-load any optional sibling DLLs if bundled alongside the engine
                    foreach (var sibling in Directory.GetFiles(dir, "*.dll"))
                    {
                        var fileName = Path.GetFileName(sibling);
                        if (fileName.Equals("llama.dll", StringComparison.OrdinalIgnoreCase) ||
                            fileName.Equals("mtmd.dll", StringComparison.OrdinalIgnoreCase) ||
                            priorityDlls.Contains(fileName, StringComparer.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        NativeLibrary.TryLoad(sibling, out _);
                    }

                    // 3. Load llama.dll
                    if (NativeLibrary.TryLoad(llamaPath, out _llamaHandle) && _llamaHandle != IntPtr.Zero)
                    {
                        IsCudaRuntimeMissing = false;
                        LoadedDllPath = llamaPath;
                        logger?.Invoke($"[NATIVE DLL] Successfully loaded native engine: {llamaPath}");

                        // 4. Optional: Load mtmd.dll for multimodal support if present
                        var mtmdPath = Path.Combine(dir, "mtmd.dll");
                        if (File.Exists(mtmdPath) && NativeLibrary.TryLoad(mtmdPath, out _mtmdHandle))
                        {
                            logger?.Invoke("[NATIVE DLL] Loaded multimodal projector library (mtmd.dll)");
                        }

                        return true;
                    }
                    else if (!ggmlLoaded && cudaSkipped && baseLoaded && cpuLoaded)
                    {
                        IsCudaRuntimeMissing = true;
                    }
                }
                catch (Exception ex)
                {
                    logger?.Invoke($"[NATIVE DLL WARNING] Failed loading from {dir}: {ex.Message}");
                }
            }

            logger?.Invoke("[NATIVE DLL ERROR] Could not find or load llama.dll from any candidate path.");
            return false;
        }
    }

    public static string VerifyNativeSummary()
    {
        var sb = new StringBuilder();
        bool loaded = EnsureLoaded(m => sb.AppendLine(m));
        sb.AppendLine($"IsDllLoaded: {loaded} ({LoadedDllPath})");
        sb.AppendLine($"IsCudaLoaded: {IsCudaLoaded}");
        if (loaded)
        {
            var mp = llama_model_default_params();
            var cp = llama_context_default_params();
            sb.AppendLine($"ModelParams: n_gpu_layers={mp.n_gpu_layers}, use_mmap={mp.use_mmap}, check_tensors={mp.check_tensors}");
            sb.AppendLine($"ContextParams: n_ctx={cp.n_ctx}, n_batch={cp.n_batch}, n_ubatch={cp.n_ubatch}, offload_kqv={cp.offload_kqv}, kv_unified={cp.kv_unified}");
        }
        return sb.ToString();
    }

    private static IntPtr ResolveDllImport(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
    {
        if (libraryName.Equals(DllName, StringComparison.OrdinalIgnoreCase) ||
            libraryName.Equals("llama", StringComparison.OrdinalIgnoreCase))
        {
            return _llamaHandle;
        }
        if (libraryName.Equals("mtmd.dll", StringComparison.OrdinalIgnoreCase) ||
            libraryName.Equals("mtmd", StringComparison.OrdinalIgnoreCase))
        {
            return _mtmdHandle;
        }
        return IntPtr.Zero;
    }

    // ── Enums (from ggml.h & llama.h) ─────────────────────────────────────────

    public enum ggml_log_level : int
    {
        GGML_LOG_LEVEL_NONE = 0,
        GGML_LOG_LEVEL_DEBUG = 1,
        GGML_LOG_LEVEL_INFO = 2,
        GGML_LOG_LEVEL_WARN = 3,
        GGML_LOG_LEVEL_ERROR = 4,
        GGML_LOG_LEVEL_CONT = 5
    }

    public enum ggml_type : int
    {
        GGML_TYPE_F32 = 0,
        GGML_TYPE_F16 = 1,
        GGML_TYPE_Q4_0 = 2,
        GGML_TYPE_Q4_1 = 3,
        GGML_TYPE_Q5_0 = 6,
        GGML_TYPE_Q5_1 = 7,
        GGML_TYPE_Q8_0 = 8,
        GGML_TYPE_Q8_1 = 9,
        GGML_TYPE_Q2_K = 10,
        GGML_TYPE_Q3_K = 11,
        GGML_TYPE_Q4_K = 12,
        GGML_TYPE_Q5_K = 13,
        GGML_TYPE_Q6_K = 14,
        GGML_TYPE_Q8_K = 15,
        GGML_TYPE_BF16 = 30
    }

    public enum llama_split_mode : int
    {
        LLAMA_SPLIT_MODE_NONE = 0,
        LLAMA_SPLIT_MODE_LAYER = 1,
        LLAMA_SPLIT_MODE_ROW = 2
    }

    public enum llama_flash_attn_type : int
    {
        LLAMA_FLASH_ATTN_TYPE_AUTO = -1,
        LLAMA_FLASH_ATTN_TYPE_DISABLED = 0,
        LLAMA_FLASH_ATTN_TYPE_ENABLED = 1
    }

    // ── Callbacks ─────────────────────────────────────────────────────────────

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    public delegate void ggml_log_callback(ggml_log_level level, IntPtr text, IntPtr user_data);

    // ── Blittable Structs (Exact 64-bit MSVC ABI layout from llama.h) ─────────

    [StructLayout(LayoutKind.Sequential)]
    public struct llama_model_params
    {
        public IntPtr devices;                        // ggml_backend_dev_t *
        public IntPtr tensor_buft_overrides;          // const struct llama_model_tensor_buft_override *
        public int n_gpu_layers;                      // int32_t
        public llama_split_mode split_mode;           // enum llama_split_mode (int32)
        public int main_gpu;                          // int32_t
        public IntPtr tensor_split;                   // const float *
        public IntPtr progress_callback;              // llama_progress_callback
        public IntPtr progress_callback_user_data;    // void *
        public IntPtr kv_overrides;                   // const struct llama_model_kv_override *

        // 8 C++ booleans packed together (1 byte each)
        public byte vocab_only;
        public byte use_mmap;
        public byte use_direct_io;
        public byte use_mlock;
        public byte check_tensors;
        public byte use_extra_bufts;
        public byte no_host;
        public byte no_alloc;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct llama_context_params
    {
        public uint n_ctx;
        public uint n_batch;
        public uint n_ubatch;
        public uint n_seq_max;
        public int n_threads;
        public int n_threads_batch;

        public int rope_scaling_type;                 // enum llama_rope_scaling_type
        public int pooling_type;                      // enum llama_pooling_type
        public int attention_type;                    // enum llama_attention_type
        public llama_flash_attn_type flash_attn_type; // enum llama_flash_attn_type

        public float rope_freq_base;
        public float rope_freq_scale;
        public float yarn_ext_factor;
        public float yarn_attn_factor;
        public float yarn_beta_fast;
        public float yarn_beta_slow;
        public uint yarn_orig_ctx;
        public float defrag_thold;

        public IntPtr cb_eval;
        public IntPtr cb_eval_user_data;

        public ggml_type type_k;
        public ggml_type type_v;

        public IntPtr abort_callback;
        public IntPtr abort_callback_data;

        // 6 C++ booleans packed together (1 byte each)
        public byte embeddings;
        public byte offload_kqv;
        public byte no_perf;
        public byte op_offload;
        public byte swa_full;
        public byte kv_unified;

        public IntPtr samplers;                       // struct llama_sampler_seq_config *
        public nuint n_samplers;                      // size_t
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct llama_batch
    {
        public int n_tokens;
        public int* token;
        public float* embd;
        public int* pos;
        public int* n_seq_id;
        public int** seq_id;
        public sbyte* logits;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct llama_sampler_chain_params
    {
        public byte no_perf;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct llama_chat_message
    {
        public byte* role;
        public byte* content;
    }

    // ── Exported C API Functions ──────────────────────────────────────────────

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_backend_init();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_backend_free();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_log_set(ggml_log_callback? log_callback, IntPtr user_data);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern llama_model_params llama_model_default_params();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern llama_context_params llama_context_default_params();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern llama_sampler_chain_params llama_sampler_chain_default_params();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_model_load_from_file(byte* path_model, llama_model_params params_struct);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_model_free(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_init_from_model(IntPtr model, llama_context_params params_struct);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_free(IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_model_get_vocab(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_model_n_layer(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_model_n_embd(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_model_n_ctx_train(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern ulong llama_model_size(IntPtr model);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_model_chat_template(IntPtr model, byte* name);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint llama_n_ctx(IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern uint llama_n_batch(IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_get_memory(IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_memory_clear(IntPtr mem, [MarshalAs(UnmanagedType.I1)] bool data);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_memory_seq_pos_max(IntPtr mem, int seq_id);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    [return: MarshalAs(UnmanagedType.I1)]
    internal static extern bool llama_vocab_is_eog(IntPtr vocab, int token);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_tokenize(
        IntPtr vocab,
        byte* text,
        int text_len,
        int* tokens,
        int n_tokens_max,
        [MarshalAs(UnmanagedType.I1)] bool add_special,
        [MarshalAs(UnmanagedType.I1)] bool parse_special);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_token_to_piece(
        IntPtr vocab,
        int token,
        byte* buf,
        int length,
        int lstrip,
        [MarshalAs(UnmanagedType.I1)] bool special);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_chat_apply_template(
        byte* tmpl,
        llama_chat_message* chat,
        nuint n_msg,
        [MarshalAs(UnmanagedType.I1)] bool add_ass,
        byte* buf,
        int length);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_decode(IntPtr ctx, llama_batch batch);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern float* llama_get_embeddings(IntPtr ctx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_set_embeddings(IntPtr ctx, [MarshalAs(UnmanagedType.I1)] bool embeddings);

    // ── Sampler Chain API ─────────────────────────────────────────────────────

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_chain_init(llama_sampler_chain_params params_struct);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_sampler_chain_add(IntPtr chain, IntPtr smpl);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_sampler_free(IntPtr smpl);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_greedy();

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_dist(uint seed);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_top_k(int k);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_top_p(float p, nuint min_keep);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_min_p(float p, nuint min_keep);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_temp(float t);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_penalties(
        int penalty_last_n,
        float penalty_repeat,
        float penalty_freq,
        float penalty_present);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern IntPtr llama_sampler_init_grammar(
        IntPtr vocab,
        byte* grammar_str,
        byte* grammar_root);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern int llama_sampler_sample(IntPtr smpl, IntPtr ctx, int idx);

    [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void llama_sampler_accept(IntPtr smpl, int token);
}
