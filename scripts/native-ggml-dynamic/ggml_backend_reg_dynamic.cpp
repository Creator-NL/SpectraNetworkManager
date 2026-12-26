// Dynamic Backend Registry for ggml.dll (SpectraGravity / SpectraNetworkManager)
// Drop-in ABI-identical implementation of upstream llama.cpp ggml-backend-reg.cpp
// with runtime LoadLibraryW probing for GPU backends (ggml-cuda.dll, ggml-vulkan.dll, ggml-hip.dll)
// so llama.dll & llama-server.exe run seamlessly on BOTH NVIDIA RTX CUDA systems
// AND non-NVIDIA / Intel / AMD CPU-only laptops without CUDA runtime DLLs installed.

#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

extern "C" {

typedef struct ggml_backend_reg    * ggml_backend_reg_t;
typedef struct ggml_backend_device * ggml_backend_dev_t;
typedef struct ggml_backend        * ggml_backend_t;

enum ggml_backend_dev_type {
    GGML_BACKEND_DEVICE_TYPE_CPU   = 0,
    GGML_BACKEND_DEVICE_TYPE_GPU   = 1,
    GGML_BACKEND_DEVICE_TYPE_IGPU  = 2,
    GGML_BACKEND_DEVICE_TYPE_ACCEL = 3,
};

typedef ggml_backend_reg_t (*ggml_backend_init_t)(void);
typedef int                (*ggml_backend_score_t)(void);

// Imported from ggml-base.dll
__declspec(dllimport) const char *               ggml_backend_reg_name(ggml_backend_reg_t reg);
__declspec(dllimport) size_t                     ggml_backend_reg_dev_count(ggml_backend_reg_t reg);
__declspec(dllimport) ggml_backend_dev_t         ggml_backend_reg_dev_get(ggml_backend_reg_t reg, size_t index);
__declspec(dllimport) const char *               ggml_backend_dev_name(ggml_backend_dev_t device);
__declspec(dllimport) enum ggml_backend_dev_type ggml_backend_dev_type(ggml_backend_dev_t device);
__declspec(dllimport) ggml_backend_reg_t         ggml_backend_dev_backend_reg(ggml_backend_dev_t device);
__declspec(dllimport) ggml_backend_t             ggml_backend_dev_init(ggml_backend_dev_t device, const char * params);

// Imported from ggml-cpu.dll (always available on all x64 machines)
__declspec(dllimport) ggml_backend_reg_t         ggml_backend_cpu_reg(void);

} // extern "C"

namespace {

static HMODULE g_self_module = nullptr;

static bool equals_ignore_case(const char * a, const char * b) {
    if (!a || !b) return false;
    while (*a && *b) {
        if (std::tolower(static_cast<unsigned char>(*a)) !=
            std::tolower(static_cast<unsigned char>(*b))) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

static std::wstring utf8_to_wide(const char * str) {
    if (!str || !*str) return std::wstring();
    int needed = MultiByteToWideChar(CP_UTF8, 0, str, -1, nullptr, 0);
    if (needed <= 1) return std::wstring();
    std::wstring out(static_cast<size_t>(needed - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, str, -1, &out[0], needed);
    return out;
}

static std::wstring get_self_directory() {
    wchar_t buf[MAX_PATH * 4] = {};
    HMODULE mod = g_self_module;
    if (!mod) {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&get_self_directory),
            &mod);
    }
    DWORD len = GetModuleFileNameW(mod, buf, static_cast<DWORD>( sizeof(buf) / sizeof(buf[0]) ));
    if (len == 0) return L"";
    std::wstring full(buf, len);
    size_t slash = full.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return L"";
    return full.substr(0, slash + 1);
}

struct loaded_backend_entry {
    ggml_backend_reg_t reg    = nullptr;
    HMODULE            handle = nullptr;
};

class dynamic_backend_registry {
public:
    std::vector<loaded_backend_entry> backends;
    std::vector<ggml_backend_dev_t>   devices;
    mutable std::recursive_mutex      mtx;

    dynamic_backend_registry() {
        // 1. Dynamically probe optional GPU accelerators FIRST (matching upstream priority order: CUDA -> Vulkan -> HIP -> CPU)
        // Suppress Windows missing-DLL popup dialogs on non-GPU / non-CUDA machines.
        UINT prev_err_mode = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);

        const std::wstring base_dir = get_self_directory();
        try_probe_optional_dll(base_dir, L"ggml-cuda.dll",   "ggml_backend_cuda_reg");
        try_probe_optional_dll(base_dir, L"ggml-vulkan.dll", "ggml_backend_vk_reg");
        try_probe_optional_dll(base_dir, L"ggml-hip.dll",    "ggml_backend_hip_reg");

        SetErrorMode(prev_err_mode);

        // 2. Always register the native CPU backend
        register_backend(ggml_backend_cpu_reg(), nullptr);
    }

    ~dynamic_backend_registry() {
        // Cleanly unload dynamically loaded backend handles in reverse order if safe
        // Note: during process teardown we avoid FreeLibrary inside static destructor to prevent loader-lock deadlocks.
    }

    void try_probe_optional_dll(const std::wstring & base_dir, const wchar_t * dll_name, const char * fallback_reg_symbol) {
        HMODULE h = nullptr;
        if (!base_dir.empty()) {
            std::wstring candidate = base_dir + dll_name;
            if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
                h = LoadLibraryExW(candidate.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
            }
        }
        if (!h) {
            h = LoadLibraryW(dll_name);
        }
        if (!h) {
            return;
        }

        auto init_fn = reinterpret_cast<ggml_backend_init_t>(GetProcAddress(h, "ggml_backend_init"));
        if (!init_fn && fallback_reg_symbol) {
            init_fn = reinterpret_cast<ggml_backend_init_t>(GetProcAddress(h, fallback_reg_symbol));
        }

        if (!init_fn) {
            FreeLibrary(h);
            return;
        }

        ggml_backend_reg_t reg = init_fn();
        if (!reg) {
            FreeLibrary(h);
            return;
        }

        register_backend(reg, h);
    }

    void register_backend(ggml_backend_reg_t reg, HMODULE handle) {
        if (!reg) return;
        std::lock_guard<std::recursive_mutex> lock(mtx);

        // Prevent duplicate backend registration by pointer or backend name
        const char * new_name = ggml_backend_reg_name(reg);
        for (const auto & existing : backends) {
            if (existing.reg == reg) {
                return;
            }
            if (new_name && equals_ignore_case(ggml_backend_reg_name(existing.reg), new_name)) {
                return;
            }
        }

        backends.push_back({ reg, handle });

        const size_t dev_count = ggml_backend_reg_dev_count(reg);
        for (size_t i = 0; i < dev_count; ++i) {
            register_device(ggml_backend_reg_dev_get(reg, i));
        }
    }

    void register_device(ggml_backend_dev_t device) {
        if (!device) return;
        std::lock_guard<std::recursive_mutex> lock(mtx);
        if (std::find(devices.begin(), devices.end(), device) == devices.end()) {
            devices.push_back(device);
        }
    }

    ggml_backend_reg_t load_backend_file(const std::wstring & wpath, bool silent) {
        if (wpath.empty()) return nullptr;

        UINT prev_mode = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
        HMODULE h = LoadLibraryExW(wpath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!h) {
            h = LoadLibraryW(wpath.c_str());
        }
        SetErrorMode(prev_mode);

        if (!h) {
            (void)silent;
            return nullptr;
        }

        ggml_backend_init_t init_fn = reinterpret_cast<ggml_backend_init_t>(GetProcAddress(h, "ggml_backend_init"));
        if (!init_fn) {
            const char * known_fallbacks[] = {
                "ggml_backend_cuda_reg",
                "ggml_backend_vk_reg",
                "ggml_backend_hip_reg",
                "ggml_backend_cpu_reg",
                "ggml_backend_sycl_reg",
                "ggml_backend_opencl_reg"
            };
            for (const char * sym : known_fallbacks) {
                init_fn = reinterpret_cast<ggml_backend_init_t>(GetProcAddress(h, sym));
                if (init_fn) break;
            }
        }

        if (!init_fn) {
            FreeLibrary(h);
            return nullptr;
        }

        ggml_backend_reg_t reg = init_fn();
        if (!reg) {
            FreeLibrary(h);
            return nullptr;
        }

        register_backend(reg, h);
        return reg;
    }

    void unload_backend(ggml_backend_reg_t reg) {
        if (!reg) return;
        std::lock_guard<std::recursive_mutex> lock(mtx);

        auto it = std::find_if(backends.begin(), backends.end(),
            [reg](const loaded_backend_entry & e) { return e.reg == reg; });
        if (it == backends.end()) return;

        HMODULE handle = it->handle;
        backends.erase(it);

        devices.erase(
            std::remove_if(devices.begin(), devices.end(),
                [reg](ggml_backend_dev_t dev) { return ggml_backend_dev_backend_reg(dev) == reg; }),
            devices.end());

        if (handle) {
            FreeLibrary(handle);
        }
    }
};

static dynamic_backend_registry & get_reg() {
    static dynamic_backend_registry reg;
    return reg;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    (void)lpReserved;
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_self_module = hModule;
        DisableThreadLibraryCalls(hModule);
    }
    return TRUE;
}

extern "C" {

__declspec(dllexport) void ggml_backend_register(ggml_backend_reg_t reg) {
    get_reg().register_backend(reg, nullptr);
}

__declspec(dllexport) void ggml_backend_device_register(ggml_backend_dev_t device) {
    get_reg().register_device(device);
}

__declspec(dllexport) size_t ggml_backend_reg_count(void) {
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    return r.backends.size();
}

__declspec(dllexport) ggml_backend_reg_t ggml_backend_reg_get(size_t index) {
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    if (index >= r.backends.size()) return nullptr;
    return r.backends[index].reg;
}

__declspec(dllexport) ggml_backend_reg_t ggml_backend_reg_by_name(const char * name) {
    if (!name) return nullptr;
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    for (const auto & e : r.backends) {
        if (equals_ignore_case(ggml_backend_reg_name(e.reg), name)) {
            return e.reg;
        }
    }
    return nullptr;
}

__declspec(dllexport) size_t ggml_backend_dev_count(void) {
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    return r.devices.size();
}

__declspec(dllexport) ggml_backend_dev_t ggml_backend_dev_get(size_t index) {
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    if (index >= r.devices.size()) return nullptr;
    return r.devices[index];
}

__declspec(dllexport) ggml_backend_dev_t ggml_backend_dev_by_name(const char * name) {
    if (!name) return nullptr;
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    for (auto * dev : r.devices) {
        if (equals_ignore_case(ggml_backend_dev_name(dev), name)) {
            return dev;
        }
    }
    return nullptr;
}

__declspec(dllexport) ggml_backend_dev_t ggml_backend_dev_by_type(enum ggml_backend_dev_type type) {
    auto & r = get_reg();
    std::lock_guard<std::recursive_mutex> lock(r.mtx);
    for (auto * dev : r.devices) {
        if (ggml_backend_dev_type(dev) == type) {
            return dev;
        }
    }
    return nullptr;
}

__declspec(dllexport) ggml_backend_t ggml_backend_init_by_name(const char * name, const char * params) {
    ggml_backend_dev_t dev = ggml_backend_dev_by_name(name);
    if (!dev) return nullptr;
    return ggml_backend_dev_init(dev, params);
}

__declspec(dllexport) ggml_backend_t ggml_backend_init_by_type(enum ggml_backend_dev_type type, const char * params) {
    ggml_backend_dev_t dev = ggml_backend_dev_by_type(type);
    if (!dev) return nullptr;
    return ggml_backend_dev_init(dev, params);
}

__declspec(dllexport) ggml_backend_t ggml_backend_init_best(void) {
    ggml_backend_dev_t dev = ggml_backend_dev_by_type(GGML_BACKEND_DEVICE_TYPE_GPU);
    if (!dev) dev = ggml_backend_dev_by_type(GGML_BACKEND_DEVICE_TYPE_IGPU);
    if (!dev) dev = ggml_backend_dev_by_type(GGML_BACKEND_DEVICE_TYPE_CPU);
    if (!dev) return nullptr;
    return ggml_backend_dev_init(dev, nullptr);
}

__declspec(dllexport) ggml_backend_reg_t ggml_backend_load(const char * path) {
    return get_reg().load_backend_file(utf8_to_wide(path), false);
}

__declspec(dllexport) void ggml_backend_unload(ggml_backend_reg_t reg) {
    get_reg().unload_backend(reg);
}

__declspec(dllexport) void ggml_backend_load_all_from_path(const char * dir_path) {
    auto & r = get_reg();
    std::wstring prefix;
    if (dir_path && *dir_path) {
        prefix = utf8_to_wide(dir_path);
        if (!prefix.empty() && prefix.back() != L'\\' && prefix.back() != L'/') {
            prefix.push_back(L'\\');
        }
    } else {
        prefix = get_self_directory();
    }

    const wchar_t * candidates[] = {
        L"ggml-cuda.dll",
        L"ggml-vulkan.dll",
        L"ggml-hip.dll",
        L"ggml-sycl.dll",
        L"ggml-opencl.dll",
        L"ggml-cpu.dll"
    };

    for (const wchar_t * dll : candidates) {
        std::wstring full = prefix + dll;
        if (GetFileAttributesW(full.c_str()) != INVALID_FILE_ATTRIBUTES) {
            r.load_backend_file(full, true);
        }
    }

    const char * env_path = std::getenv("GGML_BACKEND_PATH");
    if (env_path && *env_path) {
        r.load_backend_file(utf8_to_wide(env_path), false);
    }
}

__declspec(dllexport) void ggml_backend_load_all(void) {
    ggml_backend_load_all_from_path(nullptr);
}

} // extern "C"
