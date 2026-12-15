using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Core.Services;

/// <summary>Generic multi-app profile registry with shipped presets (Discord variants, browsers, Electron apps, and catch-all).</summary>
public sealed class ProfileCatalog
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    private static readonly string[] DefaultChromiumDietFlags =
    [
        "--js-flags=--max-old-space-size=512",
        "--disable-gpu-shader-disk-cache",
        "--renderer-process-limit=4",
    ];

    private static readonly HashSet<string> TransientToolNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "git", "sh", "bash", "cmd", "conhost", "openconsole", "powershell", "pwsh",
        "dotnet", "msbuild", "csc", "vbc", "cl", "link", "iscc", "adb", "fastboot",
        "7z", "7za", "winrar", "rar", "tar", "mpcmdrun", "tabtip", "updater", "msiexec",
        "unins000", "setup",
    };

    public const int NativeAutoDiscoverMinTicks = 6;

    private readonly string _profilesPath;
    private readonly List<AppProfile> _profiles = new();
    private readonly Dictionary<string, int> _nativeCandidateTicks = new(StringComparer.OrdinalIgnoreCase);

    public ProfileCatalog(string? profilesPath = null)
    {
        _profilesPath = profilesPath ?? CommitStoragePaths.ProfilesPath;
        Load();
    }

    public IReadOnlyList<AppProfile> Profiles => _profiles;

    public AppProfile ResolveProfile(string processName)
    {
        string normalized = SafetyRules.NormalizeName(processName);
        foreach (AppProfile p in _profiles)
        {
            if (p.Id == "generic-default") continue;
            if (p.ProcessNames.Any(n => string.Equals(SafetyRules.NormalizeName(n), normalized, StringComparison.OrdinalIgnoreCase)))
            {
                return p;
            }
        }

        return _profiles.FirstOrDefault(p => p.Id == "generic-default") ?? CreateDefaultCatchAll();
    }

    public void UpsertProfile(AppProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        int idx = _profiles.FindIndex(p => string.Equals(p.Id, profile.Id, StringComparison.OrdinalIgnoreCase));
        if (idx >= 0) _profiles[idx] = profile;
        else InsertBeforeCatchAll(profile);
        Save();
    }

    public AppProfile AddOrActivateCustomProfile(string processName, string? displayName = null, PolicyMode mode = PolicyMode.Observe)
    {
        string normalized = SafetyRules.NormalizeName(processName);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            throw new ArgumentException("Process name cannot be empty.", nameof(processName));
        }

        AppProfile existing = ResolveProfile(normalized);
        if (!string.Equals(existing.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            if (existing.IsIgnored)
            {
                AppProfile unignored = existing with { IsIgnored = false, Mode = mode, IsNew = false };
                UpsertProfile(unignored);
                return unignored;
            }
            return existing;
        }

        string label = string.IsNullOrWhiteSpace(displayName) ? FormatDisplayName(normalized) : displayName.Trim();
        var created = new AppProfile
        {
            Id = BuildUniqueId("custom", normalized),
            DisplayName = label,
            ProcessNames = [normalized],
            IsChromiumBased = false,
            Mode = mode,
            HelperRecycleThresholdMb = 400.0,
            IsBuiltIn = false,
            IsAutoDiscovered = false,
            IsNew = true,
            IsIgnored = false,
            DiscoveredUtc = DateTime.UtcNow,
        };
        InsertBeforeCatchAll(created);
        Save();
        return created;
    }

    public bool RemoveCustomProfile(string profileId)
    {
        int idx = _profiles.FindIndex(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
        if (idx < 0) return false;
        if (_profiles[idx].IsBuiltIn || string.Equals(_profiles[idx].Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        _profiles.RemoveAt(idx);
        Save();
        return true;
    }

    public AppProfile? SetProfileIgnored(string profileId, bool ignored)
    {
        int idx = _profiles.FindIndex(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
        if (idx < 0 || string.Equals(_profiles[idx].Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        AppProfile cur = _profiles[idx];
        PolicyMode nextMode = ignored
            ? PolicyMode.Off
            : (cur.Mode == PolicyMode.Off ? PolicyMode.Observe : cur.Mode);
        AppProfile updated = cur with
        {
            IsIgnored = ignored,
            IsNew = false,
            Mode = nextMode,
        };
        _profiles[idx] = updated;
        Save();
        return updated;
    }

    public bool MarkProfileSeen(string profileId)
    {
        int idx = _profiles.FindIndex(p => string.Equals(p.Id, profileId, StringComparison.OrdinalIgnoreCase));
        if (idx < 0 || !_profiles[idx].IsNew) return false;

        _profiles[idx] = _profiles[idx] with { IsNew = false };
        Save();
        return true;
    }

    public int MarkAllSeen()
    {
        int changed = 0;
        for (int i = 0; i < _profiles.Count; i++)
        {
            if (_profiles[i].IsNew)
            {
                _profiles[i] = _profiles[i] with { IsNew = false };
                changed++;
            }
        }

        if (changed > 0) Save();
        return changed;
    }

    /// <summary>
    /// Automatically discovers multi-process, Chromium/Gecko-flagged, or persistent native user applications
    /// that are not yet tracked (or ignored) and saves them to profiles.json with IsNew = true and safe Observe mode.
    /// Transient CLI tools, installers (.tmp / *-Setup), and short bursts (&lt; 6 ticks) are filtered out for native apps.
    /// </summary>
    public IReadOnlyList<AppProfile> AutoDiscoverFromSnapshot(IReadOnlyList<ProcessWorkerNode> nodes, int nativeMinTicks = NativeAutoDiscoverMinTicks)
    {
        ArgumentNullException.ThrowIfNull(nodes);

        var discovered = new List<AppProfile>();
        var seenNativeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var groups = nodes
            .Where(n => n.ProcessId > 4)
            .GroupBy(n => SafetyRules.NormalizeName(n.ProcessName), StringComparer.OrdinalIgnoreCase);

        foreach (var g in groups)
        {
            string procName = g.Key;
            if (string.IsNullOrWhiteSpace(procName) ||
                SafetyRules.IsProtectedName(procName) ||
                SafetyRules.IsAntiCheat(procName) ||
                IsTransientToolOrInstallerName(procName))
            {
                continue;
            }

            if (!string.Equals(ResolveProfile(procName).Id, "generic-default", StringComparison.OrdinalIgnoreCase))
            {
                _nativeCandidateTicks.Remove(procName);
                continue;
            }

            if (g.All(n => n.AccessDenied)) continue;

            string? exePath = g.Select(n => n.ExecutablePath).FirstOrDefault(p => !string.IsNullOrWhiteSpace(p));
            if (IsWindowsSystemExecutable(exePath)) continue;

            int count = g.Count();
            double totalCommitMb = g.Sum(n => n.PrivateCommitMb);
            bool anyChromium = g.Any(n => ChromiumRoleClassifier.IsChromiumFlagged(n.CommandLine));
            bool anyGecko = g.Any(n => ChromiumRoleClassifier.IsGeckoContentProc(n.CommandLine));

            if (!anyChromium && !anyGecko)
            {
                // Native apps must sustain meaningful commit or multi-process work before qualifying,
                // and persist across multiple polling ticks so brief launches don't clutter Policies.
                bool meetsNativeBar = totalCommitMb >= 150.0 || (count >= 2 && totalCommitMb >= 60.0);
                if (!meetsNativeBar) continue;

                seenNativeKeys.Add(procName);
                _nativeCandidateTicks.TryGetValue(procName, out int seen);
                seen++;
                _nativeCandidateTicks[procName] = seen;
                if (seen < Math.Max(1, nativeMinTicks)) continue;

                _nativeCandidateTicks.Remove(procName);
            }

            string rawNameForCasing = !string.IsNullOrWhiteSpace(exePath)
                ? Path.GetFileNameWithoutExtension(exePath)
                : procName;
            string displayName = FormatDisplayName(rawNameForCasing);

            var profile = new AppProfile
            {
                Id = BuildUniqueId("auto", procName),
                DisplayName = displayName,
                ProcessNames = [procName],
                IsChromiumBased = anyChromium,
                Mode = PolicyMode.Observe,
                HelperRecycleThresholdMb = 400.0,
                MinIdleMinutes = 5,
                CooldownMinutes = 30,
                DailyActionCap = 6,
                AllowAutoGpuHelper = true,
                AllowAutoUtilityHelper = true,
                DietFlags = anyChromium ? DefaultChromiumDietFlags : Array.Empty<string>(),
                IsBuiltIn = false,
                IsAutoDiscovered = true,
                IsNew = true,
                IsIgnored = false,
                DiscoveredUtc = DateTime.UtcNow,
            };

            InsertBeforeCatchAll(profile);
            discovered.Add(profile);
        }

        // Decay counters for transient native apps that exited before reaching persistence threshold.
        foreach (string staleKey in _nativeCandidateTicks.Keys.Where(k => !seenNativeKeys.Contains(k)).ToList())
        {
            _nativeCandidateTicks.Remove(staleKey);
        }

        if (discovered.Count > 0)
        {
            Save();
        }

        return discovered;
    }

    public static bool IsTransientToolOrInstallerName(string processName)
    {
        string norm = SafetyRules.NormalizeName(processName);
        if (string.IsNullOrWhiteSpace(norm)) return true;
        if (TransientToolNames.Contains(norm)) return true;

        return norm.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase) ||
               norm.EndsWith("-setup", StringComparison.OrdinalIgnoreCase) ||
               norm.EndsWith("_setup", StringComparison.OrdinalIgnoreCase) ||
               norm.EndsWith("setup.tmp", StringComparison.OrdinalIgnoreCase) ||
               norm.EndsWith("installer", StringComparison.OrdinalIgnoreCase) ||
               norm.StartsWith("unins", StringComparison.OrdinalIgnoreCase);
    }

    private void InsertBeforeCatchAll(AppProfile profile)
    {
        int genericIdx = _profiles.FindIndex(p => string.Equals(p.Id, "generic-default", StringComparison.OrdinalIgnoreCase));
        if (genericIdx >= 0) _profiles.Insert(genericIdx, profile);
        else _profiles.Add(profile);
    }

    private string BuildUniqueId(string prefix, string processName)
    {
        var sb = new StringBuilder(prefix.Length + 1 + processName.Length);
        sb.Append(prefix).Append('-');
        foreach (char c in processName.ToLowerInvariant())
        {
            sb.Append(char.IsLetterOrDigit(c) ? c : '-');
        }

        string baseId = sb.ToString().Trim('-');
        if (string.IsNullOrEmpty(baseId)) baseId = $"{prefix}-app";

        string candidate = baseId;
        int suffix = 2;
        while (_profiles.Any(p => string.Equals(p.Id, candidate, StringComparison.OrdinalIgnoreCase)))
        {
            candidate = $"{baseId}-{suffix++}";
        }
        return candidate;
    }

    private static string FormatDisplayName(string rawName)
    {
        string trimmed = rawName.Trim();
        if (trimmed.Length == 0) return "Custom App";
        if (trimmed.All(c => !char.IsUpper(c)) && char.IsLetter(trimmed[0]))
        {
            return char.ToUpperInvariant(trimmed[0]) + trimmed[1..];
        }
        return trimmed;
    }

    private static bool IsWindowsSystemExecutable(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(winDir) &&
            exePath.StartsWith(winDir.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return exePath.Contains("\\Windows\\System32\\", StringComparison.OrdinalIgnoreCase) ||
               exePath.Contains("\\Windows\\SysWOW64\\", StringComparison.OrdinalIgnoreCase) ||
               exePath.Contains("\\Windows\\SystemApps\\", StringComparison.OrdinalIgnoreCase) ||
               exePath.Contains("\\Windows\\WinSxS\\", StringComparison.OrdinalIgnoreCase);
    }

    public void Save()
    {
        string? dir = Path.GetDirectoryName(_profilesPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string temp = _profilesPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(_profiles, JsonOpts));
        File.Move(temp, _profilesPath, overwrite: true);
    }

    public void Load()
    {
        _profiles.Clear();
        bool prunedProtectedAuto = false;
        if (File.Exists(_profilesPath))
        {
            try
            {
                var loaded = JsonSerializer.Deserialize<List<AppProfile>>(File.ReadAllText(_profilesPath), JsonOpts);
                if (loaded is { Count: > 0 })
                {
                    foreach (AppProfile item in loaded)
                    {
                        if (item.IsAutoDiscovered &&
                            item.ProcessNames.Count > 0 &&
                            (item.ProcessNames.All(n => SafetyRules.IsProtectedName(n) || SafetyRules.IsAntiCheat(n)) ||
                             (item.IsNew && !item.IsIgnored && item.ProcessNames.All(IsTransientToolOrInstallerName))))
                        {
                            prunedProtectedAuto = true;
                            continue;
                        }
                        _profiles.Add(item);
                    }
                }
            }
            catch (Exception ex) when (ex is JsonException or IOException)
            {
                try { File.Move(_profilesPath, _profilesPath + ".bad", overwrite: true); } catch { }
            }
        }

        foreach (AppProfile builtin in CreateBuiltInProfiles())
        {
            if (_profiles.All(p => !string.Equals(p.Id, builtin.Id, StringComparison.OrdinalIgnoreCase)))
            {
                InsertBeforeCatchAll(builtin);
            }
        }

        if (prunedProtectedAuto)
        {
            Save();
        }
    }

    public static IReadOnlyList<AppProfile> CreateBuiltInProfiles() =>
    [
        new()
        {
            Id = "discord-stable",
            DisplayName = "Discord",
            ProcessNames = ["Discord"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 300.0,
            MinIdleMinutes = 5,
            CooldownMinutes = 30,
            DailyActionCap = 6,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "discord-ptb",
            DisplayName = "Discord PTB",
            ProcessNames = ["DiscordPTB"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 300.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "discord-canary",
            DisplayName = "Discord Canary",
            ProcessNames = ["DiscordCanary"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 300.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "chrome",
            DisplayName = "Google Chrome",
            ProcessNames = ["chrome"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 450.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "edge",
            DisplayName = "Microsoft Edge",
            ProcessNames = ["msedge"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 450.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "brave",
            DisplayName = "Brave Browser",
            ProcessNames = ["brave"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 450.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "vivaldi",
            DisplayName = "Vivaldi",
            ProcessNames = ["vivaldi"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 450.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "opera",
            DisplayName = "Opera",
            ProcessNames = ["opera"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 450.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "spotify",
            DisplayName = "Spotify",
            ProcessNames = ["Spotify"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 300.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "slack",
            DisplayName = "Slack",
            ProcessNames = ["slack"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 350.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "teams",
            DisplayName = "Microsoft Teams",
            ProcessNames = ["ms-teams", "Teams"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 400.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        new()
        {
            Id = "vscode",
            DisplayName = "Visual Studio Code",
            ProcessNames = ["Code"],
            Mode = PolicyMode.Observe,
            HelperRecycleThresholdMb = 500.0,
            DietFlags = ["--js-flags=--max-old-space-size=1024"],
        },
        new()
        {
            Id = "steamwebhelper",
            DisplayName = "Steam WebHelper",
            ProcessNames = ["steamwebhelper"],
            Mode = PolicyMode.ProposeNotify,
            HelperRecycleThresholdMb = 400.0,
            DietFlags = DefaultChromiumDietFlags,
        },
        CreateDefaultCatchAll(),
    ];

    private static AppProfile CreateDefaultCatchAll() => new()
    {
        Id = "generic-default",
        DisplayName = "All Other Apps (Generic)",
        ProcessNames = Array.Empty<string>(),
        IsChromiumBased = false,
        Mode = PolicyMode.Observe,
        HelperRecycleThresholdMb = 500.0,
        MinIdleMinutes = 5,
        CooldownMinutes = 30,
        DailyActionCap = 4,
    };
}
