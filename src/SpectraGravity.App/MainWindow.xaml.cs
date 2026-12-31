using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using SpectraGravity.Core.Models;
using SpectraGravity.Engine.Downloader;
using SpectraGravity.Engine.Native;

namespace SpectraGravity.App;

public partial class MainWindow : Window
{
    private const string BaseUrl = "http://127.0.0.1:8080/ui";
    private const int MaxQueuedLogs = 400;
    private string _currentPage = "SpectraUI.html";
    private readonly ModelDownloader _downloader = new();
    private readonly System.Windows.Threading.DispatcherTimer _statusTimer;
    private readonly Queue<string> _queuedLogs = new();
    private bool _uiSleeping;
    private bool _pendingStatusRefresh;

    public MainWindow()
    {
        InitializeComponent();

        _statusTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _statusTimer.Tick += (_, _) =>
        {
            if (ShouldUpdateUi())
            {
                UpdateEngineStatus(App.Engine.IsLoaded);
            }
            else
            {
                EnterUiSleep();
            }
        };

        Activated += (_, _) => WakeUiFromSleepIfNeeded();
        Deactivated += (_, _) => EnterUiSleep();
        StateChanged += (_, _) =>
        {
            if (WindowState == WindowState.Minimized)
                EnterUiSleep();
            else
                WakeUiFromSleepIfNeeded();
        };
        IsVisibleChanged += (_, _) =>
        {
            if (IsVisible && WindowState != WindowState.Minimized)
                WakeUiFromSleepIfNeeded();
            else
                EnterUiSleep();
        };

        Loaded += MainWindow_Loaded;
    }

    private bool ShouldUpdateUi() =>
        IsVisible &&
        WindowState != WindowState.Minimized;

    private void EnterUiSleep()
    {
        _statusTimer.Stop();
        _uiSleeping = true;

        if ((!IsVisible || WindowState == WindowState.Minimized) && WebBrowser?.CoreWebView2 != null)
        {
            try
            {
                WebBrowser.CoreWebView2.MemoryUsageTargetLevel = CoreWebView2MemoryUsageTargetLevel.Low;
            }
            catch { }
        }
    }

    private void WakeUiFromSleepIfNeeded()
    {
        if (!IsLoaded || !ShouldUpdateUi()) return;

        bool wasSleeping = _uiSleeping;
        _uiSleeping = false;

        if (WebBrowser?.CoreWebView2 != null)
        {
            try
            {
                WebBrowser.CoreWebView2.MemoryUsageTargetLevel = CoreWebView2MemoryUsageTargetLevel.Normal;
            }
            catch { }
        }

        FlushQueuedLogs();
        UpdateEngineStatus(App.Engine.IsLoaded);

        if (wasSleeping && _pendingStatusRefresh)
        {
            _pendingStatusRefresh = false;
            SendSettingsToWebUi();
            SendLocalModelsToWebUi();
            WebBrowser?.CoreWebView2?.ExecuteScriptAsync(
                $"window.SetConnectionStatus && window.SetConnectionStatus({(App.Engine.IsLoaded ? "true" : "false")});");
        }

        if (!_statusTimer.IsEnabled)
        {
            _statusTimer.Start();
        }
    }

    private void FlushQueuedLogs()
    {
        if (_queuedLogs.Count == 0 || LogOutput == null) return;

        var sb = new StringBuilder();
        while (_queuedLogs.TryDequeue(out var line))
        {
            sb.AppendLine(line);
        }

        LogOutput.AppendText(sb.ToString());
        LogOutput.ScrollToEnd();
    }

    private static string GetAcceleratorTargetLabel(string? computeMode = null)
    {
        LlamaNative.EnsureLoaded();
        if (string.Equals(computeMode, "Cpu", StringComparison.OrdinalIgnoreCase))
            return "CPU System RAM";
        return LlamaNative.IsCudaLoaded ? "GPU VRAM" : "CPU System RAM";
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        // Subscribe to Engine & Server logs
        App.Engine.OnLogReceived += msg => Dispatcher.InvokeAsync(() => AppendLog(msg));
        App.Server.OnLog += msg => Dispatcher.InvokeAsync(() => AppendLog(msg));
        App.Engine.OnStatusChanged += loaded => Dispatcher.InvokeAsync(() =>
        {
            if (ShouldUpdateUi())
            {
                UpdateEngineStatus(loaded);
                SendSettingsToWebUi();
                SendLocalModelsToWebUi();
                WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.SetConnectionStatus && window.SetConnectionStatus({(loaded ? "true" : "false")});");
            }
            else
            {
                _pendingStatusRefresh = true;
            }
        });

        UpdateDynamicVramHeaderButtons();
        if (ShouldUpdateUi())
        {
            _statusTimer.Start();
        }
        else
        {
            EnterUiSleep();
        }

        await InitializeWebViewAsync();
        UpdateEngineStatus(App.Engine.IsLoaded);
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            // Pick a guaranteed writable cache directory in Temp
            var candidatePaths = new[]
            {
                Path.Combine(Path.GetTempPath(), "SpectraGravity_WebProfile"),
                Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ".web_cache"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity_Cache")
            };

            string? chosenFolder = null;
            foreach (var cand in candidatePaths)
            {
                try
                {
                    Directory.CreateDirectory(cand);
                    var testFile = Path.Combine(cand, ".perm_test");
                    File.WriteAllText(testFile, "1");
                    File.Delete(testFile);
                    chosenFolder = cand;
                    break;
                }
                catch { }
            }

            chosenFolder ??= Path.Combine(Path.GetTempPath(), "SpectraGravity_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(chosenFolder);

            AppendLog($"[WEBVIEW2] Using profile cache: {chosenFolder}");

            var env = await CoreWebView2Environment.CreateAsync(null, chosenFolder);
            await WebBrowser.EnsureCoreWebView2Async(env);

            WebBrowser.DefaultBackgroundColor = System.Drawing.Color.FromArgb(255, 8, 12, 20);
            WebBrowser.CoreWebView2.Settings.IsStatusBarEnabled = false;
            WebBrowser.CoreWebView2.Settings.AreDefaultContextMenusEnabled = true;
            try
            {
                await WebBrowser.CoreWebView2.Profile.ClearBrowsingDataAsync(Microsoft.Web.WebView2.Core.CoreWebView2BrowsingDataKinds.DiskCache);
            }
            catch { }

            WebBrowser.NavigationStarting += (_, args) =>
            {
                AppendLog($"[NAVIGATION] Loading {args.Uri}...");
            };

            WebBrowser.NavigationCompleted += (_, args) =>
            {
                if (args.IsSuccess)
                {
                    AppendLog($"[NAVIGATION SUCCESS] Loaded {_currentPage}");
                    if (_currentPage.Contains("SpectraModelManager"))
                    {
                        SendLocalModelsToWebUi();
                    }
                    else if (_currentPage.Contains("SpectraUI"))
                    {
                        SendSettingsToWebUi();
                    }
                    else if (_currentPage.Contains("CommandCenter"))
                    {
                        SendCommandCenterStateToWebUi();
                    }
                }
                else
                {
                    AppendLog($"[NAVIGATION ERROR] Failed to load {_currentPage}: {args.WebErrorStatus}");
                    FooterStatus.Text = $"Failed to load {_currentPage} ({args.WebErrorStatus})";
                }
            };

            // Intercept console.log and synthetic UE bridge calls
            WebBrowser.CoreWebView2.WebMessageReceived += CoreWebView2_WebMessageReceived;

            // Inject bridge script to route console.log & UE calls to C# WebMessageReceived
            await WebBrowser.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(@"
                window.ue = window.ue || {};
                window.ue.ue_mcp = {
                    ready: function() { console.log('UE_READY'); },
                    requestdownload: function(url, filename) { console.log('UE_DOWNLOAD_MODEL:' + url + '|' + filename); },
                    getdownloadstate: function() { return ''; }
                };

                const _origLog = console.log;
                console.log = function(...args) {
                    _origLog.apply(console, args);
                    try {
                        if (window.chrome && window.chrome.webview) {
                            window.chrome.webview.postMessage(args.join(' '));
                        }
                    } catch(e) {}
                };
            ");


            // Navigate to initial page
            NavigateTo("SpectraUI.html", NavSettingsBtn);
        }
        catch (Exception ex)
        {
            AppendLog($"[WEBVIEW2 CRITICAL ERROR] {ex.Message}");
            FooterStatus.Text = $"WebView2 Error: {ex.Message}";
            System.Windows.MessageBox.Show($"WebView2 failed to initialize:\n{ex.Message}", "SpectraGravity Notice", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void CoreWebView2_WebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            var raw = e.TryGetWebMessageAsString();
            if (string.IsNullOrWhiteSpace(raw)) return;

            AppendLog($"[UI] {raw}");

            // 1. Ready signal from Web UI
            if (raw == "UE_READY")
            {
                if (_currentPage.Contains("SpectraModelManager"))
                {
                    SendLocalModelsToWebUi();
                }
                else if (_currentPage.Contains("SpectraUI"))
                {
                    SendSettingsToWebUi();
                }
                else if (_currentPage.Contains("CommandCenter"))
                {
                    SendCommandCenterStateToWebUi();
                }
            }
            // 2. Scan models request
            else if (raw == "UE_SCAN_MODELS")
            {
                SendLocalModelsToWebUi();
            }
            // 3. Download model request
            else if (raw.StartsWith("UE_DOWNLOAD_MODEL:", StringComparison.Ordinal))
            {
                var parts = raw["UE_DOWNLOAD_MODEL:".Length..].Split('|');
                if (parts.Length >= 2)
                {
                    var url = parts[0];
                    var filename = parts[1];
                    _ = StartModelDownloadAsync(url, filename);
                }
            }
            // 4. Commit settings changes
            else if (raw.StartsWith("UE_COMMIT_CHANGES:", StringComparison.Ordinal))
            {
                var json = raw["UE_COMMIT_CHANGES:".Length..];
                var settings = JsonSerializer.Deserialize<AISettings>(json);
                if (settings != null)
                {
                    App.Engine.ConfigureDynamicVram(settings.DynamicVram, settings.IdleTimeoutMinutes);
                    UpdateDynamicVramHeaderButtons();
                    UpdateEngineStatus(App.Engine.IsLoaded);
                    App.Profiles.SaveProfile(settings.ActiveProfileName ?? settings.AIName ?? "Spectra System", settings);
                    AppendLog($"[PROFILE SAVED] {settings.ActiveProfileName} (Dynamic VRAM: {(settings.DynamicVram ? $"ON, {settings.IdleTimeoutMinutes}m" : "OFF")})");
                }
            }
            else if (raw.StartsWith("UE_SET_DYNAMIC_VRAM:", StringComparison.Ordinal))
            {
                var parts = raw["UE_SET_DYNAMIC_VRAM:".Length..].Split('|');
                if (parts.Length >= 2 && bool.TryParse(parts[0], out var dynEnabled) && int.TryParse(parts[1], out var dynMins))
                {
                    App.Engine.ConfigureDynamicVram(dynEnabled, dynMins);
                    var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
                    settings.DynamicVram = dynEnabled;
                    settings.IdleTimeoutMinutes = dynMins;
                    App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);
                    UpdateDynamicVramHeaderButtons();
                    UpdateEngineStatus(App.Engine.IsLoaded);
                    AppendLog($"[DYNAMIC VRAM] {(dynEnabled ? $"Enabled (Idle Auto-Unload: {dynMins}m)" : "Disabled (Keep Model Loaded)")}");
                }
            }
            // 5. Load profile
            else if (raw.StartsWith("UE_LOAD_PROFILE:", StringComparison.Ordinal))
            {
                var profileName = raw["UE_LOAD_PROFILE:".Length..];
                var loaded = App.Profiles.LoadProfile(profileName);
                if (loaded != null)
                {
                    SyncSettingsToWebUi(loaded);
                }
            }
            // 6. Delete profile
            else if (raw.StartsWith("UE_DELETE_PROFILE:", StringComparison.Ordinal))
            {
                var profileName = raw["UE_DELETE_PROFILE:".Length..];
                App.Profiles.DeleteProfile(profileName);
                SendSettingsToWebUi();
            }
            // 7. Load or Switch Model into VRAM / CPU RAM
            else if (raw.StartsWith("UE_LOAD_MODEL:", StringComparison.Ordinal) || raw.StartsWith("UE_SWITCH_MODEL:", StringComparison.Ordinal))
            {
                var rawPayload = raw.StartsWith("UE_LOAD_MODEL:", StringComparison.Ordinal)
                    ? raw["UE_LOAD_MODEL:".Length..].Trim()
                    : raw["UE_SWITCH_MODEL:".Length..].Trim();

                string requestedMode = "";
                var modelTarget = rawPayload;
                int pipeIdx = rawPayload.IndexOf('|');
                if (pipeIdx > 0 && pipeIdx <= 8)
                {
                    var prefix = rawPayload[..pipeIdx].Trim();
                    if (prefix.Equals("Auto", StringComparison.OrdinalIgnoreCase) ||
                        prefix.Equals("Cpu", StringComparison.OrdinalIgnoreCase) ||
                        prefix.Equals("Gpu", StringComparison.OrdinalIgnoreCase))
                    {
                        requestedMode = prefix;
                        modelTarget = rawPayload[(pipeIdx + 1)..].Trim();
                    }
                }

                string? resolvedPath = null;
                if (File.Exists(modelTarget))
                {
                    resolvedPath = modelTarget;
                }
                else
                {
                    var targetFilename = Path.GetFileName(modelTarget);
                    resolvedPath = GetLocalGgufModels().FirstOrDefault(p => Path.GetFileName(p).Equals(targetFilename, StringComparison.OrdinalIgnoreCase));
                }

                if (!string.IsNullOrEmpty(resolvedPath) && File.Exists(resolvedPath))
                {
                    var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
                    if (!string.IsNullOrEmpty(requestedMode))
                    {
                        settings.ComputeMode = requestedMode;
                    }
                    string targetLabel = GetAcceleratorTargetLabel(settings.ComputeMode);
                    int effectiveGpuLayers = string.Equals(settings.ComputeMode, "Cpu", StringComparison.OrdinalIgnoreCase)
                        ? 0
                        : settings.GpuLayers;

                    AppendLog($"[LOADING MODEL] Loading {Path.GetFileName(resolvedPath)} into {targetLabel} (Mode: {settings.ComputeMode})");
                    EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26));
                    EngineStatusText.Text = $"Loading {Path.GetFileName(resolvedPath)}...";
                    FooterStatus.Text = $"Loading {Path.GetFileName(resolvedPath)} into {targetLabel}...";
                    HeaderLoadBtn.IsEnabled = false;

                    settings.ModelPath = resolvedPath;
                    App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);

                    _ = Task.Run(async () =>
                    {
                        var ok = await App.Engine.LoadModelAsync(resolvedPath, effectiveGpuLayers, settings.ContextLength);
                        Dispatcher.Invoke(() =>
                        {
                            HeaderLoadBtn.IsEnabled = true;
                            UpdateEngineStatus(ok);
                            if (!ok && !string.IsNullOrWhiteSpace(App.Engine.LastLoadError))
                            {
                                FooterStatus.Text = $"Load failed: {App.Engine.LastLoadError}";
                            }
                            SendSettingsToWebUi();
                            SendLocalModelsToWebUi();
                        });
                    });
                }
                else
                {
                    AppendLog($"[ERROR] Model file not found: {modelTarget}");
                }
            }
            else if (raw.StartsWith("UE_SET_COMPUTE_MODE:", StringComparison.Ordinal))
            {
                var mode = raw["UE_SET_COMPUTE_MODE:".Length..].Trim();
                if (!string.IsNullOrWhiteSpace(mode))
                {
                    var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
                    settings.ComputeMode = mode;
                    App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);
                    AppendLog($"[COMPUTE TARGET] Set memory target mode to: {mode} ({GetAcceleratorTargetLabel(mode)})");
                    SendLocalModelsToWebUi();
                }
            }
            else if (raw == "UE_UNLOAD_MODEL")
            {
                AppendLog("[UNLOAD] Unloading model from memory...");
                _ = Task.Run(async () =>
                {
                    await App.Engine.UnloadModelAsync();
                    Dispatcher.Invoke(() =>
                    {
                        UpdateEngineStatus(false);
                        SendSettingsToWebUi();
                        SendLocalModelsToWebUi();
                    });
                });
            }
            // 8. Delete Local Model
            else if (raw.StartsWith("UE_DELETE_MODEL:", StringComparison.Ordinal))
            {
                var filename = raw["UE_DELETE_MODEL:".Length..].Trim();
                _ = HandleDeleteModelAsync(filename);
            }
            // 9. Edit Model in GGUF Editor
            else if (raw.StartsWith("UE_EDIT_MODEL:", StringComparison.Ordinal))
            {
                NavigateTo("SpectraGGUFEditor.html", NavGgufBtn);
            }
            // 9. Workspace Chat Message
            else if (raw.StartsWith("UE_CHAT_MSG:", StringComparison.Ordinal))
            {
                var msg = raw["UE_CHAT_MSG:".Length..].Trim();
                _ = HandleWorkspaceChatMessageAsync(msg);
            }
            else if (raw == "UE_SNAPSHOT_REQUEST")
            {
                AppendLog("[WORKSPACE] Vision snapshot requested.");
                _ = WebBrowser.CoreWebView2?.ExecuteScriptAsync("window.appendToolLog && window.appendToolLog('Vision sensor: Standalone simulated viewport active.');");
            }
        }
        catch (Exception ex)
        {
            AppendLog($"[BRIDGE ERROR] {ex.Message}");
        }
    }

    private async Task StartModelDownloadAsync(string url, string filename)
    {
        AppendLog($"[DOWNLOAD STARTING] {filename} from {url}");
        var progressHandler = new Progress<DownloadProgress>(p =>
        {
            var payload = new
            {
                downloads = new[]
                {
                    new
                    {
                        file = filename,
                        progress = p.ProgressPercentage,
                        speed = $"{p.SpeedMbPerSecond} MB/s",
                        status = "downloading"
                    }
                }
            };
            var json = JsonSerializer.Serialize(payload);
            Dispatcher.Invoke(() =>
            {
                WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUE && window.updateFromUE({JsonSerializer.Serialize(json)});");
            });
        });

        try
        {
            var targetDir = GetSafeModelsDirectory();
            AppendLog($"[DOWNLOAD TARGET] Destination: {targetDir}");

            await _downloader.DownloadModelAsync(url, targetDir, filename, progressHandler);

            AppendLog($"[DOWNLOAD COMPLETE] Saved {filename} to {targetDir}");

            // Notify UI of completion
            var completePayload = new
            {
                downloads = new[]
                {
                    new
                    {
                        file = filename,
                        progress = 100.0,
                        speed = "0 MB/s",
                        status = "complete"
                    }
                }
            };
            var json = JsonSerializer.Serialize(completePayload);
            WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUE && window.updateFromUE({JsonSerializer.Serialize(json)});");

            // Rescan local models so UI marks it installed
            SendLocalModelsToWebUi();
        }
        catch (Exception ex)
        {
            AppendLog($"[DOWNLOAD FAILED] {filename}: {ex.Message}");
            var errPayload = new
            {
                downloads = new[]
                {
                    new
                    {
                        file = filename,
                        progress = 0.0,
                        speed = "0 MB/s",
                        status = "error",
                        error = ex.Message
                    }
                }
            };
            var json = JsonSerializer.Serialize(errPayload);
            WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUE && window.updateFromUE({JsonSerializer.Serialize(json)});");
        }
    }

    private async Task HandleDeleteModelAsync(string requestedFilename)
    {
        try
        {
            var safeFileName = Path.GetFileName(requestedFilename);
            if (string.IsNullOrWhiteSpace(safeFileName))
            {
                AppendLog("[DELETE ERROR] Invalid model filename.");
                return;
            }

            var targetPath = GetLocalGgufModels().FirstOrDefault(p =>
                string.Equals(Path.GetFileName(p), safeFileName, StringComparison.OrdinalIgnoreCase));

            if (string.IsNullOrEmpty(targetPath) || !File.Exists(targetPath))
            {
                AppendLog($"[DELETE ERROR] Model file not found in local storage: {safeFileName}");
                return;
            }

            bool wasActive = App.Engine.IsLoaded &&
                (string.Equals(App.Engine.CurrentModelPath, targetPath, StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(App.Engine.CurrentModelName, safeFileName, StringComparison.OrdinalIgnoreCase));

            if (wasActive)
            {
                AppendLog($"[DELETE] Unloading active model '{safeFileName}' before deletion...");
                await App.Engine.UnloadModelAsync();
            }

            await Task.Run(() => File.Delete(targetPath));
            AppendLog($"[DELETE COMPLETE] Removed model file: {targetPath}");

            var settings = App.Profiles.LoadProfile("Spectra System");
            if (settings != null &&
                !string.IsNullOrWhiteSpace(settings.ModelPath) &&
                string.Equals(Path.GetFileName(settings.ModelPath), safeFileName, StringComparison.OrdinalIgnoreCase))
            {
                settings.ModelPath = string.Empty;
                App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);
            }

            await Dispatcher.InvokeAsync(() =>
            {
                UpdateEngineStatus(App.Engine.IsLoaded);
                SendSettingsToWebUi();
                SendLocalModelsToWebUi();
            });
        }
        catch (Exception ex)
        {
            AppendLog($"[DELETE FAILED] Could not delete '{requestedFilename}': {ex.Message}");
            await Dispatcher.InvokeAsync(SendLocalModelsToWebUi);
        }
    }

    private void SendLocalModelsToWebUi()
    {
        LlamaNative.EnsureLoaded();
        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
        var models = GetLocalGgufModels();
        var payload = new
        {
            activeModel = App.Engine.IsLoaded ? (App.Engine.CurrentModelPath?.Replace('\\', '/') ?? "") : "",
            isStandby = App.Engine.IsStandby,
            standbyModel = App.Engine.StandbyModelName?.Replace('\\', '/') ?? "",
            cudaAvailable = LlamaNative.IsCudaLoaded,
            computeMode = settings.ComputeMode ?? "Auto",
            lastError = App.Engine.LastLoadError,
            localModels = models.Select(m => new
            {
                file = Path.GetFileName(m),
                size = FormatFileSize(m),
                path = m.Replace('\\', '/')
            }).ToArray()
        };

        var json = JsonSerializer.Serialize(payload);
        WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUE && window.updateFromUE({JsonSerializer.Serialize(json)});");
    }

    private void SendSettingsToWebUi()
    {
        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
        var models = GetLocalGgufModels().Select(m => new
        {
            name = Path.GetFileNameWithoutExtension(m),
            path = m.Replace('\\', '/'),
            file = Path.GetFileName(m)
        }).ToArray();
        var customProfiles = App.Profiles.GetProfileNames().Where(n => !n.Equals("Spectra System", StringComparison.OrdinalIgnoreCase)).ToArray();

        var payload = new
        {
            aiName = settings.AIName,
            userName = settings.UserName,
            systemPrompt = settings.SystemPrompt,
            environmentContext = settings.EnvironmentContext,
            temperature = settings.Temperature,
            topK = settings.TopK,
            topP = settings.TopP,
            minP = settings.MinP,
            repeatPenalty = settings.RepeatPenalty,
            maxTokens = settings.MaxTokens,
            contextLength = settings.ContextLength,
            gpuLayers = settings.GpuLayers,
            offloadedLayers = App.Engine.OffloadedLayersReport,
            modelPath = settings.ModelPath,
            activeModel = App.Engine.IsLoaded ? (App.Engine.CurrentModelPath?.Replace('\\', '/') ?? "") : "",
            isStandby = App.Engine.IsStandby,
            standbyModel = App.Engine.StandbyModelName,
            dynamicVram = App.Engine.DynamicVramEnabled,
            idleTimeoutMinutes = App.Engine.IdleTimeoutMinutes,
            activeProfileName = settings.ActiveProfileName,
            customProfiles = customProfiles,
            models = models
        };

        var json = JsonSerializer.Serialize(payload);
        WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUE && window.updateFromUE({JsonSerializer.Serialize(json)});");
    }

    private void SyncSettingsToWebUi(AISettings settings)
    {
        var json = JsonSerializer.Serialize(settings);
        var base64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json));
        WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.updateFromUEBase64 && window.updateFromUEBase64('{base64}');");
    }

    private string GetSafeModelsDirectory()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity", "Models"),
            @"C:\Models",
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "models"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Models")
        };

        foreach (var dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                var test = Path.Combine(dir, ".test_write_" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(test, "ok");
                File.Delete(test);
                return dir;
            }
            catch { }
        }

        var fallback = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "models");
        Directory.CreateDirectory(fallback);
        return fallback;
    }

    private List<string> GetLocalGgufModels()
    {
        var results = new List<string>();
        var dirsToSearch = new[]
        {
            GetSafeModelsDirectory(),
            @"C:\Models",
            Path.Combine(AppContext.BaseDirectory, "models"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Models"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraGravity", "Models")
        };

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in dirsToSearch)
        {
            if (Directory.Exists(dir))
            {
                try
                {
                    foreach (var f in Directory.GetFiles(dir, "*.gguf", SearchOption.TopDirectoryOnly))
                    {
                        if (seen.Add(f))
                        {
                            results.Add(f);
                        }
                    }
                }
                catch { }
            }
        }

        return results;
    }

    private static string FormatFileSize(string path)
    {
        try
        {
            var info = new FileInfo(path);
            var gb = info.Length / (1024.0 * 1024.0 * 1024.0);
            return gb >= 1.0 ? $"{gb:F1} GB" : $"{info.Length / (1024.0 * 1024.0):F0} MB";
        }
        catch
        {
            return "Unknown";
        }
    }

    private void NavigateTo(string page, System.Windows.Controls.Button? activeButton = null)
    {
        _currentPage = page;
        HighlightNavButton(activeButton);

        var url = $"{BaseUrl}/{page}";
        if (WebBrowser.CoreWebView2 != null)
        {
            WebBrowser.CoreWebView2.Navigate(url);
        }
        else
        {
            WebBrowser.Source = new Uri(url);
        }
    }

    private void HighlightNavButton(System.Windows.Controls.Button? activeBtn)
    {
        var buttons = new[] { NavWorkspaceBtn, NavSettingsBtn, NavModelsBtn, NavMemoryBtn, NavGgufBtn };
        foreach (var b in buttons)
        {
            if (b == null) continue;
            if (b == activeBtn)
            {
                b.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1A, 0x27, 0x44));
                b.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x00, 0xE5, 0xFF));
                b.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x00, 0xE5, 0xFF));
            }
            else
            {
                b.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x13, 0x1B, 0x2E));
                b.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1E, 0x2D, 0x4A));
                b.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x90, 0xCA, 0xF9));
            }
        }
    }

    private void NavWorkspace_Click(object sender, RoutedEventArgs e) => NavigateTo("CommandCenter.html", NavWorkspaceBtn);
    private void NavSettings_Click(object sender, RoutedEventArgs e) => NavigateTo("SpectraUI.html", NavSettingsBtn);
    private void NavModels_Click(object sender, RoutedEventArgs e) => NavigateTo("SpectraModelManager.html", NavModelsBtn);
    private void NavMemory_Click(object sender, RoutedEventArgs e) => NavigateTo("SpectraMemoryManager.html", NavMemoryBtn);
    private void NavGguf_Click(object sender, RoutedEventArgs e) => NavigateTo("SpectraGGUFEditor.html", NavGgufBtn);

    private void SendCommandCenterStateToWebUi()
    {
        var modelName = App.Engine.IsLoaded ? App.Engine.CurrentModelName : "Offline";
        var isOnline = App.Engine.IsLoaded;
        var statusMsg = isOnline
            ? $"[SYSTEM] Connected to {modelName} ({App.Engine.OffloadedLayersReport}). Neural link ready."
            : "[SYSTEM] SpectraGravity online. No model is currently loaded in memory. Click '⚡ Load Model' above to start.";

        var b64Msg = Convert.ToBase64String(Encoding.UTF8.GetBytes(statusMsg));
        WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.SetConnectionStatus && window.SetConnectionStatus({(isOnline ? "true" : "false")});");
        WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.appendChatMessage && window.appendChatMessage('System', '{statusMsg}', 'system');");

        // Send registered MCP tools to monitor
        var tools = App.MCP.GetAllTools();
        foreach (var t in tools)
        {
            WebBrowser.CoreWebView2?.ExecuteScriptAsync($"window.appendToolLog && window.appendToolLog('Registered Tool: {t.Name} - {t.Description}');");
        }
    }

    private async Task HandleWorkspaceChatMessageAsync(string prompt)
    {
        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();

        if (!App.Engine.IsLoaded)
        {
            if (App.Engine.DynamicVramEnabled)
            {
                var wakeModel = !string.IsNullOrEmpty(App.Engine.StandbyModelPath) && File.Exists(App.Engine.StandbyModelPath)
                    ? App.Engine.StandbyModelPath
                    : (!string.IsNullOrEmpty(settings.ModelPath) && File.Exists(settings.ModelPath)
                        ? settings.ModelPath
                        : GetLocalGgufModels().FirstOrDefault());

                if (!string.IsNullOrEmpty(wakeModel))
                {
                    settings.ModelPath = wakeModel;
                    await Dispatcher.InvokeAsync(async () =>
                    {
                        EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26));
                        EngineStatusText.Text = $"⚡ Auto-Waking {Path.GetFileName(wakeModel)}...";
                        await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.appendToolLog && window.appendToolLog('Dynamic VRAM: Auto-waking {Path.GetFileName(wakeModel)} into {GetAcceleratorTargetLabel()}...');");
                    });
                }
                else
                {
                    var b64Err = Convert.ToBase64String(Encoding.UTF8.GetBytes("No GGUF model found! Please download a model in Model Manager first."));
                    await Dispatcher.InvokeAsync(async () =>
                    {
                        await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.ShowError && window.ShowError('{b64Err}');");
                    });
                    return;
                }
            }
            else
            {
                var b64Err = Convert.ToBase64String(Encoding.UTF8.GetBytes($"No model loaded in memory! Click '⚡ Load Model' in the top bar (or enable '♻️ Dynamic VRAM') to load a local GGUF model into {GetAcceleratorTargetLabel()}."));
                await Dispatcher.InvokeAsync(async () =>
                {
                    await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.ShowError && window.ShowError('{b64Err}');");
                });
                return;
            }
        }

        await Dispatcher.InvokeAsync(async () =>
        {
            await WebBrowser.CoreWebView2.ExecuteScriptAsync("window.ShowThinkingIndicator && window.ShowThinkingIndicator();");
        });

        var request = new LLMRequest
        {
            Prompt = prompt,
            Temperature = settings.Temperature,
            MaxTokens = settings.MaxTokens
        };

        var fullResponse = new StringBuilder();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        int tokenCount = 0;

        try
        {
            await foreach (var token in App.Engine.GenerateStreamAsync(request, settings))
            {
                tokenCount++;
                fullResponse.Append(token);
                var b64Token = Convert.ToBase64String(Encoding.UTF8.GetBytes(token));
                await Dispatcher.InvokeAsync(async () =>
                {
                    await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.AppendStreamToken && window.AppendStreamToken('{b64Token}');");
                });
            }

            sw.Stop();
            var tps = sw.Elapsed.TotalSeconds > 0 ? Math.Round(tokenCount / sw.Elapsed.TotalSeconds, 1) : 0;
            var responseStr = fullResponse.ToString();
            AppendLog($"[WORKSPACE CHAT] Completed in {sw.Elapsed.TotalSeconds:F2}s ({tokenCount} tokens, {tps} tok/s)");

            var b64Role = Convert.ToBase64String(Encoding.UTF8.GetBytes("assistant"));
            var b64Content = Convert.ToBase64String(Encoding.UTF8.GetBytes(responseStr));
            var b64Sender = Convert.ToBase64String(Encoding.UTF8.GetBytes(settings.AIName ?? "Spectra"));

            await Dispatcher.InvokeAsync(async () =>
            {
                await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.FinalizeMessage && window.FinalizeMessage('{b64Role}', '{b64Content}', '{b64Sender}');");
                await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.appendToolLog && window.appendToolLog('Inference: {tokenCount} tokens in {sw.Elapsed.TotalSeconds:F2}s ({tps} tok/s • {GetAcceleratorTargetLabel()})', true);");
            });
        }
        catch (Exception ex)
        {
            var b64Err = Convert.ToBase64String(Encoding.UTF8.GetBytes($"Generation error: {ex.Message}"));
            await Dispatcher.InvokeAsync(async () =>
            {
                await WebBrowser.CoreWebView2.ExecuteScriptAsync($"window.ShowError && window.ShowError('{b64Err}');");
            });
        }
    }

    private void OpenInBrowser_Click(object sender, RoutedEventArgs e)
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = $"{BaseUrl}/{_currentPage}",
            UseShellExecute = true
        });
    }

    private void ToggleLogs_Click(object sender, RoutedEventArgs e)
    {
        LogDrawer.Visibility = LogDrawer.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
    }

    private void ClearLogs_Click(object sender, RoutedEventArgs e)
    {
        LogOutput.Clear();
    }

    private async void HeaderLoad_Click(object sender, RoutedEventArgs e)
    {
        if (App.Engine.IsLoaded)
        {
            var res = System.Windows.MessageBox.Show(
                $"Model '{App.Engine.CurrentModelName}' is currently loaded in VRAM.\nDo you want to unload it?",
                "Spectra Engine",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (res == MessageBoxResult.Yes)
            {
                AppendLog("[UNLOAD] User requested model unload.");
                await App.Engine.UnloadModelAsync();
                UpdateEngineStatus(false);
                SendSettingsToWebUi();
                SendLocalModelsToWebUi();
            }
            return;
        }

        var models = GetLocalGgufModels();
        if (models.Count == 0)
        {
            System.Windows.MessageBox.Show(
                "No GGUF models found in storage.\nPlease use the Model Manager tab to download a model first.",
                "No Models Available",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            NavigateTo("SpectraModelManager.html", NavModelsBtn);
            return;
        }

        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
        var modelToLoad = !string.IsNullOrEmpty(App.Engine.StandbyModelPath) && File.Exists(App.Engine.StandbyModelPath)
            ? App.Engine.StandbyModelPath
            : (!string.IsNullOrEmpty(settings.ModelPath) && File.Exists(settings.ModelPath)
                ? settings.ModelPath
                : models[0]);

        string targetLabel = GetAcceleratorTargetLabel(settings.ComputeMode);
        int effectiveGpuLayers = string.Equals(settings.ComputeMode, "Cpu", StringComparison.OrdinalIgnoreCase)
            ? 0
            : settings.GpuLayers;

        AppendLog($"[QUICK LOAD] Loading primary model: {Path.GetFileName(modelToLoad)} into {targetLabel} (GPU Layers: {effectiveGpuLayers})");
        EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0xA7, 0x26));
        EngineStatusText.Text = $"Loading {Path.GetFileName(modelToLoad)}...";
        FooterStatus.Text = $"Loading {Path.GetFileName(modelToLoad)} into {targetLabel}...";
        HeaderLoadBtn.IsEnabled = false;

        settings.ModelPath = modelToLoad;
        App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);

        _ = Task.Run(async () =>
        {
            var ok = await App.Engine.LoadModelAsync(modelToLoad, effectiveGpuLayers, settings.ContextLength);
            Dispatcher.Invoke(() =>
            {
                HeaderLoadBtn.IsEnabled = true;
                UpdateEngineStatus(ok);
                if (!ok && !string.IsNullOrWhiteSpace(App.Engine.LastLoadError))
                {
                    FooterStatus.Text = $"Load failed: {App.Engine.LastLoadError}";
                }
                SendSettingsToWebUi();
                SendLocalModelsToWebUi();
            });
        });
    }

    private void DynamicVram_Click(object sender, RoutedEventArgs e)
    {
        var newState = !App.Engine.DynamicVramEnabled;
        App.Engine.ConfigureDynamicVram(newState, App.Engine.IdleTimeoutMinutes);

        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
        settings.DynamicVram = newState;
        settings.IdleTimeoutMinutes = App.Engine.IdleTimeoutMinutes;
        App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);

        UpdateDynamicVramHeaderButtons();
        UpdateEngineStatus(App.Engine.IsLoaded);
        SendSettingsToWebUi();
        AppendLog($"[DYNAMIC VRAM] {(newState ? $"Enabled (Idle Auto-Unload after {App.Engine.IdleTimeoutMinutes}m)" : "Disabled (Always keep model in VRAM)")}");
    }

    private void DynamicTimeout_Click(object sender, RoutedEventArgs e)
    {
        var presets = new[] { 1, 3, 5, 10, 15, 30 };
        var current = App.Engine.IdleTimeoutMinutes;
        var nextIdx = (Array.IndexOf(presets, current) + 1) % presets.Length;
        var nextMins = presets[nextIdx];

        App.Engine.ConfigureDynamicVram(true, nextMins);

        var settings = App.Profiles.LoadProfile("Spectra System") ?? App.Profiles.GetDefaultSettings();
        settings.DynamicVram = true;
        settings.IdleTimeoutMinutes = nextMins;
        App.Profiles.SaveProfile(settings.ActiveProfileName ?? "Spectra System", settings);

        UpdateDynamicVramHeaderButtons();
        UpdateEngineStatus(App.Engine.IsLoaded);
        SendSettingsToWebUi();
        AppendLog($"[DYNAMIC VRAM] Inactivity auto-unload timer set to {nextMins} minute(s).");
    }

    private void UpdateDynamicVramHeaderButtons()
    {
        if (DynamicVramBtn == null || DynamicTimeoutBtn == null) return;

        var enabled = App.Engine.DynamicVramEnabled;
        var mins = App.Engine.IdleTimeoutMinutes;

        DynamicVramBtn.Content = enabled ? "♻️ Dynamic VRAM: ON" : "♻️ Dynamic VRAM: OFF";
        DynamicTimeoutBtn.Content = $"⏱ {mins}m";

        if (enabled)
        {
            DynamicVramBtn.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x10, 0x2A, 0x3A));
            DynamicVramBtn.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x00, 0xE5, 0xFF));
            DynamicVramBtn.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x00, 0xE5, 0xFF));
            DynamicTimeoutBtn.Opacity = 1.0;
        }
        else
        {
            DynamicVramBtn.Background = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x13, 0x1B, 0x2E));
            DynamicVramBtn.BorderBrush = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x1E, 0x2D, 0x4A));
            DynamicVramBtn.Foreground = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x78, 0x90, 0x9C));
            DynamicTimeoutBtn.Opacity = 0.55;
        }
    }

    private void UpdateEngineStatus(bool isLoaded)
    {
        if (isLoaded)
        {
            EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0x00, 0xE5, 0xFF));
            var rem = App.Engine.IdleRemaining;
            if (App.Engine.DynamicVramEnabled && rem.HasValue)
            {
                var remStr = rem.Value.TotalHours >= 1
                    ? $"{(int)rem.Value.TotalMinutes}m {rem.Value.Seconds:D2}s"
                    : $"{rem.Value.Minutes:D2}:{rem.Value.Seconds:D2}";
                EngineStatusText.Text = $"Online: {App.Engine.CurrentModelName} (Idle: {remStr})";
                FooterStatus.Text = $"Model active: {App.Engine.CurrentModelName} • GPU: {App.Engine.OffloadedLayersReport} • Context: {App.Engine.CurrentContextLength} • Auto-Unload in {remStr}";
            }
            else
            {
                string pinLabel = App.Engine.CurrentGpuLayers > 0 ? "Pinned in GPU VRAM" : "Loaded in System RAM (CPU)";
                EngineStatusText.Text = $"Online: {App.Engine.CurrentModelName}";
                FooterStatus.Text = $"Model active: {App.Engine.CurrentModelName} • Compute: {App.Engine.OffloadedLayersReport} • Context: {App.Engine.CurrentContextLength} • {pinLabel}";
            }
            HeaderLoadBtn.Content = "⚡ Unload Model";
        }
        else if (App.Engine.IsStandby)
        {
            EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xB3, 0x88, 0xFF));
            EngineStatusText.Text = $"🌙 Standby: {App.Engine.StandbyModelName} (VRAM Freed)";
            FooterStatus.Text = $"Dynamic VRAM Standby • {App.Engine.StandbyModelName} auto-unloaded after {App.Engine.IdleTimeoutMinutes}m inactivity • Will auto-wake on next prompt";
            HeaderLoadBtn.Content = "⚡ Wake Model";
        }
        else
        {
            EngineStatusDot.Fill = new SolidColorBrush(System.Windows.Media.Color.FromRgb(0xFF, 0x52, 0x52));
            EngineStatusText.Text = "Model Offline";
            FooterStatus.Text = "SpectraGravity ready • No model loaded • Select a model and click Load (or send a prompt with Dynamic VRAM ON)";
            HeaderLoadBtn.Content = "⚡ Load Model";
        }
    }

    private void AppendLog(string message)
    {
        var line = string.Create(CultureInfo.InvariantCulture, $"[{DateTime.Now:HH:mm:ss}] {message}");
        if (_uiSleeping || LogOutput == null)
        {
            while (_queuedLogs.Count >= MaxQueuedLogs)
            {
                _queuedLogs.Dequeue();
            }
            _queuedLogs.Enqueue(line);
            return;
        }

        LogOutput.AppendText(line + "\n");
        LogOutput.ScrollToEnd();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        if (System.Windows.Application.Current is App app && !app.IsExiting)
        {
            e.Cancel = true;
            Hide();
            app.NotifyMinimizedToTray();
            return;
        }

        _statusTimer.Stop();
        if (App.Engine is IDisposable disp)
        {
            try { disp.Dispose(); } catch { }
        }
    }
}
