using System.Diagnostics;
using System.Windows;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private bool _suppressMinimalModeUiEvents;

    private bool IsMinimalModeActive => _appSettings.Settings.MinimalModeEnabled;

    private MinimalAiModelPolicy EffectiveMinimalAiPolicy => _appSettings.Settings.GetEffectiveMinimalAiPolicy();

    private bool IsMinimalAiModelLoadingAllowed => EffectiveMinimalAiPolicy != MinimalAiModelPolicy.Disabled;

    private bool IsMinimalSmall1BOnly => EffectiveMinimalAiPolicy == MinimalAiModelPolicy.Small1BOnly;

    private bool IsMinimalEtwActive =>
        !_appSettings.Settings.MinimalModeEnabled || _appSettings.Settings.MinimalKeepEtwTracingActive;

    private bool IsMinimalCommitMemoryXrayActive =>
        !_appSettings.Settings.MinimalModeEnabled || _appSettings.Settings.MinimalKeepCommitMemoryXrayActive;

    private bool IsMinimalThreatHuntingActive =>
        !_appSettings.Settings.MinimalModeEnabled || _appSettings.Settings.MinimalKeepThreatHuntingActive;

    private bool IsMinimalSysMonActive =>
        !_appSettings.Settings.MinimalModeEnabled || _appSettings.Settings.MinimalKeepSysMonPollingActive;

    private bool IsMinimalFastUiPollingActive =>
        !_appSettings.Settings.MinimalModeEnabled || _appSettings.Settings.MinimalKeepFastUiPollingActive;

    private void InitMinimalMode()
    {
        SyncMinimalModeCheckboxesFromSettings();
        ApplyMinimalModeState(unloadDisallowedModels: _appSettings.Settings.MinimalModeEnabled);
    }

    private void SyncMinimalModeCheckboxesFromSettings()
    {
        if (MinimalAiDisabledRadio == null) return;
        _suppressMinimalModeUiEvents = true;
        try
        {
            var s = _appSettings.Settings;
            var policy = s.MinimalAllowOnlySmall1BModel
                ? MinimalAiModelPolicy.Small1BOnly
                : (s.MinimalAllowAiModelLoading ? MinimalAiModelPolicy.AllowAll : MinimalAiModelPolicy.Disabled);

            MinimalAiDisabledRadio.IsChecked = policy == MinimalAiModelPolicy.Disabled;
            MinimalAiSmall1BRadio.IsChecked = policy == MinimalAiModelPolicy.Small1BOnly;
            MinimalAiAllowAllRadio.IsChecked = policy == MinimalAiModelPolicy.AllowAll;

            MinimalKeepSentinelCheck.IsChecked = s.MinimalKeepSentinelDeterministicActive;
            MinimalKeepMemoryXrayCheck.IsChecked = s.MinimalKeepCommitMemoryXrayActive;
            MinimalKeepThreatHuntingCheck.IsChecked = s.MinimalKeepThreatHuntingActive;
            MinimalKeepEtwCheck.IsChecked = s.MinimalKeepEtwTracingActive;
            MinimalKeepSysMonCheck.IsChecked = s.MinimalKeepSysMonPollingActive;
            MinimalKeepFastUiCheck.IsChecked = s.MinimalKeepFastUiPollingActive;
            MinimalAutoTrainingGuardCheck.IsChecked = s.MinimalAutoEnableOnHeavyTraining;
        }
        finally
        {
            _suppressMinimalModeUiEvents = false;
        }
    }

    private string? ResolveSmallModelForMinimalMode()
    {
        try
        {
            string? configured = _sentinelCoordinator?.Settings.FastTriageModel;
            if (SentinelAiRouter.IsFastSmallModelName(configured))
                return configured;

            if (SentinelAiRouter.IsFastSmallModelName(_appSettings.Settings.GatekeeperModel))
                return _appSettings.Settings.GatekeeperModel;

            var diskSmall = OllamaClient.DiscoverDiskGgufModels()
                .Select(m => m.Name)
                .FirstOrDefault(SentinelAiRouter.IsFastSmallModelName);
            if (!string.IsNullOrWhiteSpace(diskSmall))
                return diskSmall;
        }
        catch { }
        return null;
    }

    private void ApplyMinimalModeState(bool unloadDisallowedModels = true)
    {
        var s = _appSettings.Settings;
        bool isMinimal = s.MinimalModeEnabled;
        var aiPolicy = s.GetEffectiveMinimalAiPolicy();
        bool suppressAllModels = aiPolicy == MinimalAiModelPolicy.Disabled;
        bool small1BOnly = aiPolicy == MinimalAiModelPolicy.Small1BOnly;

        bool keepSentinelCpu = !isMinimal || s.MinimalKeepSentinelDeterministicActive;
        bool keepMemXray = !isMinimal || s.MinimalKeepCommitMemoryXrayActive;
        bool keepHunting = !isMinimal || s.MinimalKeepThreatHuntingActive;
        bool keepFastUi = !isMinimal || s.MinimalKeepFastUiPollingActive;
        string? smallModel = ResolveSmallModelForMinimalMode();

        if (_sentinelCoordinator != null)
        {
            _sentinelCoordinator.IsPausedByMinimalMode = isMinimal && !keepSentinelCpu;
            _sentinelCoordinator.SuppressAiModelLoading = suppressAllModels;
            _sentinelCoordinator.RestrictAiToSmallModelOnly = small1BOnly;
            _sentinelCoordinator.SuppressMemoryXrayScanning = !keepMemXray;
        }

        if (_aiCoordinator != null)
        {
            _aiCoordinator.SuppressAiModelLoading = suppressAllModels;
            _aiCoordinator.RestrictToSmallModelOnly = small1BOnly;
            _aiCoordinator.SmallModelOverride = smallModel;
        }

        if (_sink != null && _threatHunting != null)
        {
            _sink.DomainThreatHook = keepHunting
                ? (domain, clientIp, isExplicitAllow) => _threatHunting.EvaluateDnsDomain(domain, clientIp, isExplicitAllow)
                : null;
        }

        _timer.Interval = TimeSpan.FromSeconds(keepFastUi ? 1 : 5);

        if ((!isMinimal || s.MinimalKeepEtwTracingActive) && _isAdmin && _engineClient == null && !_etw.IsRunning)
        {
            _etw.TryStart();
            _lastEtwHarvestUtc = DateTimeOffset.UtcNow;
        }

        if (unloadDisallowedModels && isMinimal)
        {
            if (suppressAllModels)
            {
                _ = UnloadAiModelsForMinimalModeAsync("Minimal Mode active — GPU AI model loading is locked (0 MB VRAM)");
            }
            else if (small1BOnly)
            {
                _ = UnloadOversizedModelsForSmall1BOnlyAsync();
            }
        }

        UpdateMinimalModeUi();
        if (_sentinelCoordinator != null)
        {
            RefreshSentinelUi();
        }
    }

    private async Task UnloadAiModelsForMinimalModeAsync(string reason)
    {
        try
        {
            if (_sentinelAiRouter != null)
            {
                bool unloaded = await _sentinelAiRouter.ForceSleepNowAsync();
                _sentinelCoordinator?.EmitMinimalModeLifecycleTrace(
                    "⚡ MINIMAL MODE (0 MB GPU VRAM LOCK)",
                    unloaded
                        ? $"{reason}. Unloaded active GGUF model from GPU VRAM -> 0 MB used."
                        : $"{reason}. Verified 0 MB GPU VRAM used by Spectra AI.");
                await CheckOllamaStatusAsync();
            }
        }
        catch (Exception ex)
        {
            RotatingFileLogger.LogWarn($"Minimal Mode VRAM unload check failed: {ex.Message}");
        }
    }

    private async Task UnloadOversizedModelsForSmall1BOnlyAsync()
    {
        try
        {
            if (_sentinelAiRouter == null) return;
            var status = await _sentinelAiRouter.TryGetServerStatusAsync();
            if (status is { IsOnline: true, IsLoaded: true } &&
                !SentinelAiRouter.IsFastSmallModelName(status.ModelName))
            {
                bool unloaded = await _sentinelAiRouter.ForceSleepNowAsync();
                _sentinelCoordinator?.EmitMinimalModeLifecycleTrace(
                    "⚡ MINIMAL MODE (1B SMALL MODEL ONLY)",
                    unloaded
                        ? $"Unloaded heavy model '{status.ModelName}' from GPU VRAM -> large 14B loading is now blocked; only small 1B model allowed."
                        : $"Verified heavy model '{status.ModelName}' unload for 1B-only mode.");
                await CheckOllamaStatusAsync();
            }
        }
        catch (Exception ex)
        {
            RotatingFileLogger.LogWarn($"Minimal Mode 1B-only VRAM guard failed: {ex.Message}");
        }
    }

    private void UpdateMinimalModeUi()
    {
        if (MinimalModeToggleButton == null || MinimalModeHeaderBorder == null) return;

        var s = _appSettings.Settings;
        bool isMinimal = s.MinimalModeEnabled;
        var storedPolicy = s.MinimalAllowOnlySmall1BModel
            ? MinimalAiModelPolicy.Small1BOnly
            : (s.MinimalAllowAiModelLoading ? MinimalAiModelPolicy.AllowAll : MinimalAiModelPolicy.Disabled);

        var activeItems = new List<string>();
        if (storedPolicy == MinimalAiModelPolicy.Small1BOnly) activeItems.Add("1B Small Model Only");
        else if (storedPolicy == MinimalAiModelPolicy.AllowAll) activeItems.Add("All AI Models");
        if (s.MinimalKeepSentinelDeterministicActive) activeItems.Add("CPU Sentinel");
        if (s.MinimalKeepCommitMemoryXrayActive) activeItems.Add("Memory X-Ray");
        if (s.MinimalKeepThreatHuntingActive) activeItems.Add("Threat Hunting");
        if (s.MinimalKeepEtwTracingActive) activeItems.Add("Traffic/ETW");
        if (s.MinimalKeepSysMonPollingActive) activeItems.Add("SysMon");
        if (s.MinimalKeepFastUiPollingActive) activeItems.Add("1s UI");

        string vramLabel = storedPolicy switch
        {
            MinimalAiModelPolicy.Small1BOnly => "1B Model Only (~1 GB VRAM, 14B Blocked)",
            MinimalAiModelPolicy.AllowAll => "1B + 14B AI Allowed",
            _ => "0 MB GPU VRAM Lock"
        };
        string activeSummary = activeItems.Count == 0
            ? "All optional background scanners OFF"
            : $"Active: {string.Join(", ", activeItems)}";

        if (isMinimal)
        {
            var accentBrush = storedPolicy == MinimalAiModelPolicy.Disabled
                ? (Brush)FindResource("Amber")
                : (Brush)FindResource("Cyan");

            MinimalModeToggleButton.Content = storedPolicy switch
            {
                MinimalAiModelPolicy.Disabled => "⚡ MINIMAL MODE: ON (0 VRAM)",
                MinimalAiModelPolicy.Small1BOnly => "⚡ MINIMAL MODE: ON (1B ONLY)",
                _ => $"⚡ MINIMAL MODE: ON ({activeItems.Count} active)"
            };
            MinimalModeToggleButton.Foreground = accentBrush;
            MinimalModeHeaderBorder.BorderBrush = accentBrush;
            MinimalModeHeaderBorder.Background = (Brush)FindResource("Selected");

            if (MinimalPopupStatusText != null)
            {
                MinimalPopupStatusText.Text = storedPolicy switch
                {
                    MinimalAiModelPolicy.Disabled => "ACTIVE • 0 VRAM LOCK",
                    MinimalAiModelPolicy.Small1BOnly => "ACTIVE • 1B MODEL ONLY",
                    _ => "ACTIVE • CUSTOM"
                };
                MinimalPopupStatusText.Foreground = accentBrush;
            }
            if (MinimalPopupStatusBadge != null)
            {
                MinimalPopupStatusBadge.BorderBrush = accentBrush;
            }
            if (MinimalPopupMasterToggleBtn != null)
            {
                MinimalPopupMasterToggleBtn.Content = "⏻ Exit Minimal Mode (Restore Full)";
                MinimalPopupMasterToggleBtn.Foreground = (Brush)FindResource("Green");
            }
        }
        else
        {
            MinimalModeToggleButton.Content = "⚡ Minimal Mode: OFF";
            MinimalModeToggleButton.Foreground = (Brush)FindResource("Muted");
            MinimalModeHeaderBorder.BorderBrush = (Brush)FindResource("Line");
            MinimalModeHeaderBorder.Background = (Brush)FindResource("PanelAlt");

            if (MinimalPopupStatusText != null)
            {
                MinimalPopupStatusText.Text = "OFF (NORMAL MODE)";
                MinimalPopupStatusText.Foreground = (Brush)FindResource("Muted");
            }
            if (MinimalPopupStatusBadge != null)
            {
                MinimalPopupStatusBadge.BorderBrush = (Brush)FindResource("Line");
            }
            if (MinimalPopupMasterToggleBtn != null)
            {
                MinimalPopupMasterToggleBtn.Content = "⚡ Enable Minimal Mode Now";
                MinimalPopupMasterToggleBtn.Foreground = (Brush)FindResource("Cyan");
            }
        }

        if (MinimalPopupSummaryText != null)
        {
            string guardNote = (!isMinimal && s.MinimalAutoEnableOnHeavyTraining && s.MinimalManualOverridePaused)
                ? " • Smart Training Guard paused (Minimal Mode turned off manually)"
                : string.Empty;
            MinimalPopupSummaryText.Text = $"Minimal Profile: {vramLabel} • {activeSummary}{guardNote}";
        }

        if (TrafficMinimalPausedBanner != null)
        {
            TrafficMinimalPausedBanner.Visibility = (isMinimal && !s.MinimalKeepEtwTracingActive)
                ? Visibility.Visible
                : Visibility.Collapsed;
        }
    }

    private void OnMinimalModeToggleClick(object sender, RoutedEventArgs e)
    {
        bool nextState = !_appSettings.Settings.MinimalModeEnabled;

        // When turned OFF by hand, latch MinimalManualOverridePaused = true permanently so Smart Training Guard
        // never turns Minimal Mode back ON behind the user's back; clear the latch when turned ON manually.
        _appSettings.Save(_appSettings.Settings with
        {
            MinimalModeEnabled = nextState,
            MinimalManualOverridePaused = !nextState
        });
        ApplyMinimalModeState(unloadDisallowedModels: nextState);

        if (nextState)
        {
            string vramNote = EffectiveMinimalAiPolicy switch
            {
                MinimalAiModelPolicy.Small1BOnly => "1B Small Model Only (14B blocked)",
                MinimalAiModelPolicy.AllowAll => "GPU AI models allowed by user setting",
                _ => "GPU AI model loading LOCKED (0 MB VRAM)"
            };
            StatusText.Text = $"⚡ Minimal Mode ENABLED ({vramNote}). Click ⚙ next to Minimal Mode to customize active subsystems.";
        }
        else
        {
            _sentinelCoordinator?.EmitMinimalModeLifecycleTrace(
                "⚡ MINIMAL MODE DISABLED (MANUAL OVERRIDE ACTIVE)",
                "Minimal Mode turned off manually — Smart Training Guard auto-trigger will stay paused until you re-enable Minimal Mode.");
            StatusText.Text = "⚡ Minimal Mode DISABLED — Will stay OFF until you re-enable it manually.";
        }
    }

    private void OnMinimalModeConfigClick(object sender, RoutedEventArgs e)
    {
        SyncMinimalModeCheckboxesFromSettings();
        UpdateMinimalModeUi();
        if (MinimalModePopup != null)
        {
            MinimalModePopup.IsOpen = !MinimalModePopup.IsOpen;
        }
    }

    private void OnCloseMinimalModePopup(object sender, RoutedEventArgs e)
    {
        if (MinimalModePopup != null)
        {
            MinimalModePopup.IsOpen = false;
        }
    }

    private void OnOpenMinimalModeFromSettingsClick(object sender, RoutedEventArgs e)
    {
        if (SettingsPopup != null)
        {
            SettingsPopup.IsOpen = false;
        }
        SyncMinimalModeCheckboxesFromSettings();
        UpdateMinimalModeUi();
        if (MinimalModePopup != null)
        {
            MinimalModePopup.IsOpen = true;
        }
    }

    private void OnMinimalModeOptionChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressMinimalModeUiEvents) return;

        bool small1BOnly = MinimalAiSmall1BRadio?.IsChecked == true;
        bool allowAll = MinimalAiAllowAllRadio?.IsChecked == true;
        bool autoGuardChecked = MinimalAutoTrainingGuardCheck?.IsChecked == true;
        bool reArmedGuard = !_appSettings.Settings.MinimalAutoEnableOnHeavyTraining && autoGuardChecked;

        var updated = _appSettings.Settings with
        {
            MinimalAllowAiModelLoading = allowAll,
            MinimalAllowOnlySmall1BModel = small1BOnly,
            MinimalKeepSentinelDeterministicActive = MinimalKeepSentinelCheck?.IsChecked == true,
            MinimalKeepCommitMemoryXrayActive = MinimalKeepMemoryXrayCheck?.IsChecked == true,
            MinimalKeepThreatHuntingActive = MinimalKeepThreatHuntingCheck?.IsChecked == true,
            MinimalKeepEtwTracingActive = MinimalKeepEtwCheck?.IsChecked == true,
            MinimalKeepSysMonPollingActive = MinimalKeepSysMonCheck?.IsChecked == true,
            MinimalKeepFastUiPollingActive = MinimalKeepFastUiCheck?.IsChecked == true,
            MinimalAutoEnableOnHeavyTraining = autoGuardChecked,
            MinimalManualOverridePaused = reArmedGuard ? false : _appSettings.Settings.MinimalManualOverridePaused
        };

        _appSettings.Save(updated);
        ApplyMinimalModeState(unloadDisallowedModels: updated.MinimalModeEnabled);
    }

    private void OnMinimalPresetDefaultClick(object sender, RoutedEventArgs e)
    {
        var updated = _appSettings.Settings with
        {
            MinimalModeEnabled = true,
            MinimalManualOverridePaused = false,
            MinimalAllowAiModelLoading = false,
            MinimalAllowOnlySmall1BModel = false,
            MinimalKeepSentinelDeterministicActive = false,
            MinimalKeepCommitMemoryXrayActive = false,
            MinimalKeepThreatHuntingActive = false,
            MinimalKeepEtwTracingActive = false,
            MinimalKeepSysMonPollingActive = false,
            MinimalKeepFastUiPollingActive = false
        };
        _appSettings.Save(updated);
        SyncMinimalModeCheckboxesFromSettings();
        ApplyMinimalModeState(unloadDisallowedModels: true);
        StatusText.Text = "⚡ Minimal Mode Preset Applied: All Off (Pure 0 MB GPU VRAM & Minimal CPU).";
    }

    private void OnMinimalPresetCpuSentinelClick(object sender, RoutedEventArgs e)
    {
        var updated = _appSettings.Settings with
        {
            MinimalModeEnabled = true,
            MinimalManualOverridePaused = false,
            MinimalAllowAiModelLoading = false,
            MinimalAllowOnlySmall1BModel = false,
            MinimalKeepSentinelDeterministicActive = true,
            MinimalKeepCommitMemoryXrayActive = false,
            MinimalKeepThreatHuntingActive = false,
            MinimalKeepEtwTracingActive = false,
            MinimalKeepSysMonPollingActive = false,
            MinimalKeepFastUiPollingActive = false
        };
        _appSettings.Save(updated);
        SyncMinimalModeCheckboxesFromSettings();
        ApplyMinimalModeState(unloadDisallowedModels: true);
        StatusText.Text = "🛡️ Minimal Mode Preset Applied: 0 MB GPU VRAM Lock + CPU-Only Sentinel & SQLite Baseline Active.";
    }

    private void OnMinimalPreset1BSentinelClick(object sender, RoutedEventArgs e)
    {
        var updated = _appSettings.Settings with
        {
            MinimalModeEnabled = true,
            MinimalManualOverridePaused = false,
            MinimalAllowAiModelLoading = false,
            MinimalAllowOnlySmall1BModel = true,
            MinimalKeepSentinelDeterministicActive = true,
            MinimalKeepCommitMemoryXrayActive = false,
            MinimalKeepThreatHuntingActive = false,
            MinimalKeepEtwTracingActive = true,
            MinimalKeepSysMonPollingActive = false,
            MinimalKeepFastUiPollingActive = false
        };
        _appSettings.Save(updated);
        SyncMinimalModeCheckboxesFromSettings();
        ApplyMinimalModeState(unloadDisallowedModels: true);
        StatusText.Text = "⚡ Minimal Mode Preset Applied: Small 1B Model Only (~1 GB VRAM, 14B Blocked) + Sentinel & Traffic Active.";
    }

    private async void OnEnableTrafficInMinimalModeClick(object sender, RoutedEventArgs e)
    {
        var updated = _appSettings.Settings with { MinimalKeepEtwTracingActive = true };
        _appSettings.Save(updated);
        SyncMinimalModeCheckboxesFromSettings();
        ApplyMinimalModeState(unloadDisallowedModels: false);
        StatusText.Text = "📊 Enabled Traffic & Top Talkers (ETW) tracking in Minimal Mode (0 MB GPU VRAM).";
        await RefreshTrafficAsync();
    }

    private async void OnMinimalUnloadVramNowClick(object sender, RoutedEventArgs e)
    {
        if (MinimalUnloadVramNowBtn != null)
            MinimalUnloadVramNowBtn.IsEnabled = false;
        try
        {
            bool ok = _sentinelAiRouter != null && await _sentinelAiRouter.ForceSleepNowAsync();
            _sentinelCoordinator?.EmitMinimalModeLifecycleTrace(
                "🛏️ MANUAL VRAM UNLOAD",
                ok
                    ? "Unloaded active GGUF model from GPU VRAM -> 0 MB used."
                    : "Verified 0 MB GPU VRAM used by SpectraGravity AI server.");
            StatusText.Text = ok
                ? "🛏️ Unloaded Spectra AI models from GPU VRAM (0 MB VRAM used)."
                : "🛏️ SpectraGravity AI has no model loaded in GPU VRAM (already at 0 MB).";
            await CheckOllamaStatusAsync();
        }
        finally
        {
            if (MinimalUnloadVramNowBtn != null)
                MinimalUnloadVramNowBtn.IsEnabled = true;
        }
    }

    private void CheckSmartTrainingGuardOnTick()
    {
        var s = _appSettings.Settings;
        if (!s.MinimalAutoEnableOnHeavyTraining || s.MinimalModeEnabled || s.MinimalManualOverridePaused)
            return;

        try
        {
            const long HeavyTrainingThresholdBytes = 12L * 1024 * 1024 * 1024; // 12 GB RAM / Commit
            string? detectedName = null;
            double detectedGb = 0;

            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    string pname = proc.ProcessName;
                    if (pname.StartsWith("python", StringComparison.OrdinalIgnoreCase) ||
                        pname.Contains("torch", StringComparison.OrdinalIgnoreCase) ||
                        pname.Contains("accelerate", StringComparison.OrdinalIgnoreCase) ||
                        pname.Contains("llamafactory", StringComparison.OrdinalIgnoreCase) ||
                        pname.Contains("kohya", StringComparison.OrdinalIgnoreCase))
                    {
                        long commitBytes = Math.Max(proc.PrivateMemorySize64, proc.WorkingSet64);
                        if (commitBytes >= HeavyTrainingThresholdBytes)
                        {
                            detectedName = $"{pname}.exe (PID {proc.Id})";
                            detectedGb = commitBytes / (1024.0 * 1024.0 * 1024.0);
                            break;
                        }
                    }
                }
                catch { }
                finally
                {
                    proc.Dispose();
                }
            }

            if (detectedName != null)
            {
                // Preserve the user's configured Minimal AI Policy (e.g., 1B Model Only vs 0 MB VRAM Lock)
                var updated = s with
                {
                    MinimalModeEnabled = true
                };
                _appSettings.Save(updated);
                SyncMinimalModeCheckboxesFromSettings();
                ApplyMinimalModeState(unloadDisallowedModels: true);
                string policyLabel = updated.GetEffectiveMinimalAiPolicy() switch
                {
                    MinimalAiModelPolicy.Small1BOnly => "1B Model Only (14B unloaded)",
                    MinimalAiModelPolicy.AllowAll => "Custom Minimal Profile",
                    _ => "0 MB GPU VRAM Lock"
                };
                _sentinelCoordinator?.EmitMinimalModeLifecycleTrace(
                    "⚡ SMART TRAINING GUARD AUTO-ENABLED MINIMAL MODE",
                    $"Detected heavy model training runtime {detectedName} using {detectedGb:F1} GB RAM -> Activated Minimal Mode ({policyLabel}).");
                StatusText.Text = $"⚡ Smart Training Guard: Auto-enabled Minimal Mode ({policyLabel}) because {detectedName} is using {detectedGb:F1} GB RAM.";
            }
        }
        catch { }
    }
}
