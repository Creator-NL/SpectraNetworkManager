using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Core.Localization;
using SpectraNetworkManager.Platform.Windows;
using SpectraNetworkManager.Platform.Windows.Security;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private SentinelSettingsStore _sentinelSettingsStore = null!;
    private BehaviorBaselineStore _sentinelBaselineStore = null!;
    private SentinelAiRouter _sentinelAiRouter = null!;
    private CommitMemoryAnomalyScanner _commitMemoryScanner = null!;
    private ProcessSuspendController _suspendController = null!;
    private SentinelCoordinator _sentinelCoordinator = null!;
    private readonly Queue<SentinelDecisionRecord> _sentinelPromptQueue = new();
    private SentinelDecisionRecord? _currentSentinelPrompt;
    private bool _suppressSentinelUiEvents;

    public ObservableCollection<SentinelDecisionRecord> SentinelDecisions { get; } = new();
    public ObservableCollection<SentinelBaselineRow> SentinelBaselines { get; } = new();

    private void InitAutonomousSentinel()
    {
        _sentinelSettingsStore = new SentinelSettingsStore();
        _sentinelBaselineStore = new BehaviorBaselineStore();
        try { _sentinelBaselineStore.PruneSyntheticPidNoise(); } catch { }
        _commitMemoryScanner = new CommitMemoryAnomalyScanner();
        _suspendController = new ProcessSuspendController();

        var aiBackend = new SpectraGravityAiBackend(_aiCoordinator.Ollama);
        _sentinelAiRouter = new SentinelAiRouter(aiBackend);

        // Ensure first-run Sentinel AI model / sleep defaults stay aligned with AppSettings,
        // and migrate legacy 2h/12-app thresholds to real multi-day/week maturity (168h / 60 apps).
        var s = _sentinelSettingsStore.Settings;
        if (!File.Exists(EngineStoragePaths.SentinelSettingsPath))
        {
            s = s with
            {
                FastTriageModel = _appSettings.Settings.GatekeeperModel,
                DeepSpecialistModel = _appSettings.Settings.OllamaModel,
                SleepTimeoutMinutes = _appSettings.Settings.SpectraGravitySleepTimeoutMinutes,
                MultiModelEscalationEnabled = true,
                LearningRecommendedHours = 168,
                LearningRecommendedPrograms = 60
            };
            _sentinelSettingsStore.Save(s);
        }
        else if (s.LearningRecommendedHours <= 2 && s.LearningRecommendedPrograms <= 12)
        {
            s = s with
            {
                LearningRecommendedHours = 168,
                LearningRecommendedPrograms = 60
            };
            _sentinelSettingsStore.Save(s);
        }

        _sentinelCoordinator = new SentinelCoordinator(
            _sentinelSettingsStore,
            _sentinelBaselineStore,
            _sentinelAiRouter,
            _processResolver,
            _hashCache,
            _commitMemoryScanner,
            _suspendController,
            _rules,
            _enforcer,
            new TcpConnectionTerminator(),
            _quarantineManager,
            sensor: null,
            recentConnsProvider: () => Array.Empty<ConnectionHistoryRecord>(),
            localSocketsProvider: () => _localInventory.GetLocalInventory().OpenPorts);

        _sentinelCoordinator.UpdatePersonaContext(
            LocalizationManager.IsDutch ? "Nederlands" : "English",
            _appSettings.Settings.AiPromptPersona,
            _appSettings.Settings.AiCustomPersonaPrompt);

        _sentinelCoordinator.DecisionRecorded += record =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                if (record.ActionTaken is SentinelActionKind.SuspendFirstAndAsk or SentinelActionKind.QuarantineAndFreeze)
                {
                    AddAlert(DateTimeOffset.Now, $"🤖 SENTINEL [{record.ActionBadge}]: {record.ProcessName} (Risk {record.FinalRiskScore}/100) — {record.Summary}");
                    RefreshQuarantineVault();
                    RefreshProgramRows();
                }
                else if (record.ActionTaken == SentinelActionKind.AskUserQuestion)
                {
                    AddAlert(DateTimeOffset.Now, $"❓ SENTINEL QUESTION: {record.ProcessName} (Risk {record.FinalRiskScore}/100) — {record.QuestionForUser ?? record.Summary}");
                }

                RefreshSentinelUi();
            }));
        };

        _sentinelCoordinator.UserPromptRequired += record =>
        {
            Dispatcher.BeginInvoke(new Action(() => EnqueueSentinelPrompt(record)));
        };

        _sentinelCoordinator.CircuitBreakerTripped += reason =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                AddAlert(DateTimeOffset.Now, $"🛑 SENTINEL CIRCUIT BREAKER: {reason}");
                PlayPromptSoundIfEnabled();
                RefreshSentinelUi();
            }));
        };

        _sentinelCoordinator.StatusChanged += msg =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                StatusText.Text = msg;
                RefreshSentinelUi();
            }));
        };

        _sentinelCoordinator.ConsoleTraceEmitted += entry =>
        {
            Dispatcher.BeginInvoke(new Action(() => AppendSentinelConsoleTrace(entry)));
        };

        _sentinelConsoleVramTimer = new System.Windows.Threading.DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(4)
        };
        _sentinelConsoleVramTimer.Tick += (_, _) =>
        {
            if (IsVisible && WindowState != WindowState.Minimized && ThreatHuntingTab?.IsChecked == true && HuntSubTabSentinel?.IsChecked == true)
                UpdateSentinelConsoleVramText();
        };
        _sentinelConsoleVramTimer.Start();
        Closed += (_, _) =>
        {
            _sentinelConsoleVramTimer?.Stop();
            try { _sentinelConsoleWindow?.Close(); } catch { }
        };

        // Respect OFF-by-default and explicit AutoStartOnLaunch opt-in on cold launch,
        // while preserving active Sentinel mode across in-session User <-> Admin elevation restarts (--restart-from=).
        bool isElevationRestart = IsElevationSwitchRestart();
        var active = _sentinelSettingsStore.Settings;
        if (active.Mode != SentinelProtectionMode.Off && !active.AutoStartOnLaunch && !isElevationRestart)
        {
            _sentinelSettingsStore.Save(active with { Mode = SentinelProtectionMode.Off });
        }

        PopulateSentinelControls();
        ReplaySentinelConsole();
        if (_sentinelSettingsStore.Settings.Mode != SentinelProtectionMode.Off &&
            (_sentinelSettingsStore.Settings.AutoStartOnLaunch || isElevationRestart))
        {
            _sentinelCoordinator.Start();
        }
        RefreshSentinelUi();
    }

    private static bool IsElevationSwitchRestart()
    {
        try
        {
            return Environment.GetCommandLineArgs()
                .Any(a => a.StartsWith("--restart-from=", StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    private void WireSentinelToastHandlers()
    {
        if (_promptToast == null) return;

        _promptToast.SentinelAllowAndTrustRequested += async dec =>
        {
            var (ok, msg) = await _sentinelCoordinator.AllowAndTrustDecisionAsync(dec);
            _ = Dispatcher.BeginInvoke(new Action(() =>
            {
                StatusText.Text = msg;
                if (ok)
                {
                    RefreshQuarantineVault();
                    RefreshProgramRows();
                }
                _currentSentinelPrompt = null;
                ShowNextSentinelOrNetworkPrompt();
                RefreshSentinelUi();
            }));
        };

        _promptToast.SentinelQuarantineOrBlockRequested += async dec =>
        {
            var (_, msg) = await _sentinelCoordinator.QuarantineAndStopDecisionAsync(dec);
            _ = Dispatcher.BeginInvoke(new Action(() =>
            {
                StatusText.Text = msg;
                RefreshQuarantineVault();
                RefreshProgramRows();
                _currentSentinelPrompt = null;
                ShowNextSentinelOrNetworkPrompt();
                RefreshSentinelUi();
            }));
        };

        _promptToast.SentinelDismissRequested += _ =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                _currentSentinelPrompt = null;
                ShowNextSentinelOrNetworkPrompt();
            }));
        };

        _promptToast.SentinelInspectRequested += dec =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                Show();
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
                Focus();

                ThreatHuntingTab.IsChecked = true;
                OnViewChanged(this, new RoutedEventArgs());
                HuntSubTabSentinel.IsChecked = true;
                RefreshSentinelUi();

                var match = SentinelDecisions.FirstOrDefault(d => d.Id == dec.Id) ?? SentinelDecisions.FirstOrDefault();
                if (match != null)
                {
                    SentinelDecisionsGrid.SelectedItem = match;
                    SentinelDecisionsGrid.ScrollIntoView(match);
                }
            }));
        };

        _promptToast.SentinelInvestigateAiRequested += dec =>
        {
            Dispatcher.BeginInvoke(new Action(() =>
            {
                Show();
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
                Focus();
                _promptToast?.Hide();

                LaunchAiInvestigation(dec.Pid, dec.ExecutablePath, dec.ProcessName);
                StatusText.Text = $"✨ Escalated Sentinel target {dec.ProcessName} (PID {dec.Pid}) to Spectra AI for deep forensic investigation.";
            }));
        };
    }

    private void DisposeAutonomousSentinel()
    {
        try { _sentinelCoordinator?.Dispose(); } catch { }
        try { _sentinelAiRouter?.Dispose(); } catch { }
    }

    private void SyncSentinelFromAppSettings()
    {
        if (_sentinelCoordinator == null) return;
        var s = _sentinelSettingsStore.Settings with
        {
            FastTriageModel = _appSettings.Settings.GatekeeperModel,
            DeepSpecialistModel = _appSettings.Settings.OllamaModel,
            SleepTimeoutMinutes = _appSettings.Settings.SpectraGravitySleepTimeoutMinutes
        };
        _sentinelCoordinator.ApplySettings(s);
        PopulateSentinelControls();
        RefreshSentinelUi();
    }

    private void PopulateSentinelControls()
    {
        if (SentinelModeCombo == null) return;
        _suppressSentinelUiEvents = true;
        try
        {
            var s = _sentinelSettingsStore.Settings;

            SentinelModeCombo.Items.Clear();
            var modes = new (SentinelProtectionMode Mode, string Label)[]
            {
                (SentinelProtectionMode.Off, "⏻ Off — Disabled (Do Not Auto-Start)"),
                (SentinelProtectionMode.MonitorOnly, "👁 View Only — Watch & Log (Like Normal Mode)"),
                (SentinelProtectionMode.Learning, "🧠 Learn Mode — Silent Software Study (0% User, 0 Popups)"),
                (SentinelProtectionMode.AskMode, "❓ Ask Mode — Ask Before Action (Like Firewall Ask)"),
                (SentinelProtectionMode.AssistedGuardian, "🛡️ Assisted Guardian — AI Triage & Prompt"),
                (SentinelProtectionMode.Autonomous, "🤖 100% Autonomous — Suspend & Freeze Threats")
            };
            ComboBoxItem? selMode = null;
            foreach (var m in modes)
            {
                var item = new ComboBoxItem { Content = m.Label, Tag = m.Mode };
                SentinelModeCombo.Items.Add(item);
                if (m.Mode == s.Mode) selMode = item;
            }
            SentinelModeCombo.SelectedItem = selMode ?? SentinelModeCombo.Items[0];

            // Discover models
            var models = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var disk in OllamaClient.DiscoverDiskGgufModels())
            {
                if (!string.IsNullOrWhiteSpace(disk.Name) && seen.Add(disk.Name))
                    models.Add(disk.Name);
            }
            foreach (var preset in new[]
            {
                "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf",
                "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf",
                "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
                "Qwen2.5-14B-Instruct-Q6_K.gguf",
                "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf"
            })
            {
                if (seen.Add(preset)) models.Add(preset);
            }

            SentinelFastModelCombo.ItemsSource = models;
            SentinelFastModelCombo.Text = s.FastTriageModel;
            SentinelDeepModelCombo.ItemsSource = models;
            SentinelDeepModelCombo.Text = s.DeepSpecialistModel;

            SentinelSleepCombo.Items.Clear();
            var sleeps = new (string Label, int Min)[]
            {
                ("1 min", 1),
                ("2 min", 2),
                ("5 min", 5),
                ("10 min", 10),
                ("15 min", 15),
                ("30 min", 30),
                ("Always On", 0)
            };
            ComboBoxItem? selSleep = null;
            foreach (var sl in sleeps)
            {
                var it = new ComboBoxItem { Content = sl.Label, Tag = sl.Min };
                SentinelSleepCombo.Items.Add(it);
                if (sl.Min == s.SleepTimeoutMinutes) selSleep = it;
            }
            SentinelSleepCombo.SelectedItem = selSleep ?? SentinelSleepCombo.Items[2];

            SentinelMultiModelCheck.IsChecked = s.MultiModelEscalationEnabled;
            SentinelProcessSensorCheck.IsChecked = s.MonitorBackgroundProcessStarts;
            SentinelStartupWatchCheck.IsChecked = s.MonitorStartupChanges;
            SentinelCommitRwxCheck.IsChecked = s.MonitorCommitMemoryAnomalies;
            if (SentinelAutoStartCheck != null)
                SentinelAutoStartCheck.IsChecked = s.AutoStartOnLaunch;
        }
        finally
        {
            _suppressSentinelUiEvents = false;
        }
    }

    private void RefreshSentinelUi()
    {
        if (_sentinelCoordinator == null || SentinelModeKpi == null) return;

        var status = _sentinelCoordinator.GetStatusSnapshot();
        var prevId = (SentinelDecisionsGrid?.SelectedItem as SentinelDecisionRecord)?.Id;

        var recent = _sentinelBaselineStore.GetRecentDecisions(200);
        SentinelDecisions.Clear();
        foreach (var d in recent)
        {
            SentinelDecisions.Add(d);
        }
        if (prevId != null && SentinelDecisionsGrid != null)
        {
            SentinelDecisionsGrid.SelectedItem = SentinelDecisions.FirstOrDefault(r => r.Id == prevId);
        }

        var baselines = _sentinelBaselineStore.GetAllBaselines(250);
        SentinelBaselines.Clear();
        foreach (var b in baselines)
        {
            SentinelBaselines.Add(new SentinelBaselineRow(b));
        }

        // KPI Badges & Header Badge
        string kpiLabel = status.Mode switch
        {
            SentinelProtectionMode.Off => "Sentinel: OFF",
            SentinelProtectionMode.Autonomous => "Sentinel: 100% AUTONOMOUS",
            SentinelProtectionMode.AssistedGuardian => "Sentinel: GUARDIAN",
            SentinelProtectionMode.AskMode => "Sentinel: ASK MODE",
            SentinelProtectionMode.Learning => $"Sentinel: LEARN {status.Readiness.ReadinessPercent:F0}%",
            _ => "Sentinel: VIEW ONLY"
        };
        var kpiBrush = status.Mode switch
        {
            SentinelProtectionMode.Off => (Brush)FindResource("Muted"),
            SentinelProtectionMode.Autonomous => (Brush)FindResource("Cyan"),
            SentinelProtectionMode.AssistedGuardian or SentinelProtectionMode.AskMode => (Brush)FindResource("Amber"),
            SentinelProtectionMode.Learning => (Brush)FindResource("Green"),
            _ => (Brush)FindResource("Cyan")
        };

        SentinelModeKpi.Text = kpiLabel;
        SentinelModeKpi.Foreground = kpiBrush;
        if (SentinelModeKpiBorder != null)
        {
            SentinelModeKpiBorder.BorderBrush = status.Mode == SentinelProtectionMode.Off
                ? (Brush)FindResource("Line")
                : kpiBrush;
        }
        if (SentinelHeaderBadgeText != null)
        {
            SentinelHeaderBadgeText.Text = status.Mode switch
            {
                SentinelProtectionMode.Off => "🤖 SENTINEL: OFF",
                SentinelProtectionMode.MonitorOnly => "🤖 SENTINEL: VIEW",
                SentinelProtectionMode.Learning => $"🤖 SENTINEL: LEARN {status.Readiness.ReadinessPercent:F0}%",
                SentinelProtectionMode.AskMode => "🤖 SENTINEL: ASK",
                SentinelProtectionMode.AssistedGuardian => "🤖 SENTINEL: GUARDIAN",
                SentinelProtectionMode.Autonomous => "🤖 SENTINEL: AUTO",
                _ => "🤖 SENTINEL: OFF"
            };
            SentinelHeaderBadgeText.Foreground = kpiBrush;
        }
        if (SentinelHeaderBadge != null)
        {
            SentinelHeaderBadge.BorderBrush = status.Mode == SentinelProtectionMode.Off
                ? (Brush)FindResource("Line")
                : kpiBrush;
            SentinelHeaderBadge.ToolTip = status.Mode == SentinelProtectionMode.Learning
                ? "Sentinel Learn Mode (100% silent, software-only study, 0% user tracking, 0 popups). Click to inspect 📚 Learned Knowledge & Review!"
                : "Shows Autonomous Sentinel state (OFF by default). Click to open Sentinel modes & controls.";
        }

        int suspendedNow = _suspendController.GetSuspendedProcesses().Count;
        SentinelFrozenKpi.Text = $"Frozen: {suspendedNow}";

        if (SentinelReadinessBar != null)
            SentinelReadinessBar.Value = status.Readiness.ReadinessPercent;
        if (SentinelBaselineStatusText != null)
            SentinelBaselineStatusText.Text = status.Readiness.SummaryMessage;
        if (SentinelMetricsSummaryText != null)
            SentinelMetricsSummaryText.Text = $"Inspected: {status.TotalEventsInspected} • 1B: {status.TotalFastAiTriages} • 14B: {status.TotalDeepAiEscalations} • Delayed Alerts: {status.TotalDelayedAlerts}";

        UpdateSentinelConsoleVramText(status);

        if (SentinelBreakerBanner != null)
        {
            SentinelBreakerBanner.Visibility = status.CircuitBreakerTripped ? Visibility.Visible : Visibility.Collapsed;
            if (status.CircuitBreakerTripped)
                SentinelBreakerText.Text = status.CircuitBreakerReason ?? "Safety Circuit Breaker tripped.";
        }

        if (HuntSubTabLearned?.IsChecked == true)
        {
            RefreshLearnedKnowledgeUi();
        }
    }

    private void EnqueueSentinelPrompt(SentinelDecisionRecord record)
    {
        if (record == null) return;
        if (_currentSentinelPrompt?.Id == record.Id) return;

        if (_askCurrent == null && _currentSentinelPrompt == null)
        {
            _currentSentinelPrompt = record;
            if (_appSettings.Settings.InteractiveToastsEnabled)
            {
                _promptToast?.DisplaySentinelPrompt(record, _sentinelPromptQueue.Count);
            }
            else if (Visibility != Visibility.Visible || WindowState == WindowState.Minimized || !IsActive)
            {
                _trayIcon?.ShowBalloonTip(4500, $"Spectra Sentinel: {record.ActionBadge}",
                    $"{record.ProcessName} (Risk {record.FinalRiskScore}/100): {record.QuestionForUser ?? record.Summary}",
                    System.Windows.Forms.ToolTipIcon.Warning);
            }
            PlayPromptSoundIfEnabled();
        }
        else
        {
            _sentinelPromptQueue.Enqueue(record);
        }
    }

    private void ShowNextSentinelOrNetworkPrompt()
    {
        if (_askCurrent != null)
        {
            ShowNextAsk();
            return;
        }

        if (_sentinelPromptQueue.TryDequeue(out var next))
        {
            _currentSentinelPrompt = next;
            if (_appSettings.Settings.InteractiveToastsEnabled)
                _promptToast?.DisplaySentinelPrompt(next, _sentinelPromptQueue.Count);
        }
        else
        {
            _promptToast?.Hide();
        }
    }

    private void OnSentinelModeSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSentinelUiEvents || _sentinelCoordinator == null) return;
        if (SentinelModeCombo.SelectedItem is not ComboBoxItem item || item.Tag is not SentinelProtectionMode targetMode)
            return;

        var current = _sentinelSettingsStore.Settings;
        if (targetMode == current.Mode) return;

        bool bypassWarning = current.ForceBypassLearningWarning;
        if (targetMode == SentinelProtectionMode.Autonomous)
        {
            var readiness = _sentinelBaselineStore.GetReadiness(current.LearningRecommendedPrograms, current.LearningRecommendedHours);
            if (!readiness.IsBaselineMature && !current.ForceBypassLearningWarning)
            {
                var res = System.Windows.MessageBox.Show(
                    this,
                    $"Behavioral baseline is still maturing:\n{readiness.SummaryMessage}\n\n" +
                    "On a fresh install, running Learning Phase first helps Spectra Sentinel learn your normal apps, scripts, and memory footprint so it avoids false-positive suspensions.\n\n" +
                    "• YES = Switch to Recommended Learning Mode (Safe)\n" +
                    "• NO  = Force-Enable 100% Autonomous Protection immediately (Immutable OS Shield + Circuit Breaker stay active)\n" +
                    "• CANCEL = Keep current protection mode",
                    "Fresh Baseline — Learning Phase Recommended",
                    MessageBoxButton.YesNoCancel,
                    MessageBoxImage.Warning,
                    MessageBoxResult.Yes);

                if (res == MessageBoxResult.Cancel)
                {
                    PopulateSentinelControls();
                    return;
                }
                if (res == MessageBoxResult.Yes)
                {
                    targetMode = SentinelProtectionMode.Learning;
                }
                else
                {
                    bypassWarning = true;
                }
            }
        }

        bool nextAutoStart = targetMode == SentinelProtectionMode.Off
            ? false
            : (current.Mode == SentinelProtectionMode.Off || current.AutoStartOnLaunch);

        var updated = current with
        {
            Mode = targetMode,
            AutoStartOnLaunch = nextAutoStart,
            ForceBypassLearningWarning = bypassWarning
        };
        _sentinelCoordinator.ApplySettings(updated);
        PopulateSentinelControls();
        RefreshSentinelUi();
    }

    private void OnSentinelConfigChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressSentinelUiEvents || _sentinelCoordinator == null) return;
        var current = _sentinelSettingsStore.Settings;
        var updated = current with
        {
            MultiModelEscalationEnabled = SentinelMultiModelCheck.IsChecked == true,
            MonitorBackgroundProcessStarts = SentinelProcessSensorCheck.IsChecked == true,
            MonitorStartupChanges = SentinelStartupWatchCheck.IsChecked == true,
            MonitorCommitMemoryAnomalies = SentinelCommitRwxCheck.IsChecked == true,
            AutoStartOnLaunch = SentinelAutoStartCheck?.IsChecked == true
        };
        _sentinelCoordinator.ApplySettings(updated);
        RefreshSentinelUi();
    }

    private void OnSentinelModelSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSentinelUiEvents || _sentinelCoordinator == null) return;

        static string ReadComboModel(System.Windows.Controls.ComboBox combo, string fallback)
        {
            if (combo.SelectedItem is string selected && !string.IsNullOrWhiteSpace(selected))
                return selected.Trim();
            return !string.IsNullOrWhiteSpace(combo.Text) ? combo.Text.Trim() : fallback;
        }

        string fast = ReadComboModel(SentinelFastModelCombo, _sentinelSettingsStore.Settings.FastTriageModel);
        string deep = ReadComboModel(SentinelDeepModelCombo, _sentinelSettingsStore.Settings.DeepSpecialistModel);

        _sentinelCoordinator.ApplySettings(_sentinelSettingsStore.Settings with
        {
            FastTriageModel = fast,
            DeepSpecialistModel = deep
        });

        _appSettings.Save(_appSettings.Settings with
        {
            GatekeeperModel = fast,
            OllamaModel = deep
        });
    }

    private void OnSentinelSleepComboChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSentinelUiEvents || _sentinelCoordinator == null) return;
        if (SentinelSleepCombo.SelectedItem is not ComboBoxItem item || item.Tag is not int minutes) return;

        _sentinelCoordinator.ApplySettings(_sentinelSettingsStore.Settings with
        {
            SleepTimeoutMinutes = minutes
        });

        _appSettings.Save(_appSettings.Settings with
        {
            SpectraGravitySleepTimeoutMinutes = minutes
        });
        PopulateAiSleepCombo(minutes);
    }

    private async void OnSentinelSleepNowClick(object sender, RoutedEventArgs e)
    {
        SentinelSleepNowBtn.IsEnabled = false;
        try
        {
            bool ok = await _sentinelAiRouter.ForceSleepNowAsync();
            StatusText.Text = ok
                ? "Spectra AI models unloaded from GPU VRAM (Sleep mode active)."
                : "SpectraGravity AI server has no loaded model or is offline.";
            await CheckOllamaStatusAsync();
        }
        finally
        {
            SentinelSleepNowBtn.IsEnabled = true;
        }
    }

    private async void OnSentinelAuditRunningClick(object sender, RoutedEventArgs e)
    {
        SentinelAuditRunningBtn.IsEnabled = false;
        StatusText.Text = "Spectra Sentinel: Running CommitManager RWX X-Ray + AI sweep on active background processes...";
        try
        {
            int scanned = 0;
            var targets = Process.GetProcesses()
                .Where(p =>
                {
                    try { return p.Id > 4 && p.Id != Environment.ProcessId; }
                    catch { return false; }
                })
                .Take(16)
                .ToList();

            foreach (var proc in targets)
            {
                int pid = 0;
                string name = string.Empty;
                try
                {
                    pid = proc.Id;
                    name = proc.ProcessName + ".exe";
                }
                catch { }
                finally { proc.Dispose(); }

                if (pid <= 4) continue;
                var info = _processResolver.Resolve(pid);
                // Prioritize non-OS or unsigned/unfamiliar processes during bulk audit
                var trigger = new SentinelTriggerEvent
                {
                    ObservedAtUtc = DateTimeOffset.UtcNow,
                    TriggerKind = SentinelTriggerKind.ManualAudit,
                    Pid = pid,
                    ParentPid = info.ParentPid,
                    ProcessName = info.Name ?? name,
                    ParentName = info.ParentName,
                    ExecutablePath = info.Path,
                    CommandLine = info.CommandLine,
                    IsBackgroundSession = true
                };
                await _sentinelCoordinator.EvaluateTriggerNowAsync(trigger);
                scanned++;
            }

            RefreshSentinelUi();
            StatusText.Text = $"Spectra Sentinel completed manual RWX & AI sweep of {scanned} running processes.";
        }
        catch (Exception ex)
        {
            Error("Sentinel audit failed", ex);
        }
        finally
        {
            SentinelAuditRunningBtn.IsEnabled = true;
        }
    }

    private void OnSentinelResetBreakerClick(object sender, RoutedEventArgs e)
    {
        _sentinelCoordinator.ResetCircuitBreaker();
        RefreshSentinelUi();
    }

    private System.Windows.Threading.DispatcherTimer? _sentinelConsoleVramTimer;
    private SentinelAiConsoleWindow? _sentinelConsoleWindow;

    private void UpdateSentinelConsoleVramText(SentinelStatusSnapshot? snapshot = null)
    {
        if (SentinelConsoleVramText == null || _sentinelCoordinator == null) return;
        snapshot ??= _sentinelCoordinator.GetStatusSnapshot();
        SentinelConsoleVramText.Text = SentinelAiConsoleFormatter.FormatVramStatus(snapshot, _sentinelCoordinator.AiRouter);
        SentinelConsoleVramText.Foreground = _sentinelCoordinator.AiRouter.IsModelSleeping
            ? (Brush)FindResource("Green")
            : (Brush)FindResource("Amber");
    }

    private void ReplaySentinelConsole()
    {
        if (SentinelAiConsoleBox == null || _sentinelCoordinator == null) return;
        bool showSkips = SentinelConsoleShowSkipsCheck?.IsChecked == true;
        bool showRaw = SentinelConsoleRawCheck?.IsChecked == true;
        SentinelAiConsoleBox.Text = SentinelAiConsoleFormatter.BuildReplayText(
            _sentinelCoordinator.GetRecentConsoleTraces(200),
            showSkips,
            showRaw);
        if (SentinelConsoleAutoScrollCheck?.IsChecked == true)
            SentinelAiConsoleBox.ScrollToEnd();
    }

    private void AppendSentinelConsoleTrace(SentinelConsoleEntry entry)
    {
        if (SentinelAiConsoleBox == null) return;
        if (!SentinelAiConsoleFormatter.ShouldDisplay(entry, SentinelConsoleShowSkipsCheck?.IsChecked == true))
            return;

        string formatted = SentinelAiConsoleFormatter.FormatEntry(entry, SentinelConsoleRawCheck?.IsChecked == true);
        SentinelAiConsoleFormatter.AppendFormattedText(
            SentinelAiConsoleBox,
            formatted,
            SentinelConsoleAutoScrollCheck?.IsChecked == true);
        UpdateSentinelConsoleVramText();
    }

    private void OnSentinelConsoleFilterChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        ReplaySentinelConsole();
    }

    private async void OnSentinelSleepGpuClick(object sender, RoutedEventArgs e)
    {
        if (_sentinelCoordinator == null) return;
        bool unloaded = await _sentinelCoordinator.AiRouter.ForceSleepNowAsync();
        UpdateSentinelConsoleVramText();
        StatusText.Text = unloaded
            ? "Spectra AI model unloaded cleanly into idle sleep (0 MB Sentinel VRAM)."
            : "SpectraGravity AI is offline or already unloaded.";
    }

    private void OnSentinelConsoleCopyClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (SentinelAiConsoleBox != null && !string.IsNullOrEmpty(SentinelAiConsoleBox.Text))
            {
                System.Windows.Clipboard.SetText(SentinelAiConsoleBox.Text);
                StatusText.Text = "Copied live AI Thinking Console log to clipboard.";
            }
        }
        catch { }
    }

    private void OnSentinelConsoleClearClick(object sender, RoutedEventArgs e)
    {
        SentinelAiConsoleBox?.Clear();
    }

    private void OnSentinelPopOutConsoleClick(object sender, RoutedEventArgs e)
    {
        if (_sentinelCoordinator == null) return;
        if (_sentinelConsoleWindow != null)
        {
            try
            {
                if (_sentinelConsoleWindow.WindowState == WindowState.Minimized)
                    _sentinelConsoleWindow.WindowState = WindowState.Normal;
                _sentinelConsoleWindow.Activate();
                return;
            }
            catch
            {
                _sentinelConsoleWindow = null;
            }
        }

        _sentinelConsoleWindow = new SentinelAiConsoleWindow(_sentinelCoordinator)
        {
            Owner = this
        };
        _sentinelConsoleWindow.Closed += (_, _) => _sentinelConsoleWindow = null;
        _sentinelConsoleWindow.Show();
    }

    private void OnSentinelClearClick(object sender, RoutedEventArgs e)
    {
        _sentinelBaselineStore.ClearDecisions();
        RefreshSentinelUi();
        StatusText.Text = "Cleared Sentinel decision feed (learned baselines preserved).";
    }

    private void OnSentinelDecisionSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;

        SentinelInspectorTitleText.Text = $"{d.ProcessName} (PID {d.Pid}) — {d.ActionBadge}";
        SentinelInspectorRiskText.Text = $"{d.FinalRiskScore}/100 ({d.DelayedBadge})";
        SentinelInspectorRiskText.Foreground = d.FinalRiskScore >= 70
            ? (Brush)FindResource("Magenta")
            : (d.FinalRiskScore >= 45 ? (Brush)FindResource("Amber") : (Brush)FindResource("Cyan"));

        var lines = new List<string>();
        if (!string.IsNullOrWhiteSpace(d.QuestionForUser))
            lines.Add($"QUESTION: {d.QuestionForUser}");
        if (!string.IsNullOrWhiteSpace(d.CommandLine))
            lines.Add($"CMD: {d.CommandLine}");
        if (d.MemorySnapshot != null)
            lines.Add($"COMMIT/MEMORY X-RAY: {d.MemorySnapshot.FormatSummary()}");
        if (d.BaselineDriftReasons.Count > 0)
            lines.Add($"DRIFT: {string.Join(" | ", d.BaselineDriftReasons)}");
        lines.Add($"REASONING: {d.Reasoning}");
        SentinelInspectorDetailText.Text = string.Join("\n", lines);
    }

    private async void OnSentinelAllowAndTrustClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;
        var (_, msg) = await _sentinelCoordinator.AllowAndTrustDecisionAsync(d);
        StatusText.Text = msg;
        RefreshQuarantineVault();
        RefreshProgramRows();
        RefreshSentinelUi();
    }

    private async void OnSentinelResumePidClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;
        var (_, msg) = await _sentinelCoordinator.ResumeSuspendedDecisionAsync(d);
        StatusText.Text = msg;
        RefreshSentinelUi();
    }

    private async void OnSentinelBlockNetClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;
        var (_, msg) = await _sentinelCoordinator.BlockNetworkDecisionAsync(d);
        StatusText.Text = msg;
        RefreshProgramRows();
        RefreshSentinelUi();
    }

    private async void OnSentinelQuarantineClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;
        var (_, msg) = await _sentinelCoordinator.QuarantineAndStopDecisionAsync(d);
        StatusText.Text = msg;
        RefreshQuarantineVault();
        RefreshProgramRows();
        RefreshSentinelUi();
    }

    private void OnSentinelOpenInCommitManagerClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is SentinelDecisionRecord d)
        {
            LaunchSpectraCommitManager(d.Pid > 0 ? d.Pid : null, d.ProcessName);
            return;
        }
        LaunchSpectraCommitManager(null, null);
    }

    private void OnSentinelInspectAiClick(object sender, RoutedEventArgs e)
    {
        if (SentinelDecisionsGrid.SelectedItem is not SentinelDecisionRecord d) return;
        LaunchAiInvestigation(d.Pid, d.ExecutablePath, d.ProcessName);
    }

    private void OnBaselineTrustClick(object sender, RoutedEventArgs e)
    {
        if (SentinelBaselinesGrid.SelectedItem is not SentinelBaselineRow row) return;
        _sentinelBaselineStore.SetTrustState(row.Record.ExecutablePath, row.Record.ProcessName, BaselineTrustState.UserTrusted);
        RefreshSentinelUi();
        StatusText.Text = $"Marked '{row.ProcessName}' as Trusted in Behavioral Baseline.";
    }

    private void OnBaselineFlagClick(object sender, RoutedEventArgs e)
    {
        if (SentinelBaselinesGrid.SelectedItem is not SentinelBaselineRow row) return;
        _sentinelBaselineStore.SetTrustState(row.Record.ExecutablePath, row.Record.ProcessName, BaselineTrustState.UserFlagged);
        RefreshSentinelUi();
        StatusText.Text = $"Flagged '{row.ProcessName}' as Suspicious in Behavioral Baseline.";
    }

    private void OnBaselineOpenLearnedClick(object sender, RoutedEventArgs e)
    {
        string? targetKey = (SentinelBaselinesGrid?.SelectedItem as SentinelBaselineRow)?.Record.ProgramKey;
        NavigateToSectionFromTour("LearnedKnowledge");
        if (!string.IsNullOrWhiteSpace(targetKey))
        {
            ApplyLearnedFilter(targetKey);
        }
    }

    private void OnBaselineResetClick(object sender, RoutedEventArgs e)
    {
        if (SentinelBaselinesGrid.SelectedItem is not SentinelBaselineRow row) return;
        ResetBaselineWithPrompt(row.Record.ProgramKey, row.ProcessName);
    }

    private void OnBaselineDeleteClick(object sender, RoutedEventArgs e)
    {
        if (SentinelBaselinesGrid.SelectedItem is not SentinelBaselineRow row) return;
        DeleteBaselineWithPrompt(row.Record.ProgramKey, row.ProcessName);
    }

    // ---- Quick Start Guide & Interactive Section Tour Handlers -----------------------------

    private SectionTourWindow? _sectionTourWindow;

    private void OnSentinelHeaderBadgeClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_sentinelSettingsStore?.Settings.Mode == SentinelProtectionMode.Learning)
        {
            NavigateToSectionFromTour("LearnedKnowledge");
            return;
        }
        NavigateToSectionFromTour("Sentinel");
    }

    private void OnSentinelLearnBadgeClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        NavigateToSectionFromTour("LearnedKnowledge");
    }

    private void OnSentinelModesTourClick(object sender, RoutedEventArgs e)
    {
        ShowSectionTour("Sentinel");
    }

    private void OnOpenQuickStartClick(object sender, RoutedEventArgs e)
    {
        ShowQuickStartGuide();
    }

    private void OnOpenQuickStartFromSettingsClick(object sender, RoutedEventArgs e)
    {
        if (SettingsPopup != null)
        {
            SettingsPopup.IsOpen = false;
        }
        ShowQuickStartGuide();
    }

    private void OnOpenSectionTourClick(object sender, RoutedEventArgs e)
    {
        ShowSectionTour(GetCurrentTourSectionKey());
    }

    private void ShowQuickStartGuideOnFirstRunIfNeeded()
    {
        if (_appSettings.Settings.QuickStartDontShowAgain) return;
        if (IsElevationSwitchRestart()) return;
        if (Visibility != Visibility.Visible) return;

        Dispatcher.BeginInvoke(
            new Action(() => ShowQuickStartGuide(isAutomaticStartupPopup: true)),
            System.Windows.Threading.DispatcherPriority.ApplicationIdle);
    }

    private void ShowQuickStartGuide() => ShowQuickStartGuide(isAutomaticStartupPopup: false);

    private void ShowQuickStartGuide(bool isAutomaticStartupPopup)
    {
        if (_sentinelCoordinator == null) return;

        var s = _sentinelSettingsStore.Settings;
        var guide = new QuickStartGuideWindow(
            s.Mode,
            s.AutoStartOnLaunch,
            _appSettings.Settings.QuickStartDontShowAgain,
            isAutomaticStartupPopup: isAutomaticStartupPopup)
        {
            Owner = this
        };
        guide.ShowDialog();

        // Always persist the user's "Never show again" preference even if they closed with X
        if (guide.DontShowAgain != _appSettings.Settings.QuickStartDontShowAgain)
        {
            _appSettings.Save(_appSettings.Settings with
            {
                QuickStartDontShowAgain = guide.DontShowAgain
            });
        }

        if (guide.ModeApplyRequested)
        {
            var updated = _sentinelSettingsStore.Settings with
            {
                Mode = guide.ChosenSentinelMode,
                AutoStartOnLaunch = guide.ChosenAutoStart
            };
            _sentinelCoordinator.ApplySettings(updated);
            PopulateSentinelControls();
            RefreshSentinelUi();
        }

        if (!string.IsNullOrWhiteSpace(guide.NavigateSectionKey))
        {
            NavigateToSectionFromTour(guide.NavigateSectionKey);
        }

        if (guide.OpenTourAfterClose)
        {
            ShowSectionTour(GetCurrentTourSectionKey());
        }
    }

    private void ShowSectionTour(string sectionKey)
    {
        if (_sectionTourWindow != null && _sectionTourWindow.IsLoaded)
        {
            _sectionTourWindow.SelectSection(sectionKey);
            if (_sectionTourWindow.WindowState == WindowState.Minimized)
                _sectionTourWindow.WindowState = WindowState.Normal;
            _sectionTourWindow.Activate();
            return;
        }

        _sectionTourWindow = new SectionTourWindow(
            sectionKey,
            NavigateToSectionFromTour,
            ShowQuickStartGuide)
        {
            Owner = this
        };
        _sectionTourWindow.Closed += (_, _) => _sectionTourWindow = null;
        _sectionTourWindow.Show();
    }

    private string GetCurrentTourSectionKey()
    {
        if (ThreatHuntingTab?.IsChecked == true)
        {
            if (HuntSubTabLearned?.IsChecked == true) return "LearnedKnowledge";
            return HuntSubTabSentinel?.IsChecked == true ? "Sentinel" : "ThreatHunting";
        }
        if (ProgramsTab?.IsChecked == true)
        {
            if (ProgramsSubTabControlledInstall?.IsChecked == true) return "ControlledInstall";
            if (ProgramsSubTabControlledUninstall?.IsChecked == true) return "ControlledUninstall";
            return ProgramsSubTabStartup?.IsChecked == true ? "Startup" : "Programs";
        }
        if (RulesTab?.IsChecked == true)
        {
            if (RulesSubTabQuarantine?.IsChecked == true) return "Quarantine";
            if (RulesSubTabBlocks?.IsChecked == true) return "Blocks";
            return "Rules";
        }
        if (TvMobileTab?.IsChecked == true) return "TvMobile";
        if (BrowserGuardTab?.IsChecked == true) return "BrowserGuard";
        if (AiTab?.IsChecked == true) return "Ai";
        if (SysMonTab?.IsChecked == true) return "SysMon";
        if (StrictTab?.IsChecked == true) return "Strict";
        if (DnsTab?.IsChecked == true) return "Dns";
        if (ConnectionsSubTabTraffic?.IsChecked == true) return "Traffic";
        if (ConnectionsSubTabScanner?.IsChecked == true) return "Scanner";
        if (ConnectionsSubTabPackets?.IsChecked == true) return "Packets";
        return "Connections";
    }

    private void NavigateToSectionFromTour(string sectionKey)
    {
        switch (sectionKey)
        {
            case "Sentinel":
                ThreatHuntingTab.IsChecked = true;
                HuntSubTabSentinel.IsChecked = true;
                RefreshSentinelUi();
                break;
            case "LearnedKnowledge":
                ThreatHuntingTab.IsChecked = true;
                HuntSubTabLearned.IsChecked = true;
                RefreshSentinelUi();
                RefreshLearnedKnowledgeUi();
                break;
            case "ThreatHunting":
                ThreatHuntingTab.IsChecked = true;
                if (HuntSubTabSentinel.IsChecked == true || HuntSubTabLearned.IsChecked == true)
                    HuntSubTabBeacons.IsChecked = true;
                break;
            case "Programs":
                ProgramsTab.IsChecked = true;
                if (ProgramsSubTabActive != null) ProgramsSubTabActive.IsChecked = true;
                break;
            case "Startup":
                ProgramsTab.IsChecked = true;
                if (ProgramsSubTabStartup != null) ProgramsSubTabStartup.IsChecked = true;
                RefreshStartupItems();
                break;
            case "ControlledInstall":
                ProgramsTab.IsChecked = true;
                if (ProgramsSubTabControlledInstall != null) ProgramsSubTabControlledInstall.IsChecked = true;
                break;
            case "ControlledUninstall":
                ProgramsTab.IsChecked = true;
                if (ProgramsSubTabControlledUninstall != null) ProgramsSubTabControlledUninstall.IsChecked = true;
                break;
            case "Traffic":
                ConnectionsTab.IsChecked = true;
                if (ConnectionsSubTabTraffic != null) ConnectionsSubTabTraffic.IsChecked = true;
                break;
            case "Scanner":
                ConnectionsTab.IsChecked = true;
                if (ConnectionsSubTabScanner != null) ConnectionsSubTabScanner.IsChecked = true;
                InitScannerTargetSubnet();
                break;
            case "Packets":
                ConnectionsTab.IsChecked = true;
                if (ConnectionsSubTabPackets != null) ConnectionsSubTabPackets.IsChecked = true;
                break;
            case "TvMobile": TvMobileTab.IsChecked = true; break;
            case "BrowserGuard": BrowserGuardTab.IsChecked = true; break;
            case "Ai": AiTab.IsChecked = true; break;
            case "SysMon": SysMonTab.IsChecked = true; break;
            case "Rules":
                RulesTab.IsChecked = true;
                if (RulesSubTabActive != null) RulesSubTabActive.IsChecked = true;
                break;
            case "Quarantine":
                RulesTab.IsChecked = true;
                if (RulesSubTabQuarantine != null) RulesSubTabQuarantine.IsChecked = true;
                RefreshQuarantineVault();
                break;
            case "Strict": StrictTab.IsChecked = true; break;
            case "Dns": DnsTab.IsChecked = true; break;
            case "Blocks":
                RulesTab.IsChecked = true;
                if (RulesSubTabBlocks != null) RulesSubTabBlocks.IsChecked = true;
                break;
            default:
                ConnectionsTab.IsChecked = true;
                if (ConnectionsSubTabActive != null) ConnectionsSubTabActive.IsChecked = true;
                break;
        }
    }
}

public sealed class SentinelBaselineRow
{
    public BehaviorBaselineRecord Record { get; }
    public SentinelBaselineRow(BehaviorBaselineRecord record) => Record = record;

    public string ProcessName => Record.ProcessName;
    public long ObservationCount => Record.ObservationCount;
    public string TrustDisplay => Record.TrustState switch
    {
        BaselineTrustState.UserTrusted => "✔ Trusted",
        BaselineTrustState.UserFlagged => "⚠ Flagged",
        _ => "Learned"
    };
    public string SignerDisplay => !string.IsNullOrWhiteSpace(Record.Publisher)
        ? Record.Publisher
        : Record.SignatureStatus.ToString();
    public string PeakCommitDisplay => $"{Record.PeakPrivateCommitMb:F0} MB";
    public string ParentsDisplay => Record.KnownParentNames.Count > 0
        ? string.Join(", ", Record.KnownParentNames.Take(4))
        : "(none recorded)";
}
