using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.ControlledInstall;
using SpectraNetworkManager.Core.ControlledUninstall;
using SpectraNetworkManager.Platform.Windows;
using SpectraNetworkManager.Platform.Windows.ControlledUninstall;
using Clipboard = System.Windows.Clipboard;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private ControlledUninstallStore? _controlledUninstallStore;
    private ControlledUninstallSessionMonitor? _controlledUninstallMonitor;
    private InstalledProgramEntry? _selectedUninstallTarget;
    private UninstallFootprintPreview? _activeUninstallFootprint;
    private ControlledUninstallManifest? _selectedUninstallManifest;

    private readonly ObservableCollection<CuInstalledAppRow> _cuInstalledApps = new();
    private readonly ObservableCollection<CuHistorySummaryRow> _cuHistorySummaries = new();
    private readonly ObservableCollection<CuCandidateRow> _cuCandidateRows = new();
    private readonly ObservableCollection<CuBlockedAttemptRow> _cuBlockedRows = new();
    private readonly ObservableCollection<CiProcessRow> _cuProcessRows = new();
    private readonly ObservableCollection<CuVaultFileRow> _cuVaultRows = new();
    private readonly List<string> _cuLiveLogs = new();

    private ICollectionView? _cuInstalledView;
    private ICollectionView? _cuHistoryView;
    private ICollectionView? _cuCandidatesView;
    private bool _cuInstalledLoadedOnce;

    private void InitControlledUninstallUi()
    {
        _controlledUninstallStore = new ControlledUninstallStore();
        _controlledInstallStore ??= new ControlledInstallStore();
        _controlledUninstallMonitor = new ControlledUninstallSessionMonitor(
            _processResolver,
            _controlledUninstallStore,
            _controlledInstallStore);

        // Crash-recovery self-healing on startup: ensure no leftover Air-Gap Blackout or Temp IFEO locks remain!
        if (_isAdmin)
        {
            var (recovered, summary) = UninstallAirGapController.TryRecoverOrphanedAirGapAndLocks(_controlledUninstallStore);
            if (recovered && !string.IsNullOrWhiteSpace(summary))
            {
                RotatingFileLogger.LogInfo($"Controlled Uninstall startup recovery: {summary}");
            }
        }

        if (_blockLog is NativeWfpBlockEventSubscriber nativeWfp)
        {
            nativeWfp.BlockDetected += OnWfpBlockDetectedForControlledUninstall;
        }

        _controlledUninstallMonitor.ProgressUpdated += progress =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (CuLiveSessionBanner != null && _controlledUninstallMonitor.IsSessionActive)
                {
                    CuLiveSessionBanner.Visibility = Visibility.Visible;
                }
                if (CuLiveStatusText != null)
                {
                    CuLiveStatusText.Text = progress.AirGapActive
                        ? $"🛡️ AIR-GAP ACTIVE — {progress.StatusText}"
                        : (progress.ActiveProcesses > 0 ? $"🟢 {progress.StatusText}" : $"🏁 {progress.StatusText}");
                    CuLiveStatusText.Foreground = (Brush)FindResource(progress.AirGapActive ? "Magenta" : (progress.ActiveProcesses > 0 ? "Green" : "Cyan"));
                }
                if (CuAirGapTimerText != null)
                {
                    if (progress.AirGapActive && progress.AirGapTimeRemaining is TimeSpan rem)
                    {
                        CuAirGapTimerText.Visibility = Visibility.Visible;
                        CuAirGapTimerText.Text = $"⏱️ Auto-Restore in {rem:mm\\:ss}";
                        if (CuExtendAirGapBtn != null) CuExtendAirGapBtn.Visibility = Visibility.Visible;
                        if (CuRestoreNetNowBtn != null) CuRestoreNetNowBtn.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        CuAirGapTimerText.Visibility = Visibility.Collapsed;
                        if (CuExtendAirGapBtn != null) CuExtendAirGapBtn.Visibility = Visibility.Collapsed;
                        if (CuRestoreNetNowBtn != null) CuRestoreNetNowBtn.Visibility = Visibility.Collapsed;
                    }
                }
                if (CuLiveStatsText != null)
                {
                    CuLiveStatsText.Text = string.Format(
                        CultureInfo.InvariantCulture,
                        "Processes: {0} ({1} active)  •  🚫 Blocked Phone-Homes: {2}  •  File Events: {3}",
                        progress.TrackedProcesses,
                        progress.ActiveProcesses,
                        progress.BlockedPhoneHomeAttempts,
                        progress.FileEventsObserved);
                }
            });
        };

        _controlledUninstallMonitor.LiveEventLogged += line =>
        {
            Dispatcher.BeginInvoke(() => AppendControlledUninstallLiveLog(line));
        };

        _controlledUninstallMonitor.VendorUninstallerExited += (pid, code) =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = $"🏁 Uninstaller (PID {pid}) finished. Click '⏹ Finish & Scan Leftovers' to restore network and inspect leftovers.";
            });
        };

        _controlledUninstallMonitor.AirGapAutoRestored += msg =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = msg;
                UpdateStrictUi();
            });
        };

        CuInstalledAppsGrid.ItemsSource = _cuInstalledApps;
        CuHistoryGrid.ItemsSource = _cuHistorySummaries;
        CuCandidatesGrid.ItemsSource = _cuCandidateRows;
        CuBlockedGrid.ItemsSource = _cuBlockedRows;
        CuProcessesGrid.ItemsSource = _cuProcessRows;
        CuVaultGrid.ItemsSource = _cuVaultRows;

        _cuInstalledView = CollectionViewSource.GetDefaultView(_cuInstalledApps);
        _cuInstalledView.Filter = FilterCuInstalledApp;

        _cuHistoryView = CollectionViewSource.GetDefaultView(_cuHistorySummaries);
        _cuHistoryView.Filter = FilterCuHistorySummary;

        _cuCandidatesView = CollectionViewSource.GetDefaultView(_cuCandidateRows);
        _cuCandidatesView.Filter = FilterCuCandidateItem;

        RefreshControlledUninstallHistory();
    }

    private void DisposeControlledUninstall()
    {
        try
        {
            if (_blockLog is NativeWfpBlockEventSubscriber nativeWfp)
            {
                nativeWfp.BlockDetected -= OnWfpBlockDetectedForControlledUninstall;
            }
            _controlledUninstallMonitor?.Dispose();
        }
        catch { }
    }

    private void OnWfpBlockDetectedForControlledUninstall(BlockEvent ev)
    {
        if (_controlledUninstallMonitor == null || !_controlledUninstallMonitor.IsSessionActive)
            return;

        _controlledUninstallMonitor.RecordBlockedFirewallEvent(ev, ipStr =>
        {
            if (_resolvedDomainByIp.TryGetValue(ipStr, out string? domain) && !string.IsNullOrWhiteSpace(domain))
                return domain;
            return null;
        });
    }

    private void RecordControlledUninstallConnections(IReadOnlyList<ConnectionView> connections)
    {
        if (_controlledUninstallMonitor == null || !_controlledUninstallMonitor.IsSessionActive || connections.Count == 0)
            return;

        _controlledUninstallMonitor.RecordObservedConnections(connections, ip =>
        {
            string ipStr = ip.ToString();
            if (_resolvedDomainByIp.TryGetValue(ipStr, out string? domain) && !string.IsNullOrWhiteSpace(domain))
                return domain;
            return _dns.Request(ip);
        });
    }

    private void AppendControlledUninstallLiveLog(string line)
    {
        _cuLiveLogs.Add(line);
        if (_cuLiveLogs.Count > 150) _cuLiveLogs.RemoveAt(0);
        if (CuLiveLogBox != null)
        {
            CuLiveLogBox.Text = string.Join(Environment.NewLine, _cuLiveLogs);
            CuLiveLogBox.ScrollToEnd();
        }
    }

    private ControlledUninstallGuardrails ReadControlledUninstallGuardrailsFromUi()
    {
        var mode = UninstallIsolationMode.FullAirGapBlackout;
        if (CuIsolationModeCombo?.SelectedItem is ComboBoxItem modeItem && modeItem.Tag is string tag)
        {
            mode = tag switch
            {
                "AppTreeFirewallCage" => UninstallIsolationMode.AppTreeFirewallCage,
                "ZeroExecutionBruteForce" => UninstallIsolationMode.ZeroExecutionBruteForce,
                "MonitorOnlyNoNetworkBlock" => UninstallIsolationMode.MonitorOnlyNoNetworkBlock,
                _ => UninstallIsolationMode.FullAirGapBlackout
            };
        }

        int timeoutMin = 5;
        if (CuAirGapTimeoutCombo?.SelectedItem is ComboBoxItem tItem &&
            tItem.Tag is string tStr &&
            int.TryParse(tStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedMin))
        {
            timeoutMin = Math.Clamp(parsedMin, 1, 30);
        }

        return new ControlledUninstallGuardrails
        {
            IsolationMode = mode,
            AirGapTimeoutMinutes = timeoutMin,
            PreKillProcessesAndSockets = CuPreKillCheck?.IsChecked == true,
            TempAntiRespawnIfeoLock = CuTempIfeoCheck?.IsChecked == true,
            CreateSystemRestorePoint = CuRestorePointCheck?.IsChecked == true,
            BackupLeftoversToVault = CuBackupVaultCheck?.IsChecked == true
        };
    }

    private void UpdateControlledUninstallSessionButtons(bool active)
    {
        if (CuStartUninstallBtn != null) CuStartUninstallBtn.IsEnabled = !active;
        if (CuPickFolderBtn != null) CuPickFolderBtn.IsEnabled = !active;
        if (CuPickProcessBtn != null) CuPickProcessBtn.IsEnabled = !active;
        if (CuEscalateBruteForceBtn != null) CuEscalateBruteForceBtn.IsEnabled = active;
        if (CuFinishBtn != null) CuFinishBtn.IsEnabled = active;
        if (CuCancelBtn != null) CuCancelBtn.IsEnabled = active;
        if (CuLiveSessionBanner != null)
        {
            CuLiveSessionBanner.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private async Task EnsureControlledUninstallAppsLoadedAsync(bool forceRefresh = false)
    {
        if (_cuInstalledLoadedOnce && !forceRefresh) return;
        _cuInstalledLoadedOnce = true;

        if (CuRefreshAppsBtn != null) CuRefreshAppsBtn.IsEnabled = false;
        StatusText.Text = "🔍 Scanning installed Windows programs and running processes...";

        try
        {
            var list = await Task.Run(() =>
                InstalledProgramScanner.ScanInstalledPrograms(_controlledInstallStore, null, _processResolver));

            _cuInstalledApps.Clear();
            foreach (var app in list)
            {
                _cuInstalledApps.Add(new CuInstalledAppRow(app));
            }
            _cuInstalledView?.Refresh();
            StatusText.Text = $"🧹 Controlled Uninstall catalog ready: {_cuInstalledApps.Count} installed programs indexed.";
        }
        catch (Exception ex)
        {
            Error("Installed program scan failed", ex);
        }
        finally
        {
            if (CuRefreshAppsBtn != null) CuRefreshAppsBtn.IsEnabled = true;
        }
    }

    private void RefreshControlledUninstallHistory()
    {
        if (_controlledUninstallStore == null) return;
        string? keepId = (_selectedUninstallManifest?.Id) ?? (CuHistoryGrid?.SelectedItem as CuHistorySummaryRow)?.Id;
        var summaries = _controlledUninstallStore.ListSummaries();
        _cuHistorySummaries.Clear();
        foreach (var s in summaries)
        {
            _cuHistorySummaries.Add(new CuHistorySummaryRow(s));
        }
        _cuHistoryView?.Refresh();

        if (!string.IsNullOrEmpty(keepId))
        {
            var match = _cuHistorySummaries.FirstOrDefault(x => x.Id == keepId);
            if (match != null && CuHistoryGrid != null) CuHistoryGrid.SelectedItem = match;
        }
    }

    private async void OnCuRefreshAppsClick(object sender, RoutedEventArgs e)
    {
        await EnsureControlledUninstallAppsLoadedAsync(forceRefresh: true);
    }

    private void OnCuLeftModeChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        bool historySelected = CuLeftTabHistory?.IsChecked == true;
        if (CuInstalledAppsGrid != null) CuInstalledAppsGrid.Visibility = historySelected ? Visibility.Collapsed : Visibility.Visible;
        if (CuHistoryGrid != null) CuHistoryGrid.Visibility = historySelected ? Visibility.Visible : Visibility.Collapsed;
        if (historySelected) RefreshControlledUninstallHistory();
    }

    private void OnCuSearchFilterChanged(object sender, TextChangedEventArgs e)
    {
        _cuInstalledView?.Refresh();
        _cuHistoryView?.Refresh();
    }

    private void OnCuDetailSearchChanged(object sender, TextChangedEventArgs e)
    {
        _cuCandidatesView?.Refresh();
    }

    private bool FilterCuInstalledApp(object obj)
    {
        if (obj is not CuInstalledAppRow r) return false;
        string q = CuSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;
        return r.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.InstallLocation.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterCuHistorySummary(object obj)
    {
        if (obj is not CuHistorySummaryRow r) return false;
        string q = CuSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;
        return r.AppName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private bool FilterCuCandidateItem(object obj)
    {
        if (obj is not CuCandidateRow r) return false;
        string q = CuDetailSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;
        return r.TargetPath.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.Reason.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.KindDisplay.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.ValueOrServiceName.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private async void OnCuInstalledAppSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (CuInstalledAppsGrid?.SelectedItem is not CuInstalledAppRow row) return;
        await LoadUninstallTargetFootprintAsync(row.Entry);
    }

    private void OnCuHistorySelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_controlledUninstallStore == null || CuHistoryGrid?.SelectedItem is not CuHistorySummaryRow row) return;
        var manifest = _controlledUninstallStore.Load(row.Id);
        if (manifest != null)
        {
            DisplayUninstallManifest(manifest);
        }
    }

    private async Task LoadUninstallTargetFootprintAsync(InstalledProgramEntry entry)
    {
        _selectedUninstallTarget = entry;
        _selectedUninstallManifest = null;
        StatusText.Text = $"🔍 Scanning pre-uninstall footprint for '{entry.DisplayName}'...";

        try
        {
            var preview = await Task.Run(() =>
                InstalledProgramScanner.ScanFootprint(entry, _controlledInstallStore, null, _processResolver));

            _activeUninstallFootprint = preview;
            CuPlaceholder.Visibility = Visibility.Collapsed;
            CuDetailsPanel.Visibility = Visibility.Visible;

            CuDetailTitleText.Text = $"{entry.DisplayName} {(string.IsNullOrWhiteSpace(entry.DisplayVersion) ? string.Empty : "v" + entry.DisplayVersion)}";
            CuDetailMetaText.Text =
                $"Publisher: {(string.IsNullOrWhiteSpace(entry.Publisher) ? "Unknown" : entry.Publisher)}  •  " +
                $"Running Procs: {preview.RunningProcesses.Count}  •  " +
                $"Files/Folders: {preview.FileAndFolderCount}  •  " +
                $"Services/Drivers/Tasks: {preview.PersistenceItemCount}  •  " +
                $"Registry: {preview.RegistryItemCount}";

            string cmdPreview = !string.IsNullOrWhiteSpace(entry.UninstallString)
                ? entry.UninstallString
                : (!string.IsNullOrWhiteSpace(entry.QuietUninstallString) ? entry.QuietUninstallString : "(No UninstallString — use Brute-Force / Zero-Execution Removal)");
            CuDetailCmdText.Text = $"Install Folder: {(string.IsNullOrWhiteSpace(entry.InstallLocation) ? "(Not specified)" : entry.InstallLocation)}   |   Uninstaller: {cmdPreview}";

            _cuCandidateRows.Clear();
            foreach (var c in preview.Candidates) _cuCandidateRows.Add(new CuCandidateRow(c));

            _cuBlockedRows.Clear();
            foreach (var a in preview.ActiveConnections) _cuBlockedRows.Add(new CuBlockedAttemptRow(a));

            _cuProcessRows.Clear();
            foreach (var p in preview.RunningProcesses) _cuProcessRows.Add(new CiProcessRow(p));

            _cuVaultRows.Clear();

            CuTabTargets.Content = $"🧹 Footprint & Leftovers ({_cuCandidateRows.Count})";
            CuTabBlocked.Content = $"🚫 Blocked Phone-Homes ({_cuBlockedRows.Count})";
            CuTabProcesses.Content = $"🌳 Processes ({_cuProcessRows.Count})";
            CuTabVault.Content = "📦 Backup Vault (0)";

            CuSummaryBox.Text = BuildPreUninstallFootprintSummary(preview);
            CuRestoreBackupBtn.IsEnabled = false;
            CuDeleteHistoryBtn.IsEnabled = false;
            CuExportHtmlBtn.IsEnabled = false;
            CuExportJsonBtn.IsEnabled = false;
            CuTabTargets.IsChecked = true;
            UpdateCuDetailTabVisibility();
            StatusText.Text = $"🔍 Pre-uninstall footprint ready for '{entry.DisplayName}' ({preview.Candidates.Count} items mapped).";
        }
        catch (Exception ex)
        {
            Error("Footprint scan failed", ex);
        }
    }

    private void DisplayUninstallManifest(ControlledUninstallManifest m)
    {
        _selectedUninstallManifest = m;
        _activeUninstallFootprint = null;
        CuPlaceholder.Visibility = Visibility.Collapsed;
        CuDetailsPanel.Visibility = Visibility.Visible;

        CuDetailTitleText.Text = $"📜 {m.AppName} {(string.IsNullOrWhiteSpace(m.AppVersion) ? string.Empty : "v" + m.AppVersion)}";
        CuDetailMetaText.Text =
            $"Isolation: {m.Guardrails.IsolationMode}  •  " +
            $"🚫 Blocked Phone-Homes: {m.BlockedNetworkAttempts.Count}  •  " +
            $"Removed: {m.FilesRemovedCount + m.DirectoriesRemovedCount} files/dirs, {m.RegistryRemovedCount} reg, {m.PersistenceRemovedCount} svc/tasks  •  " +
            $"⏳ Reboot Queue: {m.PendingRebootDeletions.Count}";
        CuDetailCmdText.Text = $"Install Folder: {(string.IsNullOrWhiteSpace(m.InstallLocation) ? "(Unknown)" : m.InstallLocation)}   |   Completed: {m.CompletedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}";

        _cuCandidateRows.Clear();
        foreach (var c in m.LeftoverCandidates) _cuCandidateRows.Add(new CuCandidateRow(c));

        _cuBlockedRows.Clear();
        foreach (var a in m.BlockedNetworkAttempts) _cuBlockedRows.Add(new CuBlockedAttemptRow(a));

        _cuProcessRows.Clear();
        foreach (var p in m.SpawnedProcesses) _cuProcessRows.Add(new CiProcessRow(p));

        _cuVaultRows.Clear();
        foreach (var b in m.BackedUpFiles) _cuVaultRows.Add(new CuVaultFileRow(b));

        CuTabTargets.Content = $"🧹 Leftovers ({_cuCandidateRows.Count})";
        CuTabBlocked.Content = $"🚫 Blocked Phone-Homes ({_cuBlockedRows.Count})";
        CuTabProcesses.Content = $"🌳 Process Tree ({_cuProcessRows.Count})";
        CuTabVault.Content = $"📦 Backup Vault ({_cuVaultRows.Count})";

        CuSummaryBox.Text = BuildCompletedUninstallSummaryText(m);
        CuRestoreBackupBtn.IsEnabled = m.BackedUpFiles.Count > 0;
        CuDeleteHistoryBtn.IsEnabled = true;
        CuExportHtmlBtn.IsEnabled = true;
        CuExportJsonBtn.IsEnabled = true;

        if (m.BlockedNetworkAttempts.Count > 0 && m.LeftoverCandidates.All(c => c.Status != "Pending"))
        {
            CuTabBlocked.IsChecked = true;
        }
        else
        {
            CuTabTargets.IsChecked = true;
        }
        UpdateCuDetailTabVisibility();
    }

    private void OnCuDetailTabChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        UpdateCuDetailTabVisibility();
    }

    private void UpdateCuDetailTabVisibility()
    {
        if (CuCandidatesPanel == null) return;
        CuCandidatesPanel.Visibility = CuTabTargets?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        CuBlockedGrid.Visibility = CuTabBlocked?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        CuProcessesGrid.Visibility = CuTabProcesses?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        CuVaultGrid.Visibility = CuTabVault?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        CuSummaryBox.Visibility = CuTabSummary?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnCuSelectHighConfClick(object sender, RoutedEventArgs e)
    {
        foreach (var r in _cuCandidateRows) r.Selected = r.IsHighConfidence;
        CuCandidatesGrid.Items.Refresh();
    }

    private void OnCuSelectAllClick(object sender, RoutedEventArgs e)
    {
        foreach (var r in _cuCandidateRows) r.Selected = true;
        CuCandidatesGrid.Items.Refresh();
    }

    private void OnCuSelectNoneClick(object sender, RoutedEventArgs e)
    {
        foreach (var r in _cuCandidateRows) r.Selected = false;
        CuCandidatesGrid.Items.Refresh();
    }

    private async void OnCuPickManualTargetClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Any Executable (.exe) Inside the Application Folder to Remove",
            Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;

        var target = InstalledProgramScanner.BuildManualTargetEntry(dlg.FileName);
        await LoadUninstallTargetFootprintAsync(target);
    }

    private async void OnCuPickRunningProcessClick(object sender, RoutedEventArgs e)
    {
        int? pid = PromptSelectRunningProcessDialog();
        if (pid is not int p || p <= 4) return;

        var info = _processResolver.Resolve(p);
        if (string.IsNullOrWhiteSpace(info.Path) || !File.Exists(info.Path))
        {
            Info($"Could not resolve an executable path on disk for PID {p}.");
            return;
        }

        var target = InstalledProgramScanner.BuildManualTargetEntry(info.Path, p);
        await LoadUninstallTargetFootprintAsync(target);
    }

    private async void OnCuStartUninstallClick(object sender, RoutedEventArgs e)
    {
        if (_controlledUninstallMonitor == null) return;
        if (_selectedUninstallTarget == null)
        {
            Info("Select an installed program on the left (or click '📁 Target Folder/.exe...' / '🔗 Target Process...') first.");
            return;
        }

        var guardrails = ReadControlledUninstallGuardrailsFromUi();
        if ((guardrails.IsolationMode is UninstallIsolationMode.FullAirGapBlackout or UninstallIsolationMode.AppTreeFirewallCage
             || guardrails.TempAntiRespawnIfeoLock
             || guardrails.CreateSystemRestorePoint) && !_isAdmin)
        {
            Info("Zero-Internet Air-Gap Blackout, Firewall Caging, and Anti-Respawn IFEO Lock require Administrator mode.\n\nClick the 'ADMINISTRATOR' switch in the top-right header first so SpectraNetworkManager can block 100% of outbound network packets during uninstall.");
            return;
        }

        if (guardrails.IsolationMode == UninstallIsolationMode.FullAirGapBlackout)
        {
            var confirm = MessageBox.Show(
                this,
                $"Start Controlled Uninstall of '{_selectedUninstallTarget.DisplayName}' with 🛡️ FULL AIR-GAP BLACKOUT?\n\n" +
                $"• ALL outbound internet traffic on this PC will be temporarily blocked (0 packets can escape — even from %TEMP% helpers, services, or browser survey links).\n" +
                $"• Every blocked phone-home attempt will be logged red-handed.\n" +
                $"• Auto-Restore safety timer: {guardrails.AirGapTimeoutMinutes} minutes (extendable anytime, and restored immediately when you click Finish or Restore Network).\n\n" +
                "Proceed?",
                "Confirm Full Air-Gap Controlled Uninstall",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;
        }

        await ExecuteControlledUninstallStartAsync(_selectedUninstallTarget, guardrails);
    }

    private async void OnCuBruteForceDirectClick(object sender, RoutedEventArgs e)
    {
        if (_controlledUninstallMonitor == null) return;
        if (_selectedUninstallTarget == null)
        {
            Info("Select a target program first.");
            return;
        }

        var confirm = MessageBox.Show(
            this,
            $"Run 🚫 ZERO-EXECUTION BRUTE-FORCE REMOVAL for '{_selectedUninstallTarget.DisplayName}'?\n\n" +
            "• The vendor's uninstaller will NOT be executed at all (0 vendor code runs).\n" +
            "• Spectra will terminate all running processes & active sockets of this app, then let you review and sweep all files, folders, services, drivers, tasks, startup items, and Registry keys.\n\n" +
            "Continue?",
            "Confirm Zero-Execution Brute-Force Scan",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var baseGuardrails = ReadControlledUninstallGuardrailsFromUi();
        var bruteGuardrails = baseGuardrails with
        {
            IsolationMode = UninstallIsolationMode.ZeroExecutionBruteForce,
            PreKillProcessesAndSockets = true
        };

        await ExecuteControlledUninstallStartAsync(_selectedUninstallTarget, bruteGuardrails);
    }

    private async Task ExecuteControlledUninstallStartAsync(InstalledProgramEntry target, ControlledUninstallGuardrails guardrails)
    {
        if (_controlledUninstallMonitor == null) return;
        _cuLiveLogs.Clear();
        if (CuLiveLogBox != null) CuLiveLogBox.Clear();
        UpdateControlledUninstallSessionButtons(true);
        StatusText.Text = $"🧹 Starting Controlled Uninstall for '{target.DisplayName}' ({guardrails.IsolationMode})...";

        var (started, msg, immediateManifest) = await _controlledUninstallMonitor.StartUninstallSessionAsync(
            target,
            guardrails,
            preferQuietUninstall: CuQuietModeCheck?.IsChecked == true);

        if (!started)
        {
            UpdateControlledUninstallSessionButtons(false);
            StatusText.Text = msg;
            Info(msg);
            return;
        }

        if (immediateManifest != null)
        {
            // Zero-Execution Brute-Force completed its kill & scan synchronously!
            UpdateControlledUninstallSessionButtons(false);
            DisplayUninstallManifest(immediateManifest);
            RefreshControlledUninstallHistory();
            StatusText.Text = msg;
            return;
        }

        StatusText.Text = msg;
    }

    private void OnCuExtendAirGapClick(object sender, RoutedEventArgs e) =>
        _controlledUninstallMonitor?.ExtendAirGapMinutes(5);

    private void OnCuRestoreNetNowClick(object sender, RoutedEventArgs e)
    {
        _controlledUninstallMonitor?.RestoreNetworkNow();
        UpdateStrictUi();
        StatusText.Text = "🔓 Network connectivity restored cleanly.";
    }

    private async void OnCuEscalateBruteForceClick(object sender, RoutedEventArgs e)
    {
        if (_controlledUninstallMonitor == null || !_controlledUninstallMonitor.IsSessionActive) return;

        var confirm = MessageBox.Show(
            this,
            "Vendor uninstaller stuck or refusing to run offline?\n\n" +
            "Click Yes to forcefully terminate the uninstaller & app processes, restore network cleanly, and immediately scan every remaining file, service, driver, task, and Registry key for Brute-Force Sweep!",
            "Escalate to Brute-Force Surgical Removal",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        StatusText.Text = "💥 Escalating to Brute-Force Removal and scanning leftovers...";
        var manifest = await _controlledUninstallMonitor.EscalateToBruteForceAsync();
        UpdateControlledUninstallSessionButtons(false);
        UpdateStrictUi();

        if (manifest != null)
        {
            DisplayUninstallManifest(manifest);
            RefreshControlledUninstallHistory();
            StatusText.Text = $"💥 Brute-Force leftover scan ready ({manifest.LeftoverCandidates.Count} items found, {manifest.BlockedNetworkAttempts.Count} phone-home attempts blocked). Review and click '🧹 Sweep Selected Leftovers...'.";
        }
    }

    private async void OnCuFinishSessionClick(object sender, RoutedEventArgs e)
    {
        if (_controlledUninstallMonitor == null || !_controlledUninstallMonitor.IsSessionActive) return;
        CuFinishBtn.IsEnabled = false;
        StatusText.Text = "🔓 Restoring network and scanning for remaining leftovers...";

        var manifest = await _controlledUninstallMonitor.FinalizeSessionAsync();
        UpdateControlledUninstallSessionButtons(false);
        UpdateStrictUi();

        if (manifest != null)
        {
            DisplayUninstallManifest(manifest);
            RefreshControlledUninstallHistory();
            StatusText.Text = $"✅ Uninstall monitoring complete: {manifest.BlockedNetworkAttempts.Count} phone-home attempt(s) blocked, {manifest.LeftoverCandidates.Count} leftover item(s) found.";
        }
    }

    private void OnCuCancelSessionClick(object sender, RoutedEventArgs e)
    {
        _controlledUninstallMonitor?.CancelSession();
        UpdateControlledUninstallSessionButtons(false);
        UpdateStrictUi();
        StatusText.Text = "🔓 Controlled Uninstall cancelled and network/locks restored cleanly.";
    }

    private async void OnCuSweepSelectedClick(object sender, RoutedEventArgs e)
    {
        var selectedRows = _cuCandidateRows.Where(r => r.Selected && r.Model.Status != "Removed" && r.Model.Status != "Already Gone").ToList();
        if (selectedRows.Count == 0)
        {
            Info("No pending leftover items are checked. Tick the items you want to remove first.");
            return;
        }

        string appName = _selectedUninstallManifest?.AppName ?? _selectedUninstallTarget?.DisplayName ?? "Selected Program";
        bool backup = CuBackupVaultCheck?.IsChecked == true;
        int svcCount = selectedRows.Count(r => r.Model.Kind is UninstallSweepItemKind.WindowsService or UninstallSweepItemKind.KernelDriver or UninstallSweepItemKind.ScheduledTask or UninstallSweepItemKind.StartupEntry);
        int regCount = selectedRows.Count(r => r.Model.Kind is UninstallSweepItemKind.RegistryKey or UninstallSweepItemKind.RegistryValue);
        int fileCount = selectedRows.Count - svcCount - regCount;

        var confirm = MessageBox.Show(
            this,
            $"Sweep {selectedRows.Count} selected item(s) for '{appName}'?\n\n" +
            $"• Files / Folders / Shortcuts: {fileCount}\n" +
            $"• Services / Drivers / Tasks / Startup: {svcCount}\n" +
            $"• Registry Keys & Values: {regCount}\n" +
            $"• Reversible Backup Vault: {(backup ? "ON (files archived before delete)" : "OFF (permanent delete)")}\n\n" +
            "Protected Windows folders, core system services/drivers, and Spectra files are strictly protected and can never be deleted.\n\nProceed with Sweep?",
            "Confirm Deep Leftover Sweep",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        // Ensure we have a persisted manifest to record the sweep results + backup vault
        var manifest = _selectedUninstallManifest;
        if (manifest == null && _selectedUninstallTarget != null)
        {
            manifest = new ControlledUninstallManifest
            {
                AppName = _selectedUninstallTarget.DisplayName,
                AppVersion = _selectedUninstallTarget.DisplayVersion,
                Publisher = _selectedUninstallTarget.Publisher,
                InstallLocation = _selectedUninstallTarget.InstallLocation,
                RegistryUninstallKey = _selectedUninstallTarget.RegistryKeyPath,
                LinkedControlledInstallId = _selectedUninstallTarget.LinkedControlledInstallId,
                Guardrails = ReadControlledUninstallGuardrailsFromUi(),
                StartedAtUtc = DateTimeOffset.UtcNow,
                EscalatedToBruteForce = true,
                LeftoverCandidates = _cuCandidateRows.Select(r => r.Model).ToList()
            };
        }

        if (manifest == null) return;

        CuSweepSelectedBtn.IsEnabled = false;
        StatusText.Text = $"🧹 Sweeping {selectedRows.Count} leftover item(s) for '{appName}'...";

        try
        {
            // Kill any surviving processes of this app right before sweeping files so locks drop!
            if (_selectedUninstallTarget != null)
            {
                var liveFoot = await Task.Run(() => InstalledProgramScanner.ScanFootprint(_selectedUninstallTarget, _controlledInstallStore, null, _processResolver));
                foreach (var p in liveFoot.RunningProcesses)
                {
                    if (p.Pid > 4 && p.Pid != Environment.ProcessId) TcpConnectionTerminator.KillProcess(p.Pid);
                }
            }

            var sweep = await Task.Run(() =>
                DeepLeftoverSweeper.ExecuteSweepAsync(
                    manifest.Id,
                    selectedRows.Select(r => r.Model),
                    backup));

            manifest.FilesRemovedCount += sweep.FilesDeleted;
            manifest.DirectoriesRemovedCount += sweep.DirectoriesDeleted;
            manifest.RegistryRemovedCount += sweep.RegistryDeleted;
            manifest.PersistenceRemovedCount += sweep.PersistenceRemoved;
            foreach (string pr in sweep.PendingRebootPaths)
            {
                if (!manifest.PendingRebootDeletions.Contains(pr, StringComparer.OrdinalIgnoreCase))
                    manifest.PendingRebootDeletions.Add(pr);
            }
            manifest.BackedUpFiles.AddRange(sweep.BackedUpFiles);
            manifest.SweepErrors.AddRange(sweep.Errors);
            if (!string.IsNullOrWhiteSpace(sweep.BackupVaultDirectory))
                manifest.BackupVaultDirectory = sweep.BackupVaultDirectory;
            manifest.CompletedAtUtc = DateTimeOffset.UtcNow;

            _controlledUninstallStore?.Save(manifest);
            DisplayUninstallManifest(manifest);
            RefreshControlledUninstallHistory();
            CuCandidatesGrid.Items.Refresh();

            string rebootMsg = sweep.PendingRebootPaths.Count > 0
                ? $"\n• ⏳ {sweep.PendingRebootPaths.Count} locked file(s) scheduled for automatic Windows removal on next reboot."
                : string.Empty;
            string errMsg = sweep.Errors.Count > 0
                ? $"\n\nNotes ({sweep.Errors.Count}):\n" + string.Join("\n", sweep.Errors.Take(8))
                : string.Empty;

            StatusText.Text = $"✅ Deep Sweep complete for '{appName}': {sweep.FilesDeleted} files, {sweep.DirectoriesDeleted} dirs, {sweep.RegistryDeleted} reg, {sweep.PersistenceRemoved} svc/tasks removed.";
            Info($"Deep Leftover Sweep completed for '{appName}':\n\n" +
                 $"• Files/Shortcuts removed: {sweep.FilesDeleted}\n" +
                 $"• Directories removed: {sweep.DirectoriesDeleted}\n" +
                 $"• Registry keys/values removed: {sweep.RegistryDeleted}\n" +
                 $"• Services/Drivers/Tasks/Startup removed: {sweep.PersistenceRemoved}\n" +
                 $"• Files archived in Backup Vault: {sweep.BackedUpFiles.Count}" +
                 rebootMsg + errMsg);

            // Refresh installed apps catalog in background so removed app disappears cleanly
            _ = EnsureControlledUninstallAppsLoadedAsync(forceRefresh: true);
        }
        catch (Exception ex)
        {
            Error("Deep Leftover Sweep failed", ex);
        }
        finally
        {
            CuSweepSelectedBtn.IsEnabled = true;
        }
    }

    private void OnCuRestoreBackupClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedUninstallManifest;
        if (m == null || m.BackedUpFiles.Count == 0)
        {
            Info("No Reversible Backup Vault files are recorded for this uninstall.");
            return;
        }

        var confirm = MessageBox.Show(
            this,
            $"Restore all {m.BackedUpFiles.Count} archived file(s) for '{m.AppName}' back to their original locations?",
            "Restore From Reversible Backup Vault",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        var (restored, errors) = DeepLeftoverSweeper.RestoreBackedUpFiles(m.BackedUpFiles);
        StatusText.Text = $"⏪ Restored {restored}/{m.BackedUpFiles.Count} file(s) from Reversible Backup Vault.";
        Info($"Restored {restored} of {m.BackedUpFiles.Count} file(s)." +
             (errors.Count > 0 ? "\n\nNotes:\n" + string.Join("\n", errors.Take(8)) : string.Empty));
    }

    private void OnCuExportHtmlClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedUninstallManifest;
        if (m == null) return;
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Controlled Uninstall Forensic HTML Report",
            Filter = "HTML Report (*.html)|*.html",
            FileName = $"ControlledUninstall-{SanitizeUninstallFileName(m.AppName)}-{m.StartedAtUtc:yyyyMMdd-HHmm}.html"
        };
        if (dlg.ShowDialog(this) != true) return;
        File.WriteAllText(dlg.FileName, ControlledUninstallReportExporter.BuildHtmlReport(m));
        StatusText.Text = $"📄 Exported HTML uninstall report -> {dlg.FileName}";
    }

    private void OnCuExportJsonClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedUninstallManifest;
        if (m == null || _controlledUninstallStore == null) return;
        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Controlled Uninstall Forensic JSON Report",
            Filter = "JSON File (*.json)|*.json",
            FileName = $"ControlledUninstall-{SanitizeUninstallFileName(m.AppName)}-{m.StartedAtUtc:yyyyMMdd-HHmm}.json"
        };
        if (dlg.ShowDialog(this) != true) return;
        File.WriteAllText(dlg.FileName, _controlledUninstallStore.ExportJson(m));
        StatusText.Text = $"📋 Exported JSON uninstall report -> {dlg.FileName}";
    }

    private void OnCuDeleteHistoryClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedUninstallManifest;
        if (m == null || _controlledUninstallStore == null) return;

        var confirm = MessageBox.Show(
            this,
            $"Delete saved uninstall log for '{m.AppName}'?" +
            (!string.IsNullOrWhiteSpace(m.BackupVaultDirectory) ? "\n\nThis will also purge its Reversible Backup Vault archive from disk." : string.Empty),
            "Delete Uninstall Record",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        if (!string.IsNullOrWhiteSpace(m.BackupVaultDirectory))
            DeepLeftoverSweeper.PurgeBackupVault(m.BackupVaultDirectory);

        _controlledUninstallStore.Delete(m.Id);
        _selectedUninstallManifest = null;
        CuDetailsPanel.Visibility = Visibility.Collapsed;
        CuPlaceholder.Visibility = Visibility.Visible;
        RefreshControlledUninstallHistory();
        StatusText.Text = $"🗑️ Removed Controlled Uninstall record for '{m.AppName}'.";
    }

    private async void OnCuAuditAiClick(object sender, RoutedEventArgs e)
    {
        if (_selectedUninstallManifest == null && _activeUninstallFootprint == null)
        {
            Info("Select an app or completed Controlled Uninstall report first.");
            return;
        }

        string appName = _selectedUninstallManifest?.AppName ?? _activeUninstallFootprint!.Target.DisplayName;
        var sb = new StringBuilder();
        if (_selectedUninstallManifest != null)
        {
            var m = _selectedUninstallManifest;
            sb.AppendLine($"Audit this Controlled Uninstall forensic report for '{m.AppName}' (Publisher: {m.Publisher}, Mode: {m.Guardrails.IsolationMode}, Brute-Force: {m.EscalatedToBruteForce}):");
            sb.AppendLine($"- Blocked Phone-Home Attempts During Uninstall ({m.BlockedNetworkAttempts.Count}):");
            foreach (var b in m.BlockedNetworkAttempts.Take(15))
                sb.AppendLine($"  • {b.ProcessName} -> {b.RemoteEndpoint} ({b.HostnameOrDomain}) [{b.EnforcementAction}]");
            sb.AppendLine($"- Spawned Processes ({m.SpawnedProcesses.Count}):");
            foreach (var p in m.SpawnedProcesses.Take(15))
                sb.AppendLine($"  • {p.ProcessName} (PID {p.Pid}): {p.CommandLine}");
            sb.AppendLine($"- Leftover & Persistence Items ({m.LeftoverCandidates.Count}):");
            foreach (var c in m.LeftoverCandidates.Take(25))
                sb.AppendLine($"  • [{c.Kind}] ({c.Status}) {c.TargetPath} {c.ValueOrServiceName} — {c.Reason}");
        }
        else if (_activeUninstallFootprint != null)
        {
            var fp = _activeUninstallFootprint;
            sb.AppendLine($"Audit this PRE-UNINSTALL footprint for '{fp.Target.DisplayName}' (Publisher: {fp.Target.Publisher}, InstallLocation: {fp.Target.InstallLocation}):");
            sb.AppendLine($"- Running Processes: {fp.RunningProcesses.Count}, Active Sockets: {fp.ActiveConnections.Count}");
            sb.AppendLine($"- Services/Drivers/Tasks/Startup ({fp.PersistenceItemCount}):");
            foreach (var c in fp.Candidates.Where(x => x.Kind is UninstallSweepItemKind.WindowsService or UninstallSweepItemKind.KernelDriver or UninstallSweepItemKind.ScheduledTask or UninstallSweepItemKind.StartupEntry).Take(20))
                sb.AppendLine($"  • [{c.Kind}] {c.ValueOrServiceName} — {c.Reason}");
            sb.AppendLine($"- Candidate Files/Folders/Registry ({fp.FileAndFolderCount + fp.RegistryItemCount}):");
            foreach (var c in fp.Candidates.Take(20))
                sb.AppendLine($"  • [{c.Kind}] {c.TargetPath} — {c.Reason}");
            sb.AppendLine("Recommend the safest isolation mode (Full Air-Gap Blackout vs App Cage vs Zero-Execution Brute-Force) and highlight any risky persistence or phone-home behavior.");
        }

        string userPrompt = sb.ToString();
        AiTab.IsChecked = true;
        AiChatMessages.Add(new AiChatMessage("You", $"🧹 Audit Controlled Uninstall: {appName}", isUser: true));
        AiChatScrollViewer?.ScrollToEnd();
        AiChatTypingIndicator.Visibility = Visibility.Visible;
        StatusText.Text = $"✨ Spectra AI is auditing Controlled Uninstall telemetry for {appName}...";

        try
        {
            string? answer = null;
            bool ready = IsMinimalAiModelLoadingAllowed && await _aiCoordinator.Ollama.IsAvailableAsync();
            if (ready)
            {
                string sysPrompt = "You are Spectra AI, a Windows malware removal and forensic uninstall specialist inside SpectraNetworkManager. Analyze the uninstall footprint, blocked phone-home attempts, spawned child processes, and surviving persistence/leftovers, then provide a concise risk assessment and exact next steps.";
                string? modelOverride = GetSelectedAiModel();
                if (IsMinimalSmall1BOnly && !SentinelAiRouter.IsFastSmallModelName(modelOverride))
                {
                    modelOverride = ResolveSmallModelForMinimalMode();
                }
                answer = await _aiCoordinator.Ollama.AskQuestionAsync(
                    sysPrompt,
                    new List<(string Role, string Content)> { ("user", userPrompt) },
                    modelOverride);
                _ = CheckOllamaStatusAsync();
            }

            if (string.IsNullOrWhiteSpace(answer))
            {
                answer = _selectedUninstallManifest != null
                    ? BuildDeterministicUninstallAuditSummary(_selectedUninstallManifest)
                    : BuildPreUninstallFootprintSummary(_activeUninstallFootprint!);
            }

            AiChatMessages.Add(new AiChatMessage("Spectra AI", answer.Trim(), isUser: false));
            AiChatScrollViewer?.ScrollToEnd();
            StatusText.Text = $"✨ Spectra AI completed uninstall audit for {appName}.";
        }
        catch (Exception ex)
        {
            string fallback = _selectedUninstallManifest != null
                ? BuildDeterministicUninstallAuditSummary(_selectedUninstallManifest)
                : BuildPreUninstallFootprintSummary(_activeUninstallFootprint!);
            AiChatMessages.Add(new AiChatMessage("Spectra AI", fallback + $"\n\n*(Local LLM note: {ex.Message})*", isUser: false));
            AiChatScrollViewer?.ScrollToEnd();
        }
        finally
        {
            AiChatTypingIndicator.Visibility = Visibility.Collapsed;
        }
    }

    private async void OnControlledUninstallFromProgramMenuClick(object sender, RoutedEventArgs e)
    {
        if (ProgramsGrid.SelectedItem is not ProgramRow row || string.IsNullOrWhiteSpace(row.Path))
        {
            Info("Select a program with a known file path first.");
            return;
        }

        ProgramsTab.IsChecked = true;
        ProgramsSubTabControlledUninstall.IsChecked = true;
        await EnsureControlledUninstallAppsLoadedAsync();

        // Try matching an installed registry entry first, otherwise build a direct manual target!
        var match = _cuInstalledApps.FirstOrDefault(a =>
            InstalledProgramScanner.IsPathOwnedByTarget(row.Path, a.InstallLocation, a.Entry.PrimaryExecutablePath));

        if (match != null)
        {
            CuLeftTabInstalled.IsChecked = true;
            CuInstalledAppsGrid.SelectedItem = match;
            CuInstalledAppsGrid.ScrollIntoView(match);
            await LoadUninstallTargetFootprintAsync(match.Entry);
        }
        else
        {
            var manual = InstalledProgramScanner.BuildManualTargetEntry(row.Path);
            await LoadUninstallTargetFootprintAsync(manual);
        }
    }

    private void OnCuCopyCandidatePathClick(object sender, RoutedEventArgs e)
    {
        if (CuCandidatesGrid.SelectedItem is CuCandidateRow r && !string.IsNullOrWhiteSpace(r.TargetPath))
        {
            Clipboard.SetText(r.TargetPath);
            StatusText.Text = "Copied target path to clipboard.";
        }
    }

    private static string SanitizeUninstallFileName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "app";
        var invalid = Path.GetInvalidFileNameChars();
        string cleaned = new string(name.Select(c => invalid.Contains(c) ? '_' : c).ToArray()).Trim();
        return string.IsNullOrWhiteSpace(cleaned) ? "app" : cleaned;
    }

    private static string BuildPreUninstallFootprintSummary(UninstallFootprintPreview fp)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"PRE-UNINSTALL FOOTPRINT PREVIEW — {fp.Target.DisplayName}");
        sb.AppendLine(new string('=', 64));
        sb.AppendLine($"Publisher        : {(string.IsNullOrWhiteSpace(fp.Target.Publisher) ? "Unknown" : fp.Target.Publisher)}");
        sb.AppendLine($"Version          : {(string.IsNullOrWhiteSpace(fp.Target.DisplayVersion) ? "-" : fp.Target.DisplayVersion)}");
        sb.AppendLine($"Install Location : {(string.IsNullOrWhiteSpace(fp.Target.InstallLocation) ? "(Not registered)" : fp.Target.InstallLocation)}");
        sb.AppendLine($"Uninstall String : {(string.IsNullOrWhiteSpace(fp.Target.UninstallString) ? "(None — use Brute-Force / Zero-Execution mode)" : fp.Target.UninstallString)}");
        sb.AppendLine($"Running Procs    : {fp.RunningProcesses.Count}  |  Active Remote Sockets: {fp.ActiveConnections.Count}");
        sb.AppendLine($"Mapped Footprint : {fp.FileAndFolderCount} files/folders, {fp.PersistenceItemCount} services/drivers/tasks/startup, {fp.RegistryItemCount} Registry items");
        sb.AppendLine();
        sb.AppendLine("RECOMMENDATION:");
        if (fp.ActiveConnections.Count > 0 || fp.PersistenceItemCount > 0)
            sb.AppendLine("• This app has active network sockets or persistent background services/tasks. Keep '🛡️ Full Air-Gap Blackout' + '💀 Pre-Kill' + '🧊 Anti-Respawn Lock' enabled so ZERO packets escape during removal.");
        else
            sb.AppendLine("• Ready for Controlled Uninstall. Keep '🛡️ Full Air-Gap Blackout' enabled to prevent any uninstall telemetry or browser survey popups, or click '💥 Brute-Force Remove' to skip vendor code entirely.");
        return sb.ToString();
    }

    private static string BuildCompletedUninstallSummaryText(ControlledUninstallManifest m)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"CONTROLLED UNINSTALL FORENSIC REPORT — {m.AppName}");
        sb.AppendLine(new string('=', 64));
        sb.AppendLine($"Isolation Mode         : {m.Guardrails.IsolationMode}");
        sb.AppendLine($"Escalated Brute-Force  : {(m.EscalatedToBruteForce ? "YES" : "No")}");
        sb.AppendLine($"Pre-Killed / Cut       : {m.PreKilledProcessCount} processes, {m.PreTerminatedSocketCount} TCP sockets");
        sb.AppendLine($"Blocked Phone-Homes    : {m.BlockedNetworkAttempts.Count}");
        sb.AppendLine($"Swept Items            : {m.FilesRemovedCount} files, {m.DirectoriesRemovedCount} dirs, {m.RegistryRemovedCount} Registry, {m.PersistenceRemovedCount} services/drivers/tasks");
        sb.AppendLine($"Backup Vault Files     : {m.BackedUpFiles.Count} {(string.IsNullOrWhiteSpace(m.BackupVaultDirectory) ? "" : $"({m.BackupVaultDirectory})")}");
        sb.AppendLine($"Pending Reboot Queue   : {m.PendingRebootDeletions.Count}");
        if (!string.IsNullOrWhiteSpace(m.RestorePointStatus))
            sb.AppendLine($"System Restore Point   : {m.RestorePointStatus}");
        if (m.PendingRebootDeletions.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("⏳ SCHEDULED FOR AUTOMATIC WINDOWS REMOVAL ON NEXT REBOOT:");
            foreach (string p in m.PendingRebootDeletions) sb.AppendLine($"  • {p}");
        }
        if (m.SweepErrors.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("NOTES / PROTECTED ITEMS:");
            foreach (string err in m.SweepErrors) sb.AppendLine($"  • {err}");
        }
        return sb.ToString();
    }

    private static string BuildDeterministicUninstallAuditSummary(ControlledUninstallManifest m)
    {
        var sb = new StringBuilder();
        int pending = m.LeftoverCandidates.Count(c => c.Status == "Pending");
        sb.AppendLine($"### 🧹 Controlled Uninstall Forensic Audit — {m.AppName}");
        sb.AppendLine($"- **Isolation Shield:** `{m.Guardrails.IsolationMode}` {(m.EscalatedToBruteForce ? "(Escalated to Brute-Force)" : "")}");
        sb.AppendLine($"- **Blocked Phone-Home Attempts:** **{m.BlockedNetworkAttempts.Count}**");
        sb.AppendLine($"- **Cleaned Footprint:** {m.FilesRemovedCount} files, {m.DirectoriesRemovedCount} folders, {m.RegistryRemovedCount} Registry items, {m.PersistenceRemovedCount} services/drivers/tasks.");
        sb.AppendLine($"- **Remaining Unswept Candidates:** {pending} | **Pending Reboot Deletions:** {m.PendingRebootDeletions.Count}");
        sb.AppendLine();
        if (m.BlockedNetworkAttempts.Count > 0)
            sb.AppendLine($"🚨 **Phone-Home Caught Red-Handed:** The uninstaller/app attempted **{m.BlockedNetworkAttempts.Count}** outbound connection(s) during removal — all blocked cleanly by your Isolation Shield. Inspect the **🚫 Blocked Phone-Homes** tab for exact endpoints.");
        else
            sb.AppendLine("✅ **Silent Removal:** Zero outbound phone-home attempts were detected during the uninstall session.");
        if (pending > 0)
            sb.AppendLine($"🧹 **Next Step:** Review the **{pending}** remaining candidate(s) in **Footprint & Leftovers** and click **Sweep Selected Leftovers**.");
        else if (m.PendingRebootDeletions.Count > 0)
            sb.AppendLine($"⏳ **Reboot Recommended:** Restart Windows once so locked files queued via `MoveFileEx` are permanently deleted.");
        return sb.ToString();
    }

    // ── ViewModel Row Wrappers ────────────────────────────────────────────────

    private sealed class CuInstalledAppRow
    {
        public InstalledProgramEntry Entry { get; }
        public string DisplayName => Entry.DisplayName;
        public string Publisher => string.IsNullOrWhiteSpace(Entry.Publisher) ? "-" : Entry.Publisher;
        public string Version => string.IsNullOrWhiteSpace(Entry.DisplayVersion) ? "-" : Entry.DisplayVersion;
        public string InstallLocation => Entry.InstallLocation;
        public string SizeDisplay => Entry.EstimatedSizeKb > 0
            ? ControlledInstallReportExporter.FormatBytes(Entry.EstimatedSizeKb * 1024L)
            : "-";
        public string StatusBadges
        {
            get
            {
                var tags = new List<string>();
                if (!string.IsNullOrEmpty(Entry.LinkedControlledInstallId)) tags.Add("🧪 Tracked");
                if (Entry.RunningProcessCount > 0) tags.Add($"● Running ({Entry.RunningProcessCount})");
                if (Entry.ActiveSocketCount > 0) tags.Add($"🌐 Online ({Entry.ActiveSocketCount})");
                if (string.IsNullOrWhiteSpace(Entry.UninstallString) && string.IsNullOrWhiteSpace(Entry.QuietUninstallString)) tags.Add("⚠ No Uninstaller");
                return tags.Count > 0 ? string.Join(" ", tags) : Entry.SourceKind.ToString();
            }
        }
        public CuInstalledAppRow(InstalledProgramEntry entry) => Entry = entry;
    }

    private sealed class CuHistorySummaryRow
    {
        public ControlledUninstallSummary Summary { get; }
        public string Id => Summary.Id;
        public string AppName => Summary.AppName;
        public string Publisher => Summary.Publisher;
        public string DateDisplay => Summary.StartedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        public int BlockedCount => Summary.BlockedAttemptCount;
        public int RemovedCount => Summary.RemovedItemsCount;
        public string ModeDisplay => Summary.EscalatedToBruteForce ? "💥 Brute-Force" : Summary.IsolationMode.ToString();
        public CuHistorySummaryRow(ControlledUninstallSummary summary) => Summary = summary;
    }

    private sealed class CuCandidateRow
    {
        public UninstallSweepCandidate Model { get; }
        public bool Selected
        {
            get => Model.Selected;
            set => Model.Selected = value;
        }
        public bool IsHighConfidence => Model.IsHighConfidence;
        public string ConfidenceDisplay => Model.IsHighConfidence ? "✔ Exact" : "⚠ Heuristic";
        public string KindDisplay => Model.Kind switch
        {
            UninstallSweepItemKind.WindowsService => "⚙️ Service",
            UninstallSweepItemKind.KernelDriver => "⚡ Driver (.sys)",
            UninstallSweepItemKind.ScheduledTask => "⏰ Sched Task",
            UninstallSweepItemKind.StartupEntry => "🚀 Startup",
            UninstallSweepItemKind.RegistryKey => "🗝️ Reg Key",
            UninstallSweepItemKind.RegistryValue => "🗝️ Reg Value",
            UninstallSweepItemKind.Directory => "📁 Folder",
            UninstallSweepItemKind.Shortcut => "🔗 Shortcut",
            _ => "📄 File"
        };
        public string Status => Model.Status;
        public string SizeDisplay => Model.SizeBytes > 0 ? ControlledInstallReportExporter.FormatBytes(Model.SizeBytes) : "-";
        public string TargetPath => Model.TargetPath;
        public string ValueOrServiceName => Model.ValueOrServiceName;
        public string Reason => Model.Reason;
        public CuCandidateRow(UninstallSweepCandidate model) => Model = model;
    }

    private sealed class CuBlockedAttemptRow
    {
        public UninstallBlockedAttempt Model { get; }
        public string TimeDisplay => Model.ObservedAtUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        public string ProcessDisplay => Model.Pid > 0 ? $"{Model.ProcessName} ({Model.Pid})" : Model.ProcessName;
        public string Protocol => Model.Protocol;
        public string RemoteEndpoint => Model.RemoteEndpoint;
        public string HostnameOrDomain => string.IsNullOrWhiteSpace(Model.HostnameOrDomain) ? "-" : Model.HostnameOrDomain;
        public string EnforcementAction => Model.EnforcementAction;
        public string Source => Model.Source;
        public CuBlockedAttemptRow(UninstallBlockedAttempt model) => Model = model;
    }

    private sealed class CuVaultFileRow
    {
        public UninstallBackupFileRecord Model { get; }
        public string SizeDisplay => ControlledInstallReportExporter.FormatBytes(Model.SizeBytes);
        public string OriginalPath => Model.OriginalPath;
        public string BackupPath => Model.BackupPath;
        public CuVaultFileRow(UninstallBackupFileRecord model) => Model = model;
    }
}
