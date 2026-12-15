using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using Microsoft.Win32;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;
using SpectraCommitManager.Core.Settings;
using SpectraCommitManager.Desktop.ViewModels;
using Controls = System.Windows.Controls;
using Forms = System.Windows.Forms;

namespace SpectraCommitManager.Desktop;

public partial class MainWindow : Window, IDisposable
{
    private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "SpectraCommitManager";

    public static PolicyMode[] AvailablePolicyModes { get; } = Enum.GetValues<PolicyMode>();

    private readonly MainViewModel _vm;
    private readonly DispatcherTimer _timer = new();
    private Forms.NotifyIcon? _trayIcon;
    private bool _isRefreshing;
    private bool _refreshPending;
    private bool _isUpdatingChecks;
    private bool _allowRealExit;
    private int? _startupTargetPid;
    private string? _startupTargetProcess;

    public MainWindow()
    {
        _vm = new MainViewModel();
        DataContext = _vm;
        ParseStartupArgs();

        InitializeComponent();
        InitializeStaticSafetyUi();
        SetupProfileFilterView();
        LoadSettingsUi();
        SetupTrayIcon();

        _timer.Interval = TimeSpan.FromSeconds(Math.Clamp(_vm.SettingsStore.Settings.SamplingIntervalSeconds, 3, 120));
        _timer.Tick += async (_, _) => await RefreshLiveAsync();
        _timer.Start();

        Loaded += async (_, _) =>
        {
            if (Environment.GetCommandLineArgs().Contains("--minimized", StringComparer.OrdinalIgnoreCase) &&
                _vm.SettingsStore.Settings.MinimizeToTray)
            {
                Hide();
            }

            if (!string.IsNullOrWhiteSpace(_startupTargetProcess))
            {
                ProcessFilterBox.Text = _startupTargetProcess;
            }

            await UpdateSpectraGravityBadgeAsync();
            await RefreshLiveAsync();

            if (_startupTargetPid is int targetPid)
            {
                await RunXRayOnPidAsync(targetPid, "Inspect");
                MainTabs.SelectedIndex = 2; // Commit X-Ray tab
            }
        };

        Closing += (_, e) =>
        {
            if (!_allowRealExit)
            {
                e.Cancel = true;
                Hide();
                _trayIcon?.ShowBalloonTip(2000, "SpectraCommitManager", "Running in background tray monitoring commit growth.", Forms.ToolTipIcon.Info);
            }
        };

        // Don't block Windows logoff/shutdown by cancelling the close into the tray.
        System.Windows.Application.Current.SessionEnding += (_, _) => _allowRealExit = true;

        Closed += (_, _) => Dispose();
    }

    private void ParseStartupArgs()
    {
        string[] cmdArgs = Environment.GetCommandLineArgs();
        for (int i = 1; i < cmdArgs.Length; i++)
        {
            if (string.Equals(cmdArgs[i], "--pid", StringComparison.OrdinalIgnoreCase) && i + 1 < cmdArgs.Length &&
                int.TryParse(cmdArgs[i + 1], NumberStyles.Integer, CultureInfo.InvariantCulture, out int pid) && pid > 0)
            {
                _startupTargetPid = pid;
                i++;
            }
            else if (string.Equals(cmdArgs[i], "--process", StringComparison.OrdinalIgnoreCase) && i + 1 < cmdArgs.Length)
            {
                _startupTargetProcess = cmdArgs[i + 1];
                i++;
            }
        }
    }

    private async Task UpdateSpectraGravityBadgeAsync()
    {
        SpectraGravityLocalStatus st = await _vm.AiAdvisor.GetStatusAsync();
        bool hasExe = !string.IsNullOrWhiteSpace(CommitAiAdvisor.FindSpectraGravityExecutablePath());

        if (st.IsOnline)
        {
            if (st.IsLoaded && !string.IsNullOrWhiteSpace(st.ModelName))
            {
                SpectraGravityStatusText.Text = $"  •  🟢 SpectraGravity Online ({st.ModelName})";
                SpectraGravityStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Green");
                SpectraGravityStatusText.ToolTip = $"Connected to local SpectraGravity AI Core on 127.0.0.1:8080 with '{st.ModelName}' loaded in VRAM.";
            }
            else if (st.IsStandby && !string.IsNullOrWhiteSpace(st.StandbyModel))
            {
                SpectraGravityStatusText.Text = $"  •  🟡 SpectraGravity Standby ({st.StandbyModel})";
                SpectraGravityStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Cyan");
                SpectraGravityStatusText.ToolTip = $"Connected to local SpectraGravity AI Core (127.0.0.1:8080). '{st.StandbyModel}' is in Dynamic VRAM Standby and will auto-wake when you click 'Explain with SpectraGravity'.";
            }
            else
            {
                string detail = st.AvailableModelCount > 0
                    ? $"No model loaded • {st.AvailableModelCount} GGUF available"
                    : "No model loaded yet";
                SpectraGravityStatusText.Text = $"  •  🟢 SpectraGravity Online ({detail})";
                SpectraGravityStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Amber");
                SpectraGravityStatusText.ToolTip = "SpectraGravity AI Core is running on 127.0.0.1:8080, but no GGUF model is loaded or in standby yet. Load a model in SpectraGravity for AI answers (falls back to Offline Deterministic Advisor until then).";
            }

            LaunchSgBtn.Visibility = Visibility.Collapsed;
        }
        else
        {
            SpectraGravityStatusText.Text = "  •  ⚪ SpectraGravity Offline (Using Deterministic Advisor)";
            SpectraGravityStatusText.Foreground = (System.Windows.Media.Brush)FindResource("Amber");
            SpectraGravityStatusText.ToolTip = "SpectraGravity AI Core (http://127.0.0.1:8080) is not running. Explanations use the built-in Offline Deterministic Commit Advisor.";
            LaunchSgBtn.Visibility = hasExe ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    public void Dispose()
    {
        _timer.Stop();
        DisposeSmartFeatures();
        _vm.Observations.FlushIfDirty(force: true);
        _trayIcon?.Dispose();
        _trayIcon = null;
        GC.SuppressFinalize(this);
    }

    private void InitializeStaticSafetyUi()
    {
        ProtectedListText.Text = string.Join(", ", SafetyRules.ProtectedProcessNames.Order());
        AntiCheatListText.Text = string.Join(", ", SafetyRules.AntiCheatProcessNames.Order());

        bool isAdmin = false;
        try
        {
            using WindowsIdentity id = WindowsIdentity.GetCurrent();
            isAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { }

        ElevationBannerText.Text = isAdmin
            ? "🟢 Elevated (Administrator) • Full VirtualQueryEx / NtQuery PEB inspection enabled"
            : "⚠️ Standard User • Some elevated/system process command lines and X-Ray scans will report Access Denied";

        DietProfileCombo.DisplayMemberPath = nameof(AppProfile.DisplayName);
        RefreshDietProfileCombo(null);

        StoragePathText.Text = $"Local Data Directory:\n{CommitStoragePaths.BaseDirectory}";
    }

    private void RefreshDietProfileCombo(string? selectProfileId)
    {
        string? targetId = selectProfileId ?? (DietProfileCombo.SelectedItem as AppProfile)?.Id;
        var active = _vm.Profiles.Profiles.Where(p => !p.IsIgnored).ToList();
        DietProfileCombo.ItemsSource = active;
        if (!string.IsNullOrEmpty(targetId))
        {
            AppProfile? match = active.FirstOrDefault(p => string.Equals(p.Id, targetId, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                DietProfileCombo.SelectedItem = match;
                return;
            }
        }
        if (active.Count > 0) DietProfileCombo.SelectedIndex = 0;
    }

    private void LoadSettingsUi()
    {
        _isUpdatingChecks = true;
        try
        {
            CommitSettings s = _vm.SettingsStore.Settings;
            DryRunCheck.IsChecked = s.DefaultDryRun;
            KillSwitchCheck.IsChecked = s.GlobalKillSwitch;
            SetStartWithWindowsCheck.IsChecked = s.StartWithWindows;
            SetMinToTrayCheck.IsChecked = s.MinimizeToTray;
            SetSampleSecBox.Text = s.SamplingIntervalSeconds.ToString(CultureInfo.InvariantCulture);
            SetLeakDeltaBox.Text = s.LeakAlertMinDeltaMb.ToString(CultureInfo.InvariantCulture);
            SetLeakRateBox.Text = s.LeakAlertMinRateMbPerHour.ToString(CultureInfo.InvariantCulture);
            SetMaxCpuBox.Text = s.MaxIdleCpuPercent.ToString(CultureInfo.InvariantCulture);
            SetZeroCapBox.Text = s.ZeroPageScanCapMb.ToString(CultureInfo.InvariantCulture);
            OptInZeroScanCheck.IsChecked = s.ZeroPageScanDefaultEnabled;
        }
        finally
        {
            _isUpdatingChecks = false;
        }
    }

    private void SetupTrayIcon()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open SpectraCommitManager", null, (_, _) => RestoreFromTray());
        menu.Items.Add("Toggle Kill Switch", null, (_, _) => Dispatcher.Invoke(() =>
        {
            KillSwitchCheck.IsChecked = !(KillSwitchCheck.IsChecked == true);
        }));
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Exit Completely", null, (_, _) => Dispatcher.Invoke(() =>
        {
            _allowRealExit = true;
            Close();
        }));

        _trayIcon = new Forms.NotifyIcon
        {
            Icon = TryLoadTrayIcon(),
            Text = "SpectraCommitManager (All-Process Commit Monitor)",
            Visible = true,
            ContextMenuStrip = menu,
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();
        _trayIcon.BalloonTipClicked += (_, _) => RestoreFromTray();
    }

    private static System.Drawing.Icon TryLoadTrayIcon()
    {
        try
        {
            var streamInfo = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/app.ico", UriKind.Absolute));
            if (streamInfo?.Stream is not null)
            {
                using Stream iconStream = streamInfo.Stream;
                return new System.Drawing.Icon(iconStream);
            }
        }
        catch (IOException)
        {
            // Fallback to system icon below.
        }
        catch (InvalidOperationException)
        {
            // Fallback to system icon below.
        }

        return System.Drawing.SystemIcons.Shield;
    }

    private void RestoreFromTray()
    {
        Dispatcher.Invoke(() =>
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
        });
    }

    private async Task RefreshLiveAsync(bool forceUiUpdate = false)
    {
        EnsureSmartFeaturesInitialized();
        if (_isRefreshing)
        {
            _refreshPending = true;
            return;
        }

        do
        {
            _refreshPending = false;
            _isRefreshing = true;
            try
            {
                bool updateUi = forceUiUpdate || ShouldUpdateUiGrids();
                string? selectedFamilyProfileId = updateUi ? (FamilyGrid.SelectedItem as FamilySummaryRow)?.ProfileId : null;
                int? selectedPid = updateUi ? (ProcessesGrid.SelectedItem as ProcessRowVm)?.ProcessId : null;
                (int, DateTime)? selectedAlertKey = updateUi && LeakAlertsGrid.SelectedItem is CommitLeakAlert selAlert
                    ? (selAlert.ProcessId, selAlert.StartTimeUtc)
                    : null;
                (int, DateTime)? selectedProposalKey = updateUi && ProposalsGrid.SelectedItem is ProposedPolicyAction selProp
                    ? (selProp.Target.ProcessId, selProp.Target.StartTimeUtc)
                    : null;

                bool treeMode = TreeGroupingCheck.IsChecked == true;
                string filter = ProcessFilterBox.Text;

                var (newNotify, executedAuto, autoXRayNote, newlyDiscovered) =
                    await _vm.RefreshTelemetryAsync(filter, treeMode, updateUi);

                UpdateTrayTooltipCompact();

                if (updateUi)
                {
                    if (newlyDiscovered.Count > 0)
                    {
                        RefreshDietProfileCombo(null);
                    }

                    if (!string.IsNullOrEmpty(selectedFamilyProfileId))
                    {
                        FamilyGrid.SelectedItem = _vm.FamilyRows.FirstOrDefault(f => string.Equals(f.ProfileId, selectedFamilyProfileId, StringComparison.OrdinalIgnoreCase));
                    }
                    if (selectedPid is int pid)
                    {
                        ProcessesGrid.SelectedItem = _vm.ProcessRows.FirstOrDefault(r => r.ProcessId == pid);
                    }
                    if (selectedAlertKey is (int alertPid, DateTime alertStart))
                    {
                        LeakAlertsGrid.SelectedItem = _vm.LeakAlertRows.FirstOrDefault(a => a.ProcessId == alertPid && a.StartTimeUtc == alertStart);
                    }
                    if (selectedProposalKey is (int propPid, DateTime propStart))
                    {
                        ProposalsGrid.SelectedItem = _vm.ProposalRows.FirstOrDefault(p => p.Target.ProcessId == propPid && p.Target.StartTimeUtc == propStart);
                    }
                }

                if (executedAuto.Count > 0)
                {
                    CommitActionResult last = executedAuto[^1];
                    if (updateUi) StatusFooterText.Text = last.Message;
                    _trayIcon?.ShowBalloonTip(3500, "SpectraCommitManager Auto-Action", last.Message, Forms.ToolTipIcon.Info);
                }
                else if (newNotify.Count > 0)
                {
                    ProposedPolicyAction first = newNotify[0];
                    string tip = $"{first.Target.ProcessName} {first.Target.Role} PID {first.Target.ProcessId} reached {first.Target.PrivateCommitMb:F0} MB commit. Open 'Policies & Proposals' to Approve or Ignore.";
                    if (updateUi) StatusFooterText.Text = $"🔔 Proposal: {tip}";
                    _trayIcon?.ShowBalloonTip(4000, "SpectraCommitManager — Helper Bloat Proposed", tip, Forms.ToolTipIcon.Warning);
                }
                else if (newlyDiscovered.Count > 0 && updateUi)
                {
                    string names = string.Join(", ", newlyDiscovered.Select(p => p.DisplayName));
                    StatusFooterText.Text = $"✨ Auto-discovered NEW app profile(s): {names} (safe Observe mode — customize in Overview or Policies).";
                }
                else if (!string.IsNullOrWhiteSpace(autoXRayNote) && updateUi)
                {
                    StatusFooterText.Text = $"🔍 {autoXRayNote}";
                }
            }
            catch (Exception ex)
            {
                StatusFooterText.Text = $"Refresh warning: {ex.Message}";
            }
            finally
            {
                _isRefreshing = false;
                forceUiUpdate = false;
            }
        }
        while (_refreshPending);
    }

    // ---- Global Safety & Navigation Handlers -----------------------------------------------

    private async void OnRefreshClick(object sender, RoutedEventArgs e) => await RefreshLiveAsync(forceUiUpdate: true);

    private void OnSafetyBarChanged(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingChecks) return;
        bool dry = DryRunCheck.IsChecked == true;
        bool kill = KillSwitchCheck.IsChecked == true;
        _vm.SettingsStore.Save(_vm.SettingsStore.Settings with
        {
            DefaultDryRun = dry,
            GlobalKillSwitch = kill,
        });
        StatusFooterText.Text = kill
            ? "🛑 KILL SWITCH ACTIVE — all automatic actions halted."
            : (dry ? "🛡️ Dry-Run Mode ON — actions simulate & log safely without terminating processes." : "⚡ Live Action Mode ON (SafetyRules & confirmations still enforced).");
    }

    private async void OnMainTabsSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded || !ReferenceEquals(e.OriginalSource, MainTabs)) return;
        HandleWindowWakeIfNeeded();
        if (MainTabs.SelectedIndex == 2)
        {
            await UpdateSpectraGravityBadgeAsync();
        }
    }

    private void OnMinimizeToTrayClick(object sender, RoutedEventArgs e) => Hide();

    private static bool TryGetDoubleClickedItem<T>(Controls.DataGrid grid, System.Windows.Input.MouseButtonEventArgs e, out T? item)
        where T : class
    {
        item = null;
        DependencyObject? src = e.OriginalSource as DependencyObject;
        while (src is not null and not System.Windows.Media.Visual and not System.Windows.Media.Media3D.Visual3D)
        {
            src = LogicalTreeHelper.GetParent(src);
        }

        if (src is null ||
            Controls.ItemsControl.ContainerFromElement(grid, src) is not Controls.DataGridRow row ||
            row.Item is not T typedItem)
        {
            return false;
        }

        item = typedItem;
        return true;
    }

    private void OnFamilyDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (!TryGetDoubleClickedItem(FamilyGrid, e, out FamilySummaryRow? fam) || fam is null) return;

        // Prevent the underlying click from bubbling to the Overview TabItem and pulling selection back to tab 0.
        e.Handled = true;
        OpenFamilyInTree(fam, viaDispatcher: true);
    }

    private void OnOpenSelectedFamilyInTreeClick(object sender, RoutedEventArgs e)
    {
        if (FamilyGrid.SelectedItem is FamilySummaryRow fam)
        {
            OpenFamilyInTree(fam, viaDispatcher: false);
        }
    }

    private void OpenFamilyInTree(FamilySummaryRow fam, bool viaDispatcher)
    {
        AppProfile? prof = _vm.Profiles.Profiles.FirstOrDefault(p => p.Id == fam.ProfileId);
        ProcessFilterBox.Text = prof is { ProcessNames.Count: > 0 } ? string.Join(",", prof.ProcessNames) : fam.ProfileId;
        if (viaDispatcher)
        {
            Dispatcher.BeginInvoke(() => MainTabs.SelectedIndex = 1, DispatcherPriority.Input);
        }
        else
        {
            MainTabs.SelectedIndex = 1;
        }
    }

    private async void OnFilterOrTreeChanged(object sender, RoutedEventArgs e)
    {
        if (IsLoaded) await RefreshLiveAsync(forceUiUpdate: true);
    }

    private async void OnProcessFilterTextChanged(object sender, Controls.TextChangedEventArgs e)
    {
        if (IsLoaded) await RefreshLiveAsync(forceUiUpdate: true);
    }

    private void OnClearFilterClick(object sender, RoutedEventArgs e) => ProcessFilterBox.Text = "all";

    // ---- Process Actions (X-Ray, Manual Recycle, Snooze) -----------------------------------

    private void OnProcessDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (!TryGetDoubleClickedItem(ProcessesGrid, e, out ProcessRowVm? row) || row is null) return;

        // Prevent the underlying click from bubbling to the Processes TabItem and pulling selection back to tab 1.
        e.Handled = true;
        Dispatcher.BeginInvoke(() => _ = JumpToCommitXRayAsync(row.ProcessId, row.RoleDisplay), DispatcherPriority.Input);
    }

    private async void OnScanSelectedXRayClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            StatusFooterText.Text = "Select a process on the Processes tab first.";
            return;
        }

        await JumpToCommitXRayAsync(row.ProcessId, row.RoleDisplay);
    }

    private async Task JumpToCommitXRayAsync(int pid, string roleLabel)
    {
        MainTabs.SelectedIndex = 2; // Commit X-Ray tab
        try
        {
            await RunXRayOnPidAsync(pid, roleLabel);
        }
        catch (Exception ex)
        {
            StatusFooterText.Text = $"Commit X-Ray warning for PID {pid}: {ex.Message}";
        }
    }

    private async void OnAskSpectraGravityClick(object sender, RoutedEventArgs e)
    {
        ProcessWorkerNode? target = (ProcessesGrid.SelectedItem as ProcessRowVm)?.Node;
        if (target is null && _vm.CurrentXRay is not null)
        {
            target = _vm.ProcessRows.FirstOrDefault(r => r.ProcessId == _vm.CurrentXRay.ProcessId)?.Node;
        }
        if (target is null)
        {
            target = _vm.ProcessRows.OrderByDescending(r => r.PrivateCommitMb).FirstOrDefault()?.Node;
        }
        if (target is null)
        {
            StatusFooterText.Text = "No process selected to analyze.";
            return;
        }

        MainTabs.SelectedIndex = 2;
        if (_vm.CurrentXRay is null || _vm.CurrentXRay.ProcessId != target.ProcessId)
        {
            await RunXRayOnPidAsync(target.ProcessId, target.Role.ToString());
        }

        AiDiagnosisBorder.Visibility = Visibility.Visible;
        AiDiagnosisHeaderText.Text = $"✨ ANALYZING {target.ProcessName} (PID {target.ProcessId}) WITH SPECTRAGRAVITY...";
        AiDiagnosisBox.Text = "Querying SpectraGravity AI Core (http://127.0.0.1:8080)...";
        AskAiXRayBtn.IsEnabled = false;
        try
        {
            CommitAiAdviceResult advice = await _vm.AskSpectraGravityAsync(target, _vm.CurrentXRay);
            AiDiagnosisHeaderText.Text = $"✨ {advice.EngineUsed.ToUpperInvariant()}";
            AiDiagnosisBox.Text = advice.DiagnosisText;
            StatusFooterText.Text = $"Commit AI diagnosis complete via {advice.EngineUsed}.";
            await UpdateSpectraGravityBadgeAsync();
        }
        finally
        {
            AskAiXRayBtn.IsEnabled = true;
        }
    }

    private async void OnLaunchSpectraGravityClick(object sender, RoutedEventArgs e)
    {
        if (CommitAiAdvisor.TryLaunchSpectraGravityApp(out string msg))
        {
            StatusFooterText.Text = $"Launched SpectraGravity: {msg}";
            await Task.Delay(2500);
            await UpdateSpectraGravityBadgeAsync();
        }
        else
        {
            System.Windows.MessageBox.Show(this, msg, "Launch SpectraGravity", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void OnOptInZeroScanChecked(object sender, RoutedEventArgs e)
    {
        if (_isUpdatingChecks || !IsLoaded) return;
        var res = System.Windows.MessageBox.Show(
            this,
            "⚡ Enable Opt-In Zero-Page Scan?\n\n" +
            "This reads hot resident private pages via ReadProcessMemory up to the configured cap to count all-zero (0x00) dormant slabs.\n" +
            "Cold/paged-out pages are strictly skipped so memory is NEVER faulted in from pagefile. Automation leaves zero-scan OFF.",
            "SpectraCommitManager — Zero-Page Scan Confirmation",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information);

        if (res != MessageBoxResult.Yes)
        {
            _isUpdatingChecks = true;
            OptInZeroScanCheck.IsChecked = false;
            _isUpdatingChecks = false;
        }
    }

    private async Task RunXRayOnPidAsync(int pid, string roleLabel)
    {
        bool zeroScan = OptInZeroScanCheck.IsChecked == true;
        ulong capBytes = (ulong)Math.Clamp(_vm.SettingsStore.Settings.ZeroPageScanCapMb, 4, 512) * 1024UL * 1024UL;

        XRaySummaryText.Text = $"Scanning PID {pid} ({roleLabel})...";
        CommitXRayReport r = await _vm.Scanner.ScanAsync(pid, zeroScan, capBytes, CancellationToken.None);
        _vm.CurrentXRay = r;

        _vm.XRayRegions.Clear();
        foreach (MemoryRegionItem reg in r.TopRegions) _vm.XRayRegions.Add(reg);

        XRaySummaryText.Text = FormatXRayReportText(r, roleLabel);
        StatusFooterText.Text = $"Commit X-Ray completed for PID {pid} ({r.ScanDurationMs:F0} ms).";
    }

    private static string FormatXRayReportText(CommitXRayReport r, string roleLabel)
    {
        if (!r.Succeeded && r.TotalPrivateCommitBytes == 0)
        {
            return $"PID {r.ProcessId} ({r.ProcessName} / {roleLabel}): {r.ErrorMessage}";
        }

        string zeroNote = r.ZeroPageScanExecuted
            ? string.Format(
                CultureInfo.InvariantCulture,
                " | Dormant 0x00 Zero-Pages (resident cap={0}): {1:F2} MB",
                r.ZeroPageScanCapped ? "HIT" : "OK",
                (r.EstimatedZeroWastedBytes ?? 0) / 1048576.0)
            : "";

        string warn = r.ErrorMessage is not null ? $"\nNote: {r.ErrorMessage}" : "";
        return string.Format(
            CultureInfo.InvariantCulture,
            "PID {0} — {1} ({2})  •  Scanned in {3:F0} ms\n" +
            "Private Commit: {4:F1} MB  =  Hot RAM: {5:F1} MB  +  Not-Resident (standby/compressed/pagefile OR never-touched): {6:F1} MB\n" +
            "Mapped Commit: {7:F1} MB  |  Image Commit: {8:F1} MB  |  Private Regions: {9}{10}{11}",
            r.ProcessId, r.ProcessName, roleLabel, r.ScanDurationMs,
            r.TotalPrivateCommitBytes / 1048576.0,
            r.HotResidentPrivateBytes / 1048576.0,
            r.NotResidentPrivateBytes / 1048576.0,
            r.MappedCommitBytes / 1048576.0,
            r.ImageCommitBytes / 1048576.0,
            r.PrivateRegionCount,
            zeroNote,
            warn);
    }

    private async void OnBatchScanTop5Click(object sender, RoutedEventArgs e)
    {
        var targets = _vm.ProcessRows
            .Where(r => r.ProcessId > 4 && !r.Node.IsSystemProtected && !r.Node.IsAntiCheat)
            .OrderByDescending(r => r.PrivateCommitMb)
            .Take(5)
            .ToList();

        var sb = new StringBuilder();
        sb.AppendLine("=== TOP 5 COMMIT CONSUMERS X-RAY SUMMARY ===");
        foreach (ProcessRowVm row in targets)
        {
            CommitXRayReport r = await _vm.Scanner.ScanAsync(row.ProcessId, false, cancellationToken: CancellationToken.None);
            sb.AppendLine(CultureInfo.InvariantCulture,
                $"• {row.Node.ProcessName} (PID {row.ProcessId}, {row.RoleDisplay}): Private={r.TotalPrivateCommitBytes / 1048576.0:F1} MB | Hot={r.HotResidentPrivateBytes / 1048576.0:F1} MB | Cold/Untouched={r.NotResidentPrivateBytes / 1048576.0:F1} MB | Regions={r.PrivateRegionCount} ({r.ScanDurationMs:F0} ms)");
        }
        XRaySummaryText.Text = sb.ToString();
    }

    private void OnPinXRayBaselineClick(object sender, RoutedEventArgs e)
    {
        if (_vm.CurrentXRay is null)
        {
            StatusFooterText.Text = "Run a Commit X-Ray first before pinning a baseline.";
            return;
        }
        _vm.PinnedBaselineXRay = _vm.CurrentXRay;
        StatusFooterText.Text = $"Pinned baseline X-Ray for {_vm.PinnedBaselineXRay.ProcessName} (PID {_vm.PinnedBaselineXRay.ProcessId}, {_vm.PinnedBaselineXRay.TotalPrivateCommitBytes / 1048576.0:F1} MB).";
    }

    private void OnCompareXRayClick(object sender, RoutedEventArgs e)
    {
        if (_vm.PinnedBaselineXRay is null || _vm.CurrentXRay is null)
        {
            StatusFooterText.Text = "Pin a baseline X-Ray and scan another snapshot first to compare.";
            return;
        }

        CommitXRayReport b = _vm.PinnedBaselineXRay;
        CommitXRayReport c = _vm.CurrentXRay;
        double diffPriv = (c.TotalPrivateCommitBytes / 1048576.0) - (b.TotalPrivateCommitBytes / 1048576.0);
        double diffHot = (c.HotResidentPrivateBytes / 1048576.0) - (b.HotResidentPrivateBytes / 1048576.0);
        double diffCold = (c.NotResidentPrivateBytes / 1048576.0) - (b.NotResidentPrivateBytes / 1048576.0);

        XRaySummaryText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "BASELINE COMPARISON:\n" +
            "  Baseline: {0} (PID {1}) = {2:F1} MB private\n" +
            "  Current : {3} (PID {4}) = {5:F1} MB private\n" +
            "  Delta   : Private {6:+#0.0;-#0.0;0.0} MB | Hot RAM {7:+#0.0;-#0.0;0.0} MB | Not-Resident {8:+#0.0;-#0.0;0.0} MB",
            b.ProcessName, b.ProcessId, b.TotalPrivateCommitBytes / 1048576.0,
            c.ProcessName, c.ProcessId, c.TotalPrivateCommitBytes / 1048576.0,
            diffPriv, diffHot, diffCold);
    }

    private async void OnManualRecycleClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            StatusFooterText.Text = "Select a helper process row first.";
            return;
        }
        await ExecuteManualRecycleWithConfirmAsync(row.Node);
    }

    private async Task ExecuteManualRecycleWithConfirmAsync(ProcessWorkerNode target)
    {
        if (_vm.SettingsStore.Settings.GlobalKillSwitch)
        {
            System.Windows.MessageBox.Show(this, "Global Kill Switch is ACTIVE. Turn off the Kill Switch first to execute manual helper recycles.", "Kill Switch Active", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        RecycleDecision decision = SafetyRules.EvaluateRecycle(target.Role, target.ProcessName, target.UtilitySubType, target.AccessDenied);
        if (!decision.Allowed)
        {
            System.Windows.MessageBox.Show(this, $"Cannot recycle {target.ProcessName} PID {target.ProcessId}:\n\n{decision.Reason}", "Blocked by SafetyRules", MessageBoxButton.OK, MessageBoxImage.Stop);
            return;
        }

        bool dryRun = DryRunCheck.IsChecked == true;
        string modeLabel = dryRun ? "[DRY-RUN SIMULATION]" : "[LIVE HELPER RECYCLE]";
        string consequence = target.Role == WorkerRole.Renderer
            ? "This is a Chromium/Electron RENDERER — recycling it will reload/blank its tab/view UI."
            : "This helper is crash-recoverable — the parent host (PPID " + target.ParentProcessId + ") should respawn a clean helper while keeping the main window and active audio/voice calls alive.";

        var answer = System.Windows.MessageBox.Show(
            this,
            $"{modeLabel}\n\n" +
            $"Target App  : {target.ProcessName} (PID {target.ProcessId}, Role: {target.Role})\n" +
            $"Private Commit: {target.PrivateCommitMb:F1} MB (Working Set: {target.WorkingSetMb:F1} MB)\n\n" +
            $"Effect: {consequence}\n\nProceed?",
            "Confirm Helper Recycle",
            MessageBoxButton.YesNo,
            dryRun ? MessageBoxImage.Information : MessageBoxImage.Warning);

        if (answer != MessageBoxResult.Yes) return;

        CommitActionResult res = await _vm.Recycler.RecycleHelperAsync(target, dryRun, userConfirmed: true);
        _vm.ReloadActionLog();
        StatusFooterText.Text = res.Message;
        System.Windows.MessageBox.Show(this, res.Message, res.Success ? "Recycle Result" : "Recycle Blocked", MessageBoxButton.OK, res.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
        await RefreshLiveAsync();
    }

    private void OnSnoozeSelectedProcessClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is ProcessRowVm row)
        {
            _vm.SnoozeProcess(row.Node.ProcessName);
            StatusFooterText.Text = $"Snoozed leak alerts & auto-proposals for '{row.Node.ProcessName}'.";
        }
    }

    private async void OnGracefulRestartFromProcessClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            StatusFooterText.Text = "Select a root process on the Processes tab first.";
            return;
        }
        await RunGracefulRestartAsync(row.Node);
    }

    private async void OnCreateOrOpenProcessProfileClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            StatusFooterText.Text = "Select a process row on the Processes tab first.";
            return;
        }

        string procName = SafetyRules.NormalizeName(row.Node.ProcessName);
        if (SafetyRules.IsProtectedName(procName) || SafetyRules.IsAntiCheat(procName))
        {
            StatusFooterText.Text = $"'{procName}' is hard-protected by SafetyRules and stays read-only.";
            return;
        }

        AppProfile resolved = _vm.Profiles.ResolveProfile(procName);
        if (string.Equals(resolved.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            resolved = _vm.Profiles.AddOrActivateCustomProfile(procName);
            _vm.ReloadProfilesIntoView();
            RefreshDietProfileCombo(resolved.Id);
            await RefreshLiveAsync();
            StatusFooterText.Text = $"✨ Created custom profile '{resolved.DisplayName}' for '{procName}'.";
        }
        else if (resolved.IsIgnored)
        {
            AppProfile? activated = _vm.Profiles.SetProfileIgnored(resolved.Id, ignored: false);
            if (activated is not null) resolved = activated;
            _vm.ReloadProfilesIntoView();
            RefreshDietProfileCombo(resolved.Id);
            await RefreshLiveAsync();
            StatusFooterText.Text = $"Re-enabled previously ignored profile '{resolved.DisplayName}'.";
        }

        OpenPolicyTabForProfile(resolved.Id);
    }

    private async void OnIgnoreSelectedProcessClick(object sender, RoutedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            StatusFooterText.Text = "Select a process row on the Processes tab first.";
            return;
        }

        string procName = SafetyRules.NormalizeName(row.Node.ProcessName);
        if (SafetyRules.IsProtectedName(procName) || SafetyRules.IsAntiCheat(procName))
        {
            StatusFooterText.Text = $"'{procName}' is already protected/read-only.";
            return;
        }

        AppProfile profile = _vm.Profiles.ResolveProfile(procName);
        if (string.Equals(profile.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            profile = _vm.Profiles.AddOrActivateCustomProfile(procName, mode: PolicyMode.Off);
        }

        _vm.Profiles.SetProfileIgnored(profile.Id, ignored: true);
        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(null);
        await RefreshLiveAsync();
        StatusFooterText.Text = $"🚫 Ignored '{procName}' (Policy=Off, hidden from Overview family rows).";
    }

    // ---- Leak Radar & Proposals Handlers ---------------------------------------------------

    private void OnLeakAlertDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (!TryGetDoubleClickedItem(LeakAlertsGrid, e, out CommitLeakAlert? alert) || alert is null) return;
        e.Handled = true;
        Dispatcher.BeginInvoke(() => _ = JumpToCommitXRayAsync(alert.ProcessId, alert.Role.ToString()), DispatcherPriority.Input);
    }

    private async void OnXRaySelectedAlertClick(object sender, RoutedEventArgs e)
    {
        if (LeakAlertsGrid.SelectedItem is not CommitLeakAlert alert)
        {
            StatusFooterText.Text = "Select a leak alert row first.";
            return;
        }

        await JumpToCommitXRayAsync(alert.ProcessId, alert.Role.ToString());
    }

    private void OnSnoozeSelectedAlertClick(object sender, RoutedEventArgs e)
    {
        if (LeakAlertsGrid.SelectedItem is CommitLeakAlert alert)
        {
            _vm.SnoozeProcess(alert.ProcessName);
            StatusFooterText.Text = $"Snoozed '{alert.ProcessName}' leak alerts.";
        }
    }

    private void OnClearSnoozeClick(object sender, RoutedEventArgs e)
    {
        _vm.SettingsStore.Save(_vm.SettingsStore.Settings with { SnoozedProcessNames = Array.Empty<string>() });
        StatusFooterText.Text = "Cleared snoozed process list.";
    }

    private void SetupProfileFilterView()
    {
        ICollectionView view = CollectionViewSource.GetDefaultView(_vm.ProfileRows);
        if (view is null) return;
        view.Filter = obj =>
        {
            if (obj is not EditableProfileVm row) return false;
            int idx = ProfileFilterCombo?.SelectedIndex ?? 0;
            return idx switch
            {
                1 => row.EngineDisplay is "Chromium" or "Gecko",
                2 => row.EngineDisplay == "Native",
                3 => !row.IsIgnored,
                _ => true,
            };
        };
    }

    private void OnProfileFilterSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        CollectionViewSource.GetDefaultView(_vm.ProfileRows)?.Refresh();
    }

    private void OnProposalDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ProposalsGrid.SelectedItem is not ProposedPolicyAction prop) return;
        e.Handled = true;
        Dispatcher.BeginInvoke(() => _ = JumpToCommitXRayAsync(prop.Target.ProcessId, prop.Target.Role.ToString()), DispatcherPriority.Input);
    }

    private async void OnXRaySelectedProposalClick(object sender, RoutedEventArgs e)
    {
        if (ProposalsGrid.SelectedItem is not ProposedPolicyAction prop)
        {
            StatusFooterText.Text = "Select a proposed action first.";
            return;
        }

        await JumpToCommitXRayAsync(prop.Target.ProcessId, prop.Target.Role.ToString());
    }

    private async void OnApproveProposalClick(object sender, RoutedEventArgs e)
    {
        if (ProposalsGrid.SelectedItem is not ProposedPolicyAction prop)
        {
            StatusFooterText.Text = "Select a proposed action first.";
            return;
        }

        if (prop.ActionKind == ActionKind.None)
        {
            await JumpToCommitXRayAsync(prop.Target.ProcessId, prop.Target.Role.ToString());
            StatusFooterText.Text = $"Native advisory for {prop.Target.ProcessName} (PID {prop.Target.ProcessId}): inspected in Commit X-Ray (never auto-killed).";
            return;
        }

        await ExecuteManualRecycleWithConfirmAsync(prop.Target);
        _vm.RecordProfileActionCount(prop.ProfileId, DateTime.UtcNow);
        _vm.SuppressProposal(prop);
    }

    private void OnIgnoreProposalClick(object sender, RoutedEventArgs e)
    {
        if (ProposalsGrid.SelectedItem is ProposedPolicyAction prop)
        {
            _vm.SuppressProposal(prop);
            StatusFooterText.Text = $"Ignored proposal for {prop.Target.ProcessName} PID {prop.Target.ProcessId}.";
        }
    }

    private async void OnSaveProfilesClick(object sender, RoutedEventArgs e)
    {
        string? selectedId = (ProfilesGrid.SelectedItem as EditableProfileVm)?.Id;
        foreach (EditableProfileVm row in _vm.ProfileRows)
        {
            AppProfile? existing = _vm.Profiles.Profiles.FirstOrDefault(p => p.Id == row.Id);
            if (existing is not null)
            {
                _vm.Profiles.UpsertProfile(row.ToModel(existing));
            }
        }
        _vm.Profiles.Save();
        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(null);
        if (!string.IsNullOrEmpty(selectedId))
        {
            ProfilesGrid.SelectedItem = _vm.ProfileRows.FirstOrDefault(r => string.Equals(r.Id, selectedId, StringComparison.OrdinalIgnoreCase));
        }
        StatusFooterText.Text = "Saved per-app policy profiles to profiles.json.";
        await RefreshLiveAsync();
    }

    private async void OnAddCustomProfileClick(object sender, RoutedEventArgs e)
    {
        string? seedName = (ProcessesGrid.SelectedItem as ProcessRowVm)?.Node.ProcessName;
        var dlg = new AddProfileDialog(seedName) { Owner = this };
        if (dlg.ShowDialog() != true) return;

        string normalized = SafetyRules.NormalizeName(dlg.ProcessNameInput);
        if (SafetyRules.IsProtectedName(normalized) || SafetyRules.IsAntiCheat(normalized))
        {
            System.Windows.MessageBox.Show(this, $"'{normalized}' is hard-protected by SafetyRules and cannot be managed by policy.", "Protected Process", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        AppProfile profile = _vm.Profiles.AddOrActivateCustomProfile(normalized, dlg.DisplayNameInput, dlg.SelectedPolicyMode);
        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(profile.Id);
        await RefreshLiveAsync();
        OpenPolicyTabForProfile(profile.Id);
        StatusFooterText.Text = $"Added/activated profile '{profile.DisplayName}' for '{normalized}'.";
    }

    private async void OnMarkAllSeenClick(object sender, RoutedEventArgs e)
    {
        int cleared = _vm.Profiles.MarkAllSeen();
        if (cleared == 0)
        {
            StatusFooterText.Text = "No ✨ NEW profiles to clear.";
            return;
        }

        _vm.ReloadProfilesIntoView();
        await RefreshLiveAsync();
        StatusFooterText.Text = $"Marked {cleared} auto-discovered profile(s) as seen.";
    }

    private async void OnMarkSelectedFamilySeenClick(object sender, RoutedEventArgs e)
    {
        if (FamilyGrid.SelectedItem is not FamilySummaryRow fam) return;
        if (_vm.Profiles.MarkProfileSeen(fam.ProfileId))
        {
            _vm.ReloadProfilesIntoView();
            await RefreshLiveAsync();
            StatusFooterText.Text = $"Cleared ✨ NEW marker for '{fam.ProfileName}'.";
        }
    }

    private void OnOpenSelectedFamilyPolicyClick(object sender, RoutedEventArgs e)
    {
        if (FamilyGrid.SelectedItem is FamilySummaryRow fam)
        {
            OpenPolicyTabForProfile(fam.ProfileId);
        }
    }

    private async void OnIgnoreSelectedFamilyClick(object sender, RoutedEventArgs e)
    {
        if (FamilyGrid.SelectedItem is not FamilySummaryRow fam) return;
        if (string.Equals(fam.ProfileId, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            StatusFooterText.Text = "The Generic catch-all family cannot be ignored.";
            return;
        }

        _vm.Profiles.SetProfileIgnored(fam.ProfileId, ignored: true);
        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(null);
        await RefreshLiveAsync();
        StatusFooterText.Text = $"🚫 Ignored '{fam.ProfileName}' (Policy=Off, hidden from Overview family list).";
    }

    private async void OnToggleIgnoreSelectedProfileClick(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not EditableProfileVm row)
        {
            StatusFooterText.Text = "Select a profile row first.";
            return;
        }

        if (string.Equals(row.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            StatusFooterText.Text = "The Generic catch-all profile cannot be ignored.";
            return;
        }

        AppProfile? updated = _vm.Profiles.SetProfileIgnored(row.Id, !row.IsIgnored);
        if (updated is null) return;

        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(null);
        ProfilesGrid.SelectedItem = _vm.ProfileRows.FirstOrDefault(r => string.Equals(r.Id, updated.Id, StringComparison.OrdinalIgnoreCase));
        await RefreshLiveAsync();
        StatusFooterText.Text = updated.IsIgnored
            ? $"🚫 Ignored '{updated.DisplayName}' (Policy=Off, hidden from Overview)."
            : $"✅ Restored '{updated.DisplayName}' (Policy={updated.Mode}).";
    }

    private async void OnDeleteCustomProfileClick(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not EditableProfileVm row)
        {
            StatusFooterText.Text = "Select a custom or auto-discovered profile row first.";
            return;
        }

        if (row.IsBuiltIn || string.Equals(row.Id, "generic-default", StringComparison.OrdinalIgnoreCase))
        {
            StatusFooterText.Text = "Built-in profiles cannot be deleted (use 'Ignore / Unignore' or set Mode=Off instead).";
            return;
        }

        if (_vm.Profiles.RemoveCustomProfile(row.Id))
        {
            _vm.ReloadProfilesIntoView();
            RefreshDietProfileCombo(null);
            await RefreshLiveAsync();
            StatusFooterText.Text = $"🗑️ Deleted custom profile '{row.DisplayName}'.";
        }
    }

    private async void OnAiTuneProfileClick(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not EditableProfileVm row)
        {
            StatusFooterText.Text = "Select an app profile row first.";
            return;
        }

        AppProfile? profile = _vm.Profiles.Profiles.FirstOrDefault(p => string.Equals(p.Id, row.Id, StringComparison.OrdinalIgnoreCase));
        if (profile is null) return;

        AiProfileAdviceBorder.Visibility = Visibility.Visible;
        AiProfileAdviceHeaderText.Text = $"✨ ANALYZING BASELINE FOR {profile.DisplayName.ToUpperInvariant()}...";
        AiProfileAdviceBox.Text = "Querying SpectraGravity AI Core (http://127.0.0.1:8080)...";
        AiTuneProfileBtn.IsEnabled = false;
        try
        {
            CommitAiAdviceResult advice = await _vm.AskSpectraGravityForProfileAsync(profile);
            AiProfileAdviceHeaderText.Text = $"✨ {advice.EngineUsed.ToUpperInvariant()}";
            AiProfileAdviceBox.Text = advice.DiagnosisText;
            StatusFooterText.Text = $"Profile tuning analysis ready via {advice.EngineUsed}.";
        }
        finally
        {
            AiTuneProfileBtn.IsEnabled = true;
        }
    }

    private async void OnApplyRecommendedThresholdClick(object sender, RoutedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not EditableProfileVm row)
        {
            StatusFooterText.Text = "Select an app profile row first.";
            return;
        }

        AppProfile? existing = _vm.Profiles.Profiles.FirstOrDefault(p => string.Equals(p.Id, row.Id, StringComparison.OrdinalIgnoreCase));
        if (existing is null) return;

        ProfileRecommendation rec = ProfileObservationStore.EvaluateRecommendation(existing, _vm.Observations.GetObservation(existing.Id));
        if (rec.RecommendedThresholdMb is not double recMb)
        {
            StatusFooterText.Text = $"{existing.DisplayName}: {rec.Reasoning}";
            return;
        }

        AppProfile updated = row.ToModel(existing) with
        {
            HelperRecycleThresholdMb = recMb,
            Mode = row.Mode == PolicyMode.Observe ? rec.SuggestedMode : row.Mode,
        };
        _vm.Profiles.UpsertProfile(updated);
        _vm.ReloadProfilesIntoView();
        RefreshDietProfileCombo(null);
        ProfilesGrid.SelectedItem = _vm.ProfileRows.FirstOrDefault(r => string.Equals(r.Id, updated.Id, StringComparison.OrdinalIgnoreCase));
        await RefreshLiveAsync();
        StatusFooterText.Text = $"🎯 Applied learned baseline to '{updated.DisplayName}': Min Commit = {updated.HelperRecycleThresholdMb:F0} MB, Mode = {updated.Mode}.";
    }

    private void OpenPolicyTabForProfile(string profileId)
    {
        MainTabs.SelectedIndex = 4; // Policies & Proposals tab
        EditableProfileVm? target = _vm.ProfileRows.FirstOrDefault(r => string.Equals(r.Id, profileId, StringComparison.OrdinalIgnoreCase));
        if (target is not null)
        {
            ProfilesGrid.SelectedItem = target;
            ProfilesGrid.ScrollIntoView(target);
        }
    }

    // ---- Selection Inspector Panels --------------------------------------------------------

    private void OnFamilySelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (FamilyGrid.SelectedItem is not FamilySummaryRow fam)
        {
            InspectFamilyTreeBtn.IsEnabled = false;
            FamilyDetailTitleText.Text = "Select a family row on the left (hover for quick summary, double-click to inspect its process tree).";
            FamilyDetailMetricsText.Visibility = Visibility.Collapsed;
            FamilyDetailBaselineText.Visibility = Visibility.Collapsed;
            FamilyDetailExeBox.Visibility = Visibility.Collapsed;
            FamilyInspectorActionsPanel.Visibility = Visibility.Collapsed;
            return;
        }

        InspectFamilyTreeBtn.IsEnabled = true;
        AppProfile? prof = _vm.Profiles.Profiles.FirstOrDefault(p => p.Id == fam.ProfileId);
        FamilyDetailTitleText.Text = $"{fam.ProfileName}  [{fam.ProfileId}]  •  {fam.StatusBadge}";
        FamilyDetailMetricsText.Text = prof is null
            ? string.Format(
                CultureInfo.InvariantCulture,
                "Policy: {0} | Procs: {1} ({2} helpers)\nCommit: {3:F1} MB | RAM WS: {4:F1} MB | ~Cold: {5:F1} MB",
                fam.PolicyMode, fam.ProcessCount, fam.RecyclableHelpers,
                fam.TotalPrivateCommitMb, fam.TotalWorkingSetMb, fam.TotalColdApproxMb)
            : string.Format(
                CultureInfo.InvariantCulture,
                "Policy: {0} (Threshold >= {1:F0} MB, Idle >= {2}m, Cooldown {3}m, Cap {4}/day)\n" +
                "Procs: {5} ({6} helpers) | Commit: {7:F1} MB | RAM WS: {8:F1} MB | ~Cold: {9:F1} MB",
                fam.PolicyMode, prof.HelperRecycleThresholdMb, prof.MinIdleMinutes, prof.CooldownMinutes, prof.DailyActionCap,
                fam.ProcessCount, fam.RecyclableHelpers, fam.TotalPrivateCommitMb, fam.TotalWorkingSetMb, fam.TotalColdApproxMb);
        FamilyDetailMetricsText.Visibility = Visibility.Visible;

        FamilyDetailBaselineText.Text = $"Baseline: {fam.BaselineSummary}";
        FamilyDetailBaselineText.Visibility = Visibility.Visible;

        string exe = string.IsNullOrWhiteSpace(fam.PrimaryExecutablePath) ? "(Protected / Not accessible)" : fam.PrimaryExecutablePath;
        string flags = prof is { DietFlags.Count: > 0 } ? string.Join(" ", prof.DietFlags) : "(None)";
        FamilyDetailExeBox.Text = $"Exe: {exe}\nDiet Flags: {flags}";
        FamilyDetailExeBox.Visibility = Visibility.Visible;

        MarkFamilySeenBtn.Visibility = fam.IsNew ? Visibility.Visible : Visibility.Collapsed;
        IgnoreFamilyBtn.IsEnabled = !string.Equals(fam.ProfileId, "generic-default", StringComparison.OrdinalIgnoreCase);
        FamilyInspectorActionsPanel.Visibility = Visibility.Visible;
    }

    private void OnProcessSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (ProcessesGrid.SelectedItem is not ProcessRowVm row)
        {
            ProcessDetailHeaderText.Text = "SELECTED PROCESS INSPECTOR  •  Select any row to view full policy reason, growth deltas, executable path, and command line (double-click to open Commit X-Ray).";
            ProcessDetailMetricsText.Visibility = Visibility.Collapsed;
            ProcessDetailReasonText.Visibility = Visibility.Collapsed;
            ProcessDetailPathsBox.Visibility = Visibility.Collapsed;
            ProcessInspectorBorder.ToolTip = "Selected Process Inspector: displays full unclipped safety reasoning, memory/growth telemetry, and copyable executable/command-line paths. Drag the splitter bar above to resize.";
            return;
        }

        ProcessWorkerNode n = row.Node;
        string parentState = n.ParentIsAlive ? "alive" : "exited/root";
        string started = n.StartTimeUtc == DateTime.MinValue
            ? "unknown"
            : n.StartTimeUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);

        ProcessDetailHeaderText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "{0}  •  PID {1} (PPID {2}, {3})  •  {4}  •  Profile: {5}  •  Safety: {6}",
            n.ProcessName, n.ProcessId, n.ParentProcessId, parentState,
            row.RoleDisplay, string.IsNullOrEmpty(n.ProfileId) ? "generic-default" : n.ProfileId, row.EligibilityBadge);

        ProcessDetailMetricsText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "Commit: {0:F1} MB | RAM WS: {1:F1} MB | ~Cold: {2:F1} MB | CPU: {3:F1}s | Started: {4} | " +
            "5m Δ: {5:+#0.0;-#0.0;0.0} MB | 15m Δ: {6:+#0.0;-#0.0;0.0} MB | Session Δ: {7:+#0.0;-#0.0;0.0} MB | Leak: {8}",
            n.PrivateCommitMb, n.WorkingSetMb, n.NotResidentApproxMb, n.CpuSeconds, started,
            n.CommitDelta5mMb, n.CommitDelta15mMb, n.CommitDeltaSessionMb, row.LeakRateDisplay);
        ProcessDetailMetricsText.Visibility = Visibility.Visible;

        ProcessDetailReasonText.Text = $"Policy Reason: {n.RecycleNote}";
        ProcessDetailReasonText.Visibility = Visibility.Visible;

        string exe = string.IsNullOrWhiteSpace(n.ExecutablePath) ? "(Access denied or kernel process)" : n.ExecutablePath;
        string cmd = string.IsNullOrWhiteSpace(n.CommandLine) ? "(Not available)" : n.CommandLine;
        ProcessDetailPathsBox.Text = $"Exe: {exe}\nCmd: {cmd}";
        ProcessDetailPathsBox.Visibility = Visibility.Visible;
        ProcessInspectorBorder.ToolTip = $"Inspecting {n.ProcessName} (PID {n.ProcessId}, {row.EligibilityBadge}). Select text below to copy paths/flags, drag the splitter bar above to resize, or double-click the process row to run Commit X-Ray.";
    }

    private void OnXRayRegionSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (XRayRegionsGrid.SelectedItem is not MemoryRegionItem reg)
        {
            RegionDetailText.Text = "Select or hover a memory region above to inspect its exact address span, protection flags, and Hot RAM vs Not-Resident split.";
            return;
        }

        ulong endAddr = reg.BaseAddress + reg.SizeBytes;
        double hotPct = reg.SizeBytes > 0 ? (reg.ResidentBytes * 100.0 / reg.SizeBytes) : 0.0;
        string zeroNote = reg.ZeroPageRatio is double z
            ? string.Format(CultureInfo.InvariantCulture, "{0:P1} zero pages", z)
            : "Zero-page scan off";

        RegionDetailText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "Range: 0x{0:X12} – 0x{1:X12} ({2:F2} MB) | Kind: {3} | Protection: {4} | " +
            "Hot RAM: {5:F2} MB ({6:F1}%) | Not-Resident: {7:F2} MB | {8}",
            reg.BaseAddress, endAddr, reg.SizeMb, reg.Kind, reg.Protection,
            reg.ResidentBytes / 1048576.0, hotPct, reg.NotResidentBytes / 1048576.0, zeroNote);
    }

    private void OnLeakAlertSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (LeakAlertsGrid.SelectedItem is not CommitLeakAlert alert)
        {
            AlertDetailHeaderText.Text = "SELECTED LEAK ALERT DETAILS  •  Select or hover an alert above to inspect its full growth history and reason (double-click to run Commit X-Ray).";
            AlertDetailBodyText.Visibility = Visibility.Collapsed;
            return;
        }

        AlertDetailHeaderText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "[{0}] {1} (PID {2}, {3})  •  Est. Rate: +{4:F0} MB/hr  •  Sustained Samples: {5}",
            alert.Severity, alert.ProcessName, alert.ProcessId, alert.Role,
            alert.EstimatedLeakMbPerHour, alert.ConsecutiveGrowthIntervals);
        AlertDetailBodyText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "Commit: {0:F1} MB | RAM WS: {1:F1} MB | 5m Δ: {2:+#0.0;-#0.0;0.0} MB | 15m Δ: {3:+#0.0;-#0.0;0.0} MB | Session Δ: {4:+#0.0;-#0.0;0.0} MB\nReason: {5}",
            alert.CurrentCommitMb, alert.WorkingSetMb, alert.Delta5mMb, alert.Delta15mMb, alert.DeltaSinceStartMb, alert.Reason);
        AlertDetailBodyText.Visibility = Visibility.Visible;
    }

    private void OnProposalSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (ProposalsGrid.SelectedItem is not ProposedPolicyAction prop)
        {
            ProposalDetailText.Text = "Select or hover a pending proposal above to inspect its full reason and target details.";
            return;
        }

        ProposalDetailText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "{0} (PID {1}, {2}) • Profile: {3} • Action: {4} • Commit: {5:F1} MB (WS {6:F1} MB) • Auto-Eligible: {7} • Reason: {8}",
            prop.Target.ProcessName, prop.Target.ProcessId, prop.Target.Role, prop.ProfileId,
            prop.ActionKind, prop.Target.PrivateCommitMb, prop.Target.WorkingSetMb,
            prop.EligibleForAuto ? "Yes" : "No", prop.Reason);
    }

    private void OnProfileSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (ProfilesGrid.SelectedItem is not EditableProfileVm prof)
        {
            ProfileDetailText.Text = "Select or hover a profile above to view its learned baseline, matching rules, and Commit Diet flags.";
            AiProfileAdviceBorder.Visibility = Visibility.Collapsed;
            return;
        }

        string modeHelp = prof.Mode switch
        {
            PolicyMode.Off => "Disabled (no alerts or proposals)",
            PolicyMode.Observe => "Telemetry & leak radar only (no recycle proposals)",
            PolicyMode.ProposeNotify => "Raises tray/UI proposals requiring user approval",
            PolicyMode.Auto => "Recycles eligible idle helpers automatically when guards pass",
            _ => prof.Mode.ToString(),
        };
        string procs = string.IsNullOrWhiteSpace(prof.ProcessNamesCsv) ? "(Generic catch-all for unmatched processes)" : prof.ProcessNamesCsv;
        string flags = string.IsNullOrWhiteSpace(prof.DietFlagsJoined) ? "(None)" : prof.DietFlagsJoined;
        string baseline = string.IsNullOrWhiteSpace(prof.BaselineDetail) ? prof.BaselineSummary : prof.BaselineDetail;

        ProfileDetailText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "[{0}] {1} ({2}) • Mode: {3} ({4}) • Processes: {5} • Job Cap: {6} MB • Diet Flags: {7}\nBaseline: {8}",
            prof.Id, prof.DisplayName, prof.StatusDisplay, prof.Mode, modeHelp, procs, prof.JobCommitCeilingMb, flags, baseline);
    }

    private void OnActionLogSelectionChanged(object sender, Controls.SelectionChangedEventArgs e)
    {
        if (ActionLogGrid.SelectedItem is not CommitActionResult act)
        {
            ActionDetailHeaderText.Text = "SELECTED ACTION LOG ENTRY  •  Select or hover an entry above to view its full unclipped audit message and PID details.";
            ActionDetailMessageBox.Visibility = Visibility.Collapsed;
            return;
        }

        string respawn = act.RespawnedProcessId is int rp ? $" -> Respawned PID {rp}" : string.Empty;
        ActionDetailHeaderText.Text = string.Format(
            CultureInfo.InvariantCulture,
            "[{0}] {1} • {2} ({3}) • {4} (PID {5}, {6}{7}) • Before {8:F1} MB -> After {9:F1} MB (Saved {10:F1} MB) • ID: {11}",
            act.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            act.ActionName,
            act.Success ? "SUCCESS" : "FAILED / BLOCKED",
            act.DryRun ? "DRY-RUN" : "LIVE",
            act.TargetProcessName,
            act.TargetProcessId,
            act.TargetRole,
            respawn,
            act.CommitBeforeMb,
            act.CommitAfterMb,
            act.SavedMb,
            act.ActionId);
        ActionDetailMessageBox.Text = act.Message;
        ActionDetailMessageBox.Visibility = Visibility.Visible;
    }

    // ---- Commit Diet Launcher Tab ----------------------------------------------------------

    private void OnDietProfileSelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        if (DietProfileCombo.SelectedItem is not AppProfile prof) return;
        DietJobCapBox.Text = prof.JobCommitCeilingMb.ToString(CultureInfo.InvariantCulture);

        ProcessRowVm? live = _vm.ProcessRows.FirstOrDefault(r =>
            r.ProfileId == prof.Id && !string.IsNullOrEmpty(r.Node.ExecutablePath));
        if (live is not null)
        {
            DietExePathBox.Text = live.Node.ExecutablePath;
        }
        else
        {
            DietExePathBox.Text = string.Empty;
        }

        bool isFirefox = prof.ProcessNames.Any(n =>
            n.Equals("firefox", StringComparison.OrdinalIgnoreCase) ||
            n.Equals("librewolf", StringComparison.OrdinalIgnoreCase) ||
            n.Equals("waterfox", StringComparison.OrdinalIgnoreCase));

        bool isChromium = prof.IsChromiumBased && !isFirefox;
        FlagV8HeapCheck.IsEnabled = isChromium;
        FlagGpuCacheCheck.IsEnabled = isChromium;
        FlagRendererLimitCheck.IsEnabled = isChromium;

        if (isChromium)
        {
            var flagSet = new HashSet<string>(prof.DietFlags, StringComparer.OrdinalIgnoreCase);
            bool hasPresetFlags = flagSet.Count > 0;
            FlagV8HeapCheck.IsChecked = !hasPresetFlags || flagSet.Contains("--js-flags=--max-old-space-size=512");
            FlagGpuCacheCheck.IsChecked = !hasPresetFlags || flagSet.Contains("--disable-gpu-shader-disk-cache");
            FlagRendererLimitCheck.IsChecked = flagSet.Contains("--renderer-process-limit=4");

            string[] extraFlags = prof.DietFlags
                .Where(f => !f.Equals("--js-flags=--max-old-space-size=512", StringComparison.OrdinalIgnoreCase) &&
                            !f.Equals("--disable-gpu-shader-disk-cache", StringComparison.OrdinalIgnoreCase) &&
                            !f.Equals("--renderer-process-limit=4", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            DietCustomFlagsBox.Text = string.Join(" ", extraFlags);
            DietEngineNoticeBorder.Visibility = Visibility.Collapsed;
        }
        else
        {
            FlagV8HeapCheck.IsChecked = false;
            FlagGpuCacheCheck.IsChecked = false;
            FlagRendererLimitCheck.IsChecked = false;
            DietCustomFlagsBox.Text = string.Join(" ", prof.DietFlags);

            DietEngineNoticeText.Text = isFirefox
                ? "🦊 Firefox uses Gecko (not Chromium), so V8/Chromium CLI flags are disabled. You can apply Firefox's native content-process cap (dom.ipc.processCount=4, webIsolated=1) in one click below, then restart Firefox."
                : "ℹ️ Non-Chromium profile: Chromium/V8 flags are disabled for this app. Use Job Per-Process Cap or app-specific Custom Flags below if needed.";
            FirefoxDietActionsPanel.Visibility = isFirefox ? Visibility.Visible : Visibility.Collapsed;
            if (isFirefox)
            {
                FirefoxCapStatusText.Text = $"Status: {FirefoxDietService.GetStatus().Summary}";
            }
            DietEngineNoticeBorder.Visibility = Visibility.Visible;
        }
    }

    private void OnApplyFirefoxDietClick(object sender, RoutedEventArgs e)
    {
        bool dryRun = DryRunCheck.IsChecked == true;
        CommitActionResult res = FirefoxDietService.ApplyContentProcessLimit(processCount: 4, webIsolatedCount: 1, dryRun: dryRun);
        _vm.ActionLogger.Append(res);
        _vm.ReloadActionLog();
        FirefoxCapStatusText.Text = $"Status: {FirefoxDietService.GetStatus().Summary}";
        DietStatusText.Text = res.Message;
        StatusFooterText.Text = res.Message;
    }

    private void OnRemoveFirefoxDietClick(object sender, RoutedEventArgs e)
    {
        bool dryRun = DryRunCheck.IsChecked == true;
        bool isFirefoxRunning = _vm.ProcessRows.Any(r =>
            r.Node.ProcessName.Equals("firefox", StringComparison.OrdinalIgnoreCase) ||
            r.Node.ProcessName.Equals("librewolf", StringComparison.OrdinalIgnoreCase) ||
            r.Node.ProcessName.Equals("waterfox", StringComparison.OrdinalIgnoreCase));

        CommitActionResult res = FirefoxDietService.RemoveContentProcessLimit(isFirefoxRunning: isFirefoxRunning, dryRun: dryRun);
        _vm.ActionLogger.Append(res);
        _vm.ReloadActionLog();
        FirefoxCapStatusText.Text = $"Status: {FirefoxDietService.GetStatus().Summary}";
        DietStatusText.Text = res.Message;
        StatusFooterText.Text = res.Message;
    }

    private void OnBrowseDietExeClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Application Executable for Commit Diet Launch",
            Filter = "Executables (*.exe)|*.exe",
        };
        if (dlg.ShowDialog(this) == true)
        {
            DietExePathBox.Text = dlg.FileName;
        }
    }

    private List<string> CollectSelectedDietFlags()
    {
        var flags = new List<string>();
        if (FlagV8HeapCheck.IsChecked == true) flags.Add("--js-flags=--max-old-space-size=512");
        if (FlagGpuCacheCheck.IsChecked == true) flags.Add("--disable-gpu-shader-disk-cache");
        if (FlagRendererLimitCheck.IsChecked == true) flags.Add("--renderer-process-limit=4");
        if (!string.IsNullOrWhiteSpace(DietCustomFlagsBox.Text))
        {
            flags.AddRange(DietCustomFlagsBox.Text.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        }
        return flags;
    }

    private void OnLaunchUnderDietClick(object sender, RoutedEventArgs e)
    {
        if (DietProfileCombo.SelectedItem is not AppProfile prof) return;
        ulong.TryParse(DietJobCapBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong capMb);
        bool dryRun = DryRunCheck.IsChecked == true;

        CommitActionResult res = _vm.DietLauncher.LaunchUnderDiet(DietExePathBox.Text.Trim(), prof, CollectSelectedDietFlags(), capMb, dryRun);
        _vm.ReloadActionLog();
        DietStatusText.Text = res.Message;
        StatusFooterText.Text = res.Message;
    }

    private async void OnGracefulRelaunchRunningClick(object sender, RoutedEventArgs e)
    {
        if (DietProfileCombo.SelectedItem is not AppProfile prof) return;
        ProcessRowVm? rootRow = _vm.ProcessRows.FirstOrDefault(r =>
            r.ProfileId == prof.Id && r.Node.Role == WorkerRole.RootHost);

        if (rootRow is null)
        {
            DietStatusText.Text = $"No running RootHost found for profile '{prof.DisplayName}'.";
            return;
        }

        await RunGracefulRestartAsync(rootRow.Node);
    }

    private async Task RunGracefulRestartAsync(ProcessWorkerNode root)
    {
        AppProfile prof = _vm.Profiles.ResolveProfile(root.ProcessName);
        ulong.TryParse(DietJobCapBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong capMb);
        bool dryRun = DryRunCheck.IsChecked == true;

        var ask = System.Windows.MessageBox.Show(
            this,
            $"{(dryRun ? "[DRY-RUN]" : "[LIVE]")} Gracefully close '{root.ProcessName}' (PID {root.ProcessId}) via WM_CLOSE and relaunch with selected Diet flags?\n\nUnsaved work/active calls should be closed first; never force-killed.",
            "Confirm Graceful Restart Under Diet",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (ask != MessageBoxResult.Yes) return;

        CommitActionResult res = await _vm.DietLauncher.GracefulRestartUnderDietAsync(
            root, prof, CollectSelectedDietFlags(), capMb, dryRun);
        _vm.ReloadActionLog();
        DietStatusText.Text = res.Message;
        StatusFooterText.Text = res.Message;
        await RefreshLiveAsync();
    }

    // ---- Action Log, Settings & Self-Test Diagnostics --------------------------------------

    private void OnReloadActionLogClick(object sender, RoutedEventArgs e) => _vm.ReloadActionLog();

    private void OnSaveSettingsClick(object sender, RoutedEventArgs e)
    {
        int sampleSec = int.TryParse(SetSampleSecBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int ss) ? Math.Clamp(ss, 3, 120) : 10;
        double deltaMb = double.TryParse(SetLeakDeltaBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out double dm) ? Math.Clamp(dm, 5, 10000) : 40.0;
        double rateMb = double.TryParse(SetLeakRateBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out double rm) ? Math.Clamp(rm, 10, 50000) : 80.0;
        double maxCpu = double.TryParse(SetMaxCpuBox.Text, NumberStyles.Float, CultureInfo.InvariantCulture, out double mc) ? Math.Clamp(mc, 0.2, 50) : 3.0;
        int zeroCap = int.TryParse(SetZeroCapBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out int zc) ? Math.Clamp(zc, 4, 512) : 64;
        bool startWin = SetStartWithWindowsCheck.IsChecked == true;
        bool minTray = SetMinToTrayCheck.IsChecked == true;

        _vm.SettingsStore.Save(_vm.SettingsStore.Settings with
        {
            SamplingIntervalSeconds = sampleSec,
            LeakAlertMinDeltaMb = deltaMb,
            LeakAlertMinRateMbPerHour = rateMb,
            MaxIdleCpuPercent = maxCpu,
            ZeroPageScanCapMb = zeroCap,
            MinimizeToTray = minTray,
            StartWithWindows = startWin,
        });

        ApplyStartWithWindowsRegistry(startWin);
        _timer.Interval = TimeSpan.FromSeconds(sampleSec);
        StatusFooterText.Text = $"Saved settings (Interval={sampleSec}s, StartWithWindows={startWin}).";
    }

    private static void ApplyStartWithWindowsRegistry(bool enable)
    {
        try
        {
            using RegistryKey? key = Registry.CurrentUser.CreateSubKey(RunKeyPath);
            if (key is null) return;
            string? exe = Environment.ProcessPath;
            if (enable && !string.IsNullOrWhiteSpace(exe))
            {
                key.SetValue(RunValueName, $"\"{exe}\" --minimized", RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue(RunValueName, throwOnMissingValue: false);
            }
        }
        catch { }
    }

    private async void OnRunSelfTestClick(object sender, RoutedEventArgs e)
    {
        MainTabs.SelectedIndex = 7; // Settings & Self-Test tab
        DiagnosticsOutputBox.Text = "Running built-in 8-check Win32 self-test...";
        IReadOnlyList<SelfTestCheckResult> checks = await _vm.Diagnostics.RunSelfTestAsync();

        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"=== SpectraCommitManager Self-Test ({DateTime.Now:yyyy-MM-dd HH:mm:ss}) ===");
        int passed = 0;
        foreach (SelfTestCheckResult c in checks)
        {
            if (c.Passed) passed++;
            sb.AppendLine(CultureInfo.InvariantCulture, $"[{(c.Passed ? "PASS" : "FAIL")}] {c.Name,-48} | {c.Detail}");
        }
        sb.AppendLine(CultureInfo.InvariantCulture, $"\nSummary: {passed}/{checks.Count} passed.");
        DiagnosticsOutputBox.Text = sb.ToString();
        StatusFooterText.Text = $"Self-Test complete: {passed}/{checks.Count} passed.";
    }

    private async void OnExportBundleClick(object sender, RoutedEventArgs e)
    {
        MainTabs.SelectedIndex = 7;
        DiagnosticsOutputBox.Text = "Building diagnostics bundle (.zip)...";
        string path = await _vm.Diagnostics.ExportDiagnosticBundleAsync(null, _vm.Radar, _vm.SettingsStore.Settings, _vm.Profiles, _vm.Observations);
        DiagnosticsOutputBox.Text = $"✅ Exported complete diagnostics bundle to:\n{path}\n\nContains: system-summary.json, process-snapshot.csv, xray-top5.md, leak-alerts.json, selftest.txt, settings.json, recent-actions.json, profiles.json, observations.json.";
        StatusFooterText.Text = $"Bundle written to: {Path.GetFileName(path)}";
    }
}
