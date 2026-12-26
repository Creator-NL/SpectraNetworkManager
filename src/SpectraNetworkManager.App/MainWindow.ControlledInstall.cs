using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.ControlledInstall;
using SpectraNetworkManager.Platform.Windows.ControlledInstall;
using Binding = System.Windows.Data.Binding;
using Button = System.Windows.Controls.Button;
using Clipboard = System.Windows.Clipboard;
using HorizontalAlignment = System.Windows.HorizontalAlignment;
using Orientation = System.Windows.Controls.Orientation;
using TextBox = System.Windows.Controls.TextBox;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private ControlledInstallStore? _controlledInstallStore;
    private ControlledInstallSessionMonitor? _controlledInstallMonitor;
    private ControlledInstallManifest? _selectedControlledInstallManifest;

    private readonly ObservableCollection<ControlledInstallSummaryRow> _controlledInstallSummaries = new();
    private readonly ObservableCollection<CiFileRow> _ciFileRows = new();
    private readonly ObservableCollection<InstallRegistryChange> _ciRegistryRows = new();
    private readonly ObservableCollection<CiPersistenceRow> _ciPersistenceRows = new();
    private readonly ObservableCollection<CiProcessRow> _ciProcessRows = new();
    private readonly ObservableCollection<CiNetworkRow> _ciNetworkRows = new();
    private readonly List<string> _ciLiveLogs = new();

    private ICollectionView? _controlledInstallsView;
    private ICollectionView? _ciFilesView;
    private ICollectionView? _ciRegistryView;
    private ICollectionView? _ciPersistenceView;
    private ICollectionView? _ciProcessesView;
    private ICollectionView? _ciNetworkView;

    private void InitControlledInstallUi()
    {
        _controlledInstallStore = new ControlledInstallStore();
        _controlledInstallMonitor = new ControlledInstallSessionMonitor(_processResolver, _hashCache, _controlledInstallStore);

        _controlledInstallMonitor.ProgressUpdated += progress =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (ControlledInstallSessionBanner != null && _controlledInstallMonitor.IsSessionActive)
                {
                    ControlledInstallSessionBanner.Visibility = Visibility.Visible;
                }
                if (ControlledInstallLiveStatsText != null)
                {
                    ControlledInstallLiveStatsText.Text = string.Format(
                        CultureInfo.InvariantCulture,
                        "Processes: {0} ({1} active)  •  Files: {2}  •  Network: {3}",
                        progress.TrackedProcesses,
                        progress.ActiveProcesses,
                        progress.FilesObserved,
                        progress.NetworkConnections);
                }
                if (ControlledInstallLiveStatusText != null)
                {
                    ControlledInstallLiveStatusText.Text = progress.ActiveProcesses > 0
                        ? $"🟢 {progress.StatusText}"
                        : $"🏁 {progress.StatusText}";
                    ControlledInstallLiveStatusText.Foreground = (Brush)FindResource(progress.ActiveProcesses > 0 ? "Green" : "Cyan");
                }
            });
        };

        _controlledInstallMonitor.LiveEventLogged += line =>
        {
            Dispatcher.BeginInvoke(() => AppendControlledInstallLiveLog(line));
        };

        _controlledInstallMonitor.RootInstallerExited += pid =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                StatusText.Text = $"🏁 Controlled Install process tree (Root PID {pid}) exited. Click '⏹ Finish & Save Report' when setup is complete.";
            });
        };

        ControlledInstallsGrid.ItemsSource = _controlledInstallSummaries;
        CiFilesGrid.ItemsSource = _ciFileRows;
        CiRegistryGrid.ItemsSource = _ciRegistryRows;
        CiPersistenceGrid.ItemsSource = _ciPersistenceRows;
        CiProcessesGrid.ItemsSource = _ciProcessRows;
        CiNetworkGrid.ItemsSource = _ciNetworkRows;

        _controlledInstallsView = CollectionViewSource.GetDefaultView(_controlledInstallSummaries);
        _controlledInstallsView.Filter = FilterControlledInstallSummary;

        _ciFilesView = CollectionViewSource.GetDefaultView(_ciFileRows);
        _ciFilesView.Filter = FilterCiDetailItem;

        _ciRegistryView = CollectionViewSource.GetDefaultView(_ciRegistryRows);
        _ciRegistryView.Filter = FilterCiRegistryItem;

        _ciPersistenceView = CollectionViewSource.GetDefaultView(_ciPersistenceRows);
        _ciPersistenceView.Filter = FilterCiDetailItem;

        _ciProcessesView = CollectionViewSource.GetDefaultView(_ciProcessRows);
        _ciProcessesView.Filter = FilterCiDetailItem;

        _ciNetworkView = CollectionViewSource.GetDefaultView(_ciNetworkRows);
        _ciNetworkView.Filter = FilterCiDetailItem;

        RefreshControlledInstallVault();
    }

    private void DisposeControlledInstall()
    {
        try
        {
            _controlledInstallMonitor?.Dispose();
        }
        catch { }
    }

    private void RecordControlledInstallConnections(IReadOnlyList<ConnectionView> connections)
    {
        if (_controlledInstallMonitor == null || !_controlledInstallMonitor.IsSessionActive || connections.Count == 0)
            return;

        _controlledInstallMonitor.RecordObservedConnections(connections, ip =>
        {
            string ipStr = ip.ToString();
            if (_resolvedDomainByIp.TryGetValue(ipStr, out string? domain) && !string.IsNullOrWhiteSpace(domain))
                return domain;
            return _dns.Request(ip);
        });
    }

    private void AppendControlledInstallLiveLog(string line)
    {
        _ciLiveLogs.Add(line);
        if (_ciLiveLogs.Count > 120)
        {
            _ciLiveLogs.RemoveAt(0);
        }
        if (ControlledInstallLiveLogBox != null)
        {
            ControlledInstallLiveLogBox.Text = string.Join(Environment.NewLine, _ciLiveLogs);
            ControlledInstallLiveLogBox.ScrollToEnd();
        }
    }

    private ControlledInstallGuardrails ReadControlledInstallGuardrailsFromUi()
    {
        var policy = ControlledInstallFirewallPolicy.AskMode;
        if (ControlledInstallFirewallCombo?.SelectedItem is ComboBoxItem item && item.Tag is string tag)
        {
            policy = tag switch
            {
                "BlockInternet" => ControlledInstallFirewallPolicy.BlockInternet,
                "AllowInternet" => ControlledInstallFirewallPolicy.AllowInternet,
                _ => ControlledInstallFirewallPolicy.AskMode
            };
        }

        return new ControlledInstallGuardrails
        {
            OfflineInstallSandbox = ControlledInstallOfflineSandboxCheck?.IsChecked == true,
            AutoDisableNewStartupItems = ControlledInstallAutoDisableStartupCheck?.IsChecked == true,
            CreateSystemRestorePoint = ControlledInstallRestorePointCheck?.IsChecked == true,
            PostInstallFirewallPolicy = policy
        };
    }

    private void UpdateControlledInstallSessionButtons(bool active)
    {
        if (ControlledInstallStartBtn != null) ControlledInstallStartBtn.IsEnabled = !active;
        if (ControlledInstallAttachBtn != null) ControlledInstallAttachBtn.IsEnabled = !active;
        if (ControlledInstallFinishBtn != null) ControlledInstallFinishBtn.IsEnabled = active;
        if (ControlledInstallCancelBtn != null) ControlledInstallCancelBtn.IsEnabled = active;
        if (ControlledInstallSessionBanner != null && active)
        {
            ControlledInstallSessionBanner.Visibility = Visibility.Visible;
        }
    }

    private void OnBrowseControlledInstallerClick(object sender, RoutedEventArgs e)
    {
        var dlg = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Setup / Installer Executable (.exe, .msi, .msp)",
            Filter = "Installers (*.exe;*.msi;*.msp)|*.exe;*.msi;*.msp|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) == true)
        {
            ControlledInstallPathBox.Text = dlg.FileName;
        }
    }

    private async void OnStartControlledInstallClick(object sender, RoutedEventArgs e)
    {
        if (_controlledInstallMonitor == null) return;
        string installerPath = ControlledInstallPathBox?.Text?.Trim().Trim('"') ?? string.Empty;
        if (string.IsNullOrWhiteSpace(installerPath) || !File.Exists(installerPath))
        {
            OnBrowseControlledInstallerClick(sender, e);
            installerPath = ControlledInstallPathBox?.Text?.Trim().Trim('"') ?? string.Empty;
            if (string.IsNullOrWhiteSpace(installerPath) || !File.Exists(installerPath))
                return;
        }

        var guardrails = ReadControlledInstallGuardrailsFromUi();
        if ((guardrails.OfflineInstallSandbox || guardrails.CreateSystemRestorePoint) && !_isAdmin)
        {
            var confirm = MessageBox.Show(
                this,
                "You selected Offline Install Sandbox and/or System Restore Point, which require Administrator mode to enforce.\n\nContinue monitoring without Administrator-only guardrails?",
                "Controlled Install — Administrator Note",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;
        }

        _ciLiveLogs.Clear();
        if (ControlledInstallLiveLogBox != null) ControlledInstallLiveLogBox.Clear();
        ControlledInstallSessionBanner.Visibility = Visibility.Visible;
        ControlledInstallStartBtn.IsEnabled = false;
        ControlledInstallAttachBtn.IsEnabled = false;
        StatusText.Text = $"📸 Preparing Controlled Install baseline for {Path.GetFileName(installerPath)}...";

        var (started, msg) = await _controlledInstallMonitor.StartInstallSessionAsync(
            installerPath,
            ControlledInstallArgsBox?.Text,
            guardrails);

        UpdateControlledInstallSessionButtons(started);
        StatusText.Text = msg;
        if (!started)
        {
            Info(msg);
        }
    }

    private async void OnAttachControlledInstallClick(object sender, RoutedEventArgs e)
    {
        if (_controlledInstallMonitor == null) return;
        int? selectedPid = PromptSelectRunningProcessDialog();
        if (selectedPid is not int pid || pid <= 4) return;

        _ciLiveLogs.Clear();
        if (ControlledInstallLiveLogBox != null) ControlledInstallLiveLogBox.Clear();
        ControlledInstallSessionBanner.Visibility = Visibility.Visible;
        ControlledInstallStartBtn.IsEnabled = false;
        ControlledInstallAttachBtn.IsEnabled = false;

        var guardrails = ReadControlledInstallGuardrailsFromUi();
        var (started, msg) = await _controlledInstallMonitor.AttachToProcessSessionAsync(pid, guardrails);
        UpdateControlledInstallSessionButtons(started);
        StatusText.Text = msg;
        if (!started)
        {
            Info(msg);
        }
    }

    private async void OnFinishControlledInstallClick(object sender, RoutedEventArgs e)
    {
        if (_controlledInstallMonitor == null || !_controlledInstallMonitor.IsSessionActive) return;

        ControlledInstallFinishBtn.IsEnabled = false;
        ControlledInstallCancelBtn.IsEnabled = false;
        ControlledInstallLiveStatusText.Text = "⏳ Finalizing post-install Registry, Service, Driver, Startup & File diffs...";
        ControlledInstallLiveStatusText.Foreground = (Brush)FindResource("Amber");
        StatusText.Text = "Finalizing Controlled Install snapshot and computing forensic diffs...";

        try
        {
            var manifest = await _controlledInstallMonitor.FinalizeSessionAsync((exePath, policy) =>
            {
                Dispatcher.Invoke(() => ApplyPostInstallFirewallPolicy(exePath, policy));
            });

            UpdateControlledInstallSessionButtons(active: false);
            ControlledInstallLiveStatusText.Text = manifest != null
                ? $"✅ Saved Controlled Install report for '{manifest.AppName}' ({manifest.Files.Count} files, {manifest.RegistryChanges.Count} Registry diffs)"
                : "Session ended.";
            ControlledInstallLiveStatusText.Foreground = (Brush)FindResource("Green");

            RefreshControlledInstallVault(manifest?.Id);
            if (ProgramsSubTabStartup?.IsChecked == true)
            {
                RefreshStartupItems();
            }

            if (manifest != null)
            {
                StatusText.Text = $"✅ Controlled Install saved: {manifest.AppName} — {manifest.Files.Count} files, {manifest.RegistryChanges.Count} Registry changes, {manifest.ServiceCount} services, {manifest.KernelDriverCount} drivers.";
            }
        }
        catch (Exception ex)
        {
            UpdateControlledInstallSessionButtons(_controlledInstallMonitor.IsSessionActive);
            Error("Failed to finalize Controlled Install", ex);
        }
    }

    private void OnCancelControlledInstallClick(object sender, RoutedEventArgs e)
    {
        if (_controlledInstallMonitor == null || !_controlledInstallMonitor.IsSessionActive) return;
        var res = MessageBox.Show(
            this,
            "Cancel the active Controlled Install monitoring session without saving a report?\n(Temporary Offline Sandbox firewall rules will be cleared immediately.)",
            "Cancel Controlled Install",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (res != MessageBoxResult.Yes) return;

        _controlledInstallMonitor.CancelSession();
        UpdateControlledInstallSessionButtons(active: false);
        ControlledInstallSessionBanner.Visibility = Visibility.Collapsed;
        StatusText.Text = "Controlled Install monitoring cancelled.";
    }

    private void ApplyPostInstallFirewallPolicy(string exePath, ControlledInstallFirewallPolicy policy)
    {
        if (string.IsNullOrWhiteSpace(exePath) || ProtectedPrograms.IsProtected(exePath))
            return;

        try
        {
            if (policy == ControlledInstallFirewallPolicy.BlockInternet)
            {
                _rules.Set(new ProgramRule(exePath, RuleAction.Block, DateTimeOffset.Now, "Blocked by Controlled Install Guardrail", RuleDirection.Both, TrafficScope.All));
                if (_isAdmin)
                {
                    var plan = RulePlanner.Plan(RuleDirection.Both, TrafficScope.All);
                    _enforcer.Block(exePath, plan);
                }
            }
            else if (policy == ControlledInstallFirewallPolicy.AllowInternet)
            {
                _rules.Set(new ProgramRule(exePath, RuleAction.Allow, DateTimeOffset.Now, "Allowed by Controlled Install Guardrail"));
                if (_isAdmin)
                {
                    _enforcer.Unblock(exePath);
                }
            }
        }
        catch { }
    }

    private void RefreshControlledInstallVault(string? selectId = null)
    {
        if (_controlledInstallStore == null) return;
        string? keepId = selectId ?? (ControlledInstallsGrid?.SelectedItem as ControlledInstallSummaryRow)?.Summary.Id;

        _controlledInstallSummaries.Clear();
        foreach (var s in _controlledInstallStore.GetSummaries())
        {
            _controlledInstallSummaries.Add(new ControlledInstallSummaryRow(s));
        }

        _controlledInstallsView?.Refresh();

        if (!string.IsNullOrWhiteSpace(keepId))
        {
            var match = _controlledInstallSummaries.FirstOrDefault(r => r.Summary.Id.Equals(keepId, StringComparison.OrdinalIgnoreCase));
            if (match != null && ControlledInstallsGrid != null)
            {
                ControlledInstallsGrid.SelectedItem = match;
                return;
            }
        }

        if (_controlledInstallSummaries.Count > 0 && ControlledInstallsGrid != null && ControlledInstallsGrid.SelectedItem == null)
        {
            ControlledInstallsGrid.SelectedIndex = 0;
        }
        else if (_controlledInstallSummaries.Count == 0)
        {
            DisplayControlledInstallManifest(null);
        }
    }

    private void OnRefreshControlledInstallsClick(object sender, RoutedEventArgs e)
    {
        RefreshControlledInstallVault();
        StatusText.Text = $"Loaded {_controlledInstallSummaries.Count} Controlled Install manifest(s).";
    }

    private void OnControlledInstallsFilterChanged(object sender, TextChangedEventArgs e)
    {
        _controlledInstallsView?.Refresh();
    }

    private bool FilterControlledInstallSummary(object obj)
    {
        if (obj is not ControlledInstallSummaryRow row) return false;
        string q = ControlledInstallsSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;

        return row.Summary.AppName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.Summary.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.Summary.InstallLocation.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.Summary.InstallerPath.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void OnControlledInstallSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _controlledInstallStore == null) return;
        if (ControlledInstallsGrid.SelectedItem is ControlledInstallSummaryRow row)
        {
            var manifest = _controlledInstallStore.LoadManifest(row.Summary.Id);
            DisplayControlledInstallManifest(manifest);
        }
        else
        {
            DisplayControlledInstallManifest(null);
        }
    }

    private void DisplayControlledInstallManifest(ControlledInstallManifest? manifest)
    {
        _selectedControlledInstallManifest = manifest;
        if (manifest == null)
        {
            if (ControlledInstallPlaceholder != null) ControlledInstallPlaceholder.Visibility = Visibility.Visible;
            if (ControlledInstallDetailsPanel != null) ControlledInstallDetailsPanel.Visibility = Visibility.Collapsed;
            return;
        }

        ControlledInstallPlaceholder.Visibility = Visibility.Collapsed;
        ControlledInstallDetailsPanel.Visibility = Visibility.Visible;

        string ver = string.IsNullOrWhiteSpace(manifest.AppVersion) ? string.Empty : $" v{manifest.AppVersion}";
        CiInspectorTitleText.Text = $"{manifest.AppName}{ver}";
        CiInspectorDateBadge.Text = manifest.CompletedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);

        string pub = string.IsNullOrWhiteSpace(manifest.Publisher) ? manifest.InstallerSigner : manifest.Publisher;
        string loc = string.IsNullOrWhiteSpace(manifest.InstallLocation) ? "(No standard InstallLocation registered)" : manifest.InstallLocation;
        CiInspectorSubtitleText.Text = $"Publisher: {pub}   •   Location: {loc}";

        CiOverviewSummaryBox.Text = BuildControlledInstallOverviewText(manifest);

        _ciFileRows.Clear();
        foreach (var f in manifest.Files)
            _ciFileRows.Add(new CiFileRow(f));

        _ciRegistryRows.Clear();
        foreach (var r in manifest.RegistryChanges)
            _ciRegistryRows.Add(r);

        _ciPersistenceRows.Clear();
        foreach (var p in manifest.PersistenceChanges)
            _ciPersistenceRows.Add(new CiPersistenceRow(p));

        _ciProcessRows.Clear();
        foreach (var pr in manifest.Processes)
            _ciProcessRows.Add(new CiProcessRow(pr));

        _ciNetworkRows.Clear();
        foreach (var n in manifest.NetworkEvents)
            _ciNetworkRows.Add(new CiNetworkRow(n));

        UpdateControlledInstallDetailTabVisibility();
        RefreshCiDetailViews();
    }

    private static string BuildControlledInstallOverviewText(ControlledInstallManifest m)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"APPLICATION:        {m.AppName} {(string.IsNullOrWhiteSpace(m.AppVersion) ? "" : $"({m.AppVersion})")}");
        sb.AppendLine($"PUBLISHER:          {(string.IsNullOrWhiteSpace(m.Publisher) ? "Not specified" : m.Publisher)}");
        sb.AppendLine($"INSTALLER SIGNER:   {m.InstallerSigner}");
        sb.AppendLine($"INSTALLER FILE:     {m.InstallerPath} {(string.IsNullOrWhiteSpace(m.InstallerArguments) ? "" : m.InstallerArguments)}");
        sb.AppendLine($"INSTALLER SHA-256:  {(string.IsNullOrWhiteSpace(m.InstallerSha256) ? "N/A" : m.InstallerSha256)}");
        sb.AppendLine($"INSTALL LOCATION:   {(string.IsNullOrWhiteSpace(m.InstallLocation) ? "Not registered in Uninstall hive" : m.InstallLocation)}");
        sb.AppendLine($"PRIMARY EXECUTABLE: {(string.IsNullOrWhiteSpace(m.PrimaryExecutablePath) ? "None detected" : m.PrimaryExecutablePath)}");
        sb.AppendLine($"UNINSTALL COMMAND:  {(string.IsNullOrWhiteSpace(m.UninstallCommand) ? "None registered (use Leftover Sweeper to remove dropped files)" : m.UninstallCommand)}");
        sb.AppendLine($"SESSION WINDOW:     {m.StartedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  ->  {m.CompletedAtUtc.ToLocalTime():HH:mm:ss}");
        sb.AppendLine();

        sb.AppendLine("═══ RECORDED FOOTPRINT METRICS ═══");
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Files Written / Modified:   {0:N0} ({1}, {2} executable/driver binaries)",
            m.Files.Count, ControlledInstallReportExporter.FormatBytes(m.TotalBytesWritten), m.DroppedExecutableCount));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Registry Modifications:     {0:N0}", m.RegistryChanges.Count));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Windows Services Added:     {0:N0}", m.ServiceCount));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Kernel Drivers (.sys):      {0:N0}", m.KernelDriverCount));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Auto-Start Persistence:     {0:N0}", m.StartupCount));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Spawned Child Processes:    {0:N0}", m.Processes.Count));
        sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "  • Network Callouts Observed:  {0:N0}", m.NetworkEvents.Count));
        sb.AppendLine();

        sb.AppendLine("═══ GUARDRAILS & ROLLBACK STATUS ═══");
        sb.AppendLine($"  • Offline Install Sandbox:    {(m.Guardrails.OfflineInstallSandbox ? "ACTIVE (blocked installer internet during setup)" : "Off")}");
        sb.AppendLine($"  • Auto-Disable New Startup:   {(m.Guardrails.AutoDisableNewStartupItems ? "ACTIVE" : "Off")}");
        sb.AppendLine($"  • Post-Install Firewall:      {m.Guardrails.PostInstallFirewallPolicy}");
        sb.AppendLine($"  • Windows Restore Point:      {(m.RestorePointCreated ? $"✔ {m.RestorePointStatus}" : (string.IsNullOrWhiteSpace(m.RestorePointStatus) ? "Not requested" : m.RestorePointStatus))}");
        sb.AppendLine();

        sb.AppendLine("═══ SECURITY & FORENSIC HIGHLIGHTS ═══");
        int unsignedBins = m.Files.Count(f => f.IsExecutableOrDriver &&
            f.ChangeKind != InstallFileChangeKind.Deleted &&
            (string.IsNullOrWhiteSpace(f.SignerSummary) || f.SignerSummary.Contains("Not signed", StringComparison.OrdinalIgnoreCase) || f.SignerSummary.Contains("Broken", StringComparison.OrdinalIgnoreCase)));

        if (m.KernelDriverCount > 0)
            sb.AppendLine($"  🚨 KERNEL DRIVER ALERT: Installer registered {m.KernelDriverCount} Ring-0 kernel driver(s) (.sys). Inspect 'Services, Drivers & Startup' carefully.");
        if (m.ServiceCount > 0)
            sb.AppendLine($"  ⚠ BACKGROUND SERVICE: Installer registered {m.ServiceCount} Windows Service(s).");
        if (m.StartupCount > 0)
            sb.AppendLine($"  ⚠ AUTO-START HOOKS: Installer added {m.StartupCount} startup entry/entries.");
        if (unsignedBins > 0)
            sb.AppendLine($"  ⚠ UNSIGNED BINARIES: {unsignedBins} dropped executable/DLL/driver binary file(s) are unsigned or unverified.");
        if (m.NetworkEvents.Count > 0)
            sb.AppendLine($"  🌐 INSTALLER TELEMETRY: Installer contacted {m.NetworkEvents.Count} remote network endpoint(s) during installation.");
        if (m.KernelDriverCount == 0 && m.ServiceCount == 0 && m.StartupCount == 0 && unsignedBins == 0)
            sb.AppendLine("  ✔ Clean user-space install: No kernel drivers, no background services, no auto-start persistence, and no unsigned binaries detected.");

        return sb.ToString();
    }

    private void OnControlledInstallDetailTabChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        UpdateControlledInstallDetailTabVisibility();
    }

    private void UpdateControlledInstallDetailTabVisibility()
    {
        if (CiOverviewPanel == null || CiFilesGrid == null || CiRegistryGrid == null || CiPersistenceGrid == null || CiProcNetPanel == null)
            return;

        bool ov = CiDetailTabOverview?.IsChecked == true;
        bool fi = CiDetailTabFiles?.IsChecked == true;
        bool rg = CiDetailTabRegistry?.IsChecked == true;
        bool ps = CiDetailTabPersistence?.IsChecked == true;
        bool pn = CiDetailTabProcNet?.IsChecked == true;

        CiOverviewPanel.Visibility = ov ? Visibility.Visible : Visibility.Collapsed;
        CiFilesGrid.Visibility = fi ? Visibility.Visible : Visibility.Collapsed;
        CiRegistryGrid.Visibility = rg ? Visibility.Visible : Visibility.Collapsed;
        CiPersistenceGrid.Visibility = ps ? Visibility.Visible : Visibility.Collapsed;
        CiProcNetPanel.Visibility = pn ? Visibility.Visible : Visibility.Collapsed;

        if (CiRegistryCategoryCombo != null)
        {
            CiRegistryCategoryCombo.Visibility = rg ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private void OnControlledInstallDetailFilterChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        RefreshCiDetailViews();
    }

    private void RefreshCiDetailViews()
    {
        _ciFilesView?.Refresh();
        _ciRegistryView?.Refresh();
        _ciPersistenceView?.Refresh();
        _ciProcessesView?.Refresh();
        _ciNetworkView?.Refresh();
    }

    private bool FilterCiDetailItem(object obj)
    {
        string q = ControlledInstallDetailSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;

        return obj switch
        {
            CiFileRow f => f.Path.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || f.SignerSummary.Contains(q, StringComparison.OrdinalIgnoreCase)
                        || f.Sha256.Contains(q, StringComparison.OrdinalIgnoreCase),
            CiPersistenceRow p => p.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                               || p.TargetPath.Contains(q, StringComparison.OrdinalIgnoreCase)
                               || p.KindDisplay.Contains(q, StringComparison.OrdinalIgnoreCase),
            CiProcessRow pr => pr.ProcessName.Contains(q, StringComparison.OrdinalIgnoreCase)
                            || pr.CommandDisplay.Contains(q, StringComparison.OrdinalIgnoreCase),
            CiNetworkRow n => n.RemoteEndpoint.Contains(q, StringComparison.OrdinalIgnoreCase)
                           || n.HostnameOrDomain.Contains(q, StringComparison.OrdinalIgnoreCase)
                           || n.ProcessDisplay.Contains(q, StringComparison.OrdinalIgnoreCase),
            _ => true
        };
    }

    private bool FilterCiRegistryItem(object obj)
    {
        if (obj is not InstallRegistryChange r) return false;

        if (CiRegistryCategoryCombo?.SelectedItem is ComboBoxItem catItem &&
            catItem.Tag is string catTag &&
            !string.Equals(catTag, "All", StringComparison.OrdinalIgnoreCase))
        {
            if (!r.Category.ToString().Equals(catTag, StringComparison.OrdinalIgnoreCase))
                return false;
        }

        string q = ControlledInstallDetailSearchBox?.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrEmpty(q)) return true;

        return r.KeyPath.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.ValueName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.NewValue.Contains(q, StringComparison.OrdinalIgnoreCase)
            || r.OldValue.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    // ── Manifest Action Buttons ───────────────────────────────────────────────

    private async void OnAuditControlledInstallAiClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;

        AiTab.IsChecked = true;
        OnViewChanged(this, new RoutedEventArgs());

        string targetExe = !string.IsNullOrWhiteSpace(m.PrimaryExecutablePath) && File.Exists(m.PrimaryExecutablePath)
            ? m.PrimaryExecutablePath
            : m.InstallerPath;

        if (!string.IsNullOrWhiteSpace(targetExe))
        {
            _aiSelectedPath = targetExe;
            _aiSelectedPid = 0;
            _aiSelectedName = m.AppName;
            AiTargetDisplay.Text = targetExe;
            AiTargetTitle.Text = $"{m.AppName} (Controlled Install Footprint)";
        }

        var promptSb = new StringBuilder();
        promptSb.AppendLine($"Audit this recorded Controlled Install footprint for **{m.AppName}** {(string.IsNullOrWhiteSpace(m.AppVersion) ? "" : $"v{m.AppVersion}")}:");
        promptSb.AppendLine($"- Installer: `{Path.GetFileName(m.InstallerPath)}` | Signer: {m.InstallerSigner} | SHA-256: {(string.IsNullOrEmpty(m.InstallerSha256) ? "N/A" : m.InstallerSha256[..Math.Min(16, m.InstallerSha256.Length)] + "...")}");
        promptSb.AppendLine($"- Install Location: `{(string.IsNullOrEmpty(m.InstallLocation) ? "None" : m.InstallLocation)}`");
        promptSb.AppendLine($"- Files Written/Modified: {m.Files.Count} ({ControlledInstallReportExporter.FormatBytes(m.TotalBytesWritten)}, {m.DroppedExecutableCount} binaries)");

        var unsignedFiles = m.Files
            .Where(f => f.IsExecutableOrDriver && (string.IsNullOrEmpty(f.SignerSummary) || f.SignerSummary.Contains("Not signed", StringComparison.OrdinalIgnoreCase)))
            .Take(8)
            .Select(f => Path.GetFileName(f.Path))
            .ToList();
        if (unsignedFiles.Count > 0)
            promptSb.AppendLine($"- Unsigned Binaries Dropped: {string.Join(", ", unsignedFiles)}");

        if (m.PersistenceChanges.Count > 0)
        {
            promptSb.AppendLine("- Services, Drivers & Startup Hooks:");
            foreach (var p in m.PersistenceChanges.Take(10))
                promptSb.AppendLine($"  • [{p.Kind}] {p.Name} -> `{p.TargetPath}` ({p.LocationOrStartType})");
        }

        var notableReg = m.RegistryChanges
            .Where(r => r.Category != InstallRegistryCategory.Software)
            .Take(10)
            .ToList();
        if (notableReg.Count > 0)
        {
            promptSb.AppendLine("- Notable Registry Changes:");
            foreach (var r in notableReg)
                promptSb.AppendLine($"  • [{r.Category}] `{r.KeyPath}` ({r.ValueName} = {r.NewValue})");
        }

        if (m.NetworkEvents.Count > 0)
        {
            promptSb.AppendLine("- Installer Network Callouts:");
            foreach (var n in m.NetworkEvents.Take(8))
                promptSb.AppendLine($"  • {n.ProcessName} -> {n.RemoteEndpoint} ({n.HostnameOrDomain})");
        }

        promptSb.AppendLine();
        promptSb.Append("Please give a clear security assessment: Is this footprint normal for this software, did it install hidden persistence/services/drivers or telemetry, and what firewall or startup posture do you recommend?");

        string userPrompt = promptSb.ToString();
        AiChatMessages.Add(new AiChatMessage("You", $"🧪 Audit Controlled Install: {m.AppName} ({m.Files.Count} files, {m.RegistryChanges.Count} Registry diffs, {m.ServiceCount} services, {m.KernelDriverCount} drivers)", isUser: true));
        AiChatScrollViewer?.ScrollToEnd();

        AiChatTypingIndicator.Visibility = Visibility.Visible;
        StatusText.Text = $"✨ Spectra AI is auditing the Controlled Install footprint for {m.AppName}...";

        try
        {
            string? answer = null;
            bool ready = IsMinimalAiModelLoadingAllowed && await _aiCoordinator.Ollama.IsAvailableAsync();
            if (ready)
            {
                string sysPrompt = "You are Spectra AI, an elite Windows forensic software installation auditor inside SpectraNetworkManager. Analyze the recorded Controlled Install footprint (files, digital signatures, Registry keys, services, kernel drivers, startup persistence, and network callouts) and provide a concise, structured verdict, notable risks/persistence, and concrete recommendations.";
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
                answer = BuildDeterministicInstallAuditSummary(m);
            }

            AiChatMessages.Add(new AiChatMessage("Spectra AI", answer.Trim(), isUser: false));
            AiChatScrollViewer?.ScrollToEnd();
            StatusText.Text = $"✨ Spectra AI completed install audit for {m.AppName}.";
        }
        catch (Exception ex)
        {
            AiChatMessages.Add(new AiChatMessage("Spectra AI", BuildDeterministicInstallAuditSummary(m) + $"\n\n*(Local LLM note: {ex.Message})*", isUser: false));
            AiChatScrollViewer?.ScrollToEnd();
        }
        finally
        {
            AiChatTypingIndicator.Visibility = Visibility.Collapsed;
        }
    }

    private static string BuildDeterministicInstallAuditSummary(ControlledInstallManifest m)
    {
        var sb = new StringBuilder();
        bool signed = m.InstallerSigner.StartsWith('✔');
        int risk = 10;
        if (!signed) risk += 25;
        if (m.KernelDriverCount > 0) risk += 30;
        if (m.ServiceCount > 0) risk += 15;
        if (m.StartupCount > 0) risk += 10;
        if (m.NetworkEvents.Count > 0) risk += 10;
        risk = Math.Clamp(risk, 5, 95);

        sb.AppendLine($"### 🧪 Controlled Install Forensic Audit — {m.AppName} (Heuristic Risk: {risk}/100)");
        sb.AppendLine($"- **Installer Signature:** {m.InstallerSigner}");
        sb.AppendLine($"- **Disk Footprint:** {m.Files.Count} files ({ControlledInstallReportExporter.FormatBytes(m.TotalBytesWritten)}), {m.DroppedExecutableCount} executable/driver binaries.");
        sb.AppendLine($"- **Persistence & Kernel Surface:** {m.KernelDriverCount} kernel driver(s), {m.ServiceCount} Windows service(s), {m.StartupCount} startup entry/entries.");
        sb.AppendLine($"- **Network Activity During Setup:** {m.NetworkEvents.Count} remote connection(s).");
        sb.AppendLine();

        if (m.KernelDriverCount > 0)
            sb.AppendLine("🚨 **High-Privilege Notice:** This installer registered a Ring-0 kernel driver (`.sys`). Only keep this software if you explicitly trust the vendor (e.g., hardware driver or anti-cheat).");
        else if (!signed)
            sb.AppendLine("⚠️ **Unsigned Installer:** The installer lacks a verified Authenticode signature. Consider keeping the installed executable blocked in Windows Firewall unless it genuinely requires internet access.");
        else
            sb.AppendLine("✅ **Standard Footprint:** Installer is cryptographically signed and did not load Ring-0 kernel drivers. If the app works offline, you can click **Block App in Firewall** to eliminate background telemetry.");

        return sb.ToString();
    }

    private void OnBlockControlledInstallAppClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;
        string target = !string.IsNullOrWhiteSpace(m.PrimaryExecutablePath) ? m.PrimaryExecutablePath : m.InstallerPath;
        if (string.IsNullOrWhiteSpace(target))
        {
            Info("No primary executable path was recorded for this install.");
            return;
        }
        TryQuickBlock(target, m.AppName);
    }

    private void OnAllowControlledInstallAppClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;
        string target = !string.IsNullOrWhiteSpace(m.PrimaryExecutablePath) ? m.PrimaryExecutablePath : m.InstallerPath;
        if (string.IsNullOrWhiteSpace(target))
        {
            Info("No primary executable path was recorded for this install.");
            return;
        }
        TryAllow(target, m.AppName, existing: null);
    }

    private void OnOpenControlledInstallFolderClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;

        if (!string.IsNullOrWhiteSpace(m.InstallLocation) && Directory.Exists(m.InstallLocation))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{m.InstallLocation}\"") { UseShellExecute = true });
            return;
        }
        if (!string.IsNullOrWhiteSpace(m.PrimaryExecutablePath) && File.Exists(m.PrimaryExecutablePath))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{m.PrimaryExecutablePath}\"") { UseShellExecute = true });
            return;
        }
        if (!string.IsNullOrWhiteSpace(m.InstallerPath) && File.Exists(m.InstallerPath))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{m.InstallerPath}\"") { UseShellExecute = true });
            return;
        }
        Info("The recorded installation folder is no longer present on disk.");
    }

    private void OnExportControlledInstallHtmlClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;

        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Controlled Install Forensic HTML Report",
            Filter = "HTML Report (*.html)|*.html",
            FileName = $"Spectra-ControlledInstall-{SanitizeFileNamePart(m.AppName)}-{m.CompletedAtUtc:yyyyMMdd}.html"
        };
        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, ControlledInstallReportExporter.ExportHtml(m), Encoding.UTF8);
            StatusText.Text = $"Exported Controlled Install HTML report to {dlg.FileName}";
        }
    }

    private void OnExportControlledInstallJsonClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null) return;

        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Controlled Install Manifest JSON",
            Filter = "JSON Manifest (*.json)|*.json",
            FileName = $"Spectra-ControlledInstall-{SanitizeFileNamePart(m.AppName)}-{m.CompletedAtUtc:yyyyMMdd}.json"
        };
        if (dlg.ShowDialog(this) == true)
        {
            File.WriteAllText(dlg.FileName, ControlledInstallReportExporter.ExportJson(m), Encoding.UTF8);
            StatusText.Text = $"Exported Controlled Install JSON manifest to {dlg.FileName}";
        }
    }

    private void OnDeleteControlledInstallRecordClick(object sender, RoutedEventArgs e)
    {
        var m = _selectedControlledInstallManifest;
        if (m == null || _controlledInstallStore == null) return;

        var res = MessageBox.Show(
            this,
            $"Delete the recorded Controlled Install history entry for '{m.AppName}'?\n\n(This only removes the log record from SpectraNetworkManager; use 'Controlled Uninstall & Sweep Leftovers' if you want to uninstall the program.)",
            "Delete Controlled Install Record",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (res != MessageBoxResult.Yes) return;

        _controlledInstallStore.DeleteManifest(m.Id);
        RefreshControlledInstallVault();
        StatusText.Text = $"Deleted Controlled Install record for '{m.AppName}'.";
    }

    private static string SanitizeFileNamePart(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "App";
        var invalid = Path.GetInvalidFileNameChars();
        var chars = value.Trim().Select(c => invalid.Contains(c) ? '_' : c).ToArray();
        return new string(chars);
    }

    // ── Context Menu Handlers for Files & Registry Grids ──────────────────────

    private void OnCiFileOpenLocationClick(object sender, RoutedEventArgs e)
    {
        if (CiFilesGrid.SelectedItem is not CiFileRow row || string.IsNullOrWhiteSpace(row.Path)) return;
        if (File.Exists(row.Path))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{row.Path}\"") { UseShellExecute = true });
        }
        else
        {
            string? dir = Path.GetDirectoryName(row.Path);
            if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
            else
                Info("File is no longer on disk.");
        }
    }

    private void OnCiFileVirusTotalClick(object sender, RoutedEventArgs e)
    {
        if (CiFilesGrid.SelectedItem is not CiFileRow row) return;
        string sha = row.Sha256;
        if (string.IsNullOrWhiteSpace(sha) && File.Exists(row.Path))
        {
            sha = _hashCache.GetOrCompute(row.Path) ?? string.Empty;
        }
        if (string.IsNullOrWhiteSpace(sha))
        {
            Info("No SHA-256 hash is available for this file.");
            return;
        }
        Process.Start(new ProcessStartInfo(ExecutableHashCache.GetVirusTotalUrl(sha)) { UseShellExecute = true });
    }

    private void OnCiFileBlockFirewallClick(object sender, RoutedEventArgs e)
    {
        if (CiFilesGrid.SelectedItem is not CiFileRow row || string.IsNullOrWhiteSpace(row.Path)) return;
        if (!row.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            Info("Windows Firewall application rules apply to .exe executables.");
            return;
        }
        TryQuickBlock(row.Path, Path.GetFileName(row.Path));
    }

    private void OnCiFileCopyPathClick(object sender, RoutedEventArgs e)
    {
        if (CiFilesGrid.SelectedItem is CiFileRow row && !string.IsNullOrWhiteSpace(row.Path))
        {
            Clipboard.SetText(row.Path);
            StatusText.Text = "Copied file path to clipboard.";
        }
    }

    private void OnCiFileCopyHashClick(object sender, RoutedEventArgs e)
    {
        if (CiFilesGrid.SelectedItem is CiFileRow row && !string.IsNullOrWhiteSpace(row.Sha256))
        {
            Clipboard.SetText(row.Sha256);
            StatusText.Text = "Copied SHA-256 hash to clipboard.";
        }
    }

    private void OnCiRegCopyKeyClick(object sender, RoutedEventArgs e)
    {
        if (CiRegistryGrid.SelectedItem is InstallRegistryChange reg && !string.IsNullOrWhiteSpace(reg.KeyPath))
        {
            Clipboard.SetText(reg.KeyPath);
            StatusText.Text = "Copied Registry key path to clipboard.";
        }
    }

    private void OnCiRegCopyValueClick(object sender, RoutedEventArgs e)
    {
        if (CiRegistryGrid.SelectedItem is InstallRegistryChange reg)
        {
            Clipboard.SetText($"{reg.ValueName} = {reg.NewValue}");
            StatusText.Text = "Copied Registry value to clipboard.";
        }
    }

    // ── Attach Running Process Picker Dialog ──────────────────────────────────

    private int? PromptSelectRunningProcessDialog()
    {
        var win = new Window
        {
            Title = "Attach Controlled Install to Running Setup Process",
            Width = 680,
            Height = 480,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Background = (Brush)FindResource("Bg"),
            Foreground = (Brush)FindResource("Text")
        };

        var root = new Grid { Margin = new Thickness(14) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var searchBox = new TextBox { Margin = new Thickness(0, 0, 0, 10), ToolTip = "Filter processes by name, PID, or path" };
        Grid.SetRow(searchBox, 0);
        root.Children.Add(searchBox);

        var items = new ObservableCollection<AttachProcCandidate>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                int pid = p.Id;
                if (pid <= 4 || pid == Environment.ProcessId) continue;
                var info = _processResolver.Resolve(pid);
                items.Add(new AttachProcCandidate(pid, info.Name ?? p.ProcessName, info.Path ?? string.Empty));
            }
            catch { }
            finally { p.Dispose(); }
        }

        var sorted = items
            .OrderByDescending(x => x.Name.Contains("setup", StringComparison.OrdinalIgnoreCase)
                                 || x.Name.Contains("install", StringComparison.OrdinalIgnoreCase)
                                 || x.Name.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
            .ThenBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var col = new ObservableCollection<AttachProcCandidate>(sorted);
        var view = CollectionViewSource.GetDefaultView(col);
        view.Filter = o =>
        {
            if (o is not AttachProcCandidate c) return false;
            string q = searchBox.Text.Trim();
            if (string.IsNullOrEmpty(q)) return true;
            return c.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || c.Path.Contains(q, StringComparison.OrdinalIgnoreCase)
                || c.Pid.ToString(CultureInfo.InvariantCulture).Contains(q, StringComparison.Ordinal);
        };
        searchBox.TextChanged += (_, _) => view.Refresh();

        var grid = new DataGrid { ItemsSource = col, SelectionMode = DataGridSelectionMode.Single };
        grid.Columns.Add(new DataGridTextColumn { Header = "PID", Binding = new Binding("Pid"), Width = 75 });
        grid.Columns.Add(new DataGridTextColumn { Header = "PROCESS", Binding = new Binding("Name"), Width = 180 });
        grid.Columns.Add(new DataGridTextColumn { Header = "PATH", Binding = new Binding("Path"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        Grid.SetRow(grid, 1);
        root.Children.Add(grid);

        int? chosenPid = null;
        var btnBar = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
        var cancelBtn = new Button { Content = "Cancel", Margin = new Thickness(0, 0, 8, 0) };
        cancelBtn.Click += (_, _) => win.DialogResult = false;
        var attachBtn = new Button { Content = "🔗 Attach & Start Monitoring", FontWeight = FontWeights.Bold, Foreground = (Brush)FindResource("Green") };
        attachBtn.Click += (_, _) =>
        {
            if (grid.SelectedItem is AttachProcCandidate sel)
            {
                chosenPid = sel.Pid;
                win.DialogResult = true;
            }
        };
        grid.MouseDoubleClick += (_, _) =>
        {
            if (grid.SelectedItem is AttachProcCandidate sel)
            {
                chosenPid = sel.Pid;
                win.DialogResult = true;
            }
        };

        btnBar.Children.Add(cancelBtn);
        btnBar.Children.Add(attachBtn);
        Grid.SetRow(btnBar, 2);
        root.Children.Add(btnBar);

        win.Content = root;
        return win.ShowDialog() == true ? chosenPid : null;
    }

    // ── Controlled Uninstall & Leftover Preview Dialog ────────────────────────

    private void OnControlledUninstallSweepClick(object sender, RoutedEventArgs e)
    {
        var manifest = _selectedControlledInstallManifest;
        if (manifest == null) return;

        var win = new Window
        {
            Title = $"🧹 Controlled Uninstall & Leftover Sweeper — {manifest.AppName}",
            Width = 880,
            Height = 580,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Background = (Brush)FindResource("Bg"),
            Foreground = (Brush)FindResource("Text")
        };

        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var headerBorder = new Border
        {
            Background = (Brush)FindResource("Panel"),
            BorderBrush = (Brush)FindResource("Line"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(12, 10, 12, 10),
            Margin = new Thickness(0, 0, 0, 10)
        };
        var headerStack = new StackPanel();
        headerStack.Children.Add(new TextBlock
        {
            Text = $"Step 1: Official Uninstaller   •   {manifest.AppName}",
            FontSize = 14,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Cyan")
        });
        string uninstDesc = string.IsNullOrWhiteSpace(manifest.UninstallCommand)
            ? "No official UninstallString was registered in Windows. You can directly preview and sweep recorded files & Registry entries below."
            : $"Registered command: {manifest.UninstallCommand}";
        var statusLabel = new TextBlock
        {
            Text = uninstDesc,
            FontSize = 11.5,
            Foreground = (Brush)FindResource("Muted"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 8)
        };
        headerStack.Children.Add(statusLabel);

        var step1Btns = new WrapPanel();
        var runUninstBtn = new Button
        {
            Content = "▶ 1. Run Official Uninstaller First",
            IsEnabled = !string.IsNullOrWhiteSpace(manifest.UninstallCommand),
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Cyan"),
            Margin = new Thickness(0, 0, 8, 0)
        };
        var rescanBtn = new Button
        {
            Content = "🔍 Re-Scan Leftovers on Disk & Registry",
            Margin = new Thickness(0, 0, 8, 0)
        };
        step1Btns.Children.Add(runUninstBtn);
        step1Btns.Children.Add(rescanBtn);
        headerStack.Children.Add(step1Btns);
        headerBorder.Child = headerStack;
        Grid.SetRow(headerBorder, 0);
        root.Children.Add(headerBorder);

        var candidates = new ObservableCollection<LeftoverRowViewModel>();
        var summaryBar = new DockPanel { Margin = new Thickness(0, 0, 0, 6), LastChildFill = false };
        var countLabel = new TextBlock
        {
            FontWeight = FontWeights.SemiBold,
            Foreground = (Brush)FindResource("Amber"),
            VerticalAlignment = VerticalAlignment.Center
        };
        var selectAllBtn = new Button { Content = "Select All", Padding = new Thickness(8, 3, 8, 3), Margin = new Thickness(8, 0, 4, 0) };
        var selectNoneBtn = new Button { Content = "Select None", Padding = new Thickness(8, 3, 8, 3) };
        DockPanel.SetDock(selectNoneBtn, Dock.Right);
        DockPanel.SetDock(selectAllBtn, Dock.Right);
        summaryBar.Children.Add(countLabel);
        summaryBar.Children.Add(selectNoneBtn);
        summaryBar.Children.Add(selectAllBtn);
        Grid.SetRow(summaryBar, 1);
        root.Children.Add(summaryBar);

        void RefreshCandidates()
        {
            candidates.Clear();
            foreach (var item in ControlledUninstallSweeper.ScanLeftovers(manifest))
            {
                candidates.Add(new LeftoverRowViewModel(item));
            }
            long bytes = candidates.Where(c => c.IsSelected).Sum(c => c.Candidate.SizeBytes);
            countLabel.Text = candidates.Count == 0
                ? "✔ Zero leftover files or Registry entries remaining on this system!"
                : $"Step 2: Review Remaining Footprint — {candidates.Count} item(s) detected ({ControlledInstallReportExporter.FormatBytes(bytes)} selected)";
        }

        selectAllBtn.Click += (_, _) =>
        {
            foreach (var c in candidates) c.IsSelected = true;
        };
        selectNoneBtn.Click += (_, _) =>
        {
            foreach (var c in candidates) c.IsSelected = false;
        };
        rescanBtn.Click += (_, _) => RefreshCandidates();

        runUninstBtn.Click += async (_, _) =>
        {
            runUninstBtn.IsEnabled = false;
            statusLabel.Text = "⏳ Waiting for official uninstaller to complete...";
            var (_, msg) = await ControlledUninstallSweeper.RunOfficialUninstallerAsync(manifest);
            statusLabel.Text = msg;
            runUninstBtn.IsEnabled = !string.IsNullOrWhiteSpace(manifest.UninstallCommand);
            RefreshCandidates();
        };

        var grid = new DataGrid
        {
            ItemsSource = candidates,
            IsReadOnly = false,
            CanUserAddRows = false,
            SelectionMode = DataGridSelectionMode.Single
        };
        grid.Columns.Add(new DataGridCheckBoxColumn
        {
            Header = "SWEEP",
            Binding = new Binding("IsSelected") { Mode = BindingMode.TwoWay, UpdateSourceTrigger = UpdateSourceTrigger.PropertyChanged },
            Width = 65
        });
        grid.Columns.Add(new DataGridTextColumn { Header = "TYPE", Binding = new Binding("KindDisplay"), IsReadOnly = true, Width = 120 });
        grid.Columns.Add(new DataGridTextColumn { Header = "SIZE", Binding = new Binding("SizeDisplay"), IsReadOnly = true, Width = 85 });
        grid.Columns.Add(new DataGridTextColumn { Header = "TARGET PATH / REGISTRY KEY", Binding = new Binding("TargetDisplay"), IsReadOnly = true, Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        grid.Columns.Add(new DataGridTextColumn { Header = "REASON", Binding = new Binding("Reason"), IsReadOnly = true, Width = 220 });
        Grid.SetRow(grid, 2);
        root.Children.Add(grid);

        var footer = new DockPanel { Margin = new Thickness(0, 12, 0, 0), LastChildFill = false };
        footer.Children.Add(new TextBlock
        {
            Text = "🛡️ Protected by Spectra Safety Guard: Windows system folders, shared roots, user profile roots, and core OS Registry hives can never be deleted.",
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            VerticalAlignment = VerticalAlignment.Center
        });

        var closeBtn = new Button { Content = "Close", Margin = new Thickness(8, 0, 0, 0) };
        closeBtn.Click += (_, _) => win.Close();
        var sweepBtn = new Button
        {
            Content = "🧹 Sweep Selected Leftovers",
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Magenta"),
            Margin = new Thickness(8, 0, 0, 0)
        };
        sweepBtn.Click += (_, _) =>
        {
            var approved = candidates.Where(c => c.IsSelected).Select(c => c.Candidate).ToList();
            if (approved.Count == 0)
            {
                MessageBox.Show(win, "No leftover items are checked for removal.", "Leftover Sweeper", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var confirm = MessageBox.Show(
                win,
                $"Permanently remove {approved.Count} selected leftover item(s) (files, folders, shortcuts, and Registry entries) recorded during '{manifest.AppName}' installation?",
                "Confirm Leftover Sweep",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;

            var result = ControlledUninstallSweeper.ExecuteSweep(approved);
            RefreshCandidates();

            var summary = new StringBuilder();
            summary.AppendLine($"Sweep complete for '{manifest.AppName}':");
            summary.AppendLine($"  • Files / Shortcuts deleted: {result.FilesDeleted}");
            summary.AppendLine($"  • Directories deleted:       {result.DirectoriesDeleted}");
            summary.AppendLine($"  • Registry entries deleted:  {result.RegistryItemsDeleted}");
            if (result.Errors.Count > 0)
            {
                summary.AppendLine();
                summary.AppendLine($"Notes ({result.Errors.Count} locked or skipped):");
                foreach (string err in result.Errors.Take(6))
                    summary.AppendLine($"  - {err}");
            }

            StatusText.Text = $"🧹 Swept {result.FilesDeleted} files, {result.DirectoriesDeleted} folders, and {result.RegistryItemsDeleted} Registry entries for {manifest.AppName}.";
            MessageBox.Show(win, summary.ToString(), "Controlled Leftover Sweep Complete", MessageBoxButton.OK, MessageBoxImage.Information);
        };

        DockPanel.SetDock(closeBtn, Dock.Right);
        DockPanel.SetDock(sweepBtn, Dock.Right);
        footer.Children.Add(closeBtn);
        footer.Children.Add(sweepBtn);
        Grid.SetRow(footer, 3);
        root.Children.Add(footer);

        RefreshCandidates();
        win.Content = root;
        win.ShowDialog();
    }

    // ── View Models for Controlled Install DataGrids ──────────────────────────

    private sealed record AttachProcCandidate(int Pid, string Name, string Path);

    public sealed class ControlledInstallSummaryRow
    {
        public ControlledInstallSummary Summary { get; }
        public ControlledInstallSummaryRow(ControlledInstallSummary summary) => Summary = summary;

        public string AppNameDisplay => string.IsNullOrWhiteSpace(Summary.AppVersion)
            ? Summary.AppName
            : $"{Summary.AppName} ({Summary.AppVersion})";

        public string DateDisplay => Summary.CompletedAtUtc.ToLocalTime().ToString("MM-dd HH:mm", CultureInfo.InvariantCulture);
        public int FileCount => Summary.FileCount;
        public int RegistryChangeCount => Summary.RegistryChangeCount;
        public string ServiceDriverDisplay => Summary.KernelDriverCount > 0
            ? $"{Summary.ServiceCount} / ⚠{Summary.KernelDriverCount}"
            : $"{Summary.ServiceCount} / 0";
    }

    public sealed class CiFileRow
    {
        private readonly InstallFileChange _f;
        public CiFileRow(InstallFileChange f) => _f = f;

        public InstallFileChangeKind ChangeKind => _f.ChangeKind;
        public string SizeDisplay => _f.SizeBytes > 0 ? ControlledInstallReportExporter.FormatBytes(_f.SizeBytes) : "-";
        public string SignerSummary => string.IsNullOrWhiteSpace(_f.SignerSummary)
            ? (_f.IsExecutableOrDriver ? "Not signed" : "-")
            : _f.SignerSummary;
        public string Path => _f.Path;
        public string Sha256 => _f.Sha256;
        public string Sha256Short => string.IsNullOrWhiteSpace(_f.Sha256)
            ? "-"
            : (_f.Sha256.Length > 16 ? _f.Sha256[..16] + "..." : _f.Sha256);
    }

    public sealed class CiPersistenceRow
    {
        private readonly InstallPersistenceChange _p;
        public CiPersistenceRow(InstallPersistenceChange p) => _p = p;

        public string KindDisplay => _p.Kind switch
        {
            InstallPersistenceKind.KernelDriver => "🚨 Kernel Driver",
            InstallPersistenceKind.WindowsService => "⚙️ Service",
            InstallPersistenceKind.RegistryRun => "🚀 Registry Run",
            InstallPersistenceKind.StartupFolder => "📂 Startup Folder",
            InstallPersistenceKind.ScheduledTask => "⏰ Scheduled Task",
            InstallPersistenceKind.AppxStartupTask => "📦 MSIX Startup",
            InstallPersistenceKind.Shortcut => "🔗 Shortcut",
            _ => _p.Kind.ToString()
        };

        public string GuardrailDisplay => _p.WasAutoDisabled ? "⏸ Auto-Disabled" : "Active";
        public string Name => _p.Name;
        public string LocationOrStartType => _p.LocationOrStartType;
        public string TargetPath => _p.TargetPath;
    }

    public sealed class CiProcessRow
    {
        private readonly InstallProcessRecord _pr;
        public CiProcessRow(InstallProcessRecord pr) => _pr = pr;

        public int Pid => _pr.Pid;
        public string ParentPid => _pr.ParentPid?.ToString(CultureInfo.InvariantCulture) ?? "-";
        public string ProcessName => _pr.ProcessName;
        public string StatusDisplay => _pr.ExitedAtUtc.HasValue ? "Exited" : "Running";
        public string CommandDisplay => !string.IsNullOrWhiteSpace(_pr.CommandLine) ? _pr.CommandLine : _pr.ExecutablePath;
    }

    public sealed class CiNetworkRow
    {
        private readonly InstallNetworkRecord _n;
        public CiNetworkRow(InstallNetworkRecord n) => _n = n;

        public string TimeDisplay => _n.ObservedAtUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        public string ProcessDisplay => $"{_n.ProcessName} ({_n.Pid})";
        public string Protocol => _n.Protocol;
        public string RemoteEndpoint => _n.RemoteEndpoint;
        public string HostnameOrDomain => string.IsNullOrWhiteSpace(_n.HostnameOrDomain) ? "-" : _n.HostnameOrDomain;
        public string SandboxDisplay => _n.WasBlocked ? "🚫 Sandboxed" : "Observed";
    }

    private sealed class LeftoverRowViewModel : INotifyPropertyChanged
    {
        public LeftoverCandidate Candidate { get; }
        private bool _isSelected;

        public LeftoverRowViewModel(LeftoverCandidate candidate)
        {
            Candidate = candidate;
            _isSelected = candidate.SelectedByDefault;
        }

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected == value) return;
                _isSelected = value;
                Candidate.SelectedByDefault = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
            }
        }

        public string KindDisplay => Candidate.Kind switch
        {
            LeftoverKind.File => "📄 File",
            LeftoverKind.Directory => "📁 Directory",
            LeftoverKind.Shortcut => "🔗 Shortcut",
            LeftoverKind.RegistryKey => "🗝️ Registry Key",
            LeftoverKind.RegistryValue => "🗝️ Reg Value",
            _ => Candidate.Kind.ToString()
        };

        public string SizeDisplay => Candidate.SizeBytes > 0
            ? ControlledInstallReportExporter.FormatBytes(Candidate.SizeBytes)
            : "-";

        public string TargetDisplay => string.IsNullOrWhiteSpace(Candidate.ValueName)
            ? Candidate.TargetPath
            : $"{Candidate.TargetPath}  [{Candidate.ValueName}]";

        public string Reason => Candidate.Reason;

        public event PropertyChangedEventHandler? PropertyChanged;
    }
}
