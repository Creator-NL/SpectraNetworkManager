using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media.Animation;
using System.Windows.Shell;
using System.Windows.Threading;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Devices;
using SpectraNetworkManager.Platform.Windows;
using Clipboard = System.Windows.Clipboard;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private Window? _shortcutsWindow;
    private string _connQuickFilter = "All";
    private string _progQuickFilter = "All";
    private string _tvStatFilter = "All";
    private ICollectionView? _tvDevicesView;
    private DispatcherTimer? _inAppToastTimer;

    private string _windowHeaderMode = "Borderless";
    private bool _suppressWindowModeCombo;
    private DispatcherTimer? _autoHideBarHideTimer;
    private bool _autoHideBarVisible;

    private void InitUxErgonomics()
    {
        RestoreWindowGeometry();
        if (_appSettings.Settings.DnsSidebarCollapsed)
        {
            ApplyDnsSidebarState(collapsed: true, persist: false);
        }

        _tvDevicesView = CollectionViewSource.GetDefaultView(TvMobileDevices);
        if (_tvDevicesView is not null)
        {
            _tvDevicesView.Filter = TvDeviceQuickFilter;
        }

        StateChanged += OnMainWindowStateChangedForChrome;
        PreviewKeyDown += OnMainWindowPreviewKeyDown;

        string savedMode = NormalizeWindowHeaderMode(_appSettings.Settings.WindowHeaderMode);
        ApplyWindowHeaderMode(savedMode, persist: false, showInitialPeek: false);
        Loaded += (_, _) =>
        {
            if (_windowHeaderMode == "AutoHide")
            {
                ShowAutoHideTitleBar(autoHideDelayMs: 2200);
            }
        };
    }

    private void DisposeUxErgonomics()
    {
        _inAppToastTimer?.Stop();
        _autoHideBarHideTimer?.Stop();
        try { _shortcutsWindow?.Close(); } catch { }
        _shortcutsWindow = null;
    }

    private void RestoreWindowGeometry()
    {
        try
        {
            var s = _appSettings.Settings;
            double vLeft = SystemParameters.VirtualScreenLeft;
            double vTop = SystemParameters.VirtualScreenTop;
            double vWidth = SystemParameters.VirtualScreenWidth;
            double vHeight = SystemParameters.VirtualScreenHeight;

            if (s.WindowWidth is >= 960 and <= 7680 && s.WindowHeight is >= 520 and <= 4320)
            {
                Width = Math.Min(s.WindowWidth.Value, vWidth);
                Height = Math.Min(s.WindowHeight.Value, vHeight);
            }

            if (s.WindowLeft.HasValue && s.WindowTop.HasValue)
            {
                double left = s.WindowLeft.Value;
                double top = s.WindowTop.Value;
                // Clamp safely inside the active virtual desktop (handles unplugged secondary monitors!)
                bool visibleHoriz = left + 120 > vLeft && left < vLeft + vWidth - 120;
                bool visibleVert = top + 60 > vTop && top < vTop + vHeight - 80;
                if (visibleHoriz && visibleVert)
                {
                    WindowStartupLocation = WindowStartupLocation.Manual;
                    Left = left;
                    Top = top;
                }
            }

            if (s.WindowMaximized)
            {
                WindowState = WindowState.Maximized;
            }
        }
        catch
        {
            // Keep default centered geometry on any screen metrics edge case
        }
    }

    private void SaveWindowGeometry()
    {
        try
        {
            bool maximized = WindowState == WindowState.Maximized;
            var bounds = maximized ? RestoreBounds : new Rect(Left, Top, Width, Height);
            if (bounds.Width < 960 || bounds.Height < 520 || double.IsNaN(bounds.Left) || double.IsNaN(bounds.Top))
            {
                return;
            }

            var current = _appSettings.Settings;
            bool changed =
                current.WindowMaximized != maximized
                || current.DnsSidebarCollapsed != _dnsSidebarCollapsed
                || !current.WindowLeft.HasValue || Math.Abs(current.WindowLeft.Value - bounds.Left) > 2
                || !current.WindowTop.HasValue || Math.Abs(current.WindowTop.Value - bounds.Top) > 2
                || !current.WindowWidth.HasValue || Math.Abs(current.WindowWidth.Value - bounds.Width) > 2
                || !current.WindowHeight.HasValue || Math.Abs(current.WindowHeight.Value - bounds.Height) > 2;

            if (changed)
            {
                _appSettings.Save(current with
                {
                    WindowLeft = Math.Round(bounds.Left),
                    WindowTop = Math.Round(bounds.Top),
                    WindowWidth = Math.Round(bounds.Width),
                    WindowHeight = Math.Round(bounds.Height),
                    WindowMaximized = maximized,
                    DnsSidebarCollapsed = _dnsSidebarCollapsed
                });
            }
        }
        catch
        {
            // Non-fatal persistence safeguard
        }
    }

    private void OnMainWindowPreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        var modifiers = Keyboard.Modifiers;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;

        // Never intercept Push-To-Talk Insert key
        if (key == Key.Insert) return;

        // F1 -> Contextual Section Tour for currently open tab/sub-tab
        if (key == Key.F1 && modifiers == ModifierKeys.None)
        {
            e.Handled = true;
            OnOpenSectionTourClick(this, new RoutedEventArgs());
            return;
        }

        // Ctrl+F -> Focus & select active tab's search box
        if (key == Key.F && modifiers == ModifierKeys.Control)
        {
            if (FocusActiveSearchBox())
            {
                e.Handled = true;
            }
            return;
        }

        // F5 -> Refresh currently visible view
        if (key == Key.F5 && modifiers == ModifierKeys.None)
        {
            e.Handled = true;
            _ = RefreshActiveViewFromShortcutAsync();
            return;
        }

        // Esc -> Layered dismiss (Popups -> Inspectors -> Active Search Text)
        if (key == Key.Escape && modifiers == ModifierKeys.None)
        {
            if (Keyboard.FocusedElement is System.Windows.Controls.ComboBox { IsDropDownOpen: true })
                return;

            if (HandleEscapeShortcut())
            {
                e.Handled = true;
            }
            return;
        }

        // Alt+B -> Cycle Window Header Mode (AutoHide -> Borderless -> Standard)
        if (modifiers == ModifierKeys.Alt && key == Key.B)
        {
            e.Handled = true;
            OnCycleWindowHeaderModeClick(this, new RoutedEventArgs());
            return;
        }

        // Alt+1 .. Alt+9, Alt+0 -> Jump across the 10 main navigation tabs
        if (modifiers == ModifierKeys.Alt)
        {
            System.Windows.Controls.RadioButton? targetTab = key switch
            {
                Key.D1 or Key.NumPad1 => ConnectionsTab,
                Key.D2 or Key.NumPad2 => ProgramsTab,
                Key.D3 or Key.NumPad3 => SysMonTab,
                Key.D4 or Key.NumPad4 => TvMobileTab,
                Key.D5 or Key.NumPad5 => BrowserGuardTab,
                Key.D6 or Key.NumPad6 => AiTab,
                Key.D7 or Key.NumPad7 => ThreatHuntingTab,
                Key.D8 or Key.NumPad8 => RulesTab,
                Key.D9 or Key.NumPad9 => StrictTab,
                Key.D0 or Key.NumPad0 => DnsTab,
                _ => null
            };
            if (targetTab is not null)
            {
                targetTab.IsChecked = true;
                e.Handled = true;
            }
        }
    }

    private bool FocusActiveSearchBox()
    {
        System.Windows.Controls.TextBox? target = null;

        if (ConnectionsPanel.Visibility == Visibility.Visible)
        {
            if (ConnectionsSubTabScanner?.IsChecked == true) target = ScannerTargetBox;
            else if (ConnectionsSubTabPackets?.IsChecked == true) target = PacketSearchBox;
            else target = SearchBox;
        }
        else if (ProgramsPanel.Visibility == Visibility.Visible)
        {
            if (ProgramsSubTabStartup?.IsChecked == true) target = StartupSearchBox;
            else if (ProgramsSubTabControlledInstall?.IsChecked == true) target = ControlledInstallsSearchBox;
            else if (ProgramsSubTabControlledUninstall?.IsChecked == true) target = CuSearchBox;
            else target = ProgramsSearchBox;
        }
        else if (RulesPanel.Visibility == Visibility.Visible)
        {
            if (RulesSubTabBlocks?.IsChecked == true) target = BlocksSearchBox;
        }
        else if (StrictPanel.Visibility == Visibility.Visible)
        {
            target = StrictHistorySearchBox;
        }
        else if (DnsPanel.Visibility == Visibility.Visible)
        {
            target = DnsCheckBox;
        }
        else if (BrowserGuardPanel.Visibility == Visibility.Visible)
        {
            target = GuardSearchBox;
        }
        else if (AiPanel.Visibility == Visibility.Visible)
        {
            target = AiChatInputBox;
        }
        else if (ThreatHuntingPanel.Visibility == Visibility.Visible)
        {
            if (HuntSubTabLearned?.IsChecked == true) target = LearnedSearchBox;
            else if (HuntSubTabDga?.IsChecked == true) target = HuntDgaTestInput;
            else if (HuntSubTabGeo?.IsChecked == true) target = HuntGeoTargetBox;
        }

        if (target is null || !target.IsVisible) return false;

        target.Focus();
        target.SelectAll();
        return true;
    }

    private bool HandleEscapeShortcut()
    {
        if (SettingsPopup is { IsOpen: true })
        {
            SettingsPopup.IsOpen = false;
            return true;
        }
        if (MinimalModePopup is { IsOpen: true })
        {
            MinimalModePopup.IsOpen = false;
            return true;
        }
        if (ConnectionInspectorPanel is { Visibility: Visibility.Visible })
        {
            OnCloseConnectionInspector(this, new RoutedEventArgs());
            return true;
        }
        if (DnsInspectorPanel is { Visibility: Visibility.Visible })
        {
            CloseDnsInspector();
            return true;
        }
        if (Keyboard.FocusedElement is System.Windows.Controls.TextBox focusedBox
            && !focusedBox.IsReadOnly
            && !string.IsNullOrEmpty(focusedBox.Text)
            && !ReferenceEquals(focusedBox, AiChatInputBox))
        {
            focusedBox.Text = "";
            return true;
        }
        return false;
    }

    private async Task RefreshActiveViewFromShortcutAsync()
    {
        try
        {
            if (ConnectionsPanel.Visibility == Visibility.Visible)
            {
                if (ConnectionsSubTabTraffic?.IsChecked == true) await RefreshTrafficAsync();
                else await TickAsync();
            }
            else if (ProgramsPanel.Visibility == Visibility.Visible)
            {
                if (ProgramsSubTabStartup?.IsChecked == true) RefreshStartupItems();
                else if (ProgramsSubTabControlledInstall?.IsChecked == true) OnRefreshControlledInstallsClick(this, new RoutedEventArgs());
                else if (ProgramsSubTabControlledUninstall?.IsChecked == true) OnCuRefreshAppsClick(this, new RoutedEventArgs());
                else await TickAsync();
            }
            else if (RulesPanel.Visibility == Visibility.Visible)
            {
                if (RulesSubTabQuarantine?.IsChecked == true) RefreshQuarantineVault();
                else if (RulesSubTabBlocks?.IsChecked == true) await LoadBlocksAsync();
                else await RefreshRulesAsync();
            }
            else if (StrictPanel.Visibility == Visibility.Visible)
            {
                await RefreshAuditPolicyUiAsync();
                await SyncStrictHistoryFromSecurityLogAsync(userInitiated: false);
                RefreshStrictHistoryView();
            }
            else if (DnsPanel.Visibility == Visibility.Visible)
            {
                await RefreshAdaptersListAsync();
                RefreshDnsUi();
            }
            else if (TvMobilePanel.Visibility == Visibility.Visible)
            {
                OnRefreshTvMobileDevices(this, new RoutedEventArgs());
            }
            else if (SysMonPanel.Visibility == Visibility.Visible)
            {
                await UpdateSysMonTelemetryAsync();
            }
            else if (BrowserGuardPanel.Visibility == Visibility.Visible)
            {
                if (BrowserGuardSubTabSessions?.IsChecked == true) OnRefreshBrowserSessionsClick(this, new RoutedEventArgs());
                else await TickAsync();
            }
            else if (ThreatHuntingPanel.Visibility == Visibility.Visible)
            {
                if (HuntSubTabBeacons?.IsChecked == true) OnRefreshBeaconsClick(this, new RoutedEventArgs());
                else await TickAsync();
            }
            else
            {
                await TickAsync();
            }
            StatusText.Text = "Refreshed current view (F5).";
        }
        catch
        {
            // Non-fatal
        }
    }

    private void OnOpenKeyboardShortcutsClick(object sender, RoutedEventArgs e)
    {
        SettingsPopup.IsOpen = false;
        if (_shortcutsWindow is { IsLoaded: true })
        {
            _shortcutsWindow.Activate();
            return;
        }

        var win = CreateSpectraFloatingWindow(
            title: "SpectraNetworkManager — Keyboard Shortcuts",
            width: 560,
            height: 440,
            minWidth: 480,
            minHeight: 380);

        var root = new Grid { Margin = new Thickness(16) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var header = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        header.Children.Add(new TextBlock
        {
            Text = "⌨️ KEYBOARD SHORTCUTS",
            FontFamily = new System.Windows.Media.FontFamily("Bahnschrift"),
            FontSize = 16,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Cyan")
        });
        header.Children.Add(new TextBlock
        {
            Text = "Fast navigation across SpectraNetworkManager — engineered to never interfere with Push-To-Talk (Insert).",
            FontSize = 11.5,
            Foreground = (Brush)FindResource("Muted"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 2, 0, 0)
        });
        Grid.SetRow(header, 0);
        root.Children.Add(header);

        var listPanel = new StackPanel();
        var shortcuts = new (string Keys, string Description)[]
        {
            ("Ctrl + F", "Focus & select the active tab's search or filter box"),
            ("F5", "Refresh the currently open tab or sub-tab"),
            ("F1", "Open the Interactive Section Tour for the current screen"),
            ("Esc", "Close popups, inline inspectors, secondary dialogs, or clear focused search"),
            ("Alt + 1  ..  Alt + 9", "Jump directly to Tabs 1–9 (Connections, Programs, SysMon, TV & Mobile, Browser Guard, Spectra AI, Threat Hunting, Rules, Strict mode)"),
            ("Alt + 0", "Jump directly to Tab 10 (DNS Sinkhole)"),
            ("Alt + B", "Cycle Window Header Mode (Auto-Hide Bar ➔ Borderless ➔ Standard Titlebar)"),
            ("Enter (in Search / Tester)", "Submit domain check or AI chat prompt"),
            ("Insert", "Always passed through untouched for voice chat Push-To-Talk")
        };

        foreach (var (keys, desc) in shortcuts)
        {
            var rowBorder = new Border
            {
                Background = (Brush)FindResource("PanelAlt"),
                BorderBrush = (Brush)FindResource("Line"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(4),
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0, 0, 0, 6)
            };
            var dock = new DockPanel();
            var badge = new Border
            {
                Background = (Brush)FindResource("Selected"),
                BorderBrush = (Brush)FindResource("Cyan"),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 12, 0),
                MinWidth = 148,
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = keys,
                    FontFamily = new System.Windows.Media.FontFamily("Consolas"),
                    FontWeight = FontWeights.Bold,
                    FontSize = 11.5,
                    Foreground = (Brush)FindResource("Cyan"),
                    HorizontalAlignment = System.Windows.HorizontalAlignment.Center
                }
            };
            DockPanel.SetDock(badge, Dock.Left);
            dock.Children.Add(badge);
            dock.Children.Add(new TextBlock
            {
                Text = desc,
                Foreground = (Brush)FindResource("Text"),
                FontSize = 12,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center
            });
            rowBorder.Child = dock;
            listPanel.Children.Add(rowBorder);
        }

        var scroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = listPanel
        };
        Grid.SetRow(scroll, 1);
        root.Children.Add(scroll);

        var closeBtn = new System.Windows.Controls.Button
        {
            Content = "Close (Esc)",
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
            Margin = new Thickness(0, 12, 0, 0),
            Padding = new Thickness(14, 5, 14, 5)
        };
        closeBtn.Click += (_, _) => win.Close();
        Grid.SetRow(closeBtn, 2);
        root.Children.Add(closeBtn);

        win.Content = root;
        win.Closed += (_, _) => _shortcutsWindow = null;
        _shortcutsWindow = win;
        win.Show();
    }

    // ---- Interactive Bottom Status Bar & Quick Filter Chips --------------------------------

    private void UpdateInteractiveStatusBar(int entries, int established, int listening, int processes, int undecided)
    {
        if (StatusEntriesBtn is null) return;

        StatusEntriesBtn.Content = $"{entries} entries";
        StatusEstablishedBtn.Content = $"{established} established";
        StatusListeningBtn.Content = $"{listening} listening";
        StatusProcessesBtn.Content = $"{processes} processes";
        StatusUndecidedBtn.Content = undecided > 0
            ? $"⚠ {undecided} programs without a decision"
            : "0 programs without a decision";
        StatusUndecidedBtn.Foreground = undecided > 0
            ? (Brush)FindResource("Magenta")
            : (Brush)FindResource("Muted");
        StatusUndecidedBtn.FontWeight = undecided > 0 ? FontWeights.SemiBold : FontWeights.Normal;

        if (StrictActive && (string.IsNullOrWhiteSpace(StatusText.Text) || StatusText.Text == "Starting..."))
        {
            StatusText.Text = "STRICT MODE ON";
        }
        else if (StatusText.Text == "Starting...")
        {
            StatusText.Text = "Ready (F1 = Tour, Ctrl+F = Search, F5 = Refresh)";
        }
    }

    private void OnStatusEntriesClick(object sender, RoutedEventArgs e)
    {
        ConnectionsTab.IsChecked = true;
        if (ConnectionsSubTabActive != null) ConnectionsSubTabActive.IsChecked = true;
        SetConnectionChipFilter("All");
    }

    private void OnStatusEstablishedClick(object sender, RoutedEventArgs e)
    {
        ConnectionsTab.IsChecked = true;
        if (ConnectionsSubTabActive != null) ConnectionsSubTabActive.IsChecked = true;
        SetConnectionChipFilter("Established");
    }

    private void OnStatusListeningClick(object sender, RoutedEventArgs e)
    {
        ConnectionsTab.IsChecked = true;
        if (ConnectionsSubTabActive != null) ConnectionsSubTabActive.IsChecked = true;
        if (ShowListeners != null) ShowListeners.IsChecked = true;
        SetConnectionChipFilter("Listening");
    }

    private void OnStatusProcessesClick(object sender, RoutedEventArgs e)
    {
        ProgramsTab.IsChecked = true;
        if (ProgramsSubTabActive != null) ProgramsSubTabActive.IsChecked = true;
        SetProgramChipFilter("All");
    }

    private void OnStatusUndecidedClick(object sender, RoutedEventArgs e)
    {
        ProgramsTab.IsChecked = true;
        if (ProgramsSubTabActive != null) ProgramsSubTabActive.IsChecked = true;
        SetProgramChipFilter("New");
    }

    private void OnConnQuickChipClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string tag) return;
        string target = tag != "All" && string.Equals(_connQuickFilter, tag, StringComparison.OrdinalIgnoreCase) ? "All" : tag;
        if (target == "Listening" && ShowListeners is not null) ShowListeners.IsChecked = true;
        SetConnectionChipFilter(target);
    }

    private void SetConnectionChipFilter(string filter)
    {
        _connQuickFilter = filter;
        var selBg = (Brush)FindResource("Selected");
        var normBg = (Brush)FindResource("PanelAlt");
        var normBd = (Brush)FindResource("Line");

        SetChipActive(ConnChipAll, filter == "All", (Brush)FindResource("Cyan"), selBg, normBg, normBd);
        SetChipActive(ConnChipEstablished, filter == "Established", (Brush)FindResource("Green"), selBg, normBg, normBd);
        SetChipActive(ConnChipListening, filter == "Listening", (Brush)FindResource("Cyan"), selBg, normBg, normBd);
        SetChipActive(ConnChipUnsigned, filter == "Unsigned", (Brush)FindResource("Amber"), selBg, normBg, normBd);
        SetChipActive(ConnChipTraffic, filter == "Traffic", (Brush)FindResource("Magenta"), selBg, normBg, normBd);
        _rowsView?.Refresh();
    }

    private bool MatchesConnectionChipFilter(ConnectionRow r) => _connQuickFilter switch
    {
        "Established" => r.StateValue == ConnectionState.Established,
        "Listening" => r.StateValue == ConnectionState.Listen,
        "Unsigned" => r.Signature is { Status: not SignatureStatus.Valid }
                      || r.Signer.Contains("unsigned", StringComparison.OrdinalIgnoreCase)
                      || r.Signer.Contains("untrusted", StringComparison.OrdinalIgnoreCase)
                      || r.Signer.Contains("tampered", StringComparison.OrdinalIgnoreCase),
        "Traffic" => r.BytesInSec > 0 || r.BytesOutSec > 0,
        _ => true
    };

    private void OnProgQuickChipClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string tag) return;
        string target = tag != "All" && string.Equals(_progQuickFilter, tag, StringComparison.OrdinalIgnoreCase) ? "All" : tag;
        SetProgramChipFilter(target);
    }

    private void SetProgramChipFilter(string filter)
    {
        _progQuickFilter = filter;
        var selBg = (Brush)FindResource("Selected");
        var normBg = (Brush)FindResource("PanelAlt");
        var normBd = (Brush)FindResource("Line");

        SetChipActive(ProgChipAll, filter == "All", (Brush)FindResource("Cyan"), selBg, normBg, normBd);
        SetChipActive(ProgChipNew, filter == "New", (Brush)FindResource("Magenta"), selBg, normBg, normBd);
        SetChipActive(ProgChipAllowed, filter == "Allowed", (Brush)FindResource("Green"), selBg, normBg, normBd);
        SetChipActive(ProgChipBlocked, filter == "Blocked", (Brush)FindResource("Red"), selBg, normBg, normBd);
        SetChipActive(ProgChipUnsigned, filter == "Unsigned", (Brush)FindResource("Amber"), selBg, normBg, normBd);
        _programsView?.Refresh();
    }

    private bool MatchesProgramChipFilter(ProgramRow p) => _progQuickFilter switch
    {
        "New" => p.IsNew,
        "Allowed" => p.Rule is { Action: RuleAction.Allow } || p.IsTrusted || p.IsSessionAllowed,
        "Blocked" => p.Rule is { Action: RuleAction.Block },
        "Unsigned" => p.Signature is { Status: not SignatureStatus.Valid }
                      || p.Signer.Contains("unsigned", StringComparison.OrdinalIgnoreCase)
                      || p.Signer.Contains("tampered", StringComparison.OrdinalIgnoreCase),
        _ => true
    };

    private void OnTvStatCardClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is not Border card || card.Tag is not string tag) return;
        string target = tag != "All" && string.Equals(_tvStatFilter, tag, StringComparison.OrdinalIgnoreCase) ? "All" : tag;
        _tvStatFilter = target;

        var selBg = (Brush)FindResource("Selected");
        var normBg = (Brush)FindResource("Panel");
        var normBd = (Brush)FindResource("Line");

        void HighlightCard(Border? b, bool active, string accentKey)
        {
            if (b is null) return;
            b.Background = active ? selBg : normBg;
            b.BorderBrush = active ? (Brush)FindResource(accentKey) : normBd;
        }

        HighlightCard(TvStatAllCard, target == "All", "Cyan");
        HighlightCard(TvStatDirectCard, target == "Direct", "Cyan");
        HighlightCard(TvStatGatewayCard, target == "Gateway", "Amber");
        HighlightCard(TvStatBypassingCard, target == "Bypassing", "Magenta");

        _tvDevicesView?.Refresh();
    }

    private bool TvDeviceQuickFilter(object item)
    {
        if (item is not TvMobileDeviceRow row) return true;
        return _tvStatFilter switch
        {
            "Direct" => row.ProtectionLevel == ProtectionLevel.DirectProtected,
            "Gateway" => row.ProtectionLevel == ProtectionLevel.GatewayRouted,
            "Bypassing" => row.ProtectionLevel is not ProtectionLevel.DirectProtected and not ProtectionLevel.GatewayRouted,
            _ => true
        };
    }

    // ---- Browser Guard & AI History Context Menu Handlers ----------------------------------

    private void OnBrowserGuardCtxToggleClick(object sender, RoutedEventArgs e)
    {
        if (BrowserGuardGrid.SelectedItem is BrowserGuardRuleRow row)
        {
            row.IsEnabled = !row.IsEnabled;
            ShowInAppToast($"{(row.IsEnabled ? "Enabled" : "Paused")} Browser Guard rule: {row.Title}");
        }
    }

    private void OnBrowserGuardCtxCopyPatternClick(object sender, RoutedEventArgs e)
    {
        if (BrowserGuardGrid.SelectedItem is BrowserGuardRuleRow row && !string.IsNullOrWhiteSpace(row.Pattern))
        {
            try
            {
                Clipboard.SetText(row.Pattern);
                ShowInAppToast($"Copied pattern: {row.Pattern}");
            }
            catch { }
        }
    }

    private void OnBrowserGuardCtxCopyTitleClick(object sender, RoutedEventArgs e)
    {
        if (BrowserGuardGrid.SelectedItem is BrowserGuardRuleRow row && !string.IsNullOrWhiteSpace(row.Title))
        {
            try
            {
                Clipboard.SetText(row.Title);
                ShowInAppToast($"Copied rule title: {row.Title}");
            }
            catch { }
        }
    }

    private void OnAiHistoryCtxCopyTargetClick(object sender, RoutedEventArgs e)
    {
        if (AiHistoryGrid.SelectedItem is AiInvestigationViewModel vm && !string.IsNullOrWhiteSpace(vm.ProcessName))
        {
            try
            {
                Clipboard.SetText(vm.ProcessName);
                ShowInAppToast($"Copied target: {vm.ProcessName}");
            }
            catch { }
        }
    }

    private void OnAiHistoryCtxCopySummaryClick(object sender, RoutedEventArgs e)
    {
        if (AiHistoryGrid.SelectedItem is AiInvestigationViewModel vm)
        {
            string summary = $"{vm.TimestampDisplay} | {vm.ProcessName} | Verdict: {vm.VerdictDisplay} (Risk {vm.RiskScore}/100) | Engine: {vm.ModelUsed}";
            try
            {
                Clipboard.SetText(summary);
                ShowInAppToast("Copied Spectra AI investigation summary.");
            }
            catch { }
        }
    }

    // ---- Non-blocking In-App Toast Banner --------------------------------------------------

    private void ShowInAppToast(string message, string accentBrushKey = "Cyan", int durationMs = 3500)
    {
        if (SpectraToastBanner is null || SpectraToastText is null)
        {
            StatusText.Text = message;
            return;
        }

        SpectraToastText.Text = message;
        if (TryFindResource(accentBrushKey) is Brush accent)
        {
            SpectraToastBanner.BorderBrush = accent;
        }
        SpectraToastBanner.Visibility = Visibility.Visible;
        StatusText.Text = message;

        _inAppToastTimer ??= new DispatcherTimer();
        _inAppToastTimer.Stop();
        _inAppToastTimer.Interval = TimeSpan.FromMilliseconds(Math.Max(1500, durationMs));
        _inAppToastTimer.Tick -= OnInAppToastTimerTick;
        _inAppToastTimer.Tick += OnInAppToastTimerTick;
        _inAppToastTimer.Start();
    }

    private void OnInAppToastTimerTick(object? sender, EventArgs e)
    {
        _inAppToastTimer?.Stop();
        if (SpectraToastBanner is not null)
        {
            SpectraToastBanner.Visibility = Visibility.Collapsed;
        }
    }

    private void OnDismissInAppToastClick(object sender, RoutedEventArgs e)
    {
        _inAppToastTimer?.Stop();
        if (SpectraToastBanner is not null)
        {
            SpectraToastBanner.Visibility = Visibility.Collapsed;
        }
    }

    // ---- Switchable Window Chrome Modes (Auto-Hide / Borderless / Standard) ----------------

    private static string NormalizeWindowHeaderMode(string? mode) => mode switch
    {
        "Standard" => "Standard",
        "AutoHide" => "AutoHide",
        _ => "Borderless"
    };

    private void OnCycleWindowHeaderModeClick(object sender, RoutedEventArgs e)
    {
        string next = _windowHeaderMode switch
        {
            "AutoHide" => "Borderless",
            "Borderless" => "Standard",
            _ => "AutoHide"
        };
        ApplyWindowHeaderMode(next, persist: true, showInitialPeek: next == "AutoHide");
        string label = next switch
        {
            "AutoHide" => "✨ Auto-Hide Header Bar (hover top edge to reveal)",
            "Borderless" => "🖼️ Borderless Compact Window (inline controls)",
            _ => "🪟 Standard Dark Windows Titlebar"
        };
        ShowInAppToast($"Window Mode: {label}");
    }

    private void OnWindowHeaderModeSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressWindowModeCombo || !IsLoaded) return;
        if (WindowHeaderModeCombo?.SelectedItem is ComboBoxItem ci && ci.Tag is string tag)
        {
            string normalized = NormalizeWindowHeaderMode(tag);
            if (!string.Equals(normalized, _windowHeaderMode, StringComparison.Ordinal))
            {
                ApplyWindowHeaderMode(normalized, persist: true, showInitialPeek: normalized == "AutoHide");
            }
        }
    }

    private void ApplyWindowHeaderMode(string mode, bool persist, bool showInitialPeek)
    {
        _windowHeaderMode = NormalizeWindowHeaderMode(mode);
        bool isFrameless = _windowHeaderMode is "AutoHide" or "Borderless";

        if (isFrameless)
        {
            WindowChrome.SetWindowChrome(this, new WindowChrome
            {
                CaptionHeight = 0,
                CornerRadius = new CornerRadius(0),
                GlassFrameThickness = new Thickness(0),
                ResizeBorderThickness = new Thickness(6),
                NonClientFrameEdges = NonClientFrameEdges.None,
                UseAeroCaptionButtons = false
            });
        }
        else
        {
            WindowChrome.SetWindowChrome(this, null);
            DarkWindowChrome.ApplyTo(this);
        }

        if (BorderlessCaptionPanel is not null)
        {
            BorderlessCaptionPanel.Visibility = _windowHeaderMode == "Borderless"
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        if (AutoHideTriggerZone is not null)
        {
            AutoHideTriggerZone.Visibility = _windowHeaderMode == "AutoHide"
                ? Visibility.Visible
                : Visibility.Collapsed;
        }

        if (_windowHeaderMode != "AutoHide")
        {
            HideAutoHideTitleBarImmediate();
        }
        else if (showInitialPeek)
        {
            ShowAutoHideTitleBar(autoHideDelayMs: 2200);
        }

        UpdateWindowModeUiIndicators();
        UpdateFramelessWindowChromePadding();

        if (persist)
        {
            _appSettings.Save(_appSettings.Settings with { WindowHeaderMode = _windowHeaderMode });
        }
    }

    private void UpdateWindowModeUiIndicators()
    {
        (string icon, string tip) = _windowHeaderMode switch
        {
            "AutoHide" => ("✨", "Window Mode: Auto-Hide Bar (hover top edge for titlebar) — Click or press Alt+B to switch to Borderless."),
            "Borderless" => ("🖼️", "Window Mode: Borderless Compact (inline window controls) — Click or press Alt+B to switch to Standard titlebar."),
            _ => ("🪟", "Window Mode: Standard Dark Titlebar — Click or press Alt+B to switch to Auto-Hide Bar.")
        };

        if (HeaderWindowModeBtn is not null)
        {
            HeaderWindowModeBtn.Content = icon;
            HeaderWindowModeBtn.ToolTip = tip;
        }
        if (AutoHideModeSwitchBtn is not null)
        {
            AutoHideModeSwitchBtn.Content = icon;
            AutoHideModeSwitchBtn.ToolTip = tip;
        }

        if (WindowHeaderModeCombo is not null)
        {
            _suppressWindowModeCombo = true;
            try
            {
                for (int i = 0; i < WindowHeaderModeCombo.Items.Count; i++)
                {
                    if (WindowHeaderModeCombo.Items[i] is ComboBoxItem ci && ci.Tag is string tag &&
                        string.Equals(tag, _windowHeaderMode, StringComparison.OrdinalIgnoreCase))
                    {
                        WindowHeaderModeCombo.SelectedIndex = i;
                        break;
                    }
                }
            }
            finally
            {
                _suppressWindowModeCombo = false;
            }
        }
    }

    private void OnMainWindowStateChangedForChrome(object? sender, EventArgs e)
    {
        UpdateFramelessWindowChromePadding();
    }

    private void UpdateFramelessWindowChromePadding()
    {
        bool isMaximized = WindowState == WindowState.Maximized;
        string maxGlyph = isMaximized ? "❐" : "□";
        if (BorderlessMaxBtn is not null) BorderlessMaxBtn.Content = maxGlyph;
        if (AutoHideMaxBtn is not null) AutoHideMaxBtn.Content = maxGlyph;

        if (MainWindowOuterBorder is null) return;

        bool isFrameless = _windowHeaderMode is "AutoHide" or "Borderless";
        if (!isFrameless)
        {
            MainWindowOuterBorder.BorderThickness = new Thickness(0);
            MainWindowOuterBorder.Padding = new Thickness(0);
        }
        else if (isMaximized)
        {
            // Compensate for Windows SingleBorderWindow maximized resize frame overhang (~7px)
            MainWindowOuterBorder.BorderThickness = new Thickness(0);
            MainWindowOuterBorder.Padding = new Thickness(7);
        }
        else
        {
            MainWindowOuterBorder.BorderThickness = new Thickness(1);
            MainWindowOuterBorder.Padding = new Thickness(0);
        }
    }

    private void OnWindowDragAreaMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left) return;

        if (e.ClickCount == 2)
        {
            ToggleWindowMaximizeRestore();
            return;
        }

        if (e.ButtonState != MouseButtonState.Pressed) return;

        try
        {
            if (WindowState == WindowState.Maximized)
            {
                // Tear off smoothly from Maximized state positioned under the cursor horizontally
                var cursorInWindow = e.GetPosition(this);
                double percentX = ActualWidth > 0 ? cursorInWindow.X / ActualWidth : 0.5;
                var screenPos = PointToScreen(cursorInWindow);
                var dpi = System.Windows.Media.VisualTreeHelper.GetDpi(this);
                double dipX = screenPos.X / dpi.DpiScaleX;
                double dipY = screenPos.Y / dpi.DpiScaleY;

                WindowState = WindowState.Normal;
                Left = dipX - (Width * percentX);
                Top = dipY - 16;
            }
            DragMove();
        }
        catch
        {
            // Safe guard if mouse button was already released
        }
    }

    private void OnWindowMinimizeClick(object sender, RoutedEventArgs e) =>
        WindowState = WindowState.Minimized;

    private void OnWindowMaximizeRestoreClick(object sender, RoutedEventArgs e) =>
        ToggleWindowMaximizeRestore();

    private void ToggleWindowMaximizeRestore()
    {
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;
    }

    private void OnWindowCloseClick(object sender, RoutedEventArgs e) => Close();

    private void OnAutoHideTopTriggerMouseEnter(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (_windowHeaderMode != "AutoHide") return;
        ShowAutoHideTitleBar(autoHideDelayMs: null);
    }

    private void OnAutoHideBarMouseEnter(object sender, System.Windows.Input.MouseEventArgs e)
    {
        _autoHideBarHideTimer?.Stop();
    }

    private void OnAutoHideBarMouseLeave(object sender, System.Windows.Input.MouseEventArgs e)
    {
        if (_windowHeaderMode != "AutoHide") return;
        ScheduleAutoHideTitleBar(350);
    }

    private void ShowAutoHideTitleBar(int? autoHideDelayMs)
    {
        if (AutoHideTitleBar is null) return;
        _autoHideBarHideTimer?.Stop();

        if (!_autoHideBarVisible || AutoHideTitleBar.Visibility != Visibility.Visible)
        {
            _autoHideBarVisible = true;
            AutoHideTitleBar.Visibility = Visibility.Visible;
            var fadeIn = new DoubleAnimation(1.0, TimeSpan.FromMilliseconds(130))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            };
            AutoHideTitleBar.BeginAnimation(UIElement.OpacityProperty, fadeIn);
        }

        if (autoHideDelayMs.HasValue)
        {
            ScheduleAutoHideTitleBar(autoHideDelayMs.Value);
        }
    }

    private void ScheduleAutoHideTitleBar(int delayMs)
    {
        _autoHideBarHideTimer ??= new DispatcherTimer();
        _autoHideBarHideTimer.Stop();
        _autoHideBarHideTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
        _autoHideBarHideTimer.Tick -= OnAutoHideBarTimerTick;
        _autoHideBarHideTimer.Tick += OnAutoHideBarTimerTick;
        _autoHideBarHideTimer.Start();
    }

    private void OnAutoHideBarTimerTick(object? sender, EventArgs e)
    {
        _autoHideBarHideTimer?.Stop();
        if (AutoHideTitleBar is null || _windowHeaderMode != "AutoHide") return;
        if (AutoHideTitleBar.IsMouseOver || AutoHideTriggerZone?.IsMouseOver == true) return;

        _autoHideBarVisible = false;
        var fadeOut = new DoubleAnimation(0.0, TimeSpan.FromMilliseconds(190))
        {
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseIn }
        };
        fadeOut.Completed += (_, _) =>
        {
            if (!_autoHideBarVisible && AutoHideTitleBar is not null)
            {
                AutoHideTitleBar.Visibility = Visibility.Collapsed;
            }
        };
        AutoHideTitleBar.BeginAnimation(UIElement.OpacityProperty, fadeOut);
    }

    private void HideAutoHideTitleBarImmediate()
    {
        _autoHideBarHideTimer?.Stop();
        _autoHideBarVisible = false;
        if (AutoHideTitleBar is not null)
        {
            AutoHideTitleBar.BeginAnimation(UIElement.OpacityProperty, null);
            AutoHideTitleBar.Opacity = 0;
            AutoHideTitleBar.Visibility = Visibility.Collapsed;
        }
    }
}
