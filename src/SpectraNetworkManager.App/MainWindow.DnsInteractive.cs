using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using SpectraNetworkManager.Sinkhole;
using Clipboard = System.Windows.Clipboard;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private DnsOutcomeFilter _activeDnsOutcomeFilter = DnsOutcomeFilter.All;
    private int _dnsFilterGeneration;

    private Window? _dnsListsPopup;
    private Window? _dnsCachePopup;
    private Window? _dnsFilteredQueriesPopup;

    private Action? _refreshDnsListsPopup;
    private Action? _refreshDnsCachePopup;
    private Action? _refreshDnsFilteredQueriesPopup;

    // ---- Metric chip updates & outcome filtering -------------------------------------------

    private bool MatchesActiveDnsOutcomeFilter(DnsOutcome outcome) => _activeDnsOutcomeFilter switch
    {
        DnsOutcomeFilter.Blocked => outcome == DnsOutcome.Blocked,
        DnsOutcomeFilter.Cached => outcome == DnsOutcome.Cached,
        DnsOutcomeFilter.Forwarded => outcome == DnsOutcome.Forwarded,
        DnsOutcomeFilter.Failed => outcome is DnsOutcome.Failed or DnsOutcome.Refused,
        _ => true
    };

    private void UpdateDnsMetricChips(DnsStats stats)
    {
        if (DnsChipAll is null) return;

        DnsChipAll.Content = $"Queries {stats.Total:N0}";
        DnsChipBlocked.Content = $"🚫 Blocked {stats.Blocked:N0} ({stats.BlockedPercent:F1}%)";
        DnsChipCached.Content = $"⚡ Cached {stats.Cached:N0}";
        DnsChipForwarded.Content = $"🌐 Forwarded {stats.Forwarded:N0}";
        DnsChipFailed.Content = $"⚠️ Failed {stats.Failed:N0}";
        DnsChipLists.Content = $"🛡️ Domains on lists {_sink.BlockedDomainCount:N0}";
        DnsChipCache.Content = $"💾 Cache {_sink.Cache.Count:N0}";

        ApplyDnsChipSelectionVisuals();

        if (_activeDnsOutcomeFilter != DnsOutcomeFilter.All && DnsActiveFilterBanner is not null)
        {
            DnsActiveFilterBanner.Visibility = Visibility.Visible;
            DnsActiveFilterText.Text = FormatDnsFilterBannerText(_activeDnsOutcomeFilter, DnsRows.Count);
        }
    }

    private void ApplyDnsChipSelectionVisuals()
    {
        var selectedBg = (Brush)FindResource("Selected");
        var normalBg = (Brush)FindResource("PanelAlt");
        var normalBorder = (Brush)FindResource("Line");

        SetChipActive(DnsChipAll, _activeDnsOutcomeFilter == DnsOutcomeFilter.All, (Brush)FindResource("Cyan"), selectedBg, normalBg, normalBorder);
        SetChipActive(DnsChipBlocked, _activeDnsOutcomeFilter == DnsOutcomeFilter.Blocked, (Brush)FindResource("Magenta"), selectedBg, normalBg, normalBorder);
        SetChipActive(DnsChipCached, _activeDnsOutcomeFilter == DnsOutcomeFilter.Cached, (Brush)FindResource("Cyan"), selectedBg, normalBg, normalBorder);
        SetChipActive(DnsChipForwarded, _activeDnsOutcomeFilter == DnsOutcomeFilter.Forwarded, (Brush)FindResource("Green"), selectedBg, normalBg, normalBorder);
        SetChipActive(DnsChipFailed, _activeDnsOutcomeFilter == DnsOutcomeFilter.Failed, (Brush)FindResource("Amber"), selectedBg, normalBg, normalBorder);
    }

    private static void SetChipActive(System.Windows.Controls.Button? chip, bool active, Brush accentBorder, Brush selectedBg, Brush normalBg, Brush normalBorder)
    {
        if (chip is null) return;
        chip.Background = active ? selectedBg : normalBg;
        chip.BorderBrush = active ? accentBorder : normalBorder;
    }

    private static string FormatDnsFilterBannerText(DnsOutcomeFilter filter, int shownCount) => filter switch
    {
        DnsOutcomeFilter.Blocked => $"🚫 Showing Blocked ({shownCount:N0})",
        DnsOutcomeFilter.Cached => $"⚡ Showing Cached ({shownCount:N0})",
        DnsOutcomeFilter.Forwarded => $"🌐 Showing Forwarded ({shownCount:N0})",
        DnsOutcomeFilter.Failed => $"⚠️ Showing Failed / Refused ({shownCount:N0})",
        _ => ""
    };

    private Brush GetOutcomeFilterAccentBrush(DnsOutcomeFilter filter) => filter switch
    {
        DnsOutcomeFilter.Blocked => (Brush)FindResource("Magenta"),
        DnsOutcomeFilter.Cached => (Brush)FindResource("Cyan"),
        DnsOutcomeFilter.Forwarded => (Brush)FindResource("Green"),
        DnsOutcomeFilter.Failed => (Brush)FindResource("Amber"),
        _ => (Brush)FindResource("Cyan")
    };

    private void ResetDnsOutcomeFilterState()
    {
        _dnsFilterGeneration++;
        _activeDnsOutcomeFilter = DnsOutcomeFilter.All;
        if (DnsActiveFilterBanner is not null)
        {
            DnsActiveFilterBanner.Visibility = Visibility.Collapsed;
        }
        ApplyDnsChipSelectionVisuals();
    }

    private void OnDnsOutcomeChipClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string tag) return;

        var requested = tag switch
        {
            "Blocked" => DnsOutcomeFilter.Blocked,
            "Cached" => DnsOutcomeFilter.Cached,
            "Forwarded" => DnsOutcomeFilter.Forwarded,
            "Failed" => DnsOutcomeFilter.Failed,
            _ => DnsOutcomeFilter.All
        };

        // Clicking an already-active outcome chip toggles cleanly back to All.
        var target = (requested != DnsOutcomeFilter.All && requested == _activeDnsOutcomeFilter)
            ? DnsOutcomeFilter.All
            : requested;

        _ = ApplyDnsOutcomeFilterAsync(target);
    }

    private void OnClearDnsOutcomeFilter(object sender, RoutedEventArgs e) =>
        _ = ApplyDnsOutcomeFilterAsync(DnsOutcomeFilter.All);

    private async Task ApplyDnsOutcomeFilterAsync(DnsOutcomeFilter filter)
    {
        int generation = ++_dnsFilterGeneration;
        _activeDnsOutcomeFilter = filter;
        ApplyDnsChipSelectionVisuals();

        if (filter == DnsOutcomeFilter.All)
        {
            if (DnsActiveFilterBanner is not null)
                DnsActiveFilterBanner.Visibility = Visibility.Collapsed;
        }
        else if (DnsActiveFilterBanner is not null)
        {
            var accent = GetOutcomeFilterAccentBrush(filter);
            DnsActiveFilterBanner.BorderBrush = accent;
            DnsActiveFilterText.Foreground = accent;
            DnsActiveFilterText.Text = FormatDnsFilterBannerText(filter, 0);
            DnsActiveFilterBanner.Visibility = Visibility.Visible;
        }

        var entries = await FetchDnsEntriesForFilterAsync(filter);
        if (generation != _dnsFilterGeneration) return;

        _isUpdatingDnsRows = true;
        try
        {
            DnsRows.Clear();
            foreach (var item in entries)
            {
                RecordDomainResolution(item.Domain, item.Detail);
                string caller = ResolveInitiator(item.Domain, item.Client, item.Detail, item.Outcome == DnsOutcome.Blocked);
                DnsRows.Add(DnsRow.From(item, caller));
            }
        }
        finally
        {
            _isUpdatingDnsRows = false;
        }

        // Keep live ingestion synced with the current newest entry so nothing duplicates on the next tick.
        var latest = _sink.Activity.Recent(1);
        if (latest.Count > 0) _dnsLastTop = latest[0];

        _dnsView.Refresh();

        if (filter == DnsOutcomeFilter.All)
        {
            StatusText.Text = $"Showing all live DNS queries ({DnsRows.Count:N0} rows).";
        }
        else
        {
            DnsActiveFilterText.Text = FormatDnsFilterBannerText(filter, DnsRows.Count);
            StatusText.Text = DnsRows.Count == 0
                ? $"No {filter} DNS queries recorded yet."
                : $"{FormatDnsFilterBannerText(filter, DnsRows.Count)} — click any row to inspect or click 'Pop Out' to keep on screen.";
        }

        _refreshDnsFilteredQueriesPopup?.Invoke();
    }

    private async Task<List<DnsLogEntry>> FetchDnsEntriesForFilterAsync(DnsOutcomeFilter filter)
    {
        IReadOnlyList<DnsLogEntry> memEntries = _sink.Activity.RecentByFilter(filter, 500);
        IReadOnlyList<DnsLogEntry> dbEntries = Array.Empty<DnsLogEntry>();

        try
        {
            dbEntries = filter switch
            {
                DnsOutcomeFilter.Blocked => await _sink.LoadRecentByOutcomesAsync(new[] { DnsOutcome.Blocked }, 500),
                DnsOutcomeFilter.Cached => await _sink.LoadRecentByOutcomesAsync(new[] { DnsOutcome.Cached }, 500),
                DnsOutcomeFilter.Forwarded => await _sink.LoadRecentByOutcomesAsync(new[] { DnsOutcome.Forwarded }, 500),
                DnsOutcomeFilter.Failed => await _sink.LoadRecentByOutcomesAsync(new[] { DnsOutcome.Failed, DnsOutcome.Refused }, 500),
                _ => memEntries.Count < 300 ? await _sink.LoadRecentHistoryAsync(300) : Array.Empty<DnsLogEntry>()
            };
        }
        catch
        {
            // Non-fatal: in-memory per-outcome ring already holds recent session entries.
        }

        var merged = new List<DnsLogEntry>(Math.Min(500, memEntries.Count + dbEntries.Count));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        static string DedupKey(DnsLogEntry e) =>
            $"{e.Time.ToUnixTimeSeconds()}|{e.Client}|{e.Domain}|{e.Type}|{(int)e.Outcome}";

        foreach (var e in memEntries)
        {
            if (seen.Add(DedupKey(e))) merged.Add(e);
        }

        foreach (var e in dbEntries)
        {
            if (seen.Add(DedupKey(e))) merged.Add(e);
        }

        return merged
            .OrderByDescending(e => e.Time)
            .Take(500)
            .ToList();
    }

    // ---- Modeless Pop-Out Window for Filtered Queries (e.g. Failed 4, Blocked, etc.) -------

    private void OnPopOutDnsFilterClick(object sender, RoutedEventArgs e)
    {
        if (_dnsFilteredQueriesPopup is { IsLoaded: true })
        {
            _refreshDnsFilteredQueriesPopup?.Invoke();
            _dnsFilteredQueriesPopup.Activate();
            return;
        }

        var rows = new ObservableCollection<DnsRow>();
        bool isExpanded = false;
        DnsOutcomeFilter popupFilter = _activeDnsOutcomeFilter == DnsOutcomeFilter.All
            ? DnsOutcomeFilter.Failed
            : _activeDnsOutcomeFilter;

        var win = CreateSpectraFloatingWindow(
            title: "SpectraNetworkManager — DNS Query Inspector Popup",
            width: 720,
            height: 360,
            minWidth: 540,
            minHeight: 280);

        var root = new Grid { Margin = new Thickness(14) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Header
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Search (expanded)
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Grid
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Deep Detail card (expanded)
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

        // Header
        var headerDock = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
        var switcherPanel = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        var switcherButtons = new List<(DnsOutcomeFilter Filter, System.Windows.Controls.Button Button)>();

        System.Windows.Controls.Button MakeSwitcherBtn(string text, DnsOutcomeFilter f, string tip)
        {
            var b = new System.Windows.Controls.Button
            {
                Content = text,
                Padding = new Thickness(7, 2, 7, 2),
                Margin = new Thickness(4, 0, 0, 2),
                FontSize = 11,
                Foreground = GetOutcomeFilterAccentBrush(f),
                ToolTip = tip
            };
            switcherButtons.Add((f, b));
            return b;
        }

        switcherPanel.Children.Add(MakeSwitcherBtn("⚠️ Failed", DnsOutcomeFilter.Failed, "Show all Failed & Refused DNS queries"));
        switcherPanel.Children.Add(MakeSwitcherBtn("🚫 Blocked", DnsOutcomeFilter.Blocked, "Show Blocked DNS queries"));
        switcherPanel.Children.Add(MakeSwitcherBtn("⚡ Cached", DnsOutcomeFilter.Cached, "Show Cached (0 ms) DNS queries"));
        switcherPanel.Children.Add(MakeSwitcherBtn("🌐 Forwarded", DnsOutcomeFilter.Forwarded, "Show Forwarded upstream DNS queries"));
        switcherPanel.Children.Add(MakeSwitcherBtn("All", DnsOutcomeFilter.All, "Show all recent DNS queries"));

        DockPanel.SetDock(switcherPanel, Dock.Right);
        headerDock.Children.Add(switcherPanel);

        var headerStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        var titleBlock = new TextBlock
        {
            FontFamily = new System.Windows.Media.FontFamily("Bahnschrift"),
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Amber")
        };
        var subtitleBlock = new TextBlock
        {
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            Text = "Stay-on-screen window — browse other tabs in SpectraNetworkManager while investigating."
        };
        headerStack.Children.Add(titleBlock);
        headerStack.Children.Add(subtitleBlock);
        headerDock.Children.Add(headerStack);
        Grid.SetRow(headerDock, 0);
        root.Children.Add(headerDock);

        // Search bar (shown when expanded)
        var searchPanel = new DockPanel { Margin = new Thickness(0, 0, 0, 8), Visibility = Visibility.Collapsed };
        var (searchContainer, searchBox) = CreatePlaceholderTextBox(
            "Filter popped-out queries (domain, program, IP, result, error)...",
            "Filter these queries by domain, caller program, IP, result, or error detail.");
        var searchLabel = new TextBlock
        {
            Text = "Filter:",
            Foreground = (Brush)FindResource("Muted"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        DockPanel.SetDock(searchLabel, Dock.Left);
        searchPanel.Children.Add(searchLabel);
        searchPanel.Children.Add(searchContainer);
        Grid.SetRow(searchPanel, 1);
        root.Children.Add(searchPanel);

        // DataGrid
        var grid = new System.Windows.Controls.DataGrid
        {
            ItemsSource = rows,
            SelectionMode = DataGridSelectionMode.Single,
            FontSize = 12
        };

        var rowStyle = new Style(typeof(DataGridRow));
        var blockedTrigger = new DataTrigger { Binding = new System.Windows.Data.Binding(nameof(DnsRow.IsBlocked)), Value = true };
        blockedTrigger.Setters.Add(new Setter(System.Windows.Controls.Control.ForegroundProperty, FindResource("Magenta")));
        var failedTrigger = new DataTrigger { Binding = new System.Windows.Data.Binding(nameof(DnsRow.IsFailed)), Value = true };
        failedTrigger.Setters.Add(new Setter(System.Windows.Controls.Control.ForegroundProperty, FindResource("Amber")));
        rowStyle.Triggers.Add(blockedTrigger);
        rowStyle.Triggers.Add(failedTrigger);
        grid.RowStyle = rowStyle;

        var colTime = MakeTextColumn("TIME", nameof(DnsRow.Time), 72);
        var colClient = MakeTextColumn("NIC / IP", nameof(DnsRow.Client), 95);
        colClient.Visibility = Visibility.Collapsed;
        var colCaller = MakeTextColumn("CALLER PROGRAM", nameof(DnsRow.CallerProgram), 150);
        var colDomain = MakeTextColumn("DOMAIN", nameof(DnsRow.Domain), 200);
        var colType = MakeTextColumn("TYPE", nameof(DnsRow.Type), 60, nameof(DnsRow.TypeToolTip));
        colType.Visibility = Visibility.Collapsed;
        var colResult = MakeTextColumn("RESULT", nameof(DnsRow.Result), 80, nameof(DnsRow.ResultToolTip));
        var colMs = MakeTextColumn("MS", nameof(DnsRow.Ms), 48);
        colMs.Visibility = Visibility.Collapsed;
        var colDetail = MakeTextColumn("DETAIL", nameof(DnsRow.Detail), new DataGridLength(1, DataGridLengthUnitType.Star), nameof(DnsRow.DetailToolTip));

        grid.Columns.Add(colTime);
        grid.Columns.Add(colClient);
        grid.Columns.Add(colCaller);
        grid.Columns.Add(colDomain);
        grid.Columns.Add(colType);
        grid.Columns.Add(colResult);
        grid.Columns.Add(colMs);
        grid.Columns.Add(colDetail);

        Grid.SetRow(grid, 2);
        root.Children.Add(grid);

        // Deep detail readout card (shown when expanded)
        var detailBorder = new Border
        {
            Background = (Brush)FindResource("PanelAlt"),
            BorderBrush = (Brush)FindResource("Line"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(10, 8, 10, 8),
            Margin = new Thickness(0, 8, 0, 0),
            Visibility = Visibility.Collapsed
        };
        var detailDock = new DockPanel();
        var detailButtons = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        var whoisBtn = new System.Windows.Controls.Button
        {
            Content = "🔎 WHOIS",
            Padding = new Thickness(8, 3, 8, 3),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Open WHOIS lookup for the selected domain."
        };
        var copyDomBtn = new System.Windows.Controls.Button
        {
            Content = "📋 Copy Domain",
            Padding = new Thickness(8, 3, 8, 3),
            Margin = new Thickness(6, 0, 0, 0),
            ToolTip = "Copy the selected domain name to clipboard."
        };
        detailButtons.Children.Add(whoisBtn);
        detailButtons.Children.Add(copyDomBtn);
        DockPanel.SetDock(detailButtons, Dock.Right);
        detailDock.Children.Add(detailButtons);

        var detailText = new TextBlock
        {
            Text = "Select any row above to inspect its full outcome explanation and untruncated error/answer details.",
            Foreground = (Brush)FindResource("Text"),
            FontSize = 11.5,
            TextWrapping = TextWrapping.Wrap
        };
        detailDock.Children.Add(detailText);
        detailBorder.Child = detailDock;
        Grid.SetRow(detailBorder, 3);
        root.Children.Add(detailBorder);

        grid.SelectionChanged += (_, _) =>
        {
            if (grid.SelectedItem is DnsRow r)
            {
                detailText.Text = $"{r.Time}  |  {r.CallerProgram} ({r.Client})  ➔  {r.Domain} [{r.Type}]\n{r.ResultToolTip}";
            }
            else
            {
                detailText.Text = "Select any row above to inspect its full outcome explanation and untruncated error/answer details.";
            }
        };

        whoisBtn.Click += (_, _) =>
        {
            if (grid.SelectedItem is DnsRow r) OpenWhoisLookup(r.Domain);
        };
        copyDomBtn.Click += (_, _) =>
        {
            if (grid.SelectedItem is DnsRow r) CopyDomainToClipboard(r.Domain);
        };

        var view = CollectionViewSource.GetDefaultView(rows);
        view.Filter = item =>
        {
            string q = searchBox.Text.Trim();
            if (q.Length == 0) return true;
            var d = (DnsRow)item;
            return d.Domain.Contains(q, StringComparison.OrdinalIgnoreCase)
                || d.CallerProgram.Contains(q, StringComparison.OrdinalIgnoreCase)
                || d.Client.Contains(q, StringComparison.OrdinalIgnoreCase)
                || d.Result.Contains(q, StringComparison.OrdinalIgnoreCase)
                || d.Detail.Contains(q, StringComparison.OrdinalIgnoreCase);
        };
        searchBox.TextChanged += (_, _) => view.Refresh();

        // Footer
        var footer = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
        var expandBtn = new System.Windows.Controls.Button
        {
            Content = "🔍 Expand Deeper View ▾",
            Padding = new Thickness(10, 4, 10, 4),
            Foreground = (Brush)FindResource("Cyan"),
            ToolTip = "Toggle between Compact summary view and Expanded deep inspection view (adds Search, NIC/IP, Record Type, Latency, and Full Detail card)."
        };
        var refreshBtn = new System.Windows.Controls.Button
        {
            Content = "🔄 Refresh",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Reload the latest matching queries from memory and SQLite history."
        };
        var copyAllBtn = new System.Windows.Controls.Button
        {
            Content = "📋 Copy All",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Copy all visible rows in this popup to clipboard as a clean text summary."
        };
        var closeBtn = new System.Windows.Controls.Button
        {
            Content = "Close",
            Padding = new Thickness(12, 4, 12, 4),
            ToolTip = "Close this floating popup window."
        };

        DockPanel.SetDock(closeBtn, Dock.Right);
        footer.Children.Add(closeBtn);
        var leftBtns = new StackPanel { Orientation = System.Windows.Controls.Orientation.Horizontal };
        leftBtns.Children.Add(expandBtn);
        leftBtns.Children.Add(refreshBtn);
        leftBtns.Children.Add(copyAllBtn);
        footer.Children.Add(leftBtns);
        Grid.SetRow(footer, 4);
        root.Children.Add(footer);

        void UpdateSwitcherHighlight()
        {
            var selBg = (Brush)FindResource("Selected");
            var normBg = (Brush)FindResource("PanelAlt");
            var normBorder = (Brush)FindResource("Line");
            foreach (var (f, b) in switcherButtons)
            {
                bool active = f == popupFilter;
                b.Background = active ? selBg : normBg;
                b.BorderBrush = active ? GetOutcomeFilterAccentBrush(f) : normBorder;
            }
        }

        async Task LoadPopupRowsAsync()
        {
            UpdateSwitcherHighlight();
            var entries = await FetchDnsEntriesForFilterAsync(popupFilter);
            rows.Clear();
            foreach (var item in entries)
            {
                string caller = ResolveInitiator(item.Domain, item.Client, item.Detail, item.Outcome == DnsOutcome.Blocked);
                rows.Add(DnsRow.From(item, caller));
            }
            view.Refresh();
            var accent = GetOutcomeFilterAccentBrush(popupFilter);
            titleBlock.Foreground = accent;
            titleBlock.Text = popupFilter switch
            {
                DnsOutcomeFilter.Failed => $"⚠️ FAILED / REFUSED DNS QUERIES ({rows.Count:N0})",
                DnsOutcomeFilter.Blocked => $"🚫 BLOCKED DNS QUERIES ({rows.Count:N0})",
                DnsOutcomeFilter.Cached => $"⚡ CACHED DNS QUERIES ({rows.Count:N0})",
                DnsOutcomeFilter.Forwarded => $"🌐 FORWARDED DNS QUERIES ({rows.Count:N0})",
                _ => $"📋 RECENT DNS QUERIES ({rows.Count:N0})"
            };
        }

        foreach (var (f, b) in switcherButtons)
        {
            var captured = f;
            b.Click += (_, _) =>
            {
                popupFilter = captured;
                _ = LoadPopupRowsAsync();
            };
        }

        expandBtn.Click += (_, _) =>
        {
            isExpanded = !isExpanded;
            searchPanel.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            detailBorder.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            colClient.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            colType.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            colMs.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            expandBtn.Content = isExpanded ? "🔍 Collapse Compact View ▴" : "🔍 Expand Deeper View ▾";
            win.Width = isExpanded ? 960 : 720;
            win.Height = isExpanded ? 600 : 360;
        };

        refreshBtn.Click += (_, _) => _ = LoadPopupRowsAsync();
        copyAllBtn.Click += (_, _) =>
        {
            var sb = new StringBuilder();
            sb.AppendLine(titleBlock.Text);
            foreach (DnsRow r in view)
            {
                sb.AppendLine($"{r.Time}\t{r.Client}\t{r.CallerProgram}\t{r.Domain}\t{r.Type}\t{r.Result}\t{r.Ms}ms\t{r.Detail}");
            }
            try
            {
                Clipboard.SetText(sb.ToString());
                StatusText.Text = $"Copied {rows.Count:N0} DNS rows to clipboard.";
            }
            catch { }
        };
        closeBtn.Click += (_, _) => win.Close();

        _refreshDnsFilteredQueriesPopup = () =>
        {
            if (_activeDnsOutcomeFilter != DnsOutcomeFilter.All)
            {
                popupFilter = _activeDnsOutcomeFilter;
            }
            _ = LoadPopupRowsAsync();
        };

        win.Content = root;
        win.Closed += (_, _) =>
        {
            _dnsFilteredQueriesPopup = null;
            _refreshDnsFilteredQueriesPopup = null;
        };

        _dnsFilteredQueriesPopup = win;
        win.Show();
        _ = LoadPopupRowsAsync();
    }

    // ---- Modeless Compact -> Expandable Popup: Domains on Lists ----------------------------

    private void OnDnsListsChipClick(object sender, RoutedEventArgs e)
    {
        if (_dnsListsPopup is { IsLoaded: true })
        {
            _refreshDnsListsPopup?.Invoke();
            _dnsListsPopup.Activate();
            return;
        }

        bool isExpanded = false;
        var listRows = new ObservableCollection<DnsBlocklistPopupRow>();
        var customRuleRows = new ObservableCollection<DnsCustomRulePopupRow>();

        var win = CreateSpectraFloatingWindow(
            title: "SpectraNetworkManager — Blocklists & Custom Rules Summary",
            width: 590,
            height: 360,
            minWidth: 500,
            minHeight: 300);

        var root = new Grid { Margin = new Thickness(14) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Header
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Stat cards
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Lists grid
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Expanded custom rules section
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Quick Domain Tester
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

        // Header
        var headerStack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        headerStack.Children.Add(new TextBlock
        {
            Text = "🛡️ ACTIVE BLOCKLISTS & CUSTOM RULES",
            FontFamily = new System.Windows.Media.FontFamily("Bahnschrift"),
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Purple")
        });
        headerStack.Children.Add(new TextBlock
        {
            Text = "Stays open while you browse SpectraNetworkManager — check which lists are active or expand for full URLs & custom rules.",
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetRow(headerStack, 0);
        root.Children.Add(headerStack);

        // Stat cards
        var statsWrap = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        var statTotalBlocked = CreateMiniStatCard("TOTAL BLOCKED DOMAINS", "0", (Brush)FindResource("Purple"));
        var statActiveLists = CreateMiniStatCard("ACTIVE LISTS", "0", (Brush)FindResource("Cyan"));
        var statCustomBlock = CreateMiniStatCard("CUSTOM BLOCKED", "0", (Brush)FindResource("Magenta"));
        var statCustomAllow = CreateMiniStatCard("CUSTOM ALLOWED", "0", (Brush)FindResource("Green"));
        statsWrap.Children.Add(statTotalBlocked.Card);
        statsWrap.Children.Add(statActiveLists.Card);
        statsWrap.Children.Add(statCustomBlock.Card);
        statsWrap.Children.Add(statCustomAllow.Card);
        Grid.SetRow(statsWrap, 1);
        root.Children.Add(statsWrap);

        // Lists DataGrid
        var listsGrid = new System.Windows.Controls.DataGrid
        {
            ItemsSource = listRows,
            SelectionMode = DataGridSelectionMode.Single,
            FontSize = 12,
            MinHeight = 95
        };
        var colListName = MakeTextColumn("BLOCKLIST", nameof(DnsBlocklistPopupRow.Name), 175);
        var colListStatus = MakeTextColumn("STATUS", nameof(DnsBlocklistPopupRow.Status), 95);
        var colListUpdated = MakeTextColumn("UPDATED", nameof(DnsBlocklistPopupRow.LastUpdated), 115);
        var colListSummary = MakeTextColumn("DETAILS", nameof(DnsBlocklistPopupRow.Summary), new DataGridLength(1, DataGridLengthUnitType.Star), nameof(DnsBlocklistPopupRow.FullDetailsToolTip));
        var colListUrl = MakeTextColumn("SOURCE URL", nameof(DnsBlocklistPopupRow.Url), 220, nameof(DnsBlocklistPopupRow.Url));
        colListUrl.Visibility = Visibility.Collapsed;

        listsGrid.Columns.Add(colListName);
        listsGrid.Columns.Add(colListStatus);
        listsGrid.Columns.Add(colListUpdated);
        listsGrid.Columns.Add(colListSummary);
        listsGrid.Columns.Add(colListUrl);
        var listsCtx = new ContextMenu();
        var listsCopyUrlItem = new MenuItem { Header = "📋 Copy Blocklist URL", Foreground = (Brush)FindResource("Cyan") };
        listsCopyUrlItem.Click += (_, _) =>
        {
            if (listsGrid.SelectedItem is DnsBlocklistPopupRow r && !string.IsNullOrWhiteSpace(r.Url))
            {
                try { Clipboard.SetText(r.Url); StatusText.Text = $"Copied URL for '{r.Name}'."; } catch { }
            }
        };
        var listsCopyDetailsItem = new MenuItem { Header = "📋 Copy Details" };
        listsCopyDetailsItem.Click += (_, _) =>
        {
            if (listsGrid.SelectedItem is DnsBlocklistPopupRow r)
            {
                try { Clipboard.SetText(r.FullDetailsToolTip); StatusText.Text = $"Copied details for '{r.Name}'."; } catch { }
            }
        };
        listsCtx.Items.Add(listsCopyUrlItem);
        listsCtx.Items.Add(listsCopyDetailsItem);
        listsGrid.ContextMenu = listsCtx;
        Grid.SetRow(listsGrid, 2);
        root.Children.Add(listsGrid);

        // Expanded deeper section: Searchable Custom Rules
        var deeperSection = new StackPanel { Margin = new Thickness(0, 10, 0, 0), Visibility = Visibility.Collapsed };
        var rulesHeaderDock = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
        var (rulesSearchContainer, rulesSearchBox) = CreatePlaceholderTextBox(
            "Search custom rules...",
            "Filter your personal Always Block and Always Allow custom rules.",
            width: 240);
        DockPanel.SetDock(rulesSearchContainer, Dock.Right);
        rulesHeaderDock.Children.Add(rulesSearchContainer);
        var rulesHeaderText = new TextBlock
        {
            Text = "YOUR CUSTOM RULES (ALWAYS BLOCK / ALWAYS ALLOW)",
            FontSize = 11,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Cyan"),
            VerticalAlignment = VerticalAlignment.Center
        };
        rulesHeaderDock.Children.Add(rulesHeaderText);
        deeperSection.Children.Add(rulesHeaderDock);

        var rulesGrid = new System.Windows.Controls.DataGrid
        {
            ItemsSource = customRuleRows,
            SelectionMode = DataGridSelectionMode.Single,
            FontSize = 11.5,
            Height = 145
        };
        rulesGrid.Columns.Add(MakeTextColumn("ACTION", nameof(DnsCustomRulePopupRow.Action), 100));
        rulesGrid.Columns.Add(MakeTextColumn("RULE / DOMAIN", nameof(DnsCustomRulePopupRow.Rule), new DataGridLength(1, DataGridLengthUnitType.Star)));
        var rulesCtx = new ContextMenu();
        var rulesCopyItem = new MenuItem { Header = "📋 Copy Rule / Domain", Foreground = (Brush)FindResource("Cyan") };
        rulesCopyItem.Click += (_, _) =>
        {
            if (rulesGrid.SelectedItem is DnsCustomRulePopupRow r) CopyDomainToClipboard(r.Rule);
        };
        var rulesWhoisItem = new MenuItem { Header = "🔎 WHOIS Lookup" };
        rulesWhoisItem.Click += (_, _) =>
        {
            if (rulesGrid.SelectedItem is DnsCustomRulePopupRow r) OpenWhoisLookup(r.Rule);
        };
        rulesCtx.Items.Add(rulesCopyItem);
        rulesCtx.Items.Add(rulesWhoisItem);
        rulesGrid.ContextMenu = rulesCtx;
        deeperSection.Children.Add(rulesGrid);
        Grid.SetRow(deeperSection, 3);
        root.Children.Add(deeperSection);

        var customRulesView = CollectionViewSource.GetDefaultView(customRuleRows);
        customRulesView.Filter = item =>
        {
            string q = rulesSearchBox.Text.Trim();
            if (q.Length == 0) return true;
            var r = (DnsCustomRulePopupRow)item;
            return r.Rule.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Action.Contains(q, StringComparison.OrdinalIgnoreCase);
        };
        rulesSearchBox.TextChanged += (_, _) => customRulesView.Refresh();

        // Quick Domain Tester
        var checkDock = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
        var checkBtn = new System.Windows.Controls.Button
        {
            Content = "🔎 Check Domain",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(6, 0, 0, 0),
            Foreground = (Brush)FindResource("Cyan"),
            ToolTip = "Instantly test whether a domain is blocked or allowed without sending a live DNS query."
        };
        DockPanel.SetDock(checkBtn, Dock.Right);
        checkDock.Children.Add(checkBtn);
        var (checkInputContainer, checkInput) = CreatePlaceholderTextBox(
            "Enter domain to test (e.g. doubleclick.net)...",
            "Enter any domain (e.g. doubleclick.net) and press Enter to check if your blocklists catch it.");
        checkDock.Children.Add(checkInputContainer);

        var checkResultText = new TextBlock
        {
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            Margin = new Thickness(0, 4, 0, 0),
            TextWrapping = TextWrapping.Wrap,
            Text = "Tip: Enter a domain above to test it against all loaded lists and custom rules."
        };
        var testerPanel = new StackPanel();
        testerPanel.Children.Add(checkDock);
        testerPanel.Children.Add(checkResultText);
        Grid.SetRow(testerPanel, 4);
        root.Children.Add(testerPanel);

        void RunQuickCheck()
        {
            string q = checkInput.Text.Trim();
            if (q.Length == 0) return;
            string verdict = _sink.Check(q);
            checkResultText.Text = verdict;
            checkResultText.Foreground = verdict.Contains("BLOCKED", StringComparison.OrdinalIgnoreCase)
                ? (Brush)FindResource("Magenta")
                : verdict.Contains("allowed", StringComparison.OrdinalIgnoreCase)
                    ? (Brush)FindResource("Green")
                    : (Brush)FindResource("Cyan");
        }
        checkBtn.Click += (_, _) => RunQuickCheck();
        checkInput.KeyDown += (_, args) =>
        {
            if (args.Key == Key.Enter) RunQuickCheck();
        };

        // Footer
        var footer = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
        var expandBtn = new System.Windows.Controls.Button
        {
            Content = "🔍 Expand Deeper View ▾",
            Padding = new Thickness(10, 4, 10, 4),
            Foreground = (Brush)FindResource("Cyan"),
            ToolTip = "Expand to view source URLs, full custom rules list, Update Blocklists, and Copy Summary."
        };
        var updateListsBtn = new System.Windows.Controls.Button
        {
            Content = "🔄 Update Lists",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            Visibility = Visibility.Collapsed,
            ToolTip = "Download fresh copies of all enabled blocklists now."
        };
        var manageRulesBtn = new System.Windows.Controls.Button
        {
            Content = "🛡️ Manage Custom Rules...",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Open the full Custom Rules & Blocklist Manager dialog."
        };
        var copySummaryBtn = new System.Windows.Controls.Button
        {
            Content = "📋 Copy Summary",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            Visibility = Visibility.Collapsed,
            ToolTip = "Copy the blocklists and custom rules summary to clipboard."
        };
        var closeBtn = new System.Windows.Controls.Button
        {
            Content = "Close",
            Padding = new Thickness(12, 4, 12, 4),
            ToolTip = "Close this floating popup window."
        };

        DockPanel.SetDock(closeBtn, Dock.Right);
        footer.Children.Add(closeBtn);
        var leftBtns = new WrapPanel();
        leftBtns.Children.Add(expandBtn);
        leftBtns.Children.Add(manageRulesBtn);
        leftBtns.Children.Add(updateListsBtn);
        leftBtns.Children.Add(copySummaryBtn);
        footer.Children.Add(leftBtns);
        Grid.SetRow(footer, 5);
        root.Children.Add(footer);

        void RefreshData()
        {
            var settings = _sink.Settings;
            var notes = _sink.FilterInfo?.Notes ?? Array.Empty<string>();

            statTotalBlocked.ValueText.Text = _sink.BlockedDomainCount.ToString("N0", CultureInfo.CurrentCulture);
            statActiveLists.ValueText.Text = $"{settings.Lists.Count(l => l.Enabled)} / {settings.Lists.Count}";
            statCustomBlock.ValueText.Text = settings.CustomBlock.Count.ToString("N0", CultureInfo.CurrentCulture);
            statCustomAllow.ValueText.Text = settings.CustomAllow.Count.ToString("N0", CultureInfo.CurrentCulture);

            listRows.Clear();
            foreach (var list in settings.Lists)
            {
                var updated = _sink.Lists.LastUpdated(list);
                string updatedText = updated is { } dt ? dt.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture) : "Not downloaded";
                string? note = notes.FirstOrDefault(n => n.StartsWith($"'{list.Name}'", StringComparison.OrdinalIgnoreCase));
                string cleanedNote = note ?? "";
                string redundantPrefix = $"'{list.Name}':";
                if (cleanedNote.StartsWith(redundantPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    cleanedNote = cleanedNote[redundantPrefix.Length..].Trim();
                }
                string summary = !list.Enabled
                    ? "Disabled (# commented out in settings)"
                    : !string.IsNullOrWhiteSpace(cleanedNote)
                        ? cleanedNote
                        : (updated is null ? "Not downloaded yet — click Update Lists" : "Active");
                listRows.Add(new DnsBlocklistPopupRow(
                    list.Name,
                    list.Enabled ? "Active" : "Disabled",
                    updatedText,
                    summary,
                    list.Url,
                    $"{list.Name}\nStatus: {(list.Enabled ? "Active" : "Disabled")}\nLast updated: {updatedText}\nURL: {list.Url}\n{summary}"));
            }

            customRuleRows.Clear();
            foreach (var r in settings.CustomBlock) customRuleRows.Add(new DnsCustomRulePopupRow("🚫 BLOCK", r));
            foreach (var r in settings.CustomAllow) customRuleRows.Add(new DnsCustomRulePopupRow("🛡️ ALLOW", r));
            rulesHeaderText.Text = $"YOUR CUSTOM RULES ({settings.CustomBlock.Count} Blocked, {settings.CustomAllow.Count} Allowed)";
            customRulesView.Refresh();
        }

        expandBtn.Click += (_, _) =>
        {
            isExpanded = !isExpanded;
            deeperSection.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            colListUrl.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            updateListsBtn.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            copySummaryBtn.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            expandBtn.Content = isExpanded ? "🔍 Collapse Compact View ▴" : "🔍 Expand Deeper View ▾";
            win.Width = isExpanded ? 840 : 590;
            win.Height = isExpanded ? 600 : 360;
        };

        manageRulesBtn.Click += (_, _) =>
        {
            OnOpenCustomRulesWindow(manageRulesBtn, new RoutedEventArgs());
            RefreshData();
        };

        updateListsBtn.Click += async (_, _) =>
        {
            updateListsBtn.IsEnabled = false;
            try
            {
                checkResultText.Text = "Downloading latest blocklists...";
                checkResultText.Foreground = (Brush)FindResource("Cyan");
                var results = await _sink.UpdateListsAsync();
                RefreshData();
                RefreshDnsUi();
                int okCount = results.Count(r => r.Ok);
                checkResultText.Text = $"Updated {okCount}/{results.Count} blocklists — {_sink.BlockedDomainCount:N0} domains now blocked.";
                checkResultText.Foreground = (Brush)FindResource("Green");
            }
            catch (Exception ex)
            {
                checkResultText.Text = $"Update failed: {ex.Message}";
                checkResultText.Foreground = (Brush)FindResource("Amber");
            }
            finally
            {
                updateListsBtn.IsEnabled = true;
            }
        };

        copySummaryBtn.Click += (_, _) =>
        {
            var sb = new StringBuilder();
            sb.AppendLine($"SpectraNetworkManager Blocklists Summary ({_sink.BlockedDomainCount:N0} unique domains blocked)");
            foreach (var r in listRows)
                sb.AppendLine($"- [{r.Status}] {r.Name} ({r.LastUpdated}): {r.Summary} | {r.Url}");
            sb.AppendLine($"Custom Blocked: {_sink.Settings.CustomBlock.Count}, Custom Allowed: {_sink.Settings.CustomAllow.Count}");
            try
            {
                Clipboard.SetText(sb.ToString());
                StatusText.Text = "Copied blocklist summary to clipboard.";
            }
            catch { }
        };

        closeBtn.Click += (_, _) => win.Close();

        _refreshDnsListsPopup = RefreshData;
        win.Content = root;
        win.Closed += (_, _) =>
        {
            _dnsListsPopup = null;
            _refreshDnsListsPopup = null;
        };

        _dnsListsPopup = win;
        RefreshData();
        win.Show();
    }

    // ---- Modeless Compact -> Expandable Popup: Live DNS Memory Cache -----------------------

    private void OnDnsCacheChipClick(object sender, RoutedEventArgs e)
    {
        if (_dnsCachePopup is { IsLoaded: true })
        {
            _refreshDnsCachePopup?.Invoke();
            _dnsCachePopup.Activate();
            return;
        }

        bool isExpanded = false;
        var cacheRows = new ObservableCollection<DnsCachePopupRow>();

        var win = CreateSpectraFloatingWindow(
            title: "SpectraNetworkManager — Live DNS Memory Cache",
            width: 580,
            height: 340,
            minWidth: 480,
            minHeight: 280);

        var root = new Grid { Margin = new Thickness(14) };
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Header
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Stat cards
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Search (expanded)
        root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Entries grid
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Empty hint
        root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

        // Header
        var headerStack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
        headerStack.Children.Add(new TextBlock
        {
            Text = "💾 LIVE DNS MEMORY CACHE",
            FontFamily = new System.Windows.Media.FontFamily("Bahnschrift"),
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = (Brush)FindResource("Cyan")
        });
        headerStack.Children.Add(new TextBlock
        {
            Text = "Shows domain responses currently held in RAM for instant 0 ms lookups. Stays open while you browse.",
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            TextWrapping = TextWrapping.Wrap
        });
        Grid.SetRow(headerStack, 0);
        root.Children.Add(headerStack);

        // Stat cards
        var statsWrap = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        var statEntries = CreateMiniStatCard("ACTIVE ENTRIES", "0", (Brush)FindResource("Cyan"));
        var statHits = CreateMiniStatCard("SESSION CACHE HITS", "0", (Brush)FindResource("Green"));
        var statHitRate = CreateMiniStatCard("HIT RATE", "0.0%", (Brush)FindResource("Purple"));
        var statMaxCap = CreateMiniStatCard("MAX CAPACITY", _sink.Settings.CacheEntries.ToString("N0", CultureInfo.CurrentCulture), (Brush)FindResource("Muted"));
        statsWrap.Children.Add(statEntries.Card);
        statsWrap.Children.Add(statHits.Card);
        statsWrap.Children.Add(statHitRate.Card);
        statsWrap.Children.Add(statMaxCap.Card);
        Grid.SetRow(statsWrap, 1);
        root.Children.Add(statsWrap);

        // Search box (expanded)
        var searchDock = new DockPanel { Margin = new Thickness(0, 0, 0, 8), Visibility = Visibility.Collapsed };
        var searchLbl = new TextBlock
        {
            Text = "Filter:",
            Foreground = (Brush)FindResource("Muted"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 8, 0)
        };
        DockPanel.SetDock(searchLbl, Dock.Left);
        searchDock.Children.Add(searchLbl);
        var (searchBoxContainer, searchBox) = CreatePlaceholderTextBox(
            "Filter cached domains or record types (A, AAAA, HTTPS, PTR)...",
            "Filter live cached entries by domain name or DNS record type (e.g. A, AAAA, HTTPS).");
        searchDock.Children.Add(searchBoxContainer);
        Grid.SetRow(searchDock, 2);
        root.Children.Add(searchDock);

        // Entries DataGrid
        var grid = new System.Windows.Controls.DataGrid
        {
            ItemsSource = cacheRows,
            SelectionMode = DataGridSelectionMode.Single,
            FontSize = 12
        };
        var colDomain = MakeTextColumn("CACHED DOMAIN", nameof(DnsCachePopupRow.Domain), new DataGridLength(1, DataGridLengthUnitType.Star));
        var colType = MakeTextColumn("TYPE", nameof(DnsCachePopupRow.RecordType), 70);
        var colTtl = MakeTextColumn("TTL LEFT", nameof(DnsCachePopupRow.TtlDisplay), 85);
        var colStored = MakeTextColumn("CACHED AT", nameof(DnsCachePopupRow.StoredAtDisplay), 90);
        colStored.Visibility = Visibility.Collapsed;

        grid.Columns.Add(colDomain);
        grid.Columns.Add(colType);
        grid.Columns.Add(colTtl);
        grid.Columns.Add(colStored);
        var cacheCtx = new ContextMenu();
        var cacheCopyItem = new MenuItem { Header = "📋 Copy Domain", Foreground = (Brush)FindResource("Cyan") };
        cacheCopyItem.Click += (_, _) =>
        {
            if (grid.SelectedItem is DnsCachePopupRow r) CopyDomainToClipboard(r.Domain);
        };
        var cacheWhoisItem = new MenuItem { Header = "🔎 WHOIS Lookup" };
        cacheWhoisItem.Click += (_, _) =>
        {
            if (grid.SelectedItem is DnsCachePopupRow r) OpenWhoisLookup(r.Domain);
        };
        var cacheBlockItem = new MenuItem { Header = "🚫 Always Block Domain", Foreground = (Brush)FindResource("Magenta") };
        cacheBlockItem.Click += async (_, _) =>
        {
            if (grid.SelectedItem is DnsCachePopupRow r)
            {
                await _sink.BlockDomainAsync(r.Domain);
                LoadDnsSettingsIntoUi();
                RefreshDnsUi();
                _refreshDnsCachePopup?.Invoke();
                StatusText.Text = $"{r.Domain} is always blocked now.";
            }
        };
        var cacheAllowItem = new MenuItem { Header = "🛡️ Always Allow Domain", Foreground = (Brush)FindResource("Green") };
        cacheAllowItem.Click += async (_, _) =>
        {
            if (grid.SelectedItem is DnsCachePopupRow r)
            {
                await _sink.AllowDomainAsync(r.Domain);
                LoadDnsSettingsIntoUi();
                RefreshDnsUi();
                _refreshDnsCachePopup?.Invoke();
                StatusText.Text = $"{r.Domain} is always allowed now.";
            }
        };
        cacheCtx.Items.Add(cacheCopyItem);
        cacheCtx.Items.Add(cacheWhoisItem);
        cacheCtx.Items.Add(new Separator());
        cacheCtx.Items.Add(cacheBlockItem);
        cacheCtx.Items.Add(cacheAllowItem);
        grid.ContextMenu = cacheCtx;
        Grid.SetRow(grid, 3);
        root.Children.Add(grid);

        var emptyHint = new TextBlock
        {
            Text = "Cache is currently empty (0 live unexpired entries). Entries appear automatically as domains are resolved and expire when their DNS TTL runs out.",
            FontSize = 11,
            Foreground = (Brush)FindResource("Muted"),
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 6, 0, 0),
            Visibility = Visibility.Collapsed
        };
        Grid.SetRow(emptyHint, 4);
        root.Children.Add(emptyHint);

        var view = CollectionViewSource.GetDefaultView(cacheRows);
        view.Filter = item =>
        {
            string q = searchBox.Text.Trim();
            if (q.Length == 0) return true;
            var r = (DnsCachePopupRow)item;
            return r.Domain.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.RecordType.Contains(q, StringComparison.OrdinalIgnoreCase);
        };
        searchBox.TextChanged += (_, _) => view.Refresh();

        // Footer
        var footer = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
        var expandBtn = new System.Windows.Controls.Button
        {
            Content = "🔍 Expand Deeper View ▾",
            Padding = new Thickness(10, 4, 10, 4),
            Foreground = (Brush)FindResource("Cyan"),
            ToolTip = "Expand to view up to 500 live cached entries with search, timestamps, and Copy Domain."
        };
        var refreshBtn = new System.Windows.Controls.Button
        {
            Content = "🔄 Refresh",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            ToolTip = "Refresh remaining TTL countdowns and live cached domains."
        };
        var flushBtn = new System.Windows.Controls.Button
        {
            Content = "🧹 Flush Cache",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            Foreground = (Brush)FindResource("Amber"),
            ToolTip = "Clear all cached DNS responses immediately so new lookups fetch fresh records upstream."
        };
        var autoRefreshCheck = new System.Windows.Controls.CheckBox
        {
            Content = "⏱ Auto-Refresh (2s)",
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(10, 0, 0, 0),
            Foreground = (Brush)FindResource("Muted"),
            FontSize = 11.5,
            ToolTip = "Automatically update live cached entries and TTL countdowns every 2 seconds."
        };
        var autoRefreshTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        var copyBtn = new System.Windows.Controls.Button
        {
            Content = "📋 Copy Domain",
            Padding = new Thickness(10, 4, 10, 4),
            Margin = new Thickness(8, 0, 0, 0),
            Visibility = Visibility.Collapsed,
            ToolTip = "Copy the selected cached domain to clipboard."
        };
        var closeBtn = new System.Windows.Controls.Button
        {
            Content = "Close",
            Padding = new Thickness(12, 4, 12, 4),
            ToolTip = "Close this floating popup window."
        };

        DockPanel.SetDock(closeBtn, Dock.Right);
        footer.Children.Add(closeBtn);
        var leftBtns = new WrapPanel();
        leftBtns.Children.Add(expandBtn);
        leftBtns.Children.Add(refreshBtn);
        leftBtns.Children.Add(flushBtn);
        leftBtns.Children.Add(copyBtn);
        leftBtns.Children.Add(autoRefreshCheck);
        footer.Children.Add(leftBtns);
        Grid.SetRow(footer, 5);
        root.Children.Add(footer);

        void RefreshData()
        {
            var stats = _sink.Activity.Snapshot();
            int limit = isExpanded ? 500 : 12;
            var snapshot = _sink.Cache.SnapshotEntries(DateTimeOffset.Now, limit);

            statEntries.ValueText.Text = _sink.Cache.Count.ToString("N0", CultureInfo.CurrentCulture);
            statHits.ValueText.Text = stats.Cached.ToString("N0", CultureInfo.CurrentCulture);
            double rate = stats.Total > 0 ? (100.0 * stats.Cached / stats.Total) : 0.0;
            statHitRate.ValueText.Text = $"{rate:F1}%";
            statMaxCap.ValueText.Text = _sink.Settings.CacheEntries.ToString("N0", CultureInfo.CurrentCulture);

            cacheRows.Clear();
            foreach (var entry in snapshot)
            {
                cacheRows.Add(new DnsCachePopupRow(
                    entry.Domain,
                    entry.RecordType,
                    FormatTtl(entry.RemainingSeconds),
                    entry.StoredAt.ToLocalTime().ToString("HH:mm:ss", CultureInfo.CurrentCulture)));
            }
            view.Refresh();
            emptyHint.Visibility = cacheRows.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        expandBtn.Click += (_, _) =>
        {
            isExpanded = !isExpanded;
            searchDock.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            colStored.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            copyBtn.Visibility = isExpanded ? Visibility.Visible : Visibility.Collapsed;
            expandBtn.Content = isExpanded ? "🔍 Collapse Compact View ▴" : "🔍 Expand Deeper View ▾";
            win.Width = isExpanded ? 820 : 580;
            win.Height = isExpanded ? 560 : 340;
            RefreshData();
        };

        refreshBtn.Click += (_, _) => RefreshData();
        flushBtn.Click += (_, _) =>
        {
            _sink.Cache.Clear();
            StatusText.Text = "DNS cache emptied.";
            RefreshDnsUi();
            RefreshData();
        };
        copyBtn.Click += (_, _) =>
        {
            if (grid.SelectedItem is DnsCachePopupRow row)
            {
                CopyDomainToClipboard(row.Domain);
            }
        };
        closeBtn.Click += (_, _) => win.Close();

        autoRefreshTimer.Tick += (_, _) => RefreshData();
        autoRefreshCheck.Checked += (_, _) =>
        {
            autoRefreshCheck.Foreground = (Brush)FindResource("Cyan");
            autoRefreshTimer.Start();
            RefreshData();
        };
        autoRefreshCheck.Unchecked += (_, _) =>
        {
            autoRefreshCheck.Foreground = (Brush)FindResource("Muted");
            autoRefreshTimer.Stop();
        };

        _refreshDnsCachePopup = RefreshData;
        win.Content = root;
        win.Closed += (_, _) =>
        {
            autoRefreshTimer.Stop();
            _dnsCachePopup = null;
            _refreshDnsCachePopup = null;
        };

        _dnsCachePopup = win;
        RefreshData();
        win.Show();
    }

    // ---- Shared floating window helpers & cleanup ------------------------------------------

    private Window CreateSpectraFloatingWindow(string title, double width, double height, double minWidth, double minHeight) => new()
    {
        Title = title,
        Owner = this,
        Width = width,
        Height = height,
        MinWidth = minWidth,
        MinHeight = minHeight,
        WindowStartupLocation = WindowStartupLocation.CenterOwner,
        Background = (Brush)FindResource("Bg"),
        Foreground = (Brush)FindResource("Text"),
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI"),
        ResizeMode = ResizeMode.CanResize
    };

    private (Border Card, TextBlock ValueText) CreateMiniStatCard(string label, string initialValue, Brush accent)
    {
        var valueText = new TextBlock
        {
            Text = initialValue,
            FontFamily = new System.Windows.Media.FontFamily("Consolas"),
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = accent
        };
        var stack = new StackPanel();
        stack.Children.Add(new TextBlock
        {
            Text = label,
            FontSize = 9.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = (Brush)FindResource("Muted")
        });
        stack.Children.Add(valueText);

        var card = new Border
        {
            Background = (Brush)FindResource("PanelAlt"),
            BorderBrush = (Brush)FindResource("Line"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4),
            Padding = new Thickness(10, 6, 12, 6),
            Margin = new Thickness(0, 0, 8, 6),
            Child = stack
        };
        return (card, valueText);
    }

    private static DataGridTextColumn MakeTextColumn(string header, string bindingPath, DataGridLength width, string? toolTipPath = null)
    {
        var col = new DataGridTextColumn
        {
            Header = header,
            Binding = new System.Windows.Data.Binding(bindingPath) { Mode = BindingMode.OneWay },
            Width = width
        };

        var style = new Style(typeof(TextBlock));
        style.Setters.Add(new Setter(TextBlock.TextTrimmingProperty, TextTrimming.CharacterEllipsis));
        style.Setters.Add(new Setter(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center));
        if (!string.IsNullOrEmpty(toolTipPath))
        {
            style.Setters.Add(new Setter(FrameworkElement.ToolTipProperty, new System.Windows.Data.Binding(toolTipPath) { Mode = BindingMode.OneWay }));
        }
        col.ElementStyle = style;
        return col;
    }

    private (Grid Container, System.Windows.Controls.TextBox Input) CreatePlaceholderTextBox(string placeholder, string toolTip, double? width = null)
    {
        var container = new Grid();
        if (width.HasValue) container.Width = width.Value;

        var box = new System.Windows.Controls.TextBox
        {
            VerticalContentAlignment = VerticalAlignment.Center,
            Padding = new Thickness(7, 4, 24, 4),
            ToolTip = toolTip
        };
        var hint = new TextBlock
        {
            Text = placeholder,
            Foreground = (Brush)FindResource("Muted"),
            Margin = new Thickness(9, 0, 26, 0),
            VerticalAlignment = VerticalAlignment.Center,
            IsHitTestVisible = false,
            TextTrimming = TextTrimming.CharacterEllipsis
        };
        var clearBtn = new System.Windows.Controls.Button
        {
            Content = "✕",
            Width = 20,
            Height = 20,
            Padding = new Thickness(0),
            Margin = new Thickness(0, 0, 3, 0),
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
            VerticalAlignment = VerticalAlignment.Center,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Foreground = (Brush)FindResource("Muted"),
            FontSize = 10,
            Visibility = Visibility.Collapsed,
            ToolTip = "Clear text"
        };
        clearBtn.Click += (_, _) =>
        {
            box.Text = "";
            box.Focus();
        };
        box.TextChanged += (_, _) =>
        {
            bool empty = string.IsNullOrEmpty(box.Text);
            hint.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
            clearBtn.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
        };

        container.Children.Add(box);
        container.Children.Add(hint);
        container.Children.Add(clearBtn);
        return (container, box);
    }

    private static string FormatTtl(int seconds)
    {
        if (seconds < 60) return $"{seconds}s";
        int mins = seconds / 60;
        int rem = seconds % 60;
        return $"{mins}m {rem:D2}s";
    }

    private void DisposeDnsPopups()
    {
        try { _dnsListsPopup?.Close(); } catch { }
        try { _dnsCachePopup?.Close(); } catch { }
        try { _dnsFilteredQueriesPopup?.Close(); } catch { }
        _dnsListsPopup = null;
        _dnsCachePopup = null;
        _dnsFilteredQueriesPopup = null;
    }

    private sealed record DnsBlocklistPopupRow(
        string Name,
        string Status,
        string LastUpdated,
        string Summary,
        string Url,
        string FullDetailsToolTip);

    private sealed record DnsCustomRulePopupRow(string Action, string Rule);

    private sealed record DnsCachePopupRow(
        string Domain,
        string RecordType,
        string TtlDisplay,
        string StoredAtDisplay);
}
