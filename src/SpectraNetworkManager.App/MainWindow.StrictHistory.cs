using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Platform.Windows;
using Clipboard = System.Windows.Clipboard;

namespace SpectraNetworkManager.Ui;

public sealed record StrictHistoryGroupedRow(
    StrictProgramHistorySummary Summary,
    string LastSeenDisplay,
    string ProgramDisplay,
    string DecisionDisplay,
    string DecisionCategory,
    string AttemptsDisplay,
    string EndpointsCountDisplay,
    string LastTargetDisplay,
    string SignerDisplay,
    bool IsUndecided,
    bool IsUnsigned,
    bool IsAlarming);

public sealed record StrictHistoryTimelineRow(
    StrictOutboundAttempt Attempt,
    string TimeDisplay,
    string ProgramName,
    string ExecutablePath,
    string OutcomeDisplay,
    string DecisionCategory,
    string ProtocolName,
    string DestinationDisplay,
    string ServiceName,
    string HitsDisplay,
    string PidDisplay,
    string SignerDisplay,
    bool IsUndecided,
    bool IsUnsigned,
    bool IsAlarming);

public sealed record StrictEndpointChipVm(
    StrictEndpointHit Hit,
    string ChipLabel,
    string TooltipText,
    Brush ChipForeground,
    Brush ChipBorder,
    Brush ChipBackground);

public partial class MainWindow
{
    private readonly StrictOutboundHistoryStore _strictHistory = new(EngineStoragePaths.StrictOutboundHistoryPath);
    private string _strictHistoryFilter = "All";
    private bool _strictHistoryBackfilledOnce;
    private bool _strictHistorySyncBusy;
    private bool _suppressStrictHistorySelection;

    private string? _strictInvSelectedPath;
    private string? _strictInvSelectedName;
    private int _strictInvSelectedPid;
    private StrictProgramHistorySummary? _strictInvSummary;
    private StrictOutboundAttempt? _strictInvAttempt;
    private StrictEndpointHit? _strictInvFocusedEndpoint;
    private string? _strictInvResolvedHost;
    private IpWhoisResult? _strictInvResolvedWhois;
    private SignatureInfo? _strictInvResolvedSignature;
    private string? _strictInvResolvedSha256;
    private CancellationTokenSource? _strictInvCts;

    public ObservableCollection<StrictHistoryGroupedRow> StrictHistoryGrouped { get; } = new();
    public ObservableCollection<StrictHistoryTimelineRow> StrictHistoryTimeline { get; } = new();
    public ObservableCollection<StrictEndpointChipVm> StrictInspectorEndpoints { get; } = new();

    private void DisposeStrictHistory()
    {
        _strictInvCts?.Cancel();
        _strictInvCts?.Dispose();
        _strictInvCts = null;
        _strictHistory.FlushIfDirty();
    }

    // ---- Real-Time Capture & Security Log Sync ---------------------------------------------

    private void RecordStrictBlockInHistory(BlockEvent ev, ProgramStanding standing)
    {
        var outcome = ClassifyStrictOutcome(standing);
        if (_strictHistory.RecordBlockEvent(ev, outcome))
        {
            RefreshStrictHistoryView();
        }
    }

    private void RecordAskPromptInHistory(ProgramSummary summary)
    {
        if (string.IsNullOrWhiteSpace(summary.Path)) return;

        // Avoid double-logging when this exact program already came through a Strict Mode Event 5157 moments ago
        string? destIp = null;
        int destPort = 0;
        int proto = 6;

        if (_blockedDest.TryGetValue(summary.Path, out var blockedTarget) && !string.IsNullOrWhiteSpace(blockedTarget))
        {
            TrySplitEndpoint(blockedTarget, out destIp, out destPort);
        }
        else
        {
            var (remoteIp, _) = GetPrimaryRemoteIpForPrompt(summary);
            if (remoteIp is not null)
            {
                destIp = remoteIp.ToString();
                var liveMatch = _lastConnections.FirstOrDefault(v =>
                    string.Equals(v.Process.Path ?? v.Process.Name, summary.Key, StringComparison.OrdinalIgnoreCase) &&
                    v.Connection.Remote is not null);
                if (liveMatch?.Connection.Remote is { } ep)
                {
                    destPort = ep.Port;
                    proto = liveMatch.Connection.Protocol == Protocol.Udp ? 17 : 6;
                }
            }
        }

        int pid = Rows.FirstOrDefault(r =>
            string.Equals(r.Path, summary.Path, StringComparison.OrdinalIgnoreCase))?.Pid ?? 0;

        if (_strictHistory.RecordAskPrompt(summary.Path, summary.Name, destIp, destPort, proto, pid))
        {
            RefreshStrictHistoryView();
        }
    }

    private static StrictAttemptOutcome ClassifyStrictOutcome(ProgramStanding standing)
    {
        if (standing.Rule?.Action == RuleAction.Block) return StrictAttemptOutcome.BlockedByRule;
        if (standing.Rule?.Action == RuleAction.Allow || standing.IsTrusted || standing.IsSessionAllowed)
            return StrictAttemptOutcome.AutoAllowed;
        return StrictAttemptOutcome.BlockedUndecided;
    }

    private async Task SyncStrictHistoryFromSecurityLogAsync(bool userInitiated)
    {
        if (_strictHistorySyncBusy) return;
        if (!_isAdmin)
        {
            if (userInitiated)
            {
                Info("Reading the Windows Security Log (Event 5157) requires Administrator rights.\n\nRestart SpectraNetworkManager as Administrator to sync historical firewall blocks.");
            }
            return;
        }

        _strictHistorySyncBusy = true;
        if (StrictHistorySyncBtn is not null) StrictHistorySyncBtn.IsEnabled = false;
        try
        {
            var rawEvents = await Task.Run(() => _blockLog.ReadRecent(TimeSpan.FromHours(24), 400));
            var outboundItems = new List<(BlockEvent Event, StrictAttemptOutcome Outcome)>();

            foreach (var ev in rawEvents)
            {
                if (ev.Inbound || ev.IsPacketDrop) continue;
                if (string.IsNullOrWhiteSpace(ev.Application) ||
                    ev.Application.Equals("System", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var standing = StandingOf(ev.Application);
                outboundItems.Add((ev, ClassifyStrictOutcome(standing)));
            }

            int added = _strictHistory.ImportBackfillEvents(outboundItems);
            _strictHistoryBackfilledOnce = true;
            RefreshStrictHistoryView();

            if (userInitiated)
            {
                ShowInAppToast(
                    added > 0
                        ? $"🔄 Synced Windows Security Log — added {added} outbound attempt(s)."
                        : "✅ Outbound Attempt History is already up to date with the Windows Security Log.",
                    added > 0 ? "Cyan" : "Green",
                    3600);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            if (userInitiated) Info(ex.Message);
        }
        catch (Exception ex)
        {
            if (userInitiated) ShowInAppToast($"Could not sync Security Log: {ex.Message}", "Amber", 4200);
        }
        finally
        {
            _strictHistorySyncBusy = false;
            if (StrictHistorySyncBtn is not null) StrictHistorySyncBtn.IsEnabled = true;
        }
    }

    // ---- View Refresh, Filtering & Chip Counters -------------------------------------------

    private void RefreshStrictHistoryView()
    {
        if (StrictHistoryGroupedGrid is null || StrictHistoryTimelineGrid is null) return;

        bool isGrouped = StrictHistoryViewGrouped?.IsChecked != false;
        string query = StrictHistorySearchBox?.Text?.Trim() ?? "";
        var nowUtc = DateTimeOffset.UtcNow;

        var summaries = _strictHistory.BuildProgramSummaries();
        var events = _strictHistory.SnapshotEvents();

        int totalPrograms = summaries.Count;
        int totalAttempts = summaries.Sum(s => s.TotalAttempts);
        if (StrictHistoryCountText is not null)
        {
            StrictHistoryCountText.Text = $"{totalPrograms} program{(totalPrograms == 1 ? "" : "s")} • {totalAttempts} attempt{(totalAttempts == 1 ? "" : "s")}";
        }

        // Build enriched grouped rows for accurate counts & filtering
        var allGroupedRows = new List<StrictHistoryGroupedRow>(summaries.Count);
        foreach (var s in summaries)
        {
            var (decisionText, category, signerText, isUndecided, isUnsigned, isAlarming) = EvaluateStrictRowMeta(s.ExecutablePath, nowUtc);
            string epCount = s.UniqueEndpointCount == 0
                ? "-"
                : s.UniqueEndpointCount == 1 ? "1 IP" : $"{s.UniqueEndpointCount} IPs";

            allGroupedRows.Add(new StrictHistoryGroupedRow(
                Summary: s,
                LastSeenDisplay: FormatStrictTimestamp(s.LastSeenUtc),
                ProgramDisplay: s.ProgramName,
                DecisionDisplay: decisionText,
                DecisionCategory: category,
                AttemptsDisplay: $"×{s.TotalAttempts}",
                EndpointsCountDisplay: epCount,
                LastTargetDisplay: s.LastDestinationDisplay,
                SignerDisplay: signerText,
                IsUndecided: isUndecided,
                IsUnsigned: isUnsigned,
                IsAlarming: isAlarming));
        }

        // Build enriched timeline rows
        var allTimelineRows = new List<StrictHistoryTimelineRow>(events.Count);
        foreach (var e in events)
        {
            var (_, category, signerText, isUndecided, isUnsigned, isAlarming) = EvaluateStrictRowMeta(e.ExecutablePath, nowUtc);
            allTimelineRows.Add(new StrictHistoryTimelineRow(
                Attempt: e,
                TimeDisplay: FormatStrictTimestamp(e.LastSeenUtc),
                ProgramName: e.ProgramName,
                ExecutablePath: e.ExecutablePath,
                OutcomeDisplay: FormatAttemptOutcomeBadge(e.Outcome, category),
                DecisionCategory: category,
                ProtocolName: e.ProtocolName,
                DestinationDisplay: e.DestinationDisplay,
                ServiceName: e.ServiceName,
                HitsDisplay: e.HitCount > 1 ? $"×{e.HitCount}" : "1",
                PidDisplay: e.ProcessId > 0 ? e.ProcessId.ToString(CultureInfo.InvariantCulture) : "-",
                SignerDisplay: signerText,
                IsUndecided: isUndecided,
                IsUnsigned: isUnsigned,
                IsAlarming: isAlarming));
        }

        // Update chip counters based on active view mode
        UpdateStrictHistoryChipCounts(isGrouped, allGroupedRows, allTimelineRows);

        // Preserve selection across refreshes without restarting in-flight WHOIS/SHA-256 lookups
        string? prevPath = _strictInvSelectedPath;
        Guid? prevAttemptId = _strictInvAttempt?.Id;

        _suppressStrictHistorySelection = true;
        try
        {
            StrictHistoryGrouped.Clear();
            StrictHistoryGroupedRow? groupedToSelect = null;
            foreach (var row in allGroupedRows)
            {
                if (!MatchesStrictChipFilter(row.DecisionCategory, row.IsUnsigned)) continue;
                if (!string.IsNullOrEmpty(query) && !MatchesStrictGroupedSearch(row, query)) continue;
                StrictHistoryGrouped.Add(row);
                if (prevPath is not null && string.Equals(row.Summary.ExecutablePath, prevPath, StringComparison.OrdinalIgnoreCase))
                {
                    groupedToSelect = row;
                }
            }

            StrictHistoryTimeline.Clear();
            StrictHistoryTimelineRow? timelineToSelect = null;
            foreach (var row in allTimelineRows)
            {
                if (!MatchesStrictChipFilter(row.DecisionCategory, row.IsUnsigned)) continue;
                if (!string.IsNullOrEmpty(query) && !MatchesStrictTimelineSearch(row, query)) continue;
                StrictHistoryTimeline.Add(row);
                if (prevAttemptId.HasValue && row.Attempt.Id == prevAttemptId.Value)
                {
                    timelineToSelect = row;
                }
            }

            StrictHistoryGroupedGrid.Visibility = isGrouped ? Visibility.Visible : Visibility.Collapsed;
            StrictHistoryTimelineGrid.Visibility = isGrouped ? Visibility.Collapsed : Visibility.Visible;

            bool hasVisibleItems = isGrouped ? StrictHistoryGrouped.Count > 0 : StrictHistoryTimeline.Count > 0;
            if (StrictHistoryEmptyState is not null)
            {
                StrictHistoryEmptyState.Visibility = hasVisibleItems ? Visibility.Collapsed : Visibility.Visible;
                if (!hasVisibleItems && StrictHistoryEmptyHintText is not null)
                {
                    StrictHistoryEmptyHintText.Text = totalPrograms > 0
                        ? "No entries match your active filter chip or search query. Click 'All' or clear the search box to see everything."
                        : "When Strict Mode and Blocked-Connection Auditing are ON, every program that attempts an outbound connection appears here automatically (persisted across restarts). Click '🔄 Sync Log' to import recent Windows Security Log blocks.";
                }
            }

            // Refresh active inspector standing/endpoints seamlessly without resetting scroll or restarting lookups
            if (prevPath is not null)
            {
                var latestSummary = summaries.FirstOrDefault(s =>
                    string.Equals(s.ExecutablePath, prevPath, StringComparison.OrdinalIgnoreCase));
                if (latestSummary is not null)
                {
                    bool endpointsChanged = _strictInvSummary is null ||
                        latestSummary.UniqueEndpointCount != _strictInvSummary.UniqueEndpointCount ||
                        latestSummary.TotalAttempts != _strictInvSummary.TotalAttempts;
                    _strictInvSummary = latestSummary;
                    if (isGrouped && groupedToSelect is not null && !ReferenceEquals(StrictHistoryGroupedGrid.SelectedItem, groupedToSelect))
                    {
                        StrictHistoryGroupedGrid.SelectedItem = groupedToSelect;
                    }
                    else if (!isGrouped && timelineToSelect is not null && !ReferenceEquals(StrictHistoryTimelineGrid.SelectedItem, timelineToSelect))
                    {
                        StrictHistoryTimelineGrid.SelectedItem = timelineToSelect;
                    }
                    RefreshStrictInspectorStandingOnly();
                    if (endpointsChanged)
                    {
                        StrictInvSubtitleText.Text =
                            $"{latestSummary.TotalAttempts} attempt{(latestSummary.TotalAttempts == 1 ? "" : "s")} across {latestSummary.UniqueEndpointCount} endpoint{(latestSummary.UniqueEndpointCount == 1 ? "" : "s")}  •  First {FormatStrictTimestamp(latestSummary.FirstSeenUtc)}  •  Last {FormatStrictTimestamp(latestSummary.LastSeenUtc)}";
                        RebuildStrictEndpointChips();
                    }
                }
            }
        }
        finally
        {
            _suppressStrictHistorySelection = false;
        }
    }

    private (string DecisionText, string Category, string SignerText, bool IsUndecided, bool IsUnsigned, bool IsAlarming)
        EvaluateStrictRowMeta(string executablePath, DateTimeOffset nowUtc)
    {
        var standing = StandingOf(executablePath);
        string decisionText;
        string category;
        bool isUndecided = false;

        if (standing.Rule?.Action == RuleAction.Block)
        {
            decisionText = "🚫 Blocked";
            category = "Blocked";
        }
        else if (standing.IsTrusted)
        {
            decisionText = "🛡️ Trusted";
            category = "Allowed";
        }
        else if (standing.Rule?.Action == RuleAction.Allow)
        {
            decisionText = "✔ Allowed";
            category = "Allowed";
        }
        else if (standing.IsSessionAllowed)
        {
            var sess = _sessionAllows.TryGetActive(executablePath, nowUtc);
            decisionText = sess is not null
                ? (sess.Mode == SessionAllowMode.Timed ? $"⏳ {sess.FormatModeLabel(nowUtc)}" : "⏱ This Session")
                : "⏱ Session";
            category = "Session";
        }
        else
        {
            decisionText = "⚠️ Undecided";
            category = "Undecided";
            isUndecided = true;
        }

        var sig = standing.Signature;
        bool isAlarming = sig is { IsAlarming: true };
        bool isUnsigned = sig is { Status: SignatureStatus.NotSigned or SignatureStatus.Untrusted or SignatureStatus.Tampered };
        string signerText = sig switch
        {
            null => "checking...",
            { Status: SignatureStatus.Valid, Publisher: not null } => $"✔ {sig.Publisher}",
            { Status: SignatureStatus.Valid } => "✔ Valid signature",
            { Status: SignatureStatus.NotSigned } => "⚠️ Unsigned",
            { IsAlarming: true } => $"🚨 {sig.Describe()}",
            _ => sig.Describe()
        };

        return (decisionText, category, signerText, isUndecided, isUnsigned, isAlarming);
    }

    private void UpdateStrictHistoryChipCounts(
        bool isGrouped,
        List<StrictHistoryGroupedRow> grouped,
        List<StrictHistoryTimelineRow> timeline)
    {
        int all = isGrouped ? grouped.Count : timeline.Count;
        int undecided = isGrouped ? grouped.Count(r => r.DecisionCategory == "Undecided") : timeline.Count(r => r.DecisionCategory == "Undecided");
        int blocked = isGrouped ? grouped.Count(r => r.DecisionCategory == "Blocked") : timeline.Count(r => r.DecisionCategory == "Blocked");
        int session = isGrouped ? grouped.Count(r => r.DecisionCategory == "Session") : timeline.Count(r => r.DecisionCategory == "Session");
        int allowed = isGrouped ? grouped.Count(r => r.DecisionCategory == "Allowed") : timeline.Count(r => r.DecisionCategory == "Allowed");
        int unsigned = isGrouped ? grouped.Count(r => r.IsUnsigned) : timeline.Count(r => r.IsUnsigned);

        StrictHistChipAll.Content = $"All ({all})";
        StrictHistChipUndecided.Content = $"⚠️ Undecided ({undecided})";
        StrictHistChipBlocked.Content = $"🚫 Blocked ({blocked})";
        StrictHistChipSession.Content = $"⏱ Session ({session})";
        StrictHistChipAllowed.Content = $"✔ Allowed ({allowed})";
        StrictHistChipUnsigned.Content = $"🔓 Unsigned ({unsigned})";
    }

    private bool MatchesStrictChipFilter(string category, bool isUnsigned) => _strictHistoryFilter switch
    {
        "Undecided" => category == "Undecided",
        "Blocked" => category == "Blocked",
        "Session" => category == "Session",
        "Allowed" => category == "Allowed",
        "Unsigned" => isUnsigned,
        _ => true
    };

    private static bool MatchesStrictGroupedSearch(StrictHistoryGroupedRow row, string q) =>
        row.ProgramDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.Summary.ExecutablePath.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.DecisionDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.LastTargetDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.SignerDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.Summary.LastServiceName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.Summary.Endpoints.Any(ep =>
            ep.EndpointDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
            ep.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase));

    private static bool MatchesStrictTimelineSearch(StrictHistoryTimelineRow row, string q) =>
        row.ProgramName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.ExecutablePath.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.OutcomeDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.DestinationDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.ProtocolName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.SignerDisplay.Contains(q, StringComparison.OrdinalIgnoreCase) ||
        row.PidDisplay.Contains(q, StringComparison.OrdinalIgnoreCase);

    private static string FormatStrictTimestamp(DateTimeOffset utc)
    {
        var local = utc.ToLocalTime();
        return local.Date == DateTime.Today
            ? local.ToString("HH:mm:ss", CultureInfo.InvariantCulture)
            : local.ToString("MM-dd HH:mm", CultureInfo.InvariantCulture);
    }

    private static string FormatAttemptOutcomeBadge(StrictAttemptOutcome outcome, string liveCategory) => outcome switch
    {
        StrictAttemptOutcome.BlockedByRule => "🚫 Blocked (Rule)",
        StrictAttemptOutcome.AutoAllowed => "✔ Auto-Allowed",
        StrictAttemptOutcome.Prompted => liveCategory == "Undecided" ? "🔔 Prompted" : $"🔔 Prompted ({liveCategory})",
        _ => liveCategory == "Undecided" ? "⚠️ Blocked (New)" : $"⚠️ Blocked → {liveCategory}"
    };

    // ---- View Mode, Chips, Search, Sync, Export, Clear Handlers ----------------------------

    private void OnStrictHistoryViewModeChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        RefreshStrictHistoryView();
    }

    private void OnStrictHistoryFilterChanged(object sender, TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        RefreshStrictHistoryView();
    }

    private void OnStrictHistoryChipClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string filter) return;
        _strictHistoryFilter = filter;
        StyleStrictHistoryChips();
        RefreshStrictHistoryView();
    }

    private void StyleStrictHistoryChips()
    {
        var chips = new[]
        {
            StrictHistChipAll,
            StrictHistChipUndecided,
            StrictHistChipBlocked,
            StrictHistChipSession,
            StrictHistChipAllowed,
            StrictHistChipUnsigned
        };

        var selectedBg = (Brush)FindResource("Selected");
        var normalBg = (Brush)FindResource("Panel");
        var cyan = (Brush)FindResource("Cyan");
        var line = (Brush)FindResource("Line");

        foreach (var chip in chips)
        {
            if (chip is null) continue;
            bool active = string.Equals(chip.Tag as string, _strictHistoryFilter, StringComparison.OrdinalIgnoreCase);
            chip.Background = active ? selectedBg : normalBg;
            chip.BorderBrush = active ? cyan : line;
        }
    }

    private async void OnStrictHistorySyncClick(object sender, RoutedEventArgs e)
    {
        await SyncStrictHistoryFromSecurityLogAsync(userInitiated: true);
    }

    private void OnStrictHistoryExportCsvClick(object sender, RoutedEventArgs e)
    {
        bool isGrouped = StrictHistoryViewGrouped?.IsChecked != false;
        if ((isGrouped && StrictHistoryGrouped.Count == 0) || (!isGrouped && StrictHistoryTimeline.Count == 0))
        {
            Info("There are no outbound attempt history entries to export.");
            return;
        }

        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Strict Mode Outbound Attempt History",
            Filter = "CSV File (*.csv)|*.csv|All Files (*.*)|*.*",
            FileName = $"strict-outbound-history-{DateTime.Now:yyyyMMdd-HHmmss}.csv"
        };

        if (dlg.ShowDialog(this) != true) return;

        try
        {
            string csv = isGrouped
                ? StrictOutboundHistoryStore.ExportGroupedCsv(StrictHistoryGrouped.Select(r => r.Summary))
                : StrictOutboundHistoryStore.ExportTimelineCsv(StrictHistoryTimeline.Select(r => r.Attempt));

            File.WriteAllText(dlg.FileName, csv, Encoding.UTF8);
            ShowInAppToast($"💾 Exported Strict Mode history to {Path.GetFileName(dlg.FileName)}.", "Green", 3800);
        }
        catch (Exception ex)
        {
            Error("Could not export Strict Mode history CSV", ex);
        }
    }

    private void OnStrictHistoryClearClick(object sender, RoutedEventArgs e)
    {
        if (_strictHistory.Count == 0)
        {
            ShowInAppToast("Outbound Attempt History is already empty.", "Cyan", 2800);
            return;
        }

        var answer = MessageBox.Show(
            this,
            "Clear all saved Strict Mode outbound attempt history?\n\nYour Windows Firewall Allow/Block rules and Trusted Publishers will NOT be affected.",
            "Clear Outbound Attempt History",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.No);

        if (answer != MessageBoxResult.Yes) return;

        _strictHistory.Clear();
        ClearStrictInspector();
        RefreshStrictHistoryView();
        ShowInAppToast("🗑️ Cleared Strict Mode outbound attempt history.", "Amber", 3200);
    }

    // ---- Grid Selection & Deep Event Investigator ------------------------------------------

    private void OnStrictHistoryGroupedSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressStrictHistorySelection) return;
        if (StrictHistoryGroupedGrid.SelectedItem is StrictHistoryGroupedRow row)
        {
            OpenStrictInspectorForSummary(row.Summary);
        }
    }

    private void OnStrictHistoryGroupedMouseUp(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_suppressStrictHistorySelection) return;
        if (StrictHistoryGroupedGrid.SelectedItem is StrictHistoryGroupedRow row)
        {
            if (!string.Equals(_strictInvSelectedPath, row.Summary.ExecutablePath, StringComparison.OrdinalIgnoreCase) ||
                StrictInvDetails.Visibility != Visibility.Visible)
            {
                OpenStrictInspectorForSummary(row.Summary);
            }
        }
    }

    private void OnStrictHistoryTimelineSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressStrictHistorySelection) return;
        if (StrictHistoryTimelineGrid.SelectedItem is StrictHistoryTimelineRow row)
        {
            OpenStrictInspectorForAttempt(row.Attempt);
        }
    }

    private void OnStrictHistoryTimelineMouseUp(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_suppressStrictHistorySelection) return;
        if (StrictHistoryTimelineGrid.SelectedItem is StrictHistoryTimelineRow row)
        {
            if (_strictInvAttempt?.Id != row.Attempt.Id || StrictInvDetails.Visibility != Visibility.Visible)
            {
                OpenStrictInspectorForAttempt(row.Attempt);
            }
        }
    }

    private void OnStrictInvDeselectClick(object sender, RoutedEventArgs e)
    {
        StrictHistoryGroupedGrid.SelectedItem = null;
        StrictHistoryTimelineGrid.SelectedItem = null;
        ClearStrictInspector();
    }

    private void ClearStrictInspector()
    {
        _strictInvCts?.Cancel();
        _strictInvCts?.Dispose();
        _strictInvCts = null;

        _strictInvSelectedPath = null;
        _strictInvSelectedName = null;
        _strictInvSelectedPid = 0;
        _strictInvSummary = null;
        _strictInvAttempt = null;
        _strictInvFocusedEndpoint = null;
        _strictInvResolvedHost = null;
        _strictInvResolvedWhois = null;
        _strictInvResolvedSignature = null;
        _strictInvResolvedSha256 = null;
        StrictInspectorEndpoints.Clear();

        if (StrictInvDetails is not null) StrictInvDetails.Visibility = Visibility.Collapsed;
        if (StrictInvCloseBtn is not null) StrictInvCloseBtn.Visibility = Visibility.Collapsed;
        if (StrictInvPlaceholder is not null) StrictInvPlaceholder.Visibility = Visibility.Visible;
    }

    private void OpenStrictInspectorForSummary(StrictProgramHistorySummary summary)
    {
        _strictInvSelectedPath = summary.ExecutablePath;
        _strictInvSelectedName = summary.ProgramName;
        _strictInvSelectedPid = summary.LastProcessId;
        _strictInvSummary = summary;
        _strictInvAttempt = null;

        var defaultEndpoint = summary.Endpoints.Count > 0
            ? summary.Endpoints[0]
            : new StrictEndpointHit(
            summary.LastDestinationAddress,
            summary.LastDestinationPort,
            6,
            summary.LastProtocolName,
            summary.LastServiceName,
            summary.TotalAttempts,
            summary.FirstSeenUtc,
            summary.LastSeenUtc);

        PopulateStrictInspector(defaultEndpoint);
    }

    private void OpenStrictInspectorForAttempt(StrictOutboundAttempt attempt)
    {
        _strictInvSelectedPath = attempt.ExecutablePath;
        _strictInvSelectedName = attempt.ProgramName;
        _strictInvSelectedPid = attempt.ProcessId;
        _strictInvAttempt = attempt;

        var summaries = _strictHistory.BuildProgramSummaries();
        _strictInvSummary = summaries.FirstOrDefault(s =>
            string.Equals(s.ExecutablePath, attempt.ExecutablePath, StringComparison.OrdinalIgnoreCase));

        var focused = new StrictEndpointHit(
            attempt.DestinationAddress,
            attempt.DestinationPort,
            attempt.ProtocolNumber,
            attempt.ProtocolName,
            attempt.ServiceName,
            attempt.HitCount,
            attempt.FirstSeenUtc,
            attempt.LastSeenUtc);

        PopulateStrictInspector(focused);
    }

    private void PopulateStrictInspector(StrictEndpointHit focusedEndpoint)
    {
        if (string.IsNullOrWhiteSpace(_strictInvSelectedPath)) return;

        _strictInvFocusedEndpoint = focusedEndpoint;
        _strictInvResolvedHost = null;
        _strictInvResolvedWhois = null;
        _strictInvResolvedSignature = null;
        _strictInvResolvedSha256 = null;

        StrictInvPlaceholder.Visibility = Visibility.Collapsed;
        StrictInvDetails.Visibility = Visibility.Visible;
        StrictInvCloseBtn.Visibility = Visibility.Visible;

        string path = _strictInvSelectedPath;
        string name = _strictInvSelectedName ?? Path.GetFileName(path);

        StrictInvProgramNameText.Text = name;
        StrictInvPathText.Text = path;

        if (_strictInvSummary is { } sum)
        {
            StrictInvSubtitleText.Text =
                $"{sum.TotalAttempts} attempt{(sum.TotalAttempts == 1 ? "" : "s")} across {sum.UniqueEndpointCount} endpoint{(sum.UniqueEndpointCount == 1 ? "" : "s")}  •  First {FormatStrictTimestamp(sum.FirstSeenUtc)}  •  Last {FormatStrictTimestamp(sum.LastSeenUtc)}";
        }
        else if (_strictInvAttempt is { } att)
        {
            StrictInvSubtitleText.Text =
                $"Event at {FormatStrictTimestamp(att.LastSeenUtc)}  •  {att.HitCount} hit(s)  •  PID {(att.ProcessId > 0 ? att.ProcessId.ToString(CultureInfo.InvariantCulture) : "n/a")}";
        }

        // File metadata on disk
        bool existsOnDisk = File.Exists(path);
        if (existsOnDisk)
        {
            try
            {
                var fi = new FileInfo(path);
                StrictInvFileInfoText.Text = $"{FormatFileSizeFriendly(fi.Length)}  •  Modified {fi.LastWriteTime:yyyy-MM-dd HH:mm}";
            }
            catch
            {
                StrictInvFileInfoText.Text = "Present on disk";
            }
        }
        else
        {
            StrictInvFileInfoText.Text = "⚠️ File no longer exists on disk (deleted or temporary binary)";
        }

        StrictInvVtFileBtn.IsEnabled = existsOnDisk;
        StrictInvOpenLocBtn.IsEnabled = existsOnDisk;
        StrictInvQuarantineBtn.IsEnabled = existsOnDisk;

        StrictInvRunningText.Text = "Checking...";
        StrictInvRunningText.Foreground = (Brush)FindResource("Muted");
        StrictInvSignerText.Text = "Checking digital signature...";
        StrictInvSha256Text.Text = existsOnDisk ? "Computing SHA-256..." : "(File not on disk)";

        RefreshStrictInspectorStandingOnly();
        RebuildStrictEndpointChips();
        InspectStrictEndpointAsync(focusedEndpoint);

        // Start async binary & process forensics
        _strictInvCts?.Cancel();
        _strictInvCts?.Dispose();
        _strictInvCts = new CancellationTokenSource();
        var ct = _strictInvCts.Token;

        _ = EnrichStrictBinaryForensicsAsync(path, existsOnDisk, ct);
        _ = EnrichStrictEndpointIntelAsync(focusedEndpoint, ct);
    }

    private void RefreshStrictInspectorStandingOnly()
    {
        if (string.IsNullOrWhiteSpace(_strictInvSelectedPath) || StrictInvDetails.Visibility != Visibility.Visible)
            return;

        string path = _strictInvSelectedPath;
        var standing = StandingOf(path);
        var nowUtc = DateTimeOffset.UtcNow;

        if (standing.Rule?.Action == RuleAction.Block)
        {
            StrictInvDecisionText.Text = "🚫 BLOCKED";
            StrictInvDecisionText.Foreground = (Brush)FindResource("Red");
            StrictInvDecisionBadge.Background = new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x33, 0xFF, 0x45, 0x5A));
            StrictInvReasonText.Text = "Explicit Block rule active — Windows Firewall drops all outbound traffic from this binary.";
        }
        else if (standing.IsTrusted)
        {
            StrictInvDecisionText.Text = "🛡️ TRUSTED PUBLISHER";
            StrictInvDecisionText.Foreground = (Brush)FindResource("Green");
            StrictInvDecisionBadge.Background = new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x28, 0x2D, 0xF5, 0x98));
            StrictInvReasonText.Text = $"Allowed automatically via trusted verified publisher ({standing.Signature?.Publisher}).";
        }
        else if (standing.Rule?.Action == RuleAction.Allow)
        {
            StrictInvDecisionText.Text = "✔ ALLOWED";
            StrictInvDecisionText.Foreground = (Brush)FindResource("Green");
            StrictInvDecisionBadge.Background = new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x28, 0x2D, 0xF5, 0x98));
            StrictInvReasonText.Text = "Permanently allowed by your decision — outbound traffic is permitted in Strict Mode.";
        }
        else if (standing.IsSessionAllowed)
        {
            var sess = _sessionAllows.TryGetActive(path, nowUtc);
            StrictInvDecisionText.Text = sess is not null ? sess.FormatVerdict(nowUtc).ToUpperInvariant() : "⏱ THIS SESSION";
            StrictInvDecisionText.Foreground = (Brush)FindResource("Amber");
            StrictInvDecisionBadge.Background = new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x33, 0xFF, 0xB0, 0x20));
            StrictInvReasonText.Text = sess?.Mode == SessionAllowMode.Timed
                ? $"Temporarily allowed ({sess.FormatModeLabel(nowUtc)}) — auto-revokes when timer expires."
                : "Temporarily allowed for this session — auto-revokes ~2 seconds after all instances close.";
        }
        else
        {
            StrictInvDecisionText.Text = "⚠️ UNDECIDED";
            StrictInvDecisionText.Foreground = (Brush)FindResource("Magenta");
            StrictInvDecisionBadge.Background = new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x33, 0xFF, 0x2B, 0xD6));
            StrictInvReasonText.Text = StrictActive
                ? "Blocked by Strict Mode default outbound policy — no Allow rule exists yet."
                : "No decision recorded yet. In Strict Mode this program will be blocked until you Allow or Session-Allow it.";
        }

        var sig = _strictInvResolvedSignature ?? standing.Signature;
        bool canTrust = sig is { Status: SignatureStatus.Valid, Publisher: not null } && !standing.PublisherTrusted;
        StrictInvTrustBtn.Visibility = canTrust ? Visibility.Visible : Visibility.Collapsed;
        if (canTrust)
        {
            StrictInvTrustBtn.Content = $"🛡️ Trust {sig!.Publisher}";
        }

        StrictInvForgetBtn.IsEnabled = standing.Rule is not null || standing.IsSessionAllowed;
    }

    private void RebuildStrictEndpointChips()
    {
        StrictInspectorEndpoints.Clear();
        var endpoints = _strictInvSummary?.Endpoints;
        if (endpoints is null || endpoints.Count == 0)
        {
            StrictInvEndpointsCard.Visibility = Visibility.Collapsed;
            return;
        }

        var cyan = (Brush)FindResource("Cyan");
        var text = (Brush)FindResource("Text");
        var line = (Brush)FindResource("Line");
        var selectedBg = (Brush)FindResource("Selected");
        var panelBg = (Brush)FindResource("PanelAlt");

        StrictInvEndpointsHeaderText.Text = endpoints.Count == 1
            ? "ATTEMPTED DESTINATION (1 unique endpoint):"
            : $"ATTEMPTED DESTINATIONS ({endpoints.Count} unique endpoints — click any chip to inspect its WHOIS & Threat Intel):";

        foreach (var ep in endpoints.Take(16))
        {
            bool isFocused = _strictInvFocusedEndpoint is not null &&
                string.Equals(ep.DestinationAddress, _strictInvFocusedEndpoint.DestinationAddress, StringComparison.OrdinalIgnoreCase) &&
                ep.DestinationPort == _strictInvFocusedEndpoint.DestinationPort &&
                ep.ProtocolNumber == _strictInvFocusedEndpoint.ProtocolNumber;

            string label = ep.TotalHits > 1
                ? $"{ep.EndpointDisplay} ({ep.ServiceName} ×{ep.TotalHits})"
                : $"{ep.EndpointDisplay} ({ep.ServiceName})";

            string tip =
                $"Endpoint: {ep.EndpointDisplay}\n" +
                $"Protocol / Service: {ep.ProtocolName} / {ep.ServiceName}\n" +
                $"Attempts: {ep.TotalHits}\n" +
                $"First Seen: {ep.FirstSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n" +
                $"Last Seen:  {ep.LastSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}\n\n" +
                "Click to inspect WHOIS/RDAP, Reverse DNS, GeoIP, and Threat Intelligence for this destination.";

            StrictInspectorEndpoints.Add(new StrictEndpointChipVm(
                Hit: ep,
                ChipLabel: label,
                TooltipText: tip,
                ChipForeground: isFocused ? cyan : text,
                ChipBorder: isFocused ? cyan : line,
                ChipBackground: isFocused ? selectedBg : panelBg));
        }

        StrictInvEndpointsCard.Visibility = Visibility.Visible;
    }

    private void InspectStrictEndpointAsync(StrictEndpointHit ep)
    {
        _strictInvFocusedEndpoint = ep;
        _strictInvResolvedHost = null;
        _strictInvResolvedWhois = null;

        StrictInvEndpointText.Text = ep.EndpointDisplay;
        StrictInvServiceText.Text = $"{ep.ProtocolName}  •  {ep.ServiceName}  •  {ep.TotalHits} hit{(ep.TotalHits == 1 ? "" : "s")}";

        bool hasPublicIp = IPAddress.TryParse(ep.DestinationAddress, out var ip) && !Display.IsLocalAddress(ip);
        if (ip is not null)
        {
            var intel = _ipIntel.Inspect(ip);
            StrictInvGeoText.Text = intel.ShortDisplay;

            var offlineWhois = _whoisLookup.TryGetCached(ip) ?? _whoisLookup.LookupOfflineFallback(ip, _ipIntel, null);
            _strictInvResolvedWhois = offlineWhois;
            StrictInvWhoisText.Text = offlineWhois.IsLiveRdap || offlineWhois.IsPrivateOrLocal
                ? offlineWhois.FormatCompactSummary()
                : $"{offlineWhois.FormatCompactSummary()} (checking live RDAP...)";

            StrictInvHostText.Text = Display.IsLocalAddress(ip)
                ? (IPAddress.IsLoopback(ip) ? "localhost" : "Local / Private Network")
                : (_dns.Request(ip) ?? "Resolving hostname...");
        }
        else
        {
            StrictInvGeoText.Text = "Unknown / Local";
            StrictInvWhoisText.Text = "(No IP address recorded)";
            StrictInvHostText.Text = "-";
        }

        StrictInvWhoisBtn.IsEnabled = ip is not null;
        StrictInvVtIpBtn.IsEnabled = hasPublicIp;
        StrictInvAbuseBtn.IsEnabled = hasPublicIp;
        StrictInvShodanBtn.IsEnabled = hasPublicIp;
        StrictInvBlockIpBtn.IsEnabled = ip is not null && !IPAddress.IsLoopback(ip);
    }

    private void OnStrictInvEndpointChipClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not StrictEndpointChipVm chip) return;

        InspectStrictEndpointAsync(chip.Hit);
        RebuildStrictEndpointChips();

        _strictInvCts?.Cancel();
        _strictInvCts?.Dispose();
        _strictInvCts = new CancellationTokenSource();
        _ = EnrichStrictEndpointIntelAsync(chip.Hit, _strictInvCts.Token);
    }

    private async Task EnrichStrictBinaryForensicsAsync(string path, bool existsOnDisk, CancellationToken ct)
    {
        try
        {
            bool alive = await Task.Run(() => ProcessResolver.IsExecutableAlive(path), ct);
            SignatureInfo? sig = existsOnDisk
                ? await Task.Run(() => _signatures.TryGet(path) ?? NativeAuthenticodeVerifier.VerifyFile(path), ct)
                : null;
            string? sha256 = existsOnDisk
                ? await Task.Run(() => _hashCache.GetSha256(path), ct)
                : null;

            if (ct.IsCancellationRequested) return;

            await Dispatcher.InvokeAsync(() =>
            {
                if (ct.IsCancellationRequested || !string.Equals(_strictInvSelectedPath, path, StringComparison.OrdinalIgnoreCase))
                    return;

                _strictInvResolvedSignature = sig;
                _strictInvResolvedSha256 = sha256;

                StrictInvRunningText.Text = alive ? "🟢 Running now" : "⚪ Not running";
                StrictInvRunningText.Foreground = (Brush)FindResource(alive ? "Green" : "Muted");
                StrictInvRunningBadge.Background = alive
                    ? new System.Windows.Media.SolidColorBrush(Color.FromArgb(0x28, 0x2D, 0xF5, 0x98))
                    : new System.Windows.Media.SolidColorBrush(Color.FromArgb(0xFF, 0x1A, 0x21, 0x40));

                if (sig is null)
                {
                    StrictInvSignerText.Text = existsOnDisk ? "⚪ Unavailable" : "⚪ Binary missing";
                    StrictInvSignerText.Foreground = (Brush)FindResource("Muted");
                }
                else if (sig.Status == SignatureStatus.Valid)
                {
                    StrictInvSignerText.Text = $"✔ {sig.Publisher ?? "Valid signature"}";
                    StrictInvSignerText.Foreground = (Brush)FindResource("Green");
                }
                else if (sig.IsAlarming)
                {
                    StrictInvSignerText.Text = $"🚨 {sig.Describe()}";
                    StrictInvSignerText.Foreground = (Brush)FindResource("Red");
                }
                else
                {
                    StrictInvSignerText.Text = $"⚠️ {sig.Describe()}";
                    StrictInvSignerText.Foreground = (Brush)FindResource("Amber");
                }

                StrictInvSha256Text.Text = !string.IsNullOrEmpty(sha256)
                    ? sha256
                    : (existsOnDisk ? "(Could not hash — access denied)" : "(File not on disk)");

                RefreshStrictInspectorStandingOnly();
            });
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private async Task EnrichStrictEndpointIntelAsync(StrictEndpointHit ep, CancellationToken ct)
    {
        if (!IPAddress.TryParse(ep.DestinationAddress, out var ip)) return;

        try
        {
            string? reverseHost = _dns.Request(ip);
            if (reverseHost is null && !Display.IsLocalAddress(ip))
            {
                try
                {
                    var hostEntry = await Dns.GetHostEntryAsync(ip.ToString(), ct);
                    if (!string.IsNullOrWhiteSpace(hostEntry.HostName) &&
                        !string.Equals(hostEntry.HostName, ip.ToString(), StringComparison.OrdinalIgnoreCase))
                    {
                        reverseHost = hostEntry.HostName;
                    }
                }
                catch { }
            }

            IpWhoisResult? whois = null;
            if (!Display.IsLocalAddress(ip))
            {
                whois = await _whoisLookup.LookupAsync(ip, _ipIntel, reverseHost, ct);
            }

            if (ct.IsCancellationRequested) return;

            await Dispatcher.InvokeAsync(() =>
            {
                if (ct.IsCancellationRequested || _strictInvFocusedEndpoint is null) return;
                if (!string.Equals(_strictInvFocusedEndpoint.DestinationAddress, ep.DestinationAddress, StringComparison.OrdinalIgnoreCase))
                    return;

                _strictInvResolvedHost = reverseHost;
                if (whois is not null) _strictInvResolvedWhois = whois;

                if (!Display.IsLocalAddress(ip))
                {
                    StrictInvHostText.Text = !string.IsNullOrWhiteSpace(reverseHost) ? reverseHost : "None (Direct IP)";
                }

                if (whois is not null)
                {
                    StrictInvWhoisText.Text = whois.FormatCompactSummary(reverseHost);
                }
            });
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    // ---- Investigation & Enforcement Actions -----------------------------------------------

    private (string? Path, string Name, int Pid, string? Ip) GetActiveStrictInvTarget()
    {
        if (!string.IsNullOrWhiteSpace(_strictInvSelectedPath))
        {
            return (_strictInvSelectedPath, _strictInvSelectedName ?? Path.GetFileName(_strictInvSelectedPath), _strictInvSelectedPid, _strictInvFocusedEndpoint?.DestinationAddress);
        }

        if (StrictHistoryViewGrouped?.IsChecked != false && StrictHistoryGroupedGrid.SelectedItem is StrictHistoryGroupedRow g)
        {
            return (g.Summary.ExecutablePath, g.Summary.ProgramName, g.Summary.LastProcessId, g.Summary.LastDestinationAddress);
        }
        if (StrictHistoryTimelineGrid.SelectedItem is StrictHistoryTimelineRow t)
        {
            return (t.ExecutablePath, t.ProgramName, t.Attempt.ProcessId, t.Attempt.DestinationAddress);
        }

        return (null, "", 0, null);
    }

    private void OnStrictInvAiClick(object sender, RoutedEventArgs e)
    {
        var (path, name, pid, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;

        int livePid = Rows.FirstOrDefault(r =>
            string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase))?.Pid ?? pid;

        LaunchAiInvestigation(livePid, path, name);
        StatusText.Text = $"✨ Investigating {name} from Strict Mode Outbound History with Spectra AI.";
    }

    private void OnStrictInvWhoisClick(object sender, RoutedEventArgs e)
    {
        var (_, _, _, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(ipText))
        {
            Info("No remote IP address is available for this event.");
            return;
        }
        OnPromptWhoisDetailsRequested(ipText, _strictInvResolvedWhois, _strictInvResolvedHost);
    }

    private void OnStrictInvVtFileClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (!string.IsNullOrWhiteSpace(path))
            CheckPathOnVirusTotal(path, name);
    }

    private void OnStrictInvVtIpClick(object sender, RoutedEventArgs e)
    {
        var (_, _, _, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText, out var ip) || Display.IsLocalAddress(ip))
        {
            Info("VirusTotal IP lookup is only available for public internet IP addresses.");
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo($"https://www.virustotal.com/gui/ip-address/{Uri.EscapeDataString(ipText)}")
            {
                UseShellExecute = true
            });
            StatusText.Text = $"Opened VirusTotal IP report for {ipText}.";
        }
        catch (Exception ex)
        {
            Error("Could not open VirusTotal IP report", ex);
        }
    }

    private void OnStrictInvAbuseIpDbClick(object sender, RoutedEventArgs e)
    {
        var (_, _, _, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText, out var ip) || Display.IsLocalAddress(ip))
        {
            Info("AbuseIPDB lookup is only available for public internet IP addresses.");
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(IpIntelligenceService.GetAbuseIpDbUrl(ipText))
            {
                UseShellExecute = true
            });
            StatusText.Text = $"Opened AbuseIPDB report for {ipText}.";
        }
        catch (Exception ex)
        {
            Error("Could not open AbuseIPDB", ex);
        }
    }

    private void OnStrictInvShodanClick(object sender, RoutedEventArgs e)
    {
        var (_, _, _, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText, out var ip) || Display.IsLocalAddress(ip))
        {
            Info("Shodan host intelligence is only available for public internet IP addresses.");
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(IpIntelligenceService.GetShodanUrl(ipText))
            {
                UseShellExecute = true
            });
            StatusText.Text = $"Opened Shodan host intelligence for {ipText}.";
        }
        catch (Exception ex)
        {
            Error("Could not open Shodan", ex);
        }
    }

    private void OnStrictInvOpenLocationClick(object sender, RoutedEventArgs e)
    {
        var (path, _, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            Info("This executable file no longer exists on disk.");
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Error("Could not open Windows Explorer", ex);
        }
    }

    private void OnStrictInvCopySha256Click(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (!string.IsNullOrWhiteSpace(path))
            CopyPathSha256ToClipboard(path, name);
    }

    private void OnStrictInvCopyReportClick(object sender, RoutedEventArgs e)
    {
        var (path, name, pid, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;

        var sb = new StringBuilder();
        sb.AppendLine($"=== SpectraNetworkManager — Strict Mode Outbound Event Report ===");
        sb.AppendLine($"Program       : {name}");
        sb.AppendLine($"Path          : {path}");
        sb.AppendLine($"Last PID      : {(pid > 0 ? pid.ToString(CultureInfo.InvariantCulture) : "n/a")}");
        sb.AppendLine($"Live State    : {StrictInvRunningText.Text}");
        sb.AppendLine($"Decision      : {StrictInvDecisionText.Text}");
        sb.AppendLine($"Signer        : {StrictInvSignerText.Text}");
        sb.AppendLine($"SHA-256       : {_strictInvResolvedSha256 ?? StrictInvSha256Text.Text}");
        sb.AppendLine($"File Info     : {StrictInvFileInfoText.Text}");
        sb.AppendLine();
        sb.AppendLine($"Focused Target: {_strictInvFocusedEndpoint?.EndpointDisplay ?? ipText ?? "(none)"}");
        sb.AppendLine($"Protocol/Svc  : {StrictInvServiceText.Text}");
        sb.AppendLine($"Reverse DNS   : {_strictInvResolvedHost ?? StrictInvHostText.Text}");
        sb.AppendLine($"GeoIP / ASN   : {StrictInvGeoText.Text}");
        sb.AppendLine($"WHOIS / Owner : {StrictInvWhoisText.Text}");

        if (_strictInvSummary?.Endpoints is { Count: > 0 } eps)
        {
            sb.AppendLine();
            sb.AppendLine($"All Attempted Destinations ({eps.Count}):");
            foreach (var ep in eps)
            {
                sb.AppendLine($"  - {ep.EndpointDisplay} [{ep.ProtocolName}/{ep.ServiceName}] ×{ep.TotalHits} (last {ep.LastSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss})");
            }
        }

        try
        {
            Clipboard.SetText(sb.ToString());
            ShowInAppToast($"📋 Copied full forensic report for {name} to clipboard.", "Cyan", 3400);
        }
        catch { }
    }

    private void OnStrictInvAllowClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        if (TryAllow(path, name, _rules.Find(path)))
        {
            AfterDecision();
            ShowInAppToast($"✔ Permanently allowed {name}.", "Green", 3600);
        }
    }

    private void OnStrictInvAllowSessionClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        if (TryAllowForSession(path, name, duration: null))
        {
            AfterDecision();
        }
    }

    private void OnStrictInvOpenTimedMenuClick(object sender, RoutedEventArgs e)
    {
        if (StrictInvTimedBtn?.ContextMenu is { } menu)
        {
            menu.PlacementTarget = StrictInvTimedBtn;
            menu.IsOpen = true;
        }
    }

    private void OnStrictInvAllowTimedMenuClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        var duration = ParseMinutesTag(sender);
        if (TryAllowForSession(path, name, duration))
        {
            AfterDecision();
        }
    }

    private void OnStrictInvBlockClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        if (TryBlock(path, name))
        {
            AfterDecision();
        }
    }

    private void OnStrictInvTrustClick(object sender, RoutedEventArgs e)
    {
        var (path, _, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        var sig = _strictInvResolvedSignature ?? StandingOf(path).Signature;
        if (TryTrustPublisher(sig))
        {
            AfterDecision();
        }
    }

    private void OnStrictInvBlockIpClick(object sender, RoutedEventArgs e)
    {
        var (_, name, _, ipText) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(ipText) || !IPAddress.TryParse(ipText, out var ip) || IPAddress.IsLoopback(ip))
        {
            Info("Select a valid non-loopback remote IP address to block in Windows Firewall.");
            return;
        }

        if (!_isAdmin)
        {
            Info("Blocking a remote IP in Windows Firewall requires Administrator rights.");
            return;
        }

        var answer = MessageBox.Show(
            this,
            $"Block ALL inbound & outbound traffic to remote IP \"{ip}\" in Windows Firewall?\n\n" +
            $"Observed target for: {name}\n" +
            $"WHOIS / GeoIP: {StrictInvWhoisText.Text}\n\n" +
            "This blocks the remote server IP directly without blocking the rest of the application.",
            "Block Remote IP in Firewall",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);

        if (answer != MessageBoxResult.Yes) return;

        try
        {
            var plan = RulePlanner.Plan(RuleDirection.Both, new TrafficScope(Addresses: ip.ToString()));
            _enforcer.Block($"IP-Block-{ip}", plan, $"Strict History IP Block {ip}");
            AddAlert(DateTimeOffset.Now, $"Blocked remote IP {ip} in Windows Firewall (investigated via {name}).");
            ShowInAppToast($"🧱 Blocked remote IP {ip} in Windows Firewall.", "Magenta", 4000);
        }
        catch (Exception ex)
        {
            Error($"Could not block remote IP {ip}", ex);
        }
    }

    private async void OnStrictInvQuarantineClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;
        await PromptAndQuarantineAsync(path, name, "Quarantined from Strict Mode Outbound Attempt History");
        RefreshStrictHistoryView();
    }

    private async void OnStrictInvForgetClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;

        var rule = _rules.Find(path);
        if (rule is not null)
        {
            if (TryForget(rule, name))
            {
                if (StrictActive) TriggerFastStrictPollSoon();
                AfterDecision();
            }
            return;
        }

        var sessionRemoved = _sessionAllows.Revoke(path);
        if (sessionRemoved is not null)
        {
            await RevokeTemporaryFirewallRuleIfNeededAsync(sessionRemoved);
            ResetPromptTrackingFor(path);
            if (StrictActive)
            {
                _ = TerminateConnectionsAsync(path);
                TriggerFastStrictPollSoon();
            }
            RefreshActiveSessionAllowsUi();
            EnsureSessionMonitorTimerState();
            ShowInAppToast($"↺ Forgot temporary allow for {name} — will prompt fresh next time.", "Cyan", 3800);
            AfterDecision();
        }
        else
        {
            Info($"{name} does not have an explicit Allow, Block, or Temporary Session rule to forget.");
        }
    }

    private void OnStrictInvJumpToProgramsClick(object sender, RoutedEventArgs e)
    {
        var (path, name, _, _) = GetActiveStrictInvTarget();
        if (string.IsNullOrWhiteSpace(path)) return;

        ProgramsTab.IsChecked = true;
        ProgramsSubTabActive.IsChecked = true;
        OnViewChanged(this, new RoutedEventArgs());

        if (ProgramsSearchBox is not null && !string.IsNullOrEmpty(ProgramsSearchBox.Text))
            ProgramsSearchBox.Text = "";

        var match = Programs.FirstOrDefault(p =>
            string.Equals(p.Path, path, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase));

        if (match is not null)
        {
            ProgramsGrid.SelectedItem = match;
            ProgramsGrid.ScrollIntoView(match);
            StatusText.Text = $"Jumped to {name} in Programs → Active.";
        }
        else
        {
            if (ProgramsSearchBox is not null) ProgramsSearchBox.Text = name;
            StatusText.Text = $"{name} is not currently active on the network — filtered Programs search for \"{name}\".";
        }
    }

    // ---- Helpers ---------------------------------------------------------------------------

    private static bool TrySplitEndpoint(string endpoint, out string? ip, out int port)
    {
        ip = null;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint)) return false;

        string s = endpoint.Trim();
        int paren = s.IndexOf(" (", StringComparison.Ordinal);
        if (paren > 0) s = s[..paren].Trim();

        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close > 1)
            {
                ip = s[1..close];
                if (close + 2 < s.Length && s[close + 1] == ':')
                    _ = int.TryParse(s[(close + 2)..], out port);
                return true;
            }
        }

        int lastColon = s.LastIndexOf(':');
        if (lastColon > 0)
        {
            string left = s[..lastColon];
            string right = s[(lastColon + 1)..];
            if (int.TryParse(right, out int p))
            {
                ip = left;
                port = p;
                return true;
            }
        }

        ip = s;
        return true;
    }

    private static string FormatFileSizeFriendly(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F2} MB";
        return $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB";
    }
}
