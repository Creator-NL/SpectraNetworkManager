using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private readonly List<LearnedProgramRow> _allLearnedRows = new();
    public ObservableCollection<LearnedProgramRow> LearnedProgramRows { get; } = new();
    public ObservableCollection<SentinelDecisionRecord> SelectedProgramAlerts { get; } = new();

    private void RefreshLearnedKnowledgeUi()
    {
        if (_sentinelBaselineStore == null || _sentinelSettingsStore == null || LearnedProgramsGrid == null) return;

        string? previousKey = (LearnedProgramsGrid.SelectedItem as LearnedProgramRow)?.ProgramKey;

        var s = _sentinelSettingsStore.Settings;
        var readiness = _sentinelBaselineStore.GetReadiness(s.LearningRecommendedPrograms, s.LearningRecommendedHours);
        if (LearnedReadinessBar != null)
            LearnedReadinessBar.Value = readiness.ReadinessPercent;
        if (LearnedReadinessSummaryText != null)
        {
            LearnedReadinessSummaryText.Text =
                $"{readiness.LearnedProgramCount} programs learned ({readiness.SeasonedProgramCount} seasoned) • " +
                $"Trusted: {readiness.UserTrustedCount} • Flagged: {readiness.UserFlaggedCount} • " +
                $"{readiness.ReadinessPercent:F0}% mature ({readiness.ObservationHours / 24.0:F1}/{Math.Max(1.0, s.LearningRecommendedHours / 24.0):F0}d)";
        }

        var baselines = _sentinelBaselineStore.GetAllBaselines(500);
        var decisions = _sentinelBaselineStore.GetRecentDecisions(400);

        var decisionsByKey = decisions
            .GroupBy(d => BehaviorBaselineStore.NormalizeProgramKey(d.ExecutablePath, d.ProcessName), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<SentinelDecisionRecord>)g.ToList(), StringComparer.OrdinalIgnoreCase);

        _allLearnedRows.Clear();
        var coveredKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var b in baselines)
        {
            coveredKeys.Add(b.ProgramKey);
            decisionsByKey.TryGetValue(b.ProgramKey, out var progDecs);
            _allLearnedRows.Add(new LearnedProgramRow(b, progDecs ?? Array.Empty<SentinelDecisionRecord>()));
        }

        // Include elevated/unfamiliar detections that were queued quietly during Learn Mode without poisoning the baseline
        foreach (var kv in decisionsByKey)
        {
            if (coveredKeys.Contains(kv.Key)) continue;
            var flaggedEvents = kv.Value
                .Where(d => !d.IsReviewed && !d.IsUndone &&
                            (d.FinalRiskScore >= 35 ||
                             d.ActionTaken is SentinelActionKind.ObserveOnly or SentinelActionKind.AskUserQuestion or SentinelActionKind.SuspendFirstAndAsk or SentinelActionKind.QuarantineAndFreeze))
                .ToList();
            if (flaggedEvents.Count == 0) continue;
            _allLearnedRows.Add(new LearnedProgramRow(null, kv.Value));
        }

        ApplyLearnedFilter(previousKey);
    }

    private void ApplyLearnedFilter(string? preferredSelectionKey = null)
    {
        if (LearnedProgramsGrid == null) return;

        string? selectedKey = preferredSelectionKey ?? (LearnedProgramsGrid.SelectedItem as LearnedProgramRow)?.ProgramKey;
        bool onlyReview = LearnedFilterReviewRadio?.IsChecked == true;
        bool onlyTrusted = LearnedFilterTrustedRadio?.IsChecked == true;
        bool onlyFlagged = LearnedFilterFlaggedRadio?.IsChecked == true;
        bool onlyUnsigned = LearnedFilterUnsignedRadio?.IsChecked == true;
        string search = LearnedSearchBox?.Text?.Trim() ?? string.Empty;

        var filtered = _allLearnedRows
            .Where(r => r.MatchesFilter(onlyReview, onlyTrusted, onlyFlagged, onlyUnsigned, search))
            .OrderByDescending(r => r.UnreviewedAlertCount > 0)
            .ThenByDescending(r => r.IsUserFlagged)
            .ThenByDescending(r => r.LastSeenUtc)
            .ToList();

        LearnedProgramRows.Clear();
        foreach (var row in filtered)
        {
            LearnedProgramRows.Add(row);
        }

        if (!string.IsNullOrWhiteSpace(selectedKey))
        {
            var match = LearnedProgramRows.FirstOrDefault(r => string.Equals(r.ProgramKey, selectedKey, StringComparison.OrdinalIgnoreCase));
            if (match != null)
            {
                LearnedProgramsGrid.SelectedItem = match;
                UpdateLearnedInspector(match);
                return;
            }
        }

        if (LearnedProgramRows.Count > 0)
        {
            LearnedProgramsGrid.SelectedIndex = 0;
            UpdateLearnedInspector(LearnedProgramRows[0]);
        }
        else
        {
            UpdateLearnedInspector(null);
        }
    }

    private bool _suppressAlertSelectionUpdate;

    private void UpdateLearnedInspector(LearnedProgramRow? row, SentinelDecisionRecord? focusedDecision = null, bool rebuildAlertsList = true)
    {
        if (LearnedInspectorTitleText == null || LearnedInspectorDetailBox == null) return;

        if (rebuildAlertsList)
        {
            _suppressAlertSelectionUpdate = true;
            try
            {
                SelectedProgramAlerts.Clear();
                if (row != null)
                {
                    foreach (var d in row.ProgramDecisions.OrderBy(d => d.IsReviewed).ThenByDescending(d => d.DecidedAtUtc))
                    {
                        SelectedProgramAlerts.Add(d);
                    }
                }
            }
            finally
            {
                _suppressAlertSelectionUpdate = false;
            }
        }

        if (row == null)
        {
            LearnedInspectorTitleText.Text = "No learned program selected";
            LearnedInspectorBadgeText.Text = "--";
            LearnedInspectorBadgeText.Foreground = (Brush)FindResource("Muted");
            LearnedInspectorDetailBox.Text = _allLearnedRows.Count == 0
                ? "Sentinel's SQLite baseline is currently empty (0% learned). Enable 🧠 Learn Mode (or run ⚡ Audit Active Background Apps) to study normal software safely with zero popups and 0% user tracking."
                : "No programs match the current filter criteria.";
            return;
        }

        LearnedInspectorTitleText.Text = $"{row.ProcessName}  ({row.StatusBadge})";
        LearnedInspectorBadgeText.Text = row.SignerDisplay;
        LearnedInspectorBadgeText.Foreground = row.IsUserFlagged || row.IsUnsignedOrTampered
            ? (Brush)FindResource("Amber")
            : (Brush)FindResource("Green");

        var activeDecision = focusedDecision
            ?? (LearnedProgramAlertsGrid?.SelectedItem as SentinelDecisionRecord)
            ?? row.ProgramDecisions.OrderBy(d => d.IsReviewed).ThenByDescending(d => d.DecidedAtUtc).FirstOrDefault();

        var sb = new StringBuilder();
        sb.AppendLine($"PROGRAM KEY : {row.ProgramKey}");
        sb.AppendLine($"DISK PATH   : {row.ExecutablePathDisplay}");
        if (!string.IsNullOrWhiteSpace(row.ExecutablePath) && !row.ExecutablePath.Equals("DNS Client", StringComparison.OrdinalIgnoreCase))
        {
            bool existsOnDisk = File.Exists(row.ExecutablePath);
            sb.AppendLine(existsOnDisk
                ? "DISK STATUS : Present on disk"
                : "DISK STATUS : Deleted / Temporary file no longer on disk (normal for self-cleaning updaters/uninstallers)");
        }
        sb.AppendLine($"SIGNATURE   : {row.SignerDisplay} | OS Binary: {(row.Baseline?.IsOsBinary == true ? "Yes" : "No")}");

        if (row.Baseline != null)
        {
            var b = row.Baseline;
            double spanHours = Math.Max(0, (b.LastSeenUtc - b.FirstSeenUtc).TotalHours);
            sb.AppendLine($"TRUST STATE : {b.TrustState} | Runs Observed: {b.ObservationCount} | Span: {spanHours:F1}h");
            sb.AppendLine($"FIRST / LAST: {b.FirstSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  ->  {b.LastSeenUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"MEMORY ENV  : Avg Commit {b.AveragePrivateCommitMb:F1} MB | Peak Commit {b.PeakPrivateCommitMb:F1} MB | Expected JIT RWX: {(b.SawExpectedRwxJit ? "Yes" : "No")}");
            sb.AppendLine();
            sb.AppendLine($"KNOWN SHA-256 HASHES ({b.KnownSha256Hashes.Count}):");
            if (b.KnownSha256Hashes.Count == 0)
                sb.AppendLine("  (none learned yet)");
            else
            {
                foreach (string h in b.KnownSha256Hashes)
                {
                    string tag = string.Equals(h, b.LatestSha256, StringComparison.OrdinalIgnoreCase) ? " [latest]" : string.Empty;
                    sb.AppendLine($"  • {h}{tag}");
                }
            }

            sb.AppendLine();
            sb.AppendLine($"NORMAL PARENT LAUNCHERS ({b.KnownParentNames.Count}):");
            sb.AppendLine(b.KnownParentNames.Count == 0
                ? "  (none recorded)"
                : $"  {string.Join(", ", b.KnownParentNames)}");

            sb.AppendLine();
            sb.AppendLine($"NORMALIZED COMMAND-LINE PATTERNS ({b.KnownCommandPatterns.Count}):");
            if (b.KnownCommandPatterns.Count == 0)
                sb.AppendLine("  (none recorded)");
            else
            {
                foreach (string cmd in b.KnownCommandPatterns)
                    sb.AppendLine($"  • {cmd}");
            }

            sb.AppendLine();
            sb.AppendLine($"LEARNED NETWORK DESTINATIONS ({b.KnownDestinations.Count}):");
            if (b.KnownDestinations.Count == 0)
                sb.AppendLine("  (none recorded)");
            else
            {
                foreach (string dest in b.KnownDestinations)
                    sb.AppendLine($"  • {dest}");
            }
        }
        else
        {
            sb.AppendLine();
            sb.AppendLine("STATUS: HELD FOR REVIEW (NOT WRITTEN TO CLEAN BASELINE)");
            sb.AppendLine("This program triggered an unfamiliar or elevated observation while in Learn Mode (or before baseline trust).");
            sb.AppendLine("Sentinel logged it silently below so your workflow was never interrupted and your clean baseline stayed protected.");
        }

        if (activeDecision != null)
        {
            sb.AppendLine();
            sb.AppendLine("────────────────────────────────────────────────────────────────────────");
            sb.AppendLine($"CAPTURED EVENT FORENSIC TRACE ({activeDecision.ObservedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} • {activeDecision.DelayedBadge})");
            sb.AppendLine("────────────────────────────────────────────────────────────────────────");
            sb.AppendLine($"WHAT IT DID : {activeDecision.DescribeActivityTrace()}");
            sb.AppendLine($"EVENT & PID : Trigger={activeDecision.TriggerKind} | PID={activeDecision.Pid} | Action={activeDecision.ActionBadge}");
            sb.AppendLine($"RISK & AI   : Final Risk {activeDecision.FinalRiskScore}/100 (Det Floor {activeDecision.DeterministicRiskScore}/100) • {activeDecision.ModelChainDisplay}");
            sb.AppendLine($"PARENT PROC : {(!string.IsNullOrWhiteSpace(activeDecision.ParentName) ? activeDecision.ParentName : "(not recorded)")}");
            sb.AppendLine($"COMMAND LINE: {(!string.IsNullOrWhiteSpace(activeDecision.CommandLine) ? activeDecision.CommandLine : "(no command-line arguments)")}");

            if (!string.IsNullOrWhiteSpace(activeDecision.DomainOrSni) || !string.IsNullOrWhiteSpace(activeDecision.RemoteEndpoint))
            {
                sb.AppendLine($"NET TARGET  : Domain={activeDecision.DomainOrSni ?? "N/A"} | Endpoint={activeDecision.RemoteEndpoint ?? "N/A"}");
            }

            if (!string.IsNullOrWhiteSpace(activeDecision.Sha256))
            {
                sb.AppendLine($"SHA-256     : {activeDecision.Sha256}");
            }

            if (activeDecision.MemorySnapshot is { ScanSucceeded: true } mem)
            {
                sb.AppendLine($"MEMORY X-RAY: {mem.FormatSummary()}");
            }

            if (activeDecision.EvidenceFlags.Count > 0)
            {
                sb.AppendLine($"FLAGS       : {string.Join(", ", activeDecision.EvidenceFlags)}");
            }

            if (activeDecision.BaselineDriftReasons.Count > 0)
            {
                sb.AppendLine($"DRIFT       : {string.Join(" | ", activeDecision.BaselineDriftReasons)}");
            }

            sb.AppendLine($"AI SUMMARY  : {activeDecision.Summary}");
            if (!string.IsNullOrWhiteSpace(activeDecision.Reasoning) &&
                !string.Equals(activeDecision.Reasoning, activeDecision.Summary, StringComparison.OrdinalIgnoreCase))
            {
                sb.AppendLine($"REASONING   : {activeDecision.Reasoning}");
            }
        }

        string newText = sb.ToString().TrimEnd();
        if (!string.Equals(LearnedInspectorDetailBox.Text, newText, StringComparison.Ordinal))
        {
            // Do not clobber active mouse/keyboard text selection inside the inspector during background timer refreshes
            if (rebuildAlertsList && LearnedInspectorDetailBox.IsKeyboardFocusWithin && LearnedInspectorDetailBox.SelectionLength > 0)
                return;

            LearnedInspectorDetailBox.Text = newText;
        }
    }

    private void OnLearnedRefreshClick(object sender, RoutedEventArgs e)
    {
        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = $"Refreshed Learned Knowledge ({_allLearnedRows.Count} entries).";
    }

    private void OnLearnedShowQueuedClick(object sender, RoutedEventArgs e)
    {
        if (LearnedFilterReviewRadio != null)
            LearnedFilterReviewRadio.IsChecked = true;
        else
            ApplyLearnedFilter();
    }

    private void OnLearnedFilterChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyLearnedFilter();
    }

    private void OnLearnedSearchChanged(object sender, TextChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ApplyLearnedFilter();
    }

    private void OnLearnedProgramSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdateLearnedInspector(LearnedProgramsGrid?.SelectedItem as LearnedProgramRow);
    }

    private void OnLearnedAlertSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressAlertSelectionUpdate) return;
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        if (LearnedProgramAlertsGrid?.SelectedItem is SentinelDecisionRecord decision)
        {
            UpdateLearnedInspector(row, focusedDecision: decision, rebuildAlertsList: false);
        }
    }

    private void OnLearnedCopyPathClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        string textToCopy = !string.IsNullOrWhiteSpace(row.ExecutablePath) ? row.ExecutablePath : row.ProcessName;
        try
        {
            System.Windows.Clipboard.SetText(textToCopy);
            StatusText.Text = $"Copied path to clipboard: {textToCopy}";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Could not copy path: {ex.Message}";
        }
    }

    private void OnLearnedCopyDetailsClick(object sender, RoutedEventArgs e)
    {
        string textToCopy = LearnedInspectorDetailBox?.Text ?? string.Empty;
        if (string.IsNullOrWhiteSpace(textToCopy)) return;
        try
        {
            System.Windows.Clipboard.SetText(textToCopy);
            StatusText.Text = "Copied full forensic breakdown to clipboard.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Could not copy details: {ex.Message}";
        }
    }

    private void OnLearnedCopySelectedTextClick(object sender, RoutedEventArgs e)
    {
        if (LearnedInspectorDetailBox == null) return;
        string textToCopy = LearnedInspectorDetailBox.SelectionLength > 0
            ? LearnedInspectorDetailBox.SelectedText
            : LearnedInspectorDetailBox.Text;
        if (string.IsNullOrWhiteSpace(textToCopy)) return;
        try
        {
            System.Windows.Clipboard.SetText(textToCopy);
            StatusText.Text = LearnedInspectorDetailBox.SelectionLength > 0
                ? "Copied selected text to clipboard."
                : "Copied full forensic breakdown to clipboard.";
        }
        catch (Exception ex)
        {
            StatusText.Text = $"Could not copy text: {ex.Message}";
        }
    }

    private void OnLearnedTrustClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;

        var sample = row.ProgramDecisions.Count > 0 ? row.ProgramDecisions[0] : null;
        EnsureBaselineEntryForProgram(
            row.ExecutablePath,
            row.ProcessName,
            sample?.ParentName,
            sample?.CommandLine,
            remoteEndpoint: null,
            BaselineTrustState.UserTrusted);

        _sentinelBaselineStore.MarkProgramDecisionsReviewed(row.ExecutablePath, row.ProcessName);
        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = $"Marked '{row.ProcessName}' as ✔ Trusted and promoted into Learned Baseline.";
    }

    private void OnLearnedFlagClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;

        var sample = row.ProgramDecisions.Count > 0 ? row.ProgramDecisions[0] : null;
        EnsureBaselineEntryForProgram(
            row.ExecutablePath,
            row.ProcessName,
            sample?.ParentName,
            sample?.CommandLine,
            remoteEndpoint: null,
            BaselineTrustState.UserFlagged);

        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = $"Flagged '{row.ProcessName}' as Suspicious in Behavioral Baseline.";
    }

    private void OnLearnedResetClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        ResetBaselineWithPrompt(row.ProgramKey, row.ProcessName);
    }

    private void OnLearnedDeleteClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        DeleteBaselineWithPrompt(row.ProgramKey, row.ProcessName, row.ProgramDecisions);
    }

    private void OnLearnedPurgeAllClick(object sender, RoutedEventArgs e)
    {
        var res = System.Windows.MessageBox.Show(
            this,
            "Delete ALL learned program profiles from Sentinel's SQLite baseline?\n\n" +
            "Your firewall rules, DNS settings, and Quarantine vault will NOT be changed, and Sentinel's Learn progress will restart cleanly from 0%.",
            "Purge All Learned Baseline Knowledge?",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);
        if (res != MessageBoxResult.Yes) return;

        int removed = _sentinelBaselineStore.ClearAllBaselines();
        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = $"Purged {removed} learned program baseline profile(s). Readiness reset to 0%.";
    }

    private void OnLearnedInspectAiClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        var selectedDec = (LearnedProgramAlertsGrid?.SelectedItem as SentinelDecisionRecord)
                          ?? (row.ProgramDecisions.Count > 0 ? row.ProgramDecisions[0] : null);
        int pid = selectedDec?.Pid ?? 0;
        LaunchAiInvestigation(pid, row.ExecutablePath, row.ProcessName);
    }

    private void OnLearnedOpenFolderClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row) return;
        string path = row.ExecutablePath;
        if (string.IsNullOrWhiteSpace(path) || path.Equals("DNS Client", StringComparison.OrdinalIgnoreCase))
        {
            StatusText.Text = $"No disk path recorded for '{row.ProcessName}'.";
            Info($"No executable disk path was recorded for '{row.ProcessName}' (kernel/system component or exited before path lookup).");
            return;
        }

        if (File.Exists(path))
        {
            try
            {
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"")
                {
                    UseShellExecute = true
                });
                StatusText.Text = $"Opened file location: {path}";
            }
            catch (Exception ex)
            {
                StatusText.Text = $"Could not open folder: {ex.Message}";
            }
            return;
        }

        // File was deleted after execution (e.g., temporary NSIS/updater uninstaller in %TEMP%\nsu*.tmp\old-uninstaller.exe)
        try { System.Windows.Clipboard.SetText(path); } catch { }

        string? existingDir = Path.GetDirectoryName(path);
        while (!string.IsNullOrWhiteSpace(existingDir) && !Directory.Exists(existingDir))
        {
            existingDir = Path.GetDirectoryName(existingDir);
        }

        StatusText.Text = $"File no longer exists on disk (path copied to clipboard): {path}";

        if (!string.IsNullOrWhiteSpace(existingDir))
        {
            var res = System.Windows.MessageBox.Show(
                this,
                $"The executable '{row.ProcessName}' no longer exists on disk (it was deleted after running, which is normal for temporary installers/uninstallers).\n\n" +
                $"Original Path (automatically copied to your clipboard):\n{path}\n\n" +
                $"Would you like to open the nearest existing parent folder in Windows Explorer?\n{existingDir}",
                "Temporary / Deleted Executable",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information,
                MessageBoxResult.Yes);

            if (res == MessageBoxResult.Yes)
            {
                try
                {
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{existingDir}\"")
                    {
                        UseShellExecute = true
                    });
                }
                catch (Exception ex)
                {
                    StatusText.Text = $"Could not open parent folder: {ex.Message}";
                }
            }
        }
        else
        {
            Info($"The executable '{row.ProcessName}' no longer exists on disk.\n\nOriginal Path (copied to clipboard):\n{path}");
        }
    }

    private void OnLearnedMarkAlertReviewedClick(object sender, RoutedEventArgs e)
    {
        var selectedProgram = LearnedProgramsGrid?.SelectedItem as LearnedProgramRow;
        var selectedDecision = LearnedProgramAlertsGrid?.SelectedItem as SentinelDecisionRecord;

        // If user clicked a specific unreviewed event row in the bottom-right grid, review that single event
        if (selectedDecision is { IsReviewed: false } d)
        {
            _sentinelBaselineStore.MarkDecisionReviewed(d.Id);
            PromoteReviewedObserveOnlyIfEligible(d.ExecutablePath, d.ProcessName, d.ParentName, d.CommandLine);
            RefreshSentinelUi();
            RefreshLearnedKnowledgeUi();
            StatusText.Text = $"Marked event ({d.TimeDisplay}) for '{d.ProcessName}' as reviewed.";
            return;
        }

        // Otherwise (user selected the program on the left without picking a sub-row, or picked an already-reviewed row),
        // mark ALL pending review/alert events for the selected program as reviewed in one click.
        if (selectedProgram == null)
        {
            StatusText.Text = "Select a program or event entry first to mark as reviewed.";
            return;
        }

        int marked = 0;
        foreach (var item in selectedProgram.ProgramDecisions.Where(x => !x.IsReviewed))
        {
            if (_sentinelBaselineStore.MarkDecisionReviewed(item.Id))
                marked++;
        }
        marked += _sentinelBaselineStore.MarkProgramDecisionsReviewed(selectedProgram.ExecutablePath, selectedProgram.ProcessName);

        var latest = selectedProgram.ProgramDecisions.Count > 0 ? selectedProgram.ProgramDecisions[0] : null;
        if (latest != null)
        {
            PromoteReviewedObserveOnlyIfEligible(
                selectedProgram.ExecutablePath,
                selectedProgram.ProcessName,
                latest.ParentName,
                latest.CommandLine);
        }

        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = marked > 0
            ? $"Marked {marked} event(s) for '{selectedProgram.ProcessName}' as reviewed."
            : $"All events for '{selectedProgram.ProcessName}' are already reviewed.";
    }

    private void PromoteReviewedObserveOnlyIfEligible(
        string? executablePath,
        string? processName,
        string? parentName,
        string? commandLine)
    {
        if (_sentinelBaselineStore.GetBaseline(executablePath, processName) is not null)
            return;

        // Only auto-create a neutral baseline if the binary still exists on disk (skip deleted temp installers/uninstallers & virtual "DNS Client")
        if (string.IsNullOrWhiteSpace(executablePath) ||
            executablePath.Equals("DNS Client", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(executablePath))
        {
            return;
        }

        var remainingAlerts = _sentinelBaselineStore.GetDecisionsForProgram(executablePath, processName, 200);
        bool anyPending = remainingAlerts.Any(x => !x.IsReviewed && !x.IsUndone);
        if (!anyPending)
        {
            EnsureBaselineEntryForProgram(
                executablePath,
                processName,
                parentName,
                commandLine,
                remoteEndpoint: null,
                BaselineTrustState.Neutral);
        }
    }

    private void EnsureBaselineEntryForProgram(
        string? executablePath,
        string? processName,
        string? parentName,
        string? commandLine,
        string? remoteEndpoint,
        BaselineTrustState? trustState)
    {
        if (BehaviorBaselineStore.IsSyntheticProcessName(processName) && string.IsNullOrWhiteSpace(executablePath))
            return;

        if (_sentinelBaselineStore.GetBaseline(executablePath, processName) is { } existing)
        {
            if (trustState.HasValue)
                _sentinelBaselineStore.SetTrustStateByKey(existing.ProgramKey, trustState.Value);
            return;
        }

        string? sha = !string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath)
            ? _hashCache.GetSha256(executablePath)
            : null;
        SignatureInfo? sigInfo = !string.IsNullOrWhiteSpace(executablePath) && File.Exists(executablePath)
            ? SpectraNetworkManager.Platform.Windows.NativeAuthenticodeVerifier.VerifyFile(executablePath)
            : null;

        var trigger = new SentinelTriggerEvent
        {
            TriggerKind = SentinelTriggerKind.ManualAudit,
            ProcessName = !string.IsNullOrWhiteSpace(processName)
                ? processName
                : (Path.GetFileName(executablePath) ?? "unknown"),
            ExecutablePath = executablePath,
            ParentName = parentName,
            CommandLine = commandLine,
            RemoteEndpoint = remoteEndpoint
        };

        _sentinelBaselineStore.RecordBenignObservation(
            trigger,
            sha,
            sigInfo,
            memory: null,
            normalizedCommandPattern: commandLine,
            forceTrustState: trustState);
    }

    private async void OnLearnedBlockAlertClick(object sender, RoutedEventArgs e)
    {
        var selectedProg = LearnedProgramsGrid?.SelectedItem as LearnedProgramRow;
        var d = (LearnedProgramAlertsGrid?.SelectedItem as SentinelDecisionRecord)
                ?? selectedProg?.ProgramDecisions.FirstOrDefault(x => !x.IsReviewed)
                ?? (selectedProg is { ProgramDecisions.Count: > 0 } ? selectedProg.ProgramDecisions[0] : null);

        if (d != null)
        {
            var (_, msg) = await _sentinelCoordinator.BlockNetworkDecisionAsync(d);
            _sentinelBaselineStore.MarkDecisionReviewed(d.Id);
            if (LearnedProgramsGrid?.SelectedItem is LearnedProgramRow progRow)
            {
                _sentinelBaselineStore.MarkProgramDecisionsReviewed(progRow.ExecutablePath, progRow.ProcessName);
            }
            RefreshProgramRows();
            RefreshSentinelUi();
            RefreshLearnedKnowledgeUi();
            StatusText.Text = msg;
            return;
        }

        if (LearnedProgramsGrid?.SelectedItem is LearnedProgramRow row && !string.IsNullOrWhiteSpace(row.ExecutablePath))
        {
            var syntheticRecord = new SentinelDecisionRecord
            {
                ProcessName = row.ProcessName,
                ExecutablePath = row.ExecutablePath
            };
            var (_, msg) = await _sentinelCoordinator.BlockNetworkDecisionAsync(syntheticRecord);
            RefreshProgramRows();
            RefreshSentinelUi();
            RefreshLearnedKnowledgeUi();
            StatusText.Text = msg;
        }
    }

    private void OnLearnedDeleteAlertClick(object sender, RoutedEventArgs e)
    {
        if (LearnedProgramAlertsGrid?.SelectedItem is SentinelDecisionRecord d)
        {
            _sentinelBaselineStore.DeleteDecision(d.Id);
            RefreshSentinelUi();
            RefreshLearnedKnowledgeUi();
            StatusText.Text = $"Removed event entry ({d.TimeDisplay}) for '{d.ProcessName}'.";
            return;
        }

        if (LearnedProgramsGrid?.SelectedItem is not LearnedProgramRow row)
        {
            StatusText.Text = "Select a program or event entry first to remove.";
            return;
        }

        if (row.ProgramDecisions.Count > 0)
        {
            int removed = 0;
            foreach (var item in row.ProgramDecisions)
            {
                if (_sentinelBaselineStore.DeleteDecision(item.Id))
                    removed++;
            }
            removed += _sentinelBaselineStore.DeleteDecisionsForProgram(row.ExecutablePath, row.ProcessName);

            // If this was an unflagged queued/temp entry without a baseline, removing its events removes it completely
            if (row.IsUserFlagged && row.Baseline != null)
            {
                _sentinelBaselineStore.SetTrustStateByKey(row.ProgramKey, BaselineTrustState.Neutral);
            }

            RefreshSentinelUi();
            RefreshLearnedKnowledgeUi();
            StatusText.Text = $"Removed {removed} event record(s) for '{row.ProcessName}'.";
            return;
        }

        DeleteBaselineWithPrompt(row.ProgramKey, row.ProcessName, row.ProgramDecisions);
    }

    private void ResetBaselineWithPrompt(string programKey, string processName)
    {
        var res = System.Windows.MessageBox.Show(
            this,
            $"Reset all learned hashes, parent launchers, CLI patterns, destinations, and memory footprints for '{processName}'?\n\n" +
            "Observations will reset to 0 so Sentinel can re-learn this program cleanly.",
            "Reset & Re-Learn Program Baseline",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.Yes);
        if (res != MessageBoxResult.Yes) return;

        _sentinelBaselineStore.ResetBaselineByKey(programKey);
        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = $"Reset learned baseline for '{processName}' (0 observations — ready to re-learn).";
    }

    private void DeleteBaselineWithPrompt(string programKey, string processName, IReadOnlyList<SentinelDecisionRecord>? queuedDecisions = null)
    {
        var res = System.Windows.MessageBox.Show(
            this,
            $"Delete '{processName}' completely from Sentinel's Learned Knowledge SQLite database?\n\n" +
            "Use this to scrub an unwanted, mistaken, or bad program from Sentinel's memory.",
            "Delete Learned Program Profile",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.Yes);
        if (res != MessageBoxResult.Yes) return;

        bool deleted = _sentinelBaselineStore.DeleteBaselineByKey(programKey);
        if (queuedDecisions != null)
        {
            foreach (var d in queuedDecisions)
                _sentinelBaselineStore.DeleteDecision(d.Id);
        }

        RefreshSentinelUi();
        RefreshLearnedKnowledgeUi();
        StatusText.Text = deleted
            ? $"Deleted '{processName}' from Learned Knowledge."
            : $"Cleared queued review items for '{processName}'.";
    }
}

public sealed class LearnedProgramRow
{
    public BehaviorBaselineRecord? Baseline { get; }
    public IReadOnlyList<SentinelDecisionRecord> ProgramDecisions { get; }
    public string ProgramKey { get; }
    public string ProcessName { get; }
    public string ExecutablePath { get; }
    public bool IsQueuedUnlearned => Baseline == null;
    public int UnreviewedAlertCount { get; }
    public long ObservationCount => Baseline?.ObservationCount ?? 0;
    public bool IsUserTrusted => Baseline?.TrustState == BaselineTrustState.UserTrusted;
    public bool IsUserFlagged => Baseline?.TrustState == BaselineTrustState.UserFlagged;
    public bool IsUnsignedOrTampered { get; }
    public DateTimeOffset LastSeenUtc { get; }

    public LearnedProgramRow(BehaviorBaselineRecord? baseline, IReadOnlyList<SentinelDecisionRecord> programDecisions)
    {
        Baseline = baseline;
        ProgramDecisions = programDecisions;

        var newest = programDecisions.OrderByDescending(d => d.DecidedAtUtc).FirstOrDefault();
        ProcessName = baseline?.ProcessName ?? newest?.ProcessName ?? "unknown";
        ExecutablePath = baseline?.ExecutablePath ?? newest?.ExecutablePath ?? string.Empty;
        ProgramKey = baseline?.ProgramKey ?? BehaviorBaselineStore.NormalizeProgramKey(ExecutablePath, ProcessName);

        // Only count actual review/containment actions or genuinely elevated risk (>= 55) as alerts;
        // clean Learn Mode AllowAndLearn records (< 55, e.g. unsigned installed apps scoring 28-45) are normal learning.
        UnreviewedAlertCount = programDecisions.Count(d => d.IsActionableReviewAlert);

        IsUnsignedOrTampered = baseline != null &&
                               baseline.SignatureStatus is SignatureStatus.NotSigned or SignatureStatus.Untrusted or SignatureStatus.Tampered;

        LastSeenUtc = baseline?.LastSeenUtc ?? newest?.DecidedAtUtc ?? DateTimeOffset.MinValue;
    }

    public string ExecutablePathDisplay => !string.IsNullOrWhiteSpace(ExecutablePath) ? ExecutablePath : "(path not recorded)";
    public string SignerDisplay => Baseline != null
        ? (!string.IsNullOrWhiteSpace(Baseline.Publisher) ? $"{Baseline.Publisher}" : Baseline.SignatureStatus.ToString())
        : (ProgramDecisions.FirstOrDefault(d => !string.IsNullOrWhiteSpace(d.Publisher))?.Publisher
           ?? (ProgramDecisions.Any(d => d.EvidenceFlags.Any(f => f.Contains("Unsigned", StringComparison.OrdinalIgnoreCase))) ? "Unsigned (Held)" : "Unbaselined"));
    public string PeakCommitDisplay => Baseline != null
        ? $"{Baseline.PeakPrivateCommitMb:F0} MB"
        : (ProgramDecisions.FirstOrDefault(d => d.MemorySnapshot is { ScanSucceeded: true })?.MemorySnapshot is { } mem
            ? $"{mem.PrivateCommitMb:F1} MB"
            : "--");
    public string FirstSeenDisplay => Baseline != null
        ? Baseline.FirstSeenUtc.ToLocalTime().ToString("MM-dd HH:mm")
        : (ProgramDecisions.Count > 0 ? ProgramDecisions[^1].ObservedAtUtc.ToLocalTime().ToString("MM-dd HH:mm") : "--");
    public string LastSeenDisplay => LastSeenUtc != DateTimeOffset.MinValue
        ? LastSeenUtc.ToLocalTime().ToString("MM-dd HH:mm")
        : "--";

    public string StatusBadge
    {
        get
        {
            if (IsQueuedUnlearned) return $"⏳ Review ({UnreviewedAlertCount})";
            if (IsUserFlagged) return "🚩 Flagged";
            if (UnreviewedAlertCount > 0) return $"⚠ Alert ({UnreviewedAlertCount})";
            if (IsUserTrusted) return "✔ Trusted";
            if (ObservationCount == 0) return "🔄 Reset (0)";
            if (ObservationCount >= 3) return "🧠 Seasoned";
            return "🌱 Learning";
        }
    }

    public bool MatchesFilter(bool onlyReview, bool onlyTrusted, bool onlyFlagged, bool onlyUnsigned, string search)
    {
        if (onlyReview && UnreviewedAlertCount == 0 && !IsUserFlagged && !IsQueuedUnlearned) return false;
        if (onlyTrusted && !IsUserTrusted) return false;
        if (onlyFlagged && !IsUserFlagged) return false;
        if (onlyUnsigned && !IsUnsignedOrTampered) return false;

        if (string.IsNullOrWhiteSpace(search)) return true;

        return ProcessName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               ExecutablePath.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               SignerDisplay.Contains(search, StringComparison.OrdinalIgnoreCase) ||
               (Baseline?.KnownParentNames.Any(p => p.Contains(search, StringComparison.OrdinalIgnoreCase)) ?? false) ||
               (Baseline?.KnownSha256Hashes.Any(h => h.Contains(search, StringComparison.OrdinalIgnoreCase)) ?? false) ||
               (Baseline?.KnownCommandPatterns.Any(c => c.Contains(search, StringComparison.OrdinalIgnoreCase)) ?? false) ||
               (Baseline?.KnownDestinations.Any(d => d.Contains(search, StringComparison.OrdinalIgnoreCase)) ?? false);
    }
}
