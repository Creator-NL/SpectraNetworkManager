using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Threading;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Platform.Windows;

namespace SpectraNetworkManager.Ui;

public sealed record SessionAllowRow(string Name, string Path, string ModeDisplay, string GrantedDisplay);

public partial class MainWindow
{
    private readonly SessionAllowManager _sessionAllows = new(EngineStoragePaths.SessionAllowsPath);
    private bool _sessionSweepBusy;
    private AuditPolicyState _lastAuditPolicyState = AuditPolicyState.Unknown;
    private DispatcherTimer? _sessionMonitorTimer;
    private DispatcherTimer? _strictBlockPollTimer;

    public ObservableCollection<SessionAllowRow> ActiveSessionAllows { get; } = new();

    private void DisposeSessionAllows()
    {
        _sessionMonitorTimer?.Stop();
        _strictBlockPollTimer?.Stop();
        RevokeAllSessionAllowsOnShutdown();
    }

    private void EnsureSessionMonitorTimerState()
    {
        if (_sessionAllows.Count > 0)
        {
            if (_sessionMonitorTimer is null)
            {
                _sessionMonitorTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
                _sessionMonitorTimer.Tick += (_, _) => _ = SweepExpiredSessionAllowsAsync();
            }
            if (!_sessionMonitorTimer.IsEnabled)
            {
                _sessionMonitorTimer.Start();
            }
        }
        else
        {
            _sessionMonitorTimer?.Stop();
        }
    }

    private void SyncStrictBlockPollTimer()
    {
        if (StrictActive && _isAdmin)
        {
            if (_strictBlockPollTimer is null)
            {
                _strictBlockPollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1500) };
                _strictBlockPollTimer.Tick += (_, _) => _ = PollBlockedAsync();
            }
            if (!_strictBlockPollTimer.IsEnabled)
            {
                _strictBlockPollTimer.Start();
            }
        }
        else
        {
            _strictBlockPollTimer?.Stop();
        }
    }

    // ---- Blocked-Connection Auditing Live Toggle -------------------------------------------

    private async Task RefreshAuditPolicyUiAsync()
    {
        if (AuditButton is null || AuditStatusText is null) return;

        if (!_isAdmin)
        {
            _lastAuditPolicyState = AuditPolicyState.Unknown;
            AuditButton.Content = "Enable blocked-connection auditing";
            AuditButton.Foreground = (Brush)FindResource("Cyan");
            AuditButton.ToolTip = "Requires Administrator rights to query or toggle Windows blocked-connection auditing (Event 5157).";
            AuditStatusText.Text = "🔒 Auditing: Admin required";
            AuditStatusText.Foreground = (Brush)FindResource("Muted");
            AuditStatusBadge.BorderBrush = (Brush)FindResource("Line");
            return;
        }

        var state = await Task.Run(AuditPolicy.QueryBlockedConnectionAuditing);
        _lastAuditPolicyState = state;

        if (state == AuditPolicyState.Enabled)
        {
            AuditButton.Content = "Disable blocked-connection auditing";
            AuditButton.Foreground = (Brush)FindResource("Amber");
            AuditButton.ToolTip = "Windows WFP blocked-connection auditing is currently ON. Click to switch it OFF (note: Strict Mode prompts and Firewall Blocks require auditing ON).";
            AuditStatusText.Text = "🟢 Auditing: ON";
            AuditStatusText.Foreground = (Brush)FindResource("Green");
            AuditStatusBadge.BorderBrush = (Brush)FindResource("Green");
        }
        else if (state == AuditPolicyState.Disabled)
        {
            AuditButton.Content = "Enable blocked-connection auditing";
            AuditButton.Foreground = (Brush)FindResource("Cyan");
            AuditButton.ToolTip = "Turns ON Windows Security log auditing for blocked connections (Event 5157), needed for Strict Mode prompts and the Firewall blocks log.";
            AuditStatusText.Text = "⚪ Auditing: OFF";
            AuditStatusText.Foreground = (Brush)FindResource("Muted");
            AuditStatusBadge.BorderBrush = (Brush)FindResource("Line");
        }
        else
        {
            AuditButton.Content = "Enable blocked-connection auditing";
            AuditButton.Foreground = (Brush)FindResource("Cyan");
            AuditStatusText.Text = "❓ Auditing: Unknown";
            AuditStatusText.Foreground = (Brush)FindResource("Amber");
            AuditStatusBadge.BorderBrush = (Brush)FindResource("Line");
        }
    }

    private async void ToggleBlockedConnectionAuditingAsync()
    {
        if (!_isAdmin)
        {
            Info("Changing the Windows audit policy needs Administrator rights.\n\nRestart SpectraNetworkManager as Administrator to toggle blocked-connection auditing.");
            return;
        }

        var current = await Task.Run(AuditPolicy.QueryBlockedConnectionAuditing);
        bool turnOff = current == AuditPolicyState.Enabled;

        if (turnOff && StrictActive)
        {
            var confirm = MessageBox.Show(
                this,
                "Strict Mode is currently ON.\n\n" +
                "Disabling blocked-connection auditing stops Windows from logging Event 5157, so SpectraNetworkManager will NOT be able to detect blocked apps or show the Network Prompt while Strict Mode is active.\n\n" +
                "Disable blocked-connection auditing anyway?",
                "Disable Blocked-Connection Auditing?",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (confirm != MessageBoxResult.Yes) return;
        }

        AuditButton.IsEnabled = false;
        try
        {
            var (ok, output) = await Task.Run(() =>
                turnOff ? AuditPolicy.DisableBlockedConnectionAuditing() : AuditPolicy.EnableBlockedConnectionAuditing());

            if (ok)
            {
                ShowInAppToast(
                    turnOff
                        ? "⚪ Blocked-connection auditing disabled."
                        : "🟢 Blocked-connection auditing enabled (Event 5157 active).",
                    turnOff ? "Amber" : "Green");
            }
            else
            {
                Info((turnOff ? "Could not switch auditing off:\n\n" : "Could not switch auditing on:\n\n") + output);
            }
        }
        catch (Exception ex)
        {
            Error(turnOff ? "Could not switch auditing off" : "Could not switch auditing on", ex);
        }
        finally
        {
            AuditButton.IsEnabled = true;
            await RefreshAuditPolicyUiAsync();
        }
    }

    // ---- Temporary Session / Timed Allow Actions -------------------------------------------

    private void OnAskAllowSession(object sender, RoutedEventArgs e)
    {
        if (_askCurrent?.Path is not string path) return;
        if (!TryAllowForSession(path, _askCurrent.Name, duration: null)) return;
        _askQueued.Remove(path);
        _askCurrent = null;
        AfterDecision();
    }

    private void OnAskOpenTimedMenu(object sender, RoutedEventArgs e)
    {
        if (AskAllowTimedDropdownButton?.ContextMenu is { } menu)
        {
            menu.PlacementTarget = AskAllowTimedDropdownButton;
            menu.IsOpen = true;
        }
    }

    private void OnAskAllowTimedMinutes(object sender, RoutedEventArgs e)
    {
        if (_askCurrent?.Path is not string path) return;
        if (sender is System.Windows.Controls.MenuItem mi &&
            mi.Tag is string tag &&
            int.TryParse(tag, out int mins) &&
            mins > 0)
        {
            if (!TryAllowForSession(path, _askCurrent.Name, TimeSpan.FromMinutes(mins))) return;
            _askQueued.Remove(path);
            _askCurrent = null;
            AfterDecision();
        }
    }

    private void OnToastAllowSession(ProgramSummary s, TimeSpan? duration)
    {
        if (s.Path is not string path) return;
        TryAllowForSession(path, s.Name, duration);
        _askQueued.Remove(path);
        if (string.Equals(_askCurrent?.Path, path, StringComparison.OrdinalIgnoreCase))
        {
            _askCurrent = null;
        }
        AfterDecision();
    }

    private void OnAllowProgramTemporary(object sender, RoutedEventArgs e)
    {
        if (ProgramsGrid.SelectedItem is not ProgramRow row || string.IsNullOrEmpty(row.Path)) return;
        var duration = ParseMinutesTag(sender);
        if (TryAllowForSession(row.Path, row.Name, duration))
        {
            AfterDecision();
        }
    }

    private void OnAllowConnectionTemporary(object sender, RoutedEventArgs e)
    {
        if (ConnectionsGrid.SelectedItem is not ConnectionRow row || string.IsNullOrEmpty(row.Path)) return;
        var duration = ParseMinutesTag(sender);
        if (TryAllowForSession(row.Path, row.Program, duration))
        {
            AfterDecision();
        }
    }

    private static TimeSpan? ParseMinutesTag(object sender)
    {
        if (sender is System.Windows.Controls.MenuItem mi &&
            mi.Tag is string tag &&
            int.TryParse(tag, out int mins) &&
            mins > 0)
        {
            return TimeSpan.FromMinutes(mins);
        }
        return null;
    }

    private bool TryAllowForSession(string path, string name, TimeSpan? duration)
    {
        if (string.IsNullOrEmpty(path))
        {
            Info("This program's file path is unknown. Run SpectraNetworkManager as Administrator so Windows reveals it.");
            return false;
        }

        var existingRule = _rules.Find(path);
        if (existingRule?.Action == RuleAction.Block && !_isAdmin)
        {
            Info("Removing an existing Block rule needs Administrator rights.");
            return false;
        }

        if (StrictActive && !_isAdmin)
        {
            Info("Allowing a program in Strict Mode requires Administrator rights to add a temporary Windows Firewall rule.");
            return false;
        }

        try
        {
            if (existingRule?.Action == RuleAction.Block)
            {
                _enforcer.Unblock(path);
                _rules.Remove(path);
            }

            bool createdFwRule = false;
            if (StrictActive)
            {
                _enforcer.Allow(new AllowSpec(name, path, null));
                createdFwRule = true;
            }

            bool runningNow = ProcessResolver.IsExecutableAlive(path);
            _sessionAllows.Grant(path, name, duration, createdFwRule, isCurrentlyRunning: runningNow);
            _allowEnsured.Add(path);

            string summary = duration is { TotalMinutes: > 0 }
                ? $"⏳ Temporarily allowed {name} for {FormatDurationFriendly(duration.Value)}."
                : $"⏱ Allowed {name} for this session (auto-revokes ~2s after closing).";

            AddAlert(DateTimeOffset.Now, summary);
            ShowInAppToast(summary, "Amber", 4200);
            RefreshActiveSessionAllowsUi();
            EnsureSessionMonitorTimerState();
            return true;
        }
        catch (Exception ex)
        {
            Error("Could not grant temporary session permission", ex);
            return false;
        }
    }

    private static string FormatDurationFriendly(TimeSpan duration)
    {
        if (duration.TotalHours >= 1 && duration.Minutes == 0)
            return duration.TotalHours == 1 ? "1 hour" : $"{(int)duration.TotalHours} hours";
        return $"{(int)Math.Round(duration.TotalMinutes)} minutes";
    }

    // ---- Dedicated 1-Second Process-Exit & Timer Expiration Sweeper ------------------------

    private async Task SweepExpiredSessionAllowsAsync()
    {
        if (_sessionAllows.Count == 0)
        {
            EnsureSessionMonitorTimerState();
            return;
        }
        if (_sessionSweepBusy) return;
        _sessionSweepBusy = true;
        try
        {
            var currentEntries = _sessionAllows.Snapshot();
            var sessionPathsToCheck = currentEntries
                .Where(e => e.Mode == SessionAllowMode.UntilProcessExits)
                .Select(e => e.Path)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            // Cache-free live OS check scoped strictly to our active session-allow executables (< 0.5 ms total).
            var aliveSet = await Task.Run(() =>
            {
                var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var p in sessionPathsToCheck)
                {
                    if (ProcessResolver.IsExecutableAlive(p))
                        set.Add(p);
                }
                return set;
            });

            var expired = _sessionAllows.EvaluateExpirations(aliveSet, DateTimeOffset.UtcNow);

            if (expired.Count > 0)
            {
                foreach (var (entry, reason) in expired)
                {
                    await RevokeTemporaryFirewallRuleIfNeededAsync(entry);
                    if (StrictActive && entry.Mode == SessionAllowMode.Timed)
                    {
                        _ = TerminateConnectionsAsync(entry.Path);
                    }
                    ResetPromptTrackingFor(entry.Path);

                    string msg = $"⏱ Temporary allow ended for {entry.Name} ({reason}) — network access reverted.";
                    AddAlert(DateTimeOffset.Now, msg);
                    ShowInAppToast(msg, "Cyan", 4200);
                }

                RefreshProgramRows();
                _programsView?.Refresh();
                RefreshStrictHistoryView();
                TriggerFastStrictPollSoon();
            }

            RefreshActiveSessionAllowsUi();
            EnsureSessionMonitorTimerState();
        }
        catch
        {
            // Non-fatal background sweep safeguard
        }
        finally
        {
            _sessionSweepBusy = false;
        }
    }

    private async Task RevokeTemporaryFirewallRuleIfNeededAsync(SessionAllowEntry entry)
    {
        if (!entry.FirewallRuleCreated || !_isAdmin) return;

        // Only remove the firewall rule if the user did not subsequently grant a permanent Allow or Trust
        var standing = StandingOf(entry.Path);
        if (standing.Rule?.Action == RuleAction.Allow || standing.IsTrusted) return;

        try
        {
            await Task.Run(() => _enforcer.RemoveAllow(entry.Path));
        }
        catch
        {
            // Best effort
        }
    }

    private async void OnRevokeSingleSessionAllowClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string path) return;
        var removed = _sessionAllows.Revoke(path);
        if (removed is null) return;

        await RevokeTemporaryFirewallRuleIfNeededAsync(removed);
        ResetPromptTrackingFor(removed.Path);
        if (StrictActive)
        {
            _ = TerminateConnectionsAsync(removed.Path);
            TriggerFastStrictPollSoon();
        }

        string hint = StrictActive && AskMode?.IsChecked != true
            ? " (Tip: enable 'Ask about new programs' in Settings to see prompts)"
            : " — will prompt again on next connection.";
        string msg = $"✕ Revoked temporary allow for {removed.Name}{hint}";
        AddAlert(DateTimeOffset.Now, msg);
        ShowInAppToast(msg, "Magenta", 4200);
        RefreshActiveSessionAllowsUi();
        EnsureSessionMonitorTimerState();
        AfterDecision();
    }

    private async void OnRevokeAllSessionAllowsClick(object sender, RoutedEventArgs e)
    {
        await RevokeAllSessionAllowsAsync(removeFirewallRules: true);
        if (StrictActive) TriggerFastStrictPollSoon();
        ShowInAppToast("✕ Revoked all active temporary session allows — programs will prompt again.", "Magenta", 4200);
        AfterDecision();
    }

    private async Task RevokeAllSessionAllowsAsync(bool removeFirewallRules)
    {
        var removedList = _sessionAllows.RevokeAll();
        foreach (var entry in removedList)
        {
            if (removeFirewallRules)
            {
                await RevokeTemporaryFirewallRuleIfNeededAsync(entry);
                if (StrictActive) _ = TerminateConnectionsAsync(entry.Path);
            }
            ResetPromptTrackingFor(entry.Path);
        }
        RefreshActiveSessionAllowsUi();
        EnsureSessionMonitorTimerState();
    }

    private void RevokeAllSessionAllowsOnShutdown()
    {
        var removedList = _sessionAllows.RevokeAll();
        if (!_isAdmin || removedList.Count == 0) return;

        foreach (var entry in removedList)
        {
            if (!entry.FirewallRuleCreated) continue;
            var permanent = _rules.Find(entry.Path);
            if (permanent?.Action == RuleAction.Allow) continue;
            try { _enforcer.RemoveAllow(entry.Path); } catch { }
        }
    }

    private async Task RecoverOrphanedSessionAllowsAsync()
    {
        var orphaned = _sessionAllows.TakeOrphanedRecoveryPaths();
        if (orphaned.Count == 0 || !_isAdmin) return;

        int cleaned = 0;
        foreach (var path in orphaned)
        {
            var permanent = _rules.Find(path);
            if (permanent?.Action == RuleAction.Allow) continue;
            try
            {
                await Task.Run(() => _enforcer.RemoveAllow(path));
                cleaned++;
            }
            catch { }
        }

        if (cleaned > 0)
        {
            AddAlert(DateTimeOffset.Now, $"Startup recovery cleaned {cleaned} orphaned temporary session allow rule(s).");
        }
    }

    private void TriggerFastStrictPollSoon()
    {
        if (!StrictActive || !_isAdmin) return;
        _ = Task.Delay(1200).ContinueWith(_ =>
            Dispatcher.BeginInvoke(new Action(() => _ = PollBlockedAsync())),
            TaskScheduler.Default);
    }

    private void RefreshActiveSessionAllowsUi()
    {
        if (SessionAllowsCard is null) return;

        var now = DateTimeOffset.UtcNow;
        var items = _sessionAllows.Snapshot();
        ActiveSessionAllows.Clear();
        foreach (var e in items)
        {
            ActiveSessionAllows.Add(new SessionAllowRow(
                e.Name,
                e.Path,
                e.FormatModeLabel(now),
                e.GrantedAtUtc.ToLocalTime().ToString("HH:mm:ss")));
        }

        SessionAllowsCard.Visibility = items.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        if (SessionAllowsHeaderText is not null)
        {
            SessionAllowsHeaderText.Text = $"⏱ ACTIVE TEMPORARY ALLOWS ({items.Count})";
        }
    }
}
