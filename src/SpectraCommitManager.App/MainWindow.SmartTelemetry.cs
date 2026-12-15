using System.Globalization;
using System.Windows;
using SpectraCommitManager.Core.Models;
using SpectraCommitManager.Core.Services;

namespace SpectraCommitManager.Desktop;

public sealed partial class MainWindow
{
    private bool _smartBridgeInitialized;
    private CancellationTokenSource? _focusPipeCts;
    private string _lastTrayTooltip = string.Empty;

    private void EnsureSmartFeaturesInitialized()
    {
        if (_smartBridgeInitialized) return;
        _smartBridgeInitialized = true;

        Activated += OnSmartWindowWoke;
        StateChanged += OnSmartWindowStateChanged;
        IsVisibleChanged += OnSmartWindowVisibleChanged;

        _focusPipeCts = new CancellationTokenSource();
        CancellationToken ct = _focusPipeCts.Token;
        _ = Task.Run(() => CommitFocusPipeBridge.RunServerLoopAsync(HandleFocusPipeCommandAsync, ct), ct);
    }

    private void DisposeSmartFeatures()
    {
        Activated -= OnSmartWindowWoke;
        StateChanged -= OnSmartWindowStateChanged;
        IsVisibleChanged -= OnSmartWindowVisibleChanged;

        try
        {
            _focusPipeCts?.Cancel();
            _focusPipeCts?.Dispose();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed during shutdown.
        }
        _focusPipeCts = null;
    }

    /// <summary>
    /// True only when the user can actually inspect the grids (visible, not minimized, and focused or showing an owned dialog).
    /// When false, core telemetry, LeakRadar, Observation baselines, PolicyEngine, and AlertBridge continue running seamlessly.
    /// </summary>
    private bool ShouldUpdateUiGrids() =>
        IsVisible &&
        WindowState != WindowState.Minimized &&
        (IsActive || OwnedWindows.Count > 0);

    private void OnSmartWindowWoke(object? sender, EventArgs e) => HandleWindowWakeIfNeeded();

    private void OnSmartWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState != WindowState.Minimized)
        {
            HandleWindowWakeIfNeeded();
        }
    }

    private void OnSmartWindowVisibleChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (IsVisible && WindowState != WindowState.Minimized)
        {
            HandleWindowWakeIfNeeded();
        }
    }

    private void HandleWindowWakeIfNeeded()
    {
        if (!IsLoaded || !ShouldUpdateUiGrids()) return;

        bool woke = _vm.SyncPendingUiIfNeeded(
            ProcessFilterBox.Text,
            TreeGroupingCheck.IsChecked == true,
            out int bgSamples,
            out int discovered);

        if (!woke) return;

        if (discovered > 0)
        {
            RefreshDietProfileCombo(null);
        }

        if (bgSamples > 0)
        {
            StatusFooterText.Text = string.Create(
                CultureInfo.InvariantCulture,
                $"👁️ UI woke up — synced {bgSamples} background sample(s) (Commit {_vm.LastSystemSummary.CommitUsedPercent:F0}%).");
        }

        if ((DateTime.UtcNow - _vm.LastCollectionUtc).TotalSeconds >= 2.0)
        {
            _ = RefreshLiveAsync(forceUiUpdate: true);
        }
    }

    private void UpdateTrayTooltipCompact()
    {
        if (_trayIcon is null) return;
        CommitSystemSummary sys = _vm.LastSystemSummary;
        int alerts = _vm.ActiveLeakAlertCount;

        // NotifyIcon.Text limit is 63 chars on older Windows shells / WinForms validation.
        string text = alerts > 0
            ? string.Create(CultureInfo.InvariantCulture, $"SpectraCommitManager • Commit {sys.CommitUsedPercent:F0}% • {alerts} Leak Alert(s)")
            : string.Create(CultureInfo.InvariantCulture, $"SpectraCommitManager • Commit {sys.CommitUsedPercent:F0}% • Monitoring");

        if (text.Length > 63) text = text[..63];
        if (!string.Equals(text, _lastTrayTooltip, StringComparison.Ordinal))
        {
            _trayIcon.Text = text;
            _lastTrayTooltip = text;
        }
    }

    private Task HandleFocusPipeCommandAsync(CommitFocusCommand cmd)
    {
        return Dispatcher.InvokeAsync(async () =>
        {
            RestoreFromTray();
            HandleWindowWakeIfNeeded();

            if (cmd.Action == CommitFocusAction.InspectPid && cmd.Pid > 0)
            {
                MainTabs.SelectedIndex = 2; // Commit X-Ray tab
                await RunXRayOnPidAsync(cmd.Pid, "SysMon Inspect");
            }
            else if (cmd.Action == CommitFocusAction.FilterProcess && !string.IsNullOrWhiteSpace(cmd.ProcessName))
            {
                ProcessFilterBox.Text = cmd.ProcessName;
                MainTabs.SelectedIndex = 1; // Process & Child Tree tab
                await RefreshLiveAsync(forceUiUpdate: true);
            }
            else
            {
                await RefreshLiveAsync(forceUiUpdate: true);
            }
        }).Task.Unwrap();
    }
}
