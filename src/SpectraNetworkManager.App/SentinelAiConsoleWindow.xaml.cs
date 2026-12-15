using System.Text;
using System.Windows;
using System.Windows.Threading;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Platform.Windows.Security;

namespace SpectraNetworkManager.Ui;

/// <summary>
/// Shared formatting and filtering helper used by both the embedded Sentinel AI Thinking Console
/// and the pop-out <see cref="SentinelAiConsoleWindow"/> so output remains identical and DRY.
/// </summary>
public static class SentinelAiConsoleFormatter
{
    public const int MaxConsoleTextChars = 120_000;

    public static bool ShouldDisplay(SentinelConsoleEntry entry, bool includeZeroVramSkips) =>
        includeZeroVramSkips || entry.Category != SentinelConsoleCategory.FastPathSkip;

    public static string FormatEntry(SentinelConsoleEntry entry, bool includeRawPromptAndJson)
    {
        var sb = new StringBuilder();
        string ts = entry.TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
        string badge = entry.Category switch
        {
            SentinelConsoleCategory.FastPathSkip => "⏭️ ZERO-VRAM SKIP",
            SentinelConsoleCategory.AiWake => entry.Tier == SentinelTier.DeepSpecialist14B ? "⚡ WAKE 14B GPU" : "⚡ WAKE 1B GPU",
            SentinelConsoleCategory.AiThinking1B => "🧠 1B GATEKEEPER",
            SentinelConsoleCategory.AiThinking14B => "🧠 14B BIG BROTHER",
            SentinelConsoleCategory.Decision => "✅ DECISION",
            SentinelConsoleCategory.ModelLifecycle => "🛏️ VRAM LIFECYCLE",
            SentinelConsoleCategory.WarningOrError => "⚠️ AI NOTICE",
            _ => entry.Category.ToString()
        };

        string worked = entry.ElapsedSeconds.HasValue
            ? $"  •  Worked for {entry.ElapsedSeconds.Value:F1}s"
            : string.Empty;
        string model = !string.IsNullOrWhiteSpace(entry.ModelName)
            ? $"  •  [{entry.ModelName}]"
            : string.Empty;

        sb.AppendLine($"[{ts}] {badge}{worked}{model}");
        sb.AppendLine($"  {entry.Headline}");

        if (!string.IsNullOrWhiteSpace(entry.ThoughtProcess))
        {
            foreach (var line in entry.ThoughtProcess.Split('\n'))
                sb.AppendLine($"    {line.TrimEnd()}");
        }

        if (includeRawPromptAndJson)
        {
            if (!string.IsNullOrWhiteSpace(entry.RawPrompt))
            {
                sb.AppendLine("  --- RAW PROMPT SENT TO MODEL ---");
                foreach (var line in entry.RawPrompt.Split('\n'))
                    sb.AppendLine($"    {line.TrimEnd()}");
            }
            if (!string.IsNullOrWhiteSpace(entry.RawResponse))
            {
                sb.AppendLine("  --- RAW MODEL JSON RESPONSE ---");
                foreach (var line in entry.RawResponse.Split('\n'))
                    sb.AppendLine($"    {line.TrimEnd()}");
            }
        }

        sb.AppendLine("--------------------------------------------------------------------------------");
        return sb.ToString();
    }

    public static string BuildReplayText(
        IEnumerable<SentinelConsoleEntry> entries,
        bool includeZeroVramSkips,
        bool includeRawPromptAndJson)
    {
        var sb = new StringBuilder();
        foreach (var e in entries)
        {
            if (!ShouldDisplay(e, includeZeroVramSkips))
                continue;
            sb.Append(FormatEntry(e, includeRawPromptAndJson));
        }

        if (sb.Length == 0)
        {
            return "Waiting for live Sentinel AI activity...\n" +
                   "When Spectra Sentinel wakes the 1B Gatekeeper or 14B Big Brother model, every trigger reason,\n" +
                   "GPU duration ('Worked for X.Xs'), thought process, and VRAM sleep transition streams here in real time.\n" +
                   "--------------------------------------------------------------------------------\n";
        }

        if (sb.Length > MaxConsoleTextChars)
            return sb.ToString(sb.Length - MaxConsoleTextChars, MaxConsoleTextChars);
        return sb.ToString();
    }

    public static void AppendFormattedText(System.Windows.Controls.TextBox box, string block, bool autoScroll)
    {
        if (box.Text.Length + block.Length > MaxConsoleTextChars)
        {
            int trimChars = Math.Max(block.Length, box.Text.Length / 3);
            box.Text = trimChars < box.Text.Length ? box.Text[trimChars..] : string.Empty;
        }
        box.AppendText(block);
        if (autoScroll)
            box.ScrollToEnd();
    }

    public static string FormatVramStatus(SentinelStatusSnapshot status, SentinelAiRouter router)
    {
        if (!status.IsRunning)
            return "VRAM: Sentinel stopped";

        if (router.IsModelSleeping)
            return status.SleepTimeoutMinutes > 0
                ? $"VRAM: 😴 Idle Sleep (0 MB Sentinel VRAM • auto-unload {status.SleepTimeoutMinutes}m)"
                : "VRAM: 😴 Idle (0 MB Sentinel VRAM)";

        string activeModel = !string.IsNullOrWhiteSpace(router.LastActiveModel)
            ? router.LastActiveModel
            : (!string.IsNullOrWhiteSpace(status.LoadedServerModel) ? status.LoadedServerModel : "Active Model");

        var remaining = router.GetRemainingIdleTime(DateTimeOffset.UtcNow, status.SleepTimeoutMinutes);
        string countdown = remaining.HasValue
            ? $"sleep in {(int)remaining.Value.TotalMinutes}m {remaining.Value.Seconds:D2}s"
            : "auto-sleep off";
        return $"VRAM: ⚡ {activeModel} ({countdown})";
    }
}

/// <summary>
/// Pop-out 100% transparent live AI Thinking &amp; Decision Console window for Spectra Sentinel.
/// </summary>
public partial class SentinelAiConsoleWindow : Window
{
    private readonly SentinelCoordinator _coordinator;
    private readonly DispatcherTimer _vramTimer;

    public SentinelAiConsoleWindow(SentinelCoordinator coordinator)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        InitializeComponent();

        _vramTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _vramTimer.Tick += (_, _) => UpdateVramBanner();

        _coordinator.ConsoleTraceEmitted += OnConsoleTraceEmitted;
        Loaded += (_, _) =>
        {
            ReplayHistory();
            UpdateVramBanner();
            _vramTimer.Start();
        };
        Closed += (_, _) =>
        {
            _vramTimer.Stop();
            _coordinator.ConsoleTraceEmitted -= OnConsoleTraceEmitted;
        };
    }

    private void OnConsoleTraceEmitted(SentinelConsoleEntry entry)
    {
        if (!Dispatcher.CheckAccess())
        {
            _ = Dispatcher.BeginInvoke(new Action<SentinelConsoleEntry>(OnConsoleTraceEmitted), entry);
            return;
        }

        if (!SentinelAiConsoleFormatter.ShouldDisplay(entry, ShowSkipsCheck.IsChecked == true))
            return;

        string formatted = SentinelAiConsoleFormatter.FormatEntry(entry, ShowRawCheck.IsChecked == true);
        SentinelAiConsoleFormatter.AppendFormattedText(ConsoleOutputBox, formatted, AutoScrollCheck.IsChecked == true);
        UpdateVramBanner();
    }

    private void ReplayHistory()
    {
        var history = _coordinator.GetRecentConsoleTraces(250);
        ConsoleOutputBox.Text = SentinelAiConsoleFormatter.BuildReplayText(
            history,
            ShowSkipsCheck.IsChecked == true,
            ShowRawCheck.IsChecked == true);
        if (AutoScrollCheck.IsChecked == true)
            ConsoleOutputBox.ScrollToEnd();
    }

    private void UpdateVramBanner()
    {
        var snap = _coordinator.GetStatusSnapshot();
        ConsoleVramStatusText.Text = SentinelAiConsoleFormatter.FormatVramStatus(snap, _coordinator.AiRouter);
    }

    private void OnFilterChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        ReplayHistory();
    }

    private async void OnSleepGpuClick(object sender, RoutedEventArgs e)
    {
        bool ok = await _coordinator.AiRouter.ForceSleepNowAsync();
        UpdateVramBanner();
        if (!ok)
            ConsoleVramStatusText.Text = "VRAM: SpectraGravity offline or already unloaded";
    }

    private void OnCopyClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!string.IsNullOrEmpty(ConsoleOutputBox.Text))
                System.Windows.Clipboard.SetText(ConsoleOutputBox.Text);
        }
        catch { }
    }

    private void OnClearClick(object sender, RoutedEventArgs e)
    {
        ConsoleOutputBox.Clear();
    }
}
