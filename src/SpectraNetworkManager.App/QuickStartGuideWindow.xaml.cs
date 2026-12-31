using System.Windows;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Ui;

public partial class QuickStartGuideWindow : Window
{
    private readonly bool _suppressModeEvents;

    public SentinelProtectionMode ChosenSentinelMode { get; private set; }
    public bool ChosenAutoStart { get; private set; }
    public bool DontShowAgain { get; private set; }
    public bool ModeApplyRequested { get; private set; }
    public string? NavigateSectionKey { get; private set; }
    public bool OpenTourAfterClose { get; private set; }

    public QuickStartGuideWindow(
        SentinelProtectionMode currentMode,
        bool currentAutoStart,
        bool currentDontShowAgain,
        bool isAutomaticStartupPopup = false)
    {
        _suppressModeEvents = true;
        InitializeComponent();

        ChosenSentinelMode = currentMode;
        ChosenAutoStart = currentMode != SentinelProtectionMode.Off ? (currentAutoStart || true) : false;
        // Default "Never show automatically on startup" to checked during first-run popup so clicking Apply & Continue remembers it
        bool initialDontShow = isAutomaticStartupPopup ? true : currentDontShowAgain;
        DontShowAgain = initialDontShow;

        CurrentStatusPill.Text = currentMode switch
        {
            SentinelProtectionMode.Off => "Sentinel: OFF (Safe Default)",
            SentinelProtectionMode.MonitorOnly => "Sentinel Active: 👁️ View Only",
            SentinelProtectionMode.Learning => "Sentinel Active: 🧠 Learn Mode",
            SentinelProtectionMode.AskMode => "Sentinel Active: ❓ Ask Mode",
            SentinelProtectionMode.AssistedGuardian => "Sentinel Active: 🛡️ Assisted Guardian",
            SentinelProtectionMode.Autonomous => "Sentinel Active: 🤖 Autonomous",
            _ => $"Sentinel Active: {currentMode}"
        };

        QsSentinelOffRadio.IsChecked = false;
        switch (currentMode)
        {
            case SentinelProtectionMode.Off:
                QsSentinelOffRadio.IsChecked = true;
                break;
            case SentinelProtectionMode.MonitorOnly:
                QsSentinelViewRadio.IsChecked = true;
                break;
            case SentinelProtectionMode.Learning:
                QsSentinelLearnRadio.IsChecked = true;
                break;
            case SentinelProtectionMode.AskMode:
                QsSentinelAskRadio.IsChecked = true;
                break;
            default:
                // AssistedGuardian or Autonomous already active: keep unchecked so Apply preserves active advanced mode unless changed
                break;
        }

        QsAutoStartCheck.IsChecked = currentMode != SentinelProtectionMode.Off ? currentAutoStart : false;
        DontShowAgainCheck.IsChecked = initialDontShow;
        _suppressModeEvents = false;
    }

    private void OnSentinelModeRadioChecked(object sender, RoutedEventArgs e)
    {
        if (_suppressModeEvents || QsAutoStartCheck == null) return;

        // Automatically enable AutoStart when picking an active mode so user's choice is remembered on next launch / admin switch
        if (QsSentinelOffRadio.IsChecked == true)
        {
            QsAutoStartCheck.IsChecked = false;
        }
        else if (QsSentinelViewRadio.IsChecked == true ||
                 QsSentinelLearnRadio.IsChecked == true ||
                 QsSentinelAskRadio.IsChecked == true)
        {
            QsAutoStartCheck.IsChecked = true;
        }
    }

    private void CaptureSelections()
    {
        if (QsSentinelViewRadio.IsChecked == true) ChosenSentinelMode = SentinelProtectionMode.MonitorOnly;
        else if (QsSentinelLearnRadio.IsChecked == true) ChosenSentinelMode = SentinelProtectionMode.Learning;
        else if (QsSentinelAskRadio.IsChecked == true) ChosenSentinelMode = SentinelProtectionMode.AskMode;
        else if (QsSentinelOffRadio.IsChecked == true) ChosenSentinelMode = SentinelProtectionMode.Off;

        ChosenAutoStart = QsAutoStartCheck.IsChecked == true && ChosenSentinelMode != SentinelProtectionMode.Off;
        DontShowAgain = DontShowAgainCheck.IsChecked == true;
        ModeApplyRequested = true;
    }

    private void OnApplyAndCloseClick(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        DialogResult = true;
        Close();
    }

    private void OnOpenTourClick(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        OpenTourAfterClose = true;
        DialogResult = true;
        Close();
    }

    private void OnJumpConnections(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "Connections";
        DialogResult = true;
        Close();
    }

    private void OnJumpDns(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "Dns";
        DialogResult = true;
        Close();
    }

    private void OnJumpControlledInstall(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "ControlledInstall";
        DialogResult = true;
        Close();
    }

    private void OnJumpControlledUninstall(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "ControlledUninstall";
        DialogResult = true;
        Close();
    }

    private void OnJumpBrowserGuard(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "BrowserGuard";
        DialogResult = true;
        Close();
    }

    private void OnJumpSentinel(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "Sentinel";
        DialogResult = true;
        Close();
    }

    private void OnJumpLearnedKnowledge(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "LearnedKnowledge";
        DialogResult = true;
        Close();
    }

    private void OnJumpSysMon(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "SysMon";
        DialogResult = true;
        Close();
    }

    private void OnJumpQuarantine(object sender, RoutedEventArgs e)
    {
        CaptureSelections();
        NavigateSectionKey = "Quarantine";
        DialogResult = true;
        Close();
    }

    protected override void OnClosing(System.ComponentModel.CancelEventArgs e)
    {
        DontShowAgain = DontShowAgainCheck.IsChecked == true;
        base.OnClosing(e);
    }
}
