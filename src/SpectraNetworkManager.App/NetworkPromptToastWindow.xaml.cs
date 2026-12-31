using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Ui;

public partial class NetworkPromptToastWindow : Window
{
    private ProgramSummary? _currentProgram;
    private ProgramStanding? _currentStanding;
    private SentinelDecisionRecord? _currentSentinelDecision;
    private string? _currentWhoisIp;
    private IpWhoisResult? _currentWhoisResult;
    private string? _currentReverseDns;

    public event Action<ProgramSummary>? AllowRequested;
    public event Action<ProgramSummary, TimeSpan?>? AllowSessionRequested;
    public event Action<ProgramSummary>? BlockRequested;
    public event Action<ProgramSummary>? TrustRequested;
    public event Action<ProgramSummary>? LaterRequested;
    public event Action<ProgramSummary>? InspectRequested;
    public event Action<ProgramSummary>? InvestigateAiRequested;
    public event Action<string, IpWhoisResult?, string?>? WhoisDetailsRequested;

    public event Action<SentinelDecisionRecord>? SentinelAllowAndTrustRequested;
    public event Action<SentinelDecisionRecord>? SentinelQuarantineOrBlockRequested;
    public event Action<SentinelDecisionRecord>? SentinelDismissRequested;
    public event Action<SentinelDecisionRecord>? SentinelInspectRequested;
    public event Action<SentinelDecisionRecord>? SentinelInvestigateAiRequested;

    public NetworkPromptToastWindow()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        SourceInitialized += OnSourceInitialized;
        SizeChanged += (_, _) => Reposition();
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var handle = new WindowInteropHelper(this).Handle;
        NativeMethods.SetNoActivate(handle);
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        Reposition();
    }

    public void Reposition()
    {
        var workArea = SystemParameters.WorkArea;
        Left = Math.Max(0, workArea.Right - ActualWidth - 16);
        Top = Math.Max(0, workArea.Bottom - ActualHeight - 16);
    }

    public void DisplayPrompt(
        ProgramSummary program,
        ProgramStanding standing,
        string destination,
        int queueCount,
        string? whoisSummary = null,
        string? whoisIp = null,
        IpWhoisResult? whoisResult = null,
        string? reverseDns = null)
    {
        _currentSentinelDecision = null;
        _currentProgram = program;
        _currentStanding = standing;
        _currentWhoisIp = whoisIp;
        _currentWhoisResult = whoisResult;
        _currentReverseDns = reverseDns;

        HeaderTitleText.Text = "NETWORK PROMPT";
        Field1LabelText.Text = "Destination: ";
        Field2LabelText.Text = "Signer: ";
        AllowButton.Content = "🛡️ Allow";
        BlockButton.Content = "🚫 Block";
        SessionAllowSplitBorder.Visibility = Visibility.Visible;

        ProgramNameText.Text = program.Name;
        ProgramPathText.Text = program.Path ?? "(Unknown path)";
        DestinationText.Text = string.IsNullOrWhiteSpace(destination) ? "(No internet connection right now)" : destination;

        if (!string.IsNullOrWhiteSpace(whoisSummary))
        {
            WhoisText.Text = whoisSummary;
            WhoisDetailsButton.Visibility = !string.IsNullOrWhiteSpace(whoisIp) ? Visibility.Visible : Visibility.Collapsed;
            WhoisRow.Visibility = Visibility.Visible;
        }
        else
        {
            WhoisRow.Visibility = Visibility.Collapsed;
            WhoisDetailsButton.Visibility = Visibility.Collapsed;
        }

        string signerDesc = standing.Signature?.Describe() ?? "Unknown / Not signed";
        SignerText.Text = signerDesc;

        bool isAlarming = standing.Signature is { IsAlarming: true };
        WarningText.Text = "⚠️ WARNING: Digital signature is not valid!";
        WarningText.Visibility = isAlarming ? Visibility.Visible : Visibility.Collapsed;

        if (queueCount > 0)
        {
            QueueText.Text = $"+{queueCount} waiting";
            QueueBadge.Visibility = Visibility.Visible;
        }
        else
        {
            QueueBadge.Visibility = Visibility.Collapsed;
        }

        bool canTrust = standing.Signature is { Status: SignatureStatus.Valid, Publisher: not null } && !standing.PublisherTrusted;
        if (canTrust)
        {
            TrustButton.Content = $"Trust {standing.Signature!.Publisher}";
            TrustButton.Visibility = Visibility.Visible;
        }
        else
        {
            TrustButton.Visibility = Visibility.Collapsed;
        }

        if (Visibility != Visibility.Visible)
        {
            Show();
        }
        Reposition();
    }

    public void UpdateWhois(string programKey, string whoisSummary, IpWhoisResult? details = null, string? reverseDns = null)
    {
        if (_currentProgram == null || _currentSentinelDecision != null) return;
        if (!string.Equals(_currentProgram.Key, programKey, StringComparison.OrdinalIgnoreCase)) return;

        _currentWhoisResult = details ?? _currentWhoisResult;
        if (!string.IsNullOrWhiteSpace(reverseDns))
            _currentReverseDns = reverseDns;

        WhoisText.Text = whoisSummary;
        WhoisDetailsButton.Visibility = !string.IsNullOrWhiteSpace(_currentWhoisIp) ? Visibility.Visible : Visibility.Collapsed;
        WhoisRow.Visibility = Visibility.Visible;
        Reposition();
    }

    public void DisplaySentinelPrompt(SentinelDecisionRecord decision, int queueCount)
    {
        ArgumentNullException.ThrowIfNull(decision);
        _currentProgram = null;
        _currentStanding = null;
        _currentWhoisIp = null;
        _currentWhoisResult = null;
        _currentReverseDns = null;
        WhoisRow.Visibility = Visibility.Collapsed;
        WhoisDetailsButton.Visibility = Visibility.Collapsed;
        _currentSentinelDecision = decision;

        HeaderTitleText.Text = decision.ActionTaken switch
        {
            SentinelActionKind.SuspendFirstAndAsk => "SUSPENDED FIRST — SENTINEL GUARD",
            SentinelActionKind.QuarantineAndFreeze => "CRITICAL THREAT — FROZEN & QUARANTINED",
            _ => "AUTONOMOUS SENTINEL QUESTION"
        };

        Field1LabelText.Text = "Risk & Tier: ";
        Field2LabelText.Text = "Context: ";

        ProgramNameText.Text = $"{decision.ProcessName} (PID {decision.Pid})";
        ProgramPathText.Text = decision.ExecutablePath ?? decision.CommandLine ?? "(Unknown path)";
        DestinationText.Text = $"Risk {decision.FinalRiskScore}/100 • {decision.ModelChainDisplay} • {decision.DelayedBadge}";
        SignerText.Text = !string.IsNullOrWhiteSpace(decision.QuestionForUser)
            ? decision.QuestionForUser
            : decision.Summary;

        if (decision.MemorySnapshot is { IsSuspiciousMemory: true } mem)
        {
            WarningText.Text = $"⚠️ Memory X-Ray: {mem.FormatSummary()}";
            WarningText.Visibility = Visibility.Visible;
        }
        else if (decision.EvidenceFlags.Count > 0)
        {
            WarningText.Text = $"⚠️ Flags: {string.Join(", ", decision.EvidenceFlags.Take(5))}";
            WarningText.Visibility = Visibility.Visible;
        }
        else
        {
            WarningText.Visibility = Visibility.Collapsed;
        }

        if (queueCount > 0)
        {
            QueueText.Text = $"+{queueCount} waiting";
            QueueBadge.Visibility = Visibility.Visible;
        }
        else
        {
            QueueBadge.Visibility = Visibility.Collapsed;
        }

        TrustButton.Visibility = Visibility.Collapsed;
        SessionAllowSplitBorder.Visibility = Visibility.Collapsed;
        AllowButton.Content = decision.ActionTaken is SentinelActionKind.SuspendFirstAndAsk or SentinelActionKind.QuarantineAndFreeze
            ? "▶ Resume & Trust"
            : "✔ Allow & Trust";
        BlockButton.Content = decision.ActionTaken == SentinelActionKind.QuarantineAndFreeze
            ? "Keep Quarantined"
            : "🔒 Freeze & Quarantine";

        if (Visibility != Visibility.Visible)
        {
            Show();
        }
        Reposition();
    }

    private void OnAllowClick(object sender, RoutedEventArgs e)
    {
        if (_currentSentinelDecision != null)
        {
            var dec = _currentSentinelDecision;
            _currentSentinelDecision = null;
            SentinelAllowAndTrustRequested?.Invoke(dec);
            return;
        }
        if (_currentProgram != null)
        {
            AllowRequested?.Invoke(_currentProgram);
        }
    }

    private void OnAllowSessionClick(object sender, RoutedEventArgs e)
    {
        if (_currentProgram != null && _currentSentinelDecision == null)
        {
            AllowSessionRequested?.Invoke(_currentProgram, null);
        }
    }

    private void OnOpenTimedMenuClick(object sender, RoutedEventArgs e)
    {
        if (AllowTimedMenuButton.ContextMenu is { } menu)
        {
            menu.PlacementTarget = AllowTimedMenuButton;
            menu.IsOpen = true;
        }
    }

    private void OnAllowTimedMinutesClick(object sender, RoutedEventArgs e)
    {
        if (_currentProgram == null || _currentSentinelDecision != null) return;
        if (sender is System.Windows.Controls.MenuItem mi &&
            mi.Tag is string tag &&
            int.TryParse(tag, out int mins) &&
            mins > 0)
        {
            AllowSessionRequested?.Invoke(_currentProgram, TimeSpan.FromMinutes(mins));
        }
    }

    private void OnBlockClick(object sender, RoutedEventArgs e)
    {
        if (_currentSentinelDecision != null)
        {
            var dec = _currentSentinelDecision;
            _currentSentinelDecision = null;
            SentinelQuarantineOrBlockRequested?.Invoke(dec);
            return;
        }
        if (_currentProgram != null)
        {
            BlockRequested?.Invoke(_currentProgram);
        }
    }

    private void OnTrustClick(object sender, RoutedEventArgs e)
    {
        if (_currentSentinelDecision != null)
        {
            var dec = _currentSentinelDecision;
            _currentSentinelDecision = null;
            SentinelAllowAndTrustRequested?.Invoke(dec);
            return;
        }
        if (_currentProgram != null)
        {
            TrustRequested?.Invoke(_currentProgram);
        }
    }

    private void OnLaterClick(object sender, RoutedEventArgs e)
    {
        if (_currentSentinelDecision != null)
        {
            var dec = _currentSentinelDecision;
            _currentSentinelDecision = null;
            SentinelDismissRequested?.Invoke(dec);
            return;
        }
        if (_currentProgram != null)
        {
            LaterRequested?.Invoke(_currentProgram);
        }
    }

    private void OnWhoisDetailsClick(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentWhoisIp)) return;
        WhoisDetailsRequested?.Invoke(_currentWhoisIp, _currentWhoisResult, _currentReverseDns);
    }

    private void OnInvestigateAiClick(object sender, RoutedEventArgs e)
    {
        if (_currentSentinelDecision != null)
        {
            SentinelInvestigateAiRequested?.Invoke(_currentSentinelDecision);
            return;
        }
        if (_currentProgram != null)
        {
            InvestigateAiRequested?.Invoke(_currentProgram);
        }
    }

    private void OnPromptMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            if (_currentSentinelDecision != null)
            {
                e.Handled = true;
                SentinelInspectRequested?.Invoke(_currentSentinelDecision);
                return;
            }
            if (_currentProgram != null)
            {
                e.Handled = true;
                InspectRequested?.Invoke(_currentProgram);
            }
        }
    }
}
