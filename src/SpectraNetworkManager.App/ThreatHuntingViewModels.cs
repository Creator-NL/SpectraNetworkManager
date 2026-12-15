using System.ComponentModel;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;

namespace SpectraNetworkManager.Ui;

public sealed class BeaconAlertRow
{
    public BeaconingAlert Alert { get; }
    public string GeoSummary { get; }

    public BeaconAlertRow(BeaconingAlert alert, IpIntelligenceInfo? intel)
    {
        Alert = alert;
        GeoSummary = intel != null ? intel.ShortDisplay : "Public Internet";
    }

    public string Id => Alert.Id;
    public string ConfidenceBadge => Alert.ConfidenceBadge;
    public string ScoreDisplay => $"{Alert.ConfidenceScore:F0}/100";
    public string ProcessName => Alert.ProcessName;
    public string? ProcessPath => Alert.ProcessPath;
    public int ProcessId => Alert.ProcessId;
    public string RemoteIp => Alert.RemoteIp;
    public int RemotePort => Alert.RemotePort;
    public string EndpointDisplay => $"{Alert.RemoteIp}:{Alert.RemotePort}";
    public string Protocol => Alert.Protocol;
    public string HostOrSni => string.IsNullOrWhiteSpace(Alert.HostOrSni) ? "(raw IP)" : Alert.HostOrSni;
    public int SampleCount => Alert.SampleCount;
    public string IntervalSummary => Alert.IntervalSummary;
    public string LastSeenDisplay => Alert.LastSeenUtc.ToLocalTime().ToString("HH:mm:ss");
    public string Details => Alert.Details;
}

public sealed class DgaFindingRow
{
    public DgaFinding Finding { get; }

    public DgaFindingRow(DgaFinding finding)
    {
        Finding = finding;
    }

    public string TimeDisplay => Finding.TimeDisplay;
    public string VerdictBadge => Finding.VerdictBadge;
    public string ScoreDisplay => $"{Finding.Score:F0}/100";
    public string Domain => Finding.Domain;
    public string AnalyzedLabel => Finding.AnalyzedLabel;
    public string EntropyDisplay => $"{Finding.Entropy:F2}";
    public string VowelDisplay => $"{Finding.VowelRatio * 100:F0}%";
    public int MaxConsonantRun => Finding.MaxConsonantRun;
    public string ActionTaken => Finding.ActionTaken;
    public string ClientIp => string.IsNullOrWhiteSpace(Finding.ClientIp) ? "localhost" : Finding.ClientIp;
    public string ReasonSummary => Finding.ReasonSummary;
}

public sealed class GeoFenceRuleRow : INotifyPropertyChanged
{
    private readonly Action<GeoFenceRuleRow, bool> _onToggled;
    private readonly IpIntelligenceService _ipIntel;

    public GeoFenceRule Rule { get; }

    public GeoFenceRuleRow(GeoFenceRule rule, IpIntelligenceService ipIntel, Action<GeoFenceRuleRow, bool> onToggled)
    {
        Rule = rule;
        _ipIntel = ipIntel;
        _onToggled = onToggled;
    }

    public bool Enabled
    {
        get => Rule.Enabled;
        set
        {
            if (Rule.Enabled == value) return;
            Rule.Enabled = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Enabled)));
            _onToggled(this, value);
        }
    }

    public string RuleTypeBadge => Rule.RuleTypeBadge;
    public string TargetValue => Rule.TargetValue;
    public string DisplayName => string.IsNullOrWhiteSpace(Rule.DisplayName) ? Rule.TargetValue : Rule.DisplayName;
    public string ActionDisplay => Rule.ActionDisplay;
    public string CidrCount
    {
        get
        {
            if (Rule.Action == GeoFenceAction.Allow) return "Monitoring Allowlist";
            int n = Rule.ResolveCidrs(_ipIntel).Count;
            return n > 0 ? $"{n} CIDR range(s)" : "Dynamic lookup / CSV needed";
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed class GeoFenceHitRow
{
    public GeoFenceHit Hit { get; }

    public GeoFenceHitRow(GeoFenceHit hit)
    {
        Hit = hit;
    }

    public string TimeDisplay => Hit.TimeDisplay;
    public string OutcomeBadge => Hit.OutcomeBadge;
    public string ProcessName => Hit.ProcessName;
    public int ProcessId => Hit.ProcessId;
    public string RemoteIp => Hit.RemoteIp;
    public string EndpointDisplay => Hit.RemotePort > 0 ? $"{Hit.RemoteIp}:{Hit.RemotePort}" : Hit.RemoteIp;
    public string GeoDisplay => Hit.GeoDisplay;
    public string MatchedRuleName => Hit.MatchedRuleName;
}
