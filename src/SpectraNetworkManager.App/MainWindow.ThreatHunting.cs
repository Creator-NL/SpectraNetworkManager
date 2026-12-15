using System.Collections.ObjectModel;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Hunting;
using SpectraNetworkManager.Platform.Windows;
using SpectraNetworkManager.Platform.Windows.Hunting;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Ui;

public partial class MainWindow
{
    private ThreatHuntingManager _threatHunting = null!;
    private readonly IpEnrichmentClient _ipEnricher = new();
    private readonly Dictionary<string, (DateTimeOffset LastSeenUtc, DateTimeOffset LastForwardedUtc)> _forwardedBeaconTriggers = new(StringComparer.OrdinalIgnoreCase);
    private bool _suppressHuntUiEvents;

    public ObservableCollection<BeaconAlertRow> BeaconAlerts { get; } = new();
    public ObservableCollection<DgaFindingRow> DgaFindings { get; } = new();
    public ObservableCollection<GeoFenceRuleRow> GeoRules { get; } = new();
    public ObservableCollection<GeoFenceHitRow> GeoHits { get; } = new();

    private void InitThreatHunting()
    {
        _threatHunting = new ThreatHuntingManager(_ipIntel);
        _sink.DomainThreatHook = (domain, clientIp, isExplicitAllow) =>
            _threatHunting.EvaluateDnsDomain(domain, clientIp, isExplicitAllow);

        _threatHunting.DgaAlertRaised += finding =>
        {
            _sentinelCoordinator?.EnqueueTrigger(new SentinelTriggerEvent
            {
                ObservedAtUtc = finding.DetectedAtUtc,
                TriggerKind = SentinelTriggerKind.DgaDns,
                Pid = 0,
                ProcessName = "DNS Client",
                DomainOrSni = finding.Domain,
                DeterministicFloorScore = finding.Verdict == DgaVerdict.HighConfidenceDga ? 75 : 55,
                ExtraSummary = $"DGA DNS query '{finding.Domain}' (Score {finding.Score:F0}, H={finding.Entropy:F2})"
            });

            Dispatcher.BeginInvoke(new Action(() =>
            {
                string prefix = finding.ActionTaken.Contains("Block", StringComparison.OrdinalIgnoreCase)
                    ? "🚫 DGA AUTO-BLOCKED"
                    : "🔤 DGA ALERT";
                AddAlert(DateTimeOffset.Now, $"{prefix}: {finding.Domain} (Score {finding.Score:F0}, H={finding.Entropy:F2})");
                if (finding.Verdict == DgaVerdict.HighConfidenceDga)
                {
                    PlayPromptSoundIfEnabled();
                }
                if (ThreatHuntingTab?.IsChecked == true)
                {
                    RefreshThreatHuntingUi();
                }
            }));
        };

        _threatHunting.GeoAlertRaised += hit =>
        {
            _sentinelCoordinator?.EnqueueTrigger(new SentinelTriggerEvent
            {
                ObservedAtUtc = hit.DetectedAtUtc,
                TriggerKind = SentinelTriggerKind.GeoFenceHit,
                Pid = hit.ProcessId,
                ProcessName = hit.ProcessName,
                RemoteEndpoint = $"{hit.RemoteIp}:{hit.RemotePort}",
                DeterministicFloorScore = hit.Action == GeoFenceAction.Block ? 72 : 55,
                ExtraSummary = $"Geo-Fence trigger ({hit.MatchedRuleName}): {hit.RemoteIp}:{hit.RemotePort} [{hit.GeoDisplay}]"
            });

            Dispatcher.BeginInvoke(new Action(() =>
            {
                AddAlert(DateTimeOffset.Now, $"🌍 GEO-FENCE ({hit.MatchedRuleName}): {hit.ProcessName} -> {hit.RemoteIp} [{hit.GeoDisplay}]");
                if (hit.Action == GeoFenceAction.Block)
                {
                    PlayPromptSoundIfEnabled();
                }
                if (ThreatHuntingTab?.IsChecked == true)
                {
                    RefreshThreatHuntingUi();
                }
            }));
        };

        _suppressHuntUiEvents = true;
        try
        {
            HuntBeaconMinSamplesCombo.ItemsSource = new[] { 4, 5, 8, 12 };
            HuntBeaconMinSamplesCombo.SelectedItem = HuntBeaconMinSamplesCombo.Items.Contains(_threatHunting.Settings.BeaconingMinSamples)
                ? _threatHunting.Settings.BeaconingMinSamples
                : 5;

            HuntBeaconJitterCombo.ItemsSource = new[] { "10%", "15%", "22%", "35%" };
            HuntBeaconJitterCombo.SelectedItem = $"{_threatHunting.Settings.BeaconingMaxJitterPercent:F0}%";
            if (HuntBeaconJitterCombo.SelectedItem == null) HuntBeaconJitterCombo.SelectedIndex = 2;

            HuntDgaThresholdCombo.ItemsSource = new[] { 60, 72, 80, 88 };
            HuntDgaThresholdCombo.SelectedItem = HuntDgaThresholdCombo.Items.Contains(_threatHunting.Settings.DgaScoreThreshold)
                ? _threatHunting.Settings.DgaScoreThreshold
                : 72;

            SyncHuntCheckBoxesFromSettings();
        }
        finally
        {
            _suppressHuntUiEvents = false;
        }
    }

    private void SyncHuntCheckBoxesFromSettings()
    {
        if (HuntBeaconEnableCheck == null) return;
        var s = _threatHunting.Settings;
        HuntBeaconEnableCheck.IsChecked = s.BeaconingDetectorEnabled;
        HuntDgaEnableCheck.IsChecked = s.DgaDetectorEnabled;
        HuntDgaAutoBlockCheck.IsChecked = s.DgaAutoBlockEnabled;
        HuntGeoEnableCheck.IsChecked = s.GeoFencingEnabled;
    }

    private void RecordHuntingTelemetryFromConnections(IReadOnlyList<ConnectionView> opened, IReadOnlyList<ConnectionView> allCurrent, DateTimeOffset timeUtc)
    {
        if (_threatHunting == null || !IsMinimalThreatHuntingActive) return;

        bool beaconOn = _threatHunting.Settings.BeaconingDetectorEnabled;
        bool geoOn = _threatHunting.Settings.GeoFencingEnabled;
        if (!beaconOn && !geoOn) return;

        foreach (var v in opened)
        {
            if (IsNoise(v) || v.Connection.Remote?.Address is not { } remAddr) continue;

            string procName = v.Process?.Name ?? "unknown";
            string? procPath = v.Process?.Path;
            int pid = v.Connection.ProcessId;

            if (beaconOn)
            {
                bool trustedSig = false;
                if (!string.IsNullOrWhiteSpace(procPath))
                {
                    var sig = _signatures.TryGet(procPath);
                    trustedSig = sig is { Status: SignatureStatus.Valid } &&
                                 (ProtectedPrograms.IsProtected(procPath, sig, out _) ||
                                  SpectraNetworkManager.Core.Ai.GatekeeperSentinelEngine.IsStandardInstallDirectory(procPath));
                }
                _resolvedDomainByIp.TryGetValue(remAddr.ToString(), out var resolvedHost);
                _threatHunting.Beaconing.RecordPulse(
                    timeUtc,
                    procName,
                    procPath,
                    pid,
                    remAddr,
                    v.Connection.Remote.Port,
                    v.Connection.Protocol.ToString(),
                    resolvedHost,
                    trustedSig);
            }

            if (geoOn)
            {
                _threatHunting.EvaluateEndpoint(remAddr, v.Connection.Remote.Port, procName, pid);
            }

            if (_sentinelCoordinator is { } sentinelCoordinator &&
                !string.IsNullOrWhiteSpace(procPath) &&
                pid != Environment.ProcessId &&
                !System.Net.IPAddress.IsLoopback(remAddr) &&
                !SpectraNetworkManager.Platform.Windows.Security.SentinelCoordinator.IsFirstPartySpectraBinary(procPath) &&
                !StandingOf(procPath).IsDecided)
            {
                _resolvedDomainByIp.TryGetValue(remAddr.ToString(), out var destHost);
                sentinelCoordinator.EnqueueTrigger(new SentinelTriggerEvent
                {
                    ObservedAtUtc = timeUtc,
                    TriggerKind = SentinelTriggerKind.NetworkConnection,
                    Pid = pid,
                    ParentPid = v.Process?.ParentPid,
                    ProcessName = procName,
                    ParentName = v.Process?.ParentName,
                    ExecutablePath = procPath,
                    CommandLine = v.Process?.CommandLine,
                    RemoteEndpoint = $"{remAddr}:{v.Connection.Remote.Port}",
                    DomainOrSni = destHost
                });
            }
        }

        // Also periodically audit active non-loopback public connections against Geo-Fence rules
        if (geoOn && _tickCount % 5 == 0)
        {
            foreach (var v in allCurrent)
            {
                if (IsNoise(v) || v.Connection.Remote?.Address is not { } rAddr) continue;
                _threatHunting.EvaluateEndpoint(rAddr, v.Connection.Remote.Port, v.Process?.Name ?? "unknown", v.Connection.ProcessId);
            }
        }
    }

    private void RecordHuntingTelemetryFromPackets(IReadOnlyList<CapturedPacket> batch)
    {
        if (_threatHunting == null || batch.Count == 0) return;

        bool beaconOn = _threatHunting.Settings.BeaconingDetectorEnabled;
        bool geoOn = _threatHunting.Settings.GeoFencingEnabled;
        if (!beaconOn && !geoOn) return;

        foreach (var p in batch)
        {
            if (p.IsInbound || p.ProcessId is null or <= 4) continue;
            var remIp = p.DestinationAddress;
            int remPort = p.DestinationPort;
            string procName = string.IsNullOrWhiteSpace(p.ProcessName) ? $"PID {p.ProcessId}" : p.ProcessName;

            if (beaconOn && (p.Protocol == PacketProtocol.Udp || p.TcpFlags.Contains("SYN", StringComparison.Ordinal)))
            {
                _threatHunting.Beaconing.RecordPulse(
                    p.Timestamp,
                    procName,
                    null,
                    p.ProcessId.Value,
                    remIp,
                    remPort,
                    p.ProtocolDisplay,
                    p.HostOrSni,
                    isSignedOsOrTrusted: false);
            }

            if (geoOn)
            {
                _threatHunting.EvaluateEndpoint(remIp, remPort, procName, p.ProcessId.Value);
            }
        }
    }

    private void RefreshThreatHuntingUi()
    {
        if (_threatHunting == null || ThreatHuntingPanel == null) return;

        // 1. Refresh Beacons
        var alerts = _threatHunting.EvaluateBeaconing();
        var prevBeaconId = (BeaconingGrid.SelectedItem as BeaconAlertRow)?.Id;
        BeaconAlerts.Clear();
        foreach (var alert in alerts)
        {
            var intel = IPAddress.TryParse(alert.RemoteIp, out var ip) ? _ipIntel.Inspect(ip) : null;
            BeaconAlerts.Add(new BeaconAlertRow(alert, intel));
        }
        if (prevBeaconId != null)
        {
            BeaconingGrid.SelectedItem = BeaconAlerts.FirstOrDefault(r => r.Id == prevBeaconId);
        }

        // 2. Refresh DGA Findings
        var dgaList = _threatHunting.GetRecentDgaFindings(250);
        DgaFindings.Clear();
        foreach (var f in dgaList)
        {
            DgaFindings.Add(new DgaFindingRow(f));
        }

        // 3. Refresh Geo Rules & Hits
        var prevRuleId = (GeoRulesGrid.SelectedItem as GeoFenceRuleRow)?.Rule.Id;
        GeoRules.Clear();
        foreach (var rule in _threatHunting.Settings.GeoRules)
        {
            GeoRules.Add(new GeoFenceRuleRow(rule, _ipIntel, (_, _) =>
            {
                _threatHunting.SaveSettings();
                RefreshThreatHuntingUi();
                StatusText.Text = $"Geo-Fence rule '{rule.DisplayName}' {(rule.Enabled ? "enabled" : "disabled")}. Click 'Sync Geo Firewall Rules' to apply kernel blocks.";
            }));
        }
        if (prevRuleId != null)
        {
            GeoRulesGrid.SelectedItem = GeoRules.FirstOrDefault(r => r.Rule.Id == prevRuleId);
        }

        var hits = _threatHunting.GetRecentGeoHits(250);
        GeoHits.Clear();
        foreach (var h in hits)
        {
            GeoHits.Add(new GeoFenceHitRow(h));
        }

        // 4. KPI Counters
        HuntBeaconsKpi.Text = $"Beacons: {BeaconAlerts.Count}";
        HuntDgaKpi.Text = $"DGA Flagged: {_threatHunting.TotalDgaFlagged} ({_threatHunting.TotalDgaBlocked} blocked)";
        HuntGeoKpi.Text = $"Geo Hits: {_threatHunting.TotalGeoHits}";

        int fwGeoCount = 0;
        try
        {
            fwGeoCount = _enforcer.CountGeoFenceRules();
        }
        catch { }
        HuntFwGeoKpi.Text = $"FW Geo Rules: {fwGeoCount}";

        var nowForwardUtc = DateTimeOffset.UtcNow;
        foreach (var beacon in alerts)
        {
            if (beacon.ConfidenceScore < 65 || _sentinelCoordinator == null)
                continue;

            // Only forward genuinely new beacon activity with a 60-minute per-flow cooldown
            // so the 3-second UI refresh timer and 15-minute WebPush keepalive pulses never re-queue the same beacon.
            if (_forwardedBeaconTriggers.TryGetValue(beacon.Id, out var prevForward))
            {
                bool hasNewPulse = beacon.LastSeenUtc > prevForward.LastSeenUtc;
                bool cooldownElapsed = nowForwardUtc - prevForward.LastForwardedUtc >= TimeSpan.FromMinutes(60);
                if (!hasNewPulse || !cooldownElapsed)
                    continue;
            }

            _forwardedBeaconTriggers[beacon.Id] = (beacon.LastSeenUtc, nowForwardUtc);
            _sentinelCoordinator.EnqueueTrigger(new SentinelTriggerEvent
            {
                ObservedAtUtc = beacon.LastSeenUtc,
                TriggerKind = SentinelTriggerKind.C2Beaconing,
                Pid = beacon.ProcessId,
                ProcessName = beacon.ProcessName,
                ExecutablePath = beacon.ProcessPath,
                RemoteEndpoint = $"{beacon.RemoteIp}:{beacon.RemotePort}",
                DomainOrSni = beacon.HostOrSni,
                DeterministicFloorScore = (int)Math.Clamp(beacon.ConfidenceScore, 0, 100),
                ExtraSummary = $"Periodic C2 beacon detected ({beacon.SampleCount} pulses, jitter {beacon.JitterPercent:F1}%)."
            });
        }

        if (_forwardedBeaconTriggers.Count > 400)
        {
            var staleKeys = _forwardedBeaconTriggers
                .Where(kv => nowForwardUtc - kv.Value.LastForwardedUtc > TimeSpan.FromHours(1))
                .Select(kv => kv.Key)
                .ToList();
            foreach (var k in staleKeys)
                _forwardedBeaconTriggers.Remove(k);
        }

        RefreshSentinelUi();
    }

    private void OnHuntSubTabChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || HuntBeaconsSubPanel == null) return;
        if (HuntSentinelSubPanel != null)
            HuntSentinelSubPanel.Visibility = HuntSubTabSentinel?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        if (HuntLearnedSubPanel != null)
            HuntLearnedSubPanel.Visibility = HuntSubTabLearned?.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        HuntBeaconsSubPanel.Visibility = HuntSubTabBeacons.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        HuntDgaSubPanel.Visibility = HuntSubTabDga.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        HuntGeoSubPanel.Visibility = HuntSubTabGeo.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (HuntSubTabLearned?.IsChecked == true)
        {
            RefreshLearnedKnowledgeUi();
        }
    }

    private void OnHuntToggleChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressHuntUiEvents || _threatHunting == null) return;

        var s = _threatHunting.Settings;
        s.BeaconingDetectorEnabled = HuntBeaconEnableCheck.IsChecked == true;
        s.DgaDetectorEnabled = HuntDgaEnableCheck.IsChecked == true;
        s.DgaAutoBlockEnabled = HuntDgaAutoBlockCheck.IsChecked == true;
        s.GeoFencingEnabled = HuntGeoEnableCheck.IsChecked == true;

        _threatHunting.SaveSettings();
        if (s.DgaAutoBlockEnabled && !_sink.IsRunning)
        {
            StatusText.Text = "DGA Auto-Block enabled! Start Spectra DNS Sinkhole (top-right button) so Windows DNS queries route through Spectra.";
        }
        else
        {
            StatusText.Text = "Threat Hunting engine configuration updated.";
        }
        RefreshThreatHuntingUi();
    }

    private void OnHuntSensitivityChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressHuntUiEvents || _threatHunting == null) return;

        var s = _threatHunting.Settings;
        if (HuntBeaconMinSamplesCombo.SelectedItem is int minSamples)
            s.BeaconingMinSamples = minSamples;

        if (HuntBeaconJitterCombo.SelectedItem is string jitterStr &&
            double.TryParse(jitterStr.TrimEnd('%'), out double jitter))
            s.BeaconingMaxJitterPercent = jitter;

        if (HuntDgaThresholdCombo.SelectedItem is int dgaThresh)
            s.DgaScoreThreshold = dgaThresh;

        _threatHunting.SaveSettings();
        RefreshThreatHuntingUi();
    }

    private void OnRefreshBeaconsClick(object sender, RoutedEventArgs e)
    {
        RefreshThreatHuntingUi();
        StatusText.Text = $"Re-evaluated {_threatHunting.Beaconing.TrackedFlowCount} public endpoint flow(s); found {BeaconAlerts.Count} periodic beacon pattern(s).";
    }

    private void OnClearThreatHuntingClick(object sender, RoutedEventArgs e)
    {
        _threatHunting.ClearFindings();
        RefreshThreatHuntingUi();
        StatusText.Text = "Cleared Threat Hunting pulse buckets, DGA alerts, and Geo-Fence hit logs.";
    }

    // ---- Beacon Actions --------------------------------------------------------------------

    private void OnHuntBeaconInvestigateAiClick(object sender, RoutedEventArgs e)
    {
        if (BeaconingGrid.SelectedItem is not BeaconAlertRow row) return;
        LaunchAiInvestigation(row.ProcessId, row.ProcessPath, row.ProcessName);
    }

    private void OnHuntBeaconBlockProcessClick(object sender, RoutedEventArgs e)
    {
        if (BeaconingGrid.SelectedItem is not BeaconAlertRow row) return;
        if (string.IsNullOrWhiteSpace(row.ProcessPath))
        {
            Info($"No executable path is available for {row.ProcessName}. You can still block its Remote IP directly.");
            return;
        }
        TryQuickBlock(row.ProcessPath, row.ProcessName);
    }

    private async void OnHuntBeaconBlockIpClick(object sender, RoutedEventArgs e)
    {
        if (BeaconingGrid.SelectedItem is not BeaconAlertRow row) return;
        var rule = new GeoFenceRule
        {
            RuleType = "CIDR",
            TargetValue = $"{row.RemoteIp}/32",
            DisplayName = $"C2 Beacon Block: {row.RemoteIp} ({row.ProcessName})",
            Action = GeoFenceAction.Block,
            Enabled = true,
            EnforceFirewall = true
        };
        _threatHunting.AddOrUpdateGeoRule(rule);
        if (_isAdmin)
        {
            await SyncGeoFenceFirewallAsync();
        }
        else
        {
            StatusText.Text = $"Added Geo-Fence rule for {row.RemoteIp}/32 (Switch to Administrator to enforce in Windows Firewall).";
        }
        RefreshThreatHuntingUi();
    }

    private async void OnHuntBeaconCloseConnectionsClick(object sender, RoutedEventArgs e)
    {
        if (BeaconingGrid.SelectedItem is not BeaconAlertRow row) return;
        int closed = await TerminateConnectionsAsync(row.ProcessPath, row.ProcessId > 0 ? row.ProcessId : null);
        StatusText.Text = $"Closed {closed} active connection(s) for {row.ProcessName}.";
    }

    private void OnHuntBeaconSuppressClick(object sender, RoutedEventArgs e)
    {
        if (BeaconingGrid.SelectedItem is not BeaconAlertRow row) return;
        _threatHunting.SuppressBeaconFlow(row.Id);
        RefreshThreatHuntingUi();
        StatusText.Text = $"Suppressed benign periodic flow: {row.ProcessName} -> {row.EndpointDisplay}.";
    }

    // ---- DGA Actions -----------------------------------------------------------------------

    private void OnTestDgaDomainClick(object sender, RoutedEventArgs e)
    {
        string domain = HuntDgaTestInput.Text.Trim();
        if (string.IsNullOrWhiteSpace(domain))
        {
            Info("Enter a domain name to analyze (for example: qxrtmzwklpvn.top or github.com).");
            return;
        }

        var result = DgaDetector.Analyze(domain, "manual-test", "Manual Inspection", _threatHunting.Settings.DgaScoreThreshold);
        HuntDgaTestResultText.Text =
            $"{result.VerdictBadge} | Score: {result.Score:F0}/100 | Label: '{result.AnalyzedLabel}' | Entropy: {result.Entropy:F2} bits | Vowels: {result.VowelRatio * 100:F0}% | Digits: {result.DigitRatio * 100:F0}% | Max Consonants: {result.MaxConsonantRun} | {result.ReasonSummary}";
    }

    private async void OnHuntDgaAllowClick(object sender, RoutedEventArgs e)
    {
        if (DgaFindingsGrid.SelectedItem is not DgaFindingRow row) return;
        _threatHunting.AllowDgaDomain(row.Domain);
        await _sink.AllowDomainAsync(row.Domain);
        RefreshThreatHuntingUi();
        StatusText.Text = $"🛡️ Whitelisted '{row.Domain}' in DGA Detector & PC DNS Allow list.";
    }

    private async void OnHuntDgaBlockClick(object sender, RoutedEventArgs e)
    {
        if (DgaFindingsGrid.SelectedItem is not DgaFindingRow row) return;
        await _sink.BlockDomainAsync(row.Domain);
        RefreshDnsUi();
        StatusText.Text = $"🚫 Added '{row.Domain}' to permanent DNS custom blocklist.";
    }

    private async void OnHuntDgaInvestigateAiClick(object sender, RoutedEventArgs e)
    {
        if (DgaFindingsGrid.SelectedItem is not DgaFindingRow row) return;
        bool isBlocked = row.ActionTaken.Contains("Block", StringComparison.OrdinalIgnoreCase);
        var entry = new DnsLogEntry(
            row.Finding.DetectedAtUtc.ToLocalTime(),
            row.ClientIp,
            row.Domain,
            "A",
            isBlocked ? DnsOutcome.Blocked : DnsOutcome.Forwarded,
            row.ReasonSummary,
            0);
        var syntheticDnsRow = DnsRow.From(entry, "(Threat Hunting DGA)");
        await RunDomainAiInvestigationAsync(syntheticDnsRow);
    }

    private void OnHuntDgaCopyClick(object sender, RoutedEventArgs e)
    {
        if (DgaFindingsGrid.SelectedItem is not DgaFindingRow row) return;
        System.Windows.Clipboard.SetText(row.Domain);
        StatusText.Text = $"Copied domain: {row.Domain}";
    }

    // ---- Geo-Fencing & ASN Actions ---------------------------------------------------------

    private async void OnAddGeoPresetClick(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button btn || btn.Tag is not string rawTag) return;
        var parts = rawTag.Split('|');
        if (parts.Length < 3) return;

        var rule = new GeoFenceRule
        {
            RuleType = parts[0],
            TargetValue = parts[1],
            DisplayName = parts[2],
            Action = GeoFenceAction.Block,
            Enabled = true,
            EnforceFirewall = true
        };

        _threatHunting.AddOrUpdateGeoRule(rule);
        RefreshThreatHuntingUi();
        StatusText.Text = $"Added Geo-Fence preset: {rule.DisplayName} ({rule.TargetValue}). Syncing Windows Firewall...";
        if (_isAdmin)
        {
            await SyncGeoFenceFirewallAsync();
        }
    }

    private async void OnAddCustomGeoRuleClick(object sender, RoutedEventArgs e)
    {
        string type = (HuntGeoTypeCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "Country";
        string target = HuntGeoTargetBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(target))
        {
            Info("Enter a Country ISO code (e.g. RU, CN, KP), ASN (e.g. AS9009), or CIDR/IP (e.g. 185.220.100.0/22).");
            return;
        }

        string actionTag = (HuntGeoActionCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Block";
        var action = actionTag switch
        {
            "AlertOnly" => GeoFenceAction.AlertOnly,
            "Allow" => GeoFenceAction.Allow,
            _ => GeoFenceAction.Block
        };

        var rule = new GeoFenceRule
        {
            RuleType = type,
            TargetValue = target.ToUpperInvariant(),
            DisplayName = $"{type}: {target.ToUpperInvariant()}",
            Action = action,
            Enabled = true,
            EnforceFirewall = action == GeoFenceAction.Block
        };

        _threatHunting.AddOrUpdateGeoRule(rule);
        HuntGeoTargetBox.Text = "";
        RefreshThreatHuntingUi();

        if (_isAdmin && action == GeoFenceAction.Block)
        {
            await SyncGeoFenceFirewallAsync();
        }
        else
        {
            StatusText.Text = $"Added custom Geo-Fence rule: {rule.DisplayName} ({rule.ActionDisplay}).";
        }
    }

    private void OnToggleGeoRuleClick(object sender, RoutedEventArgs e)
    {
        if (GeoRulesGrid.SelectedItem is not GeoFenceRuleRow row) return;
        row.Enabled = !row.Enabled;
    }

    private async void OnRemoveGeoRuleClick(object sender, RoutedEventArgs e)
    {
        if (GeoRulesGrid.SelectedItem is not GeoFenceRuleRow row) return;
        _threatHunting.RemoveGeoRule(row.Rule.Id);
        RefreshThreatHuntingUi();
        if (_isAdmin)
        {
            await SyncGeoFenceFirewallAsync();
        }
    }

    private async void OnSyncGeoFirewallClick(object sender, RoutedEventArgs e)
    {
        if (!_isAdmin)
        {
            var answer = System.Windows.MessageBox.Show(this,
                "Enforcing Geo-Fence / ASN CIDR block rules in Windows Firewall requires Administrator privileges.\n\nSwitch to Administrator mode now?",
                "Administrator Required",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (answer == MessageBoxResult.Yes)
            {
                OnSwitchElevationClick(this, new RoutedEventArgs());
            }
            return;
        }

        await SyncGeoFenceFirewallAsync();
    }

    private async Task SyncGeoFenceFirewallAsync()
    {
        try
        {
            var blockSpecs = new List<(string RuleId, string DisplayName, IReadOnlyList<string> Cidrs)>();
            if (_threatHunting.Settings.GeoFencingEnabled)
            {
                foreach (var rule in _threatHunting.Settings.GeoRules)
                {
                    if (!rule.Enabled || rule.Action != GeoFenceAction.Block || !rule.EnforceFirewall) continue;
                    var cidrs = rule.ResolveCidrs(_ipIntel);
                    if (cidrs.Count > 0)
                    {
                        blockSpecs.Add((rule.Id, rule.DisplayName, cidrs));
                    }
                }
            }

            int created = await Task.Run(() => _enforcer.ApplyGeoFenceRules(blockSpecs));
            RefreshThreatHuntingUi();
            StatusText.Text = created > 0
                ? $"🧱 Windows Firewall synchronized: {created} Geo-Fence / ASN inbound+outbound rule(s) active."
                : "Windows Firewall Geo-Fence rules cleared (no active block rules with resolved CIDRs).";
        }
        catch (Exception ex)
        {
            Error("Failed to synchronize Geo-Fence Windows Firewall rules", ex);
        }
    }

    private async void OnEnrichPublicIpsClick(object sender, RoutedEventArgs e)
    {
        HuntEnrichIpsBtn.IsEnabled = false;
        StatusText.Text = "Looking up Country & ASN metadata for unknown public IPs...";
        try
        {
            var candidateIps = Rows
                .Select(r => r.RemoteAddress)
                .Concat(BeaconAlerts.Select(b => IPAddress.TryParse(b.RemoteIp, out var ip) ? ip : null))
                .Where(ip => ip != null)!
                .Cast<IPAddress>()
                .ToList();

            int enriched = await _ipEnricher.EnrichUnknownIpsAsync(_ipIntel, candidateIps, maxLookups: 15);
            if (enriched > 0)
            {
                foreach (var r in Rows)
                {
                    if (r.RemoteAddress != null)
                    {
                        r.SetRemoteIntel(_ipIntel.Inspect(r.RemoteAddress));
                        if (_threatHunting.Settings.GeoFencingEnabled)
                        {
                            _threatHunting.EvaluateEndpoint(r.RemoteAddress, r.RemotePort, r.Program, r.Pid);
                        }
                    }
                }
            }

            RefreshThreatHuntingUi();
            StatusText.Text = enriched > 0
                ? $"🌐 Enriched {enriched} previously unknown public IP(s) with Country & ASN intelligence and cached locally."
                : "All active public IPs are already classified (or lookup service unavailable).";
        }
        catch (Exception ex)
        {
            Error("Public IP GeoIP enrichment failed", ex);
        }
        finally
        {
            HuntEnrichIpsBtn.IsEnabled = true;
        }
    }

    private void OnImportGeoIpCsvClick(object sender, RoutedEventArgs e)
    {
        var ofd = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Import Offline IPv4 GeoIP Country/ASN CSV",
            Filter = "CSV Files (*.csv)|*.csv|All Files (*.*)|*.*"
        };
        if (ofd.ShowDialog(this) != true) return;

        try
        {
            int count = _ipIntel.ImportGeoIpCsv(ofd.FileName);
            if (count > 0)
            {
                try
                {
                    string target = Path.Combine(EngineStoragePaths.BaseDirectory, "geoip-country.csv");
                    if (!string.Equals(Path.GetFullPath(ofd.FileName), Path.GetFullPath(target), StringComparison.OrdinalIgnoreCase))
                    {
                        File.Copy(ofd.FileName, target, overwrite: true);
                    }
                }
                catch { }
            }

            RefreshThreatHuntingUi();
            Info($"Imported {count:N0} IPv4 GeoIP range(s) into SpectraNetworkManager's offline lookup engine.");
        }
        catch (Exception ex)
        {
            Error("Failed to import GeoIP CSV", ex);
        }
    }

    private void OnHuntGeoInvestigateAiClick(object sender, RoutedEventArgs e)
    {
        if (GeoHitsGrid.SelectedItem is not GeoFenceHitRow row) return;
        InvestigateProcessFromSysMon(row.ProcessId, row.ProcessName);
    }

    private async void OnHuntGeoBlockIpClick(object sender, RoutedEventArgs e)
    {
        if (GeoHitsGrid.SelectedItem is not GeoFenceHitRow row) return;
        var rule = new GeoFenceRule
        {
            RuleType = "CIDR",
            TargetValue = $"{row.RemoteIp}/32",
            DisplayName = $"Blocked Hit IP: {row.RemoteIp} ({row.GeoDisplay})",
            Action = GeoFenceAction.Block,
            Enabled = true,
            EnforceFirewall = true
        };
        _threatHunting.AddOrUpdateGeoRule(rule);
        RefreshThreatHuntingUi();
        if (_isAdmin)
        {
            await SyncGeoFenceFirewallAsync();
        }
    }

    private void OnHuntGeoCopyIpClick(object sender, RoutedEventArgs e)
    {
        if (GeoHitsGrid.SelectedItem is not GeoFenceHitRow row) return;
        System.Windows.Clipboard.SetText(row.RemoteIp);
        StatusText.Text = $"Copied IP: {row.RemoteIp}";
    }
}
