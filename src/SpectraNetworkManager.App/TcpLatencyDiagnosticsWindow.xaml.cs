using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Ui;

public sealed class ProcessLatencyRow
{
    public ProcessLatencySummary Summary { get; }

    public ProcessLatencyRow(ProcessLatencySummary summary)
    {
        Summary = summary;
    }

    public string ProcessDisplay => Summary.ProcessDisplay;
    public int FlowCount => Summary.FlowCount;
    public int PacketCount => Summary.PacketCount;
    public string AvgRttDisplay => Summary.RttSampleCount > 0 ? $"{Summary.AvgRttMs:F1} ms" : "-";
    public string P95RttDisplay => Summary.RttSampleCount > 0 ? $"{Summary.P95RttMs:F1} ms" : "-";
    public string MaxRttDisplay => Summary.RttSampleCount > 0 ? $"{Summary.MaxRttMs:F1} ms" : "-";
    public string JitterDisplay => Summary.RttSampleCount > 1 ? $"{Summary.JitterMs:F1} ms" : "-";
    public int Retransmissions => Summary.Retransmissions;
    public int ZeroWindowEvents => Summary.ZeroWindowEvents;
    public string WindowRangeDisplay => Summary.MaxWindowBytes > 0
        ? $"{FormatWin(Summary.MinWindowBytes)} .. {FormatWin(Summary.MaxWindowBytes)}"
        : "-";
    public string BufferBloatVerdict => Summary.BufferBloatVerdict;

    internal static string FormatWin(long bytes)
    {
        if (bytes >= 1024 * 1024) return $"{bytes / (1024.0 * 1024.0):F1} MB";
        if (bytes >= 1024) return $"{bytes / 1024.0:F0} KB";
        return $"{bytes} B";
    }
}

public partial class TcpLatencyDiagnosticsWindow : Window
{
    private readonly Func<IReadOnlyList<CapturedPacket>> _snapshotProvider;
    private CaptureLatencyBundle _bundle = new(Array.Empty<ProcessLatencySummary>(), Array.Empty<TcpFlowDiagnosticsReport>());
    private IReadOnlyList<TcpFlowDiagnosticsReport> _filteredFlows = Array.Empty<TcpFlowDiagnosticsReport>();
    private TcpFlowDiagnosticsReport? _selectedFlow;
    private bool _suppressSelectionEvents;
    private string? _initialFlowKey;
    private string? _initialProcessFilter;

    public ObservableCollection<ProcessLatencyRow> ProcessRows { get; } = new();

    public TcpLatencyDiagnosticsWindow(
        Func<IReadOnlyList<CapturedPacket>> snapshotProvider,
        CapturedPacket? seedPacket = null,
        string? processFilter = null,
        bool openLadderTabInitially = false)
    {
        _snapshotProvider = snapshotProvider ?? throw new ArgumentNullException(nameof(snapshotProvider));
        InitializeComponent();
        DataContext = this;

        if (seedPacket != null)
        {
            _initialFlowKey = TcpLatencyAnalyzer.CanonicalFlowKey(seedPacket);
        }
        _initialProcessFilter = processFilter;

        if (openLadderTabInitially)
        {
            TabLadder.IsChecked = true;
        }

        Loaded += (_, _) => LoadAndRender();
    }

    private void LoadAndRender()
    {
        var packets = _snapshotProvider();
        _bundle = TcpLatencyAnalyzer.AnalyzeAll(packets);

        _suppressSelectionEvents = true;
        try
        {
            ProcessRows.Clear();
            foreach (var p in _bundle.Processes)
            {
                ProcessRows.Add(new ProcessLatencyRow(p));
            }

            ProcessFilterCombo.Items.Clear();
            ProcessFilterCombo.Items.Add("All Captured Processes");
            foreach (var p in _bundle.Processes)
            {
                ProcessFilterCombo.Items.Add(p.ProcessDisplay);
            }

            if (!string.IsNullOrWhiteSpace(_initialProcessFilter))
            {
                string? match = _bundle.Processes
                    .Select(p => p.ProcessDisplay)
                    .FirstOrDefault(p => p.Contains(_initialProcessFilter, StringComparison.OrdinalIgnoreCase));
                ProcessFilterCombo.SelectedItem = match ?? "All Captured Processes";
                _initialProcessFilter = null;
            }
            else
            {
                ProcessFilterCombo.SelectedIndex = 0;
            }

            PopulateFlowsForSelectedProcess(_initialFlowKey);
            _initialFlowKey = null;
        }
        finally
        {
            _suppressSelectionEvents = false;
        }

        RenderSelectedFlow();
    }

    private void PopulateFlowsForSelectedProcess(string? preferredFlowKey = null)
    {
        string? selectedProc = ProcessFilterCombo.SelectedIndex > 0
            ? ProcessFilterCombo.SelectedItem?.ToString()
            : null;

        _filteredFlows = selectedProc == null
            ? _bundle.Flows
            : _bundle.Flows.Where(f =>
                string.Equals(
                    string.IsNullOrWhiteSpace(f.ProcessDisplay) || f.ProcessDisplay == "-" ? "(Unattributed / Kernel)" : f.ProcessDisplay,
                    selectedProc,
                    StringComparison.OrdinalIgnoreCase)).ToList();

        FlowSelectorCombo.Items.Clear();
        foreach (var flow in _filteredFlows)
        {
            string rttTag = flow.RttSamples.Count > 0 ? $"{flow.AvgRttMs:F1}ms avg" : "no RTT";
            FlowSelectorCombo.Items.Add($"{flow.ClientEndpoint} ⇄ {flow.ServerEndpoint}  [{flow.HostOrSni}]  ({flow.PacketCount} pkts, {rttTag})");
        }

        if (_filteredFlows.Count == 0)
        {
            _selectedFlow = null;
            return;
        }

        int pickIdx = 0;
        if (!string.IsNullOrEmpty(preferredFlowKey))
        {
            for (int i = 0; i < _filteredFlows.Count; i++)
            {
                if (_filteredFlows[i].FlowKey == preferredFlowKey)
                {
                    pickIdx = i;
                    break;
                }
            }
        }

        FlowSelectorCombo.SelectedIndex = pickIdx;
        _selectedFlow = _filteredFlows[pickIdx];
    }

    private void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        _initialFlowKey = _selectedFlow?.FlowKey;
        LoadAndRender();
    }

    private void OnProcessComboChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSelectionEvents) return;
        _suppressSelectionEvents = true;
        try
        {
            PopulateFlowsForSelectedProcess();
        }
        finally
        {
            _suppressSelectionEvents = false;
        }
        RenderSelectedFlow();
    }

    private void OnProcessGridSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSelectionEvents) return;
        if (ProcessLatencyGrid.SelectedItem is ProcessLatencyRow row)
        {
            ProcessFilterCombo.SelectedItem = row.ProcessDisplay;
        }
    }

    private void OnFlowComboChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressSelectionEvents) return;
        int idx = FlowSelectorCombo.SelectedIndex;
        _selectedFlow = idx >= 0 && idx < _filteredFlows.Count ? _filteredFlows[idx] : null;
        RenderSelectedFlow();
    }

    private void OnDiagViewChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || ChartsPanel == null || LadderPanel == null) return;
        ChartsPanel.Visibility = TabGraphs.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        LadderPanel.Visibility = TabLadder.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        RenderSelectedFlow();
    }

    private void OnCanvasSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (IsLoaded && TabGraphs?.IsChecked == true) RenderCharts();
    }

    private void OnLadderCanvasSizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (IsLoaded && TabLadder?.IsChecked == true) RenderLadder();
    }

    private void OnFollowSelectedFlowClick(object sender, RoutedEventArgs e)
    {
        if (_selectedFlow == null || _selectedFlow.FlowPackets.Count == 0)
        {
            MessageBox.Show(this, "No captured TCP flow is currently selected.", "Follow TCP Stream", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var reassembled = TcpStreamReassembler.Reassemble(_selectedFlow.FlowPackets[0], _selectedFlow.FlowPackets);
        var dlg = new FollowTcpStreamWindow(reassembled) { Owner = this };
        dlg.Show();
    }

    private void RenderSelectedFlow()
    {
        var flow = _selectedFlow;
        if (flow == null)
        {
            BloatVerdictText.Text = "⚪ NO TCP FLOW DATA";
            RttStatsSummaryText.Text = "Start Packet Capture and generate TCP/HTTPS traffic to measure live RTT, window scaling, and SYN→FIN sequences.";
            WindowStatsSummaryText.Text = "";
            BloatDiagnosisText.Text = "No TCP flows in capture buffer.";
            FollowStreamBtn.IsEnabled = false;
            RttCanvas.Children.Clear();
            WindowCanvas.Children.Clear();
            LadderCanvas.Children.Clear();
            RttEmptyText.Visibility = Visibility.Visible;
            WindowEmptyText.Visibility = Visibility.Visible;
            return;
        }

        FollowStreamBtn.IsEnabled = true;
        BloatVerdictText.Text = $"{flow.BufferBloatVerdict} (Bloat Index: {flow.BufferBloatScore}/100)";
        RttStatsSummaryText.Text = flow.RttSamples.Count > 0
            ? $"RTT: {flow.MinRttMs:F1}ms min | {flow.AvgRttMs:F1}ms avg | {flow.P95RttMs:F1}ms p95 | {flow.MaxRttMs:F1}ms max | Jitter: {flow.JitterMs:F1}ms ({flow.RttSamples.Count} samples)"
            : $"RTT: No ACK-correlated latency samples yet ({flow.PacketCount} packets)";

        string wsClient = flow.ClientWindowScaleShift.HasValue ? $"2^{flow.ClientWindowScaleShift.Value} ({1 << flow.ClientWindowScaleShift.Value}x)" : "N/A";
        string wsServer = flow.ServerWindowScaleShift.HasValue ? $"2^{flow.ServerWindowScaleShift.Value} ({1 << flow.ServerWindowScaleShift.Value}x)" : "N/A";
        string mssText = flow.ClientMss.HasValue ? $"{flow.ClientMss.Value}B" : (flow.ServerMss.HasValue ? $"{flow.ServerMss.Value}B" : "--");
        WindowStatsSummaryText.Text = $"Win Scale: Client {wsClient} / Server {wsServer} | MSS: {mssText} | Avg Win: {ProcessLatencyRow.FormatWin(flow.AvgScaledWindowBytes)} | Retrans: {flow.RetransmissionCount} | Zero-Win: {flow.ZeroWindowCount}";
        BloatDiagnosisText.Text = $"Diagnosis ({flow.HostOrSni}): {flow.BufferBloatDetail}";

        if (TabGraphs.IsChecked == true)
            RenderCharts();
        else
            RenderLadder();
    }

    private void RenderCharts()
    {
        var flow = _selectedFlow;
        if (flow == null) return;

        DrawRttChart(flow);
        DrawWindowChart(flow);
    }

    private void DrawRttChart(TcpFlowDiagnosticsReport flow)
    {
        RttCanvas.Children.Clear();
        if (flow.RttSamples.Count == 0)
        {
            RttEmptyText.Visibility = Visibility.Visible;
            return;
        }
        RttEmptyText.Visibility = Visibility.Collapsed;

        double w = RttCanvas.ActualWidth;
        double h = RttCanvas.ActualHeight;
        if (w < 80 || h < 60) return;

        const double padL = 54, padR = 20, padT = 14, padB = 26;
        double plotW = Math.Max(10, w - padL - padR);
        double plotH = Math.Max(10, h - padT - padB);

        double maxRtt = Math.Max(10.0, flow.MaxRttMs * 1.15);
        double minT = flow.RttSamples[0].RelativeSeconds;
        double maxT = Math.Max(minT + 0.05, flow.RttSamples[^1].RelativeSeconds);

        var gridBrush = new SolidColorBrush(Color.FromArgb(0x55, 0x3A, 0x4B, 0x7A));
        var mutedBrush = (Brush)FindResource("Muted");
        var cyanBrush = (Brush)FindResource("Cyan");
        var amberBrush = (Brush)FindResource("Amber");
        var redBrush = (Brush)FindResource("Red");

        // Horizontal Y axis gridlines
        for (int i = 0; i <= 4; i++)
        {
            double val = maxRtt * i / 4.0;
            double y = padT + plotH - (plotH * i / 4.0);
            RttCanvas.Children.Add(new Line { X1 = padL, Y1 = y, X2 = padL + plotW, Y2 = y, Stroke = gridBrush, StrokeThickness = 1, StrokeDashArray = [3, 3] });
            var lbl = new TextBlock { Text = $"{val:F0} ms", Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
            Canvas.SetLeft(lbl, 4);
            Canvas.SetTop(lbl, y - 7);
            RttCanvas.Children.Add(lbl);
        }

        // P95 & Avg horizontal threshold lines
        void DrawRefLine(double val, Brush stroke, string tag)
        {
            if (val <= 0 || val > maxRtt) return;
            double y = padT + plotH - (val / maxRtt) * plotH;
            RttCanvas.Children.Add(new Line { X1 = padL, Y1 = y, X2 = padL + plotW, Y2 = y, Stroke = stroke, StrokeThickness = 1, StrokeDashArray = [5, 3], Opacity = 0.7 });
            var t = new TextBlock { Text = $"{tag}: {val:F1}ms", Foreground = stroke, FontSize = 9.5, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
            Canvas.SetLeft(t, padL + 6);
            Canvas.SetTop(t, Math.Max(2, y - 14));
            RttCanvas.Children.Add(t);
        }
        DrawRefLine(flow.AvgRttMs, cyanBrush, "Avg");
        if (Math.Abs(flow.P95RttMs - flow.AvgRttMs) > 3)
            DrawRefLine(flow.P95RttMs, amberBrush, "P95");

        // Polyline & Fill Polygon
        var linePoints = new PointCollection();
        var polyPoints = new PointCollection { new System.Windows.Point(padL, padT + plotH) };

        for (int i = 0; i < flow.RttSamples.Count; i++)
        {
            var s = flow.RttSamples[i];
            double xNorm = flow.RttSamples.Count == 1 ? 0.5 : (s.RelativeSeconds - minT) / (maxT - minT);
            double x = padL + xNorm * plotW;
            double y = padT + plotH - Math.Clamp(s.RttMs / maxRtt, 0, 1) * plotH;
            var pt = new System.Windows.Point(x, y);
            linePoints.Add(pt);
            polyPoints.Add(pt);
        }
        polyPoints.Add(new System.Windows.Point(linePoints[^1].X, padT + plotH));

        RttCanvas.Children.Add(new Polygon
        {
            Points = polyPoints,
            Fill = new SolidColorBrush(Color.FromArgb(0x28, 0x22, 0xE8, 0xFF))
        });
        RttCanvas.Children.Add(new Polyline
        {
            Points = linePoints,
            Stroke = cyanBrush,
            StrokeThickness = 2
        });

        // Interactive Hover Points
        for (int i = 0; i < flow.RttSamples.Count; i++)
        {
            var s = flow.RttSamples[i];
            var pt = linePoints[i];
            Brush dotColor = s.RttMs >= Math.Max(100, flow.P95RttMs) ? redBrush : (s.IsHandshakeSynAck ? (Brush)FindResource("Green") : cyanBrush);
            var dot = new System.Windows.Shapes.Ellipse
            {
                Width = s.IsHandshakeSynAck ? 9 : 7,
                Height = s.IsHandshakeSynAck ? 9 : 7,
                Fill = dotColor,
                Stroke = Brushes.Black,
                StrokeThickness = 1,
                ToolTip = $"Frame #{s.PacketId} ({s.Label})\nRTT: {s.RttMs:F2} ms\nt = +{s.RelativeSeconds:F3}s ({s.TimestampUtc.ToLocalTime():HH:mm:ss.fff})"
            };
            Canvas.SetLeft(dot, pt.X - dot.Width / 2);
            Canvas.SetTop(dot, pt.Y - dot.Height / 2);
            RttCanvas.Children.Add(dot);
        }

        // X Axis time span labels
        var startLbl = new TextBlock { Text = $"+{minT:F2}s", Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
        Canvas.SetLeft(startLbl, padL);
        Canvas.SetTop(startLbl, padT + plotH + 4);
        RttCanvas.Children.Add(startLbl);

        var endLbl = new TextBlock { Text = $"+{maxT:F2}s", Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
        Canvas.SetLeft(endLbl, Math.Max(padL, padL + plotW - 48));
        Canvas.SetTop(endLbl, padT + plotH + 4);
        RttCanvas.Children.Add(endLbl);
    }

    private void DrawWindowChart(TcpFlowDiagnosticsReport flow)
    {
        WindowCanvas.Children.Clear();
        if (flow.WindowSamples.Count == 0)
        {
            WindowEmptyText.Visibility = Visibility.Visible;
            return;
        }
        WindowEmptyText.Visibility = Visibility.Collapsed;

        double w = WindowCanvas.ActualWidth;
        double h = WindowCanvas.ActualHeight;
        if (w < 80 || h < 60) return;

        const double padL = 62, padR = 20, padT = 14, padB = 26;
        double plotW = Math.Max(10, w - padL - padR);
        double plotH = Math.Max(10, h - padT - padB);

        double maxWin = Math.Max(4096.0, flow.MaxScaledWindowBytes * 1.12);
        double minT = flow.WindowSamples[0].RelativeSeconds;
        double maxT = Math.Max(minT + 0.05, flow.WindowSamples[^1].RelativeSeconds);

        var gridBrush = new SolidColorBrush(Color.FromArgb(0x55, 0x3A, 0x4B, 0x7A));
        var mutedBrush = (Brush)FindResource("Muted");
        var cyanBrush = (Brush)FindResource("Cyan");
        var magentaBrush = (Brush)FindResource("Magenta");
        var redBrush = (Brush)FindResource("Red");
        var amberBrush = (Brush)FindResource("Amber");

        for (int i = 0; i <= 3; i++)
        {
            long bytesVal = (long)(maxWin * i / 3.0);
            double y = padT + plotH - (plotH * i / 3.0);
            WindowCanvas.Children.Add(new Line { X1 = padL, Y1 = y, X2 = padL + plotW, Y2 = y, Stroke = gridBrush, StrokeThickness = 1, StrokeDashArray = [3, 3] });
            var lbl = new TextBlock { Text = ProcessLatencyRow.FormatWin(bytesVal), Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
            Canvas.SetLeft(lbl, 4);
            Canvas.SetTop(lbl, y - 7);
            WindowCanvas.Children.Add(lbl);
        }

        double XAt(double relSec) => flow.WindowSamples.Count <= 1 ? padL + plotW * 0.5 : padL + ((relSec - minT) / (maxT - minT)) * plotW;
        double YAt(long winBytes) => padT + plotH - Math.Clamp(winBytes / maxWin, 0, 1) * plotH;

        var clientPts = new PointCollection();
        var serverPts = new PointCollection();

        foreach (var ws in flow.WindowSamples)
        {
            var pt = new System.Windows.Point(XAt(ws.RelativeSeconds), YAt(ws.ScaledWindowBytes));
            if (ws.IsClientToServer) clientPts.Add(pt);
            else serverPts.Add(pt);

            if (ws.IsZeroWindow)
            {
                var stall = new System.Windows.Shapes.Ellipse
                {
                    Width = 10,
                    Height = 10,
                    Fill = redBrush,
                    Stroke = Brushes.White,
                    StrokeThickness = 1.5,
                    ToolTip = $"ZERO-WINDOW STALL (#{ws.PacketId})\n{(ws.IsClientToServer ? "Client" : "Server")} advertised Win=0 at +{ws.RelativeSeconds:F3}s"
                };
                Canvas.SetLeft(stall, pt.X - 5);
                Canvas.SetTop(stall, pt.Y - 5);
                WindowCanvas.Children.Add(stall);
            }
        }

        if (clientPts.Count >= 2)
            WindowCanvas.Children.Add(new Polyline { Points = clientPts, Stroke = cyanBrush, StrokeThickness = 2 });
        if (serverPts.Count >= 2)
            WindowCanvas.Children.Add(new Polyline { Points = serverPts, Stroke = magentaBrush, StrokeThickness = 2 });

        // Overlay retransmissions along bottom baseline
        foreach (var rtx in flow.Retransmissions)
        {
            double x = XAt(rtx.RelativeSeconds);
            var marker = new System.Windows.Shapes.Rectangle
            {
                Width = 8,
                Height = 8,
                Fill = amberBrush,
                Stroke = Brushes.Black,
                RenderTransformOrigin = new System.Windows.Point(0.5, 0.5),
                RenderTransform = new RotateTransform(45),
                ToolTip = $"TCP Retransmission (#{rtx.PacketId})\nDirection: {(rtx.IsClientToServer ? "Client -> Server" : "Server -> Client")}\nSeq={rtx.SequenceNumber}, Len={rtx.PayloadLength} B at +{rtx.RelativeSeconds:F3}s"
            };
            Canvas.SetLeft(marker, x - 4);
            Canvas.SetTop(marker, padT + plotH - 9);
            WindowCanvas.Children.Add(marker);
        }

        var startLbl = new TextBlock { Text = $"+{minT:F2}s", Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
        Canvas.SetLeft(startLbl, padL);
        Canvas.SetTop(startLbl, padT + plotH + 4);
        WindowCanvas.Children.Add(startLbl);

        var endLbl = new TextBlock { Text = $"+{maxT:F2}s", Foreground = mutedBrush, FontSize = 10, FontFamily = new System.Windows.Media.FontFamily("Consolas") };
        Canvas.SetLeft(endLbl, Math.Max(padL, padL + plotW - 48));
        Canvas.SetTop(endLbl, padT + plotH + 4);
        WindowCanvas.Children.Add(endLbl);
    }

    private void RenderLadder()
    {
        LadderCanvas.Children.Clear();
        var flow = _selectedFlow;
        if (flow == null) return;

        LadderClientHeader.Text = $"CLIENT: {flow.ClientEndpoint}";
        LadderServerHeader.Text = $"SERVER: {flow.ServerEndpoint} ({flow.HostOrSni})";

        int maxSteps = Math.Min(flow.LadderSteps.Count, 250);
        const double rowH = 38.0;
        const double topPad = 20.0;
        double canvasW = Math.Max(820, LadderScrollViewer.ViewportWidth > 80 ? LadderScrollViewer.ViewportWidth - 20 : 980);
        double canvasH = Math.Max(240, topPad + maxSteps * rowH + 28);

        LadderCanvas.Width = canvasW;
        LadderCanvas.Height = canvasH;

        double leftX = canvasW * 0.23;
        double rightX = canvasW * 0.77;

        var cyanBrush = (Brush)FindResource("Cyan");
        var magentaBrush = (Brush)FindResource("Magenta");
        var amberBrush = (Brush)FindResource("Amber");
        var greenBrush = (Brush)FindResource("Green");
        var redBrush = (Brush)FindResource("Red");
        var mutedBrush = (Brush)FindResource("Muted");
        var laneStroke = new SolidColorBrush(Color.FromArgb(0x70, 0x3D, 0x52, 0x8A));

        // Vertical swimlanes
        LadderCanvas.Children.Add(new Line { X1 = leftX, Y1 = 8, X2 = leftX, Y2 = canvasH - 12, Stroke = laneStroke, StrokeThickness = 2 });
        LadderCanvas.Children.Add(new Line { X1 = rightX, Y1 = 8, X2 = rightX, Y2 = canvasH - 12, Stroke = laneStroke, StrokeThickness = 2 });

        var monoFont = new System.Windows.Media.FontFamily("Consolas");

        for (int i = 0; i < maxSteps; i++)
        {
            var step = flow.LadderSteps[i];
            double y = topPad + i * rowH + 14;

            // Relative timestamp on left margin
            var tsBlock = new TextBlock
            {
                Text = $"+{step.RelativeMs:F1} ms",
                Foreground = mutedBrush,
                FontFamily = monoFont,
                FontSize = 10.5
            };
            Canvas.SetLeft(tsBlock, 10);
            Canvas.SetTop(tsBlock, y - 7);
            LadderCanvas.Children.Add(tsBlock);

            // Seq / Win summary on right margin
            var seqBlock = new TextBlock
            {
                Text = $"#{step.PacketId} Win={ProcessLatencyRow.FormatWin(step.EffectiveWindowBytes)}",
                Foreground = mutedBrush,
                FontFamily = monoFont,
                FontSize = 10.5
            };
            Canvas.SetLeft(seqBlock, rightX + 14);
            Canvas.SetTop(seqBlock, y - 7);
            LadderCanvas.Children.Add(seqBlock);

            Brush arrowBrush = step.Kind switch
            {
                LadderEventKind.Retransmit => amberBrush,
                LadderEventKind.ZeroWindow or LadderEventKind.Rst => redBrush,
                LadderEventKind.Syn or LadderEventKind.SynAck or LadderEventKind.Fin => greenBrush,
                LadderEventKind.TlsClientHello or LadderEventKind.TlsHandshake => amberBrush,
                _ => step.IsClientToServer ? cyanBrush : magentaBrush
            };

            double xStart = step.IsClientToServer ? leftX : rightX;
            double xEnd = step.IsClientToServer ? rightX : leftX;
            double dir = step.IsClientToServer ? 1.0 : -1.0;

            var shaft = new Line
            {
                X1 = xStart,
                Y1 = y,
                X2 = xEnd,
                Y2 = y,
                Stroke = arrowBrush,
                StrokeThickness = step.Kind is LadderEventKind.Retransmit or LadderEventKind.ZeroWindow or LadderEventKind.Rst ? 2.5 : 1.8,
                StrokeDashArray = step.Kind == LadderEventKind.Retransmit ? [4, 3] : null,
                Cursor = System.Windows.Input.Cursors.Hand
            };

            // Clickable invisible hit target band for easy clicking
            var hitBand = new System.Windows.Shapes.Rectangle
            {
                Width = rightX - leftX + 20,
                Height = rowH - 4,
                Fill = Brushes.Transparent,
                Cursor = System.Windows.Input.Cursors.Hand,
                ToolTip = $"#{step.PacketId} [{step.StageLabel}] +{step.RelativeMs:F2}ms\n{step.Summary}\nSeq={step.Seq} Ack={step.Ack} Win={step.EffectiveWindowBytes:N0} B"
            };
            hitBand.MouseLeftButtonUp += (_, _) => InspectLadderStep(step);
            Canvas.SetLeft(hitBand, leftX - 10);
            Canvas.SetTop(hitBand, y - (rowH - 4) / 2);

            // Arrowhead
            var head = new Polygon
            {
                Fill = arrowBrush,
                Points =
                [
                    new System.Windows.Point(xEnd, y),
                    new System.Windows.Point(xEnd - dir * 9, y - 4.5),
                    new System.Windows.Point(xEnd - dir * 9, y + 4.5)
                ]
            };

            // Centered Stage Label pill
            var badge = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(0x13, 0x1A, 0x29)),
                BorderBrush = arrowBrush,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(7, 1, 7, 1),
                IsHitTestVisible = false,
                Child = new TextBlock
                {
                    Text = $"{step.StageLabel}: {Truncate(step.Summary, 48)}",
                    Foreground = arrowBrush,
                    FontFamily = monoFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.SemiBold
                }
            };
            Canvas.SetLeft(badge, leftX + (rightX - leftX) * 0.14);
            Canvas.SetTop(badge, y - 16);

            LadderCanvas.Children.Add(shaft);
            LadderCanvas.Children.Add(head);
            LadderCanvas.Children.Add(badge);
            LadderCanvas.Children.Add(hitBand);
        }

        if (flow.LadderSteps.Count > maxSteps)
        {
            var more = new TextBlock
            {
                Text = $"... ({flow.LadderSteps.Count - maxSteps} additional frames omitted from ladder preview)",
                Foreground = amberBrush,
                FontSize = 11
            };
            Canvas.SetLeft(more, leftX);
            Canvas.SetTop(more, topPad + maxSteps * rowH + 6);
            LadderCanvas.Children.Add(more);
        }
    }

    private void InspectLadderStep(LadderStep step)
    {
        string rttPart = step.MeasuredRttMs.HasValue ? $" | Correlated RTT: {step.MeasuredRttMs.Value:F2} ms" : "";
        LadderFrameInspectorText.Text =
            $"Frame #{step.PacketId} (Step {step.SequenceIndex})  •  + {step.RelativeMs:F2} ms ({step.TimestampUtc.ToLocalTime():HH:mm:ss.fff})  •  {(step.IsClientToServer ? "Client ➔ Server" : "Server ➔ Client")}\n" +
            $"Stage: {step.StageLabel} | Flags: {step.Flags} | Seq: {step.Seq} | Ack: {step.Ack} | Effective Window: {step.EffectiveWindowBytes:N0} B | Payload: {step.PayloadLength} B{rttPart}\n" +
            $"Detail: {step.Summary}";
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..(max - 3)] + "...";
}
