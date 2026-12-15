using System.Collections.ObjectModel;
using System.IO;
using System.Media;
using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Ui;

public sealed class RtpStreamRow
{
    public RtpMediaSession Stream { get; }

    public RtpStreamRow(RtpMediaSession stream)
    {
        Stream = stream;
    }

    public string AudioStatusBadge => Stream.IsAudioPlayable ? "🔊 PLAYABLE" : "📦 ENCODED";
    public string CodecDisplay => $"{Stream.CodecName} ({Stream.SampleRateHz / 1000.0:0.#} kHz)";
    public string SsrcDisplay => $"0x{Stream.Ssrc:X8}";
    public string PacketsAndLossDisplay => $"{Stream.PacketCount} / {Stream.LostPackets} lost";
    public string DurationDisplay => $"{Stream.DurationSeconds:0.00} s";
    public string ProcessDisplay => Stream.ProcessDisplay;
    public string EndpointsDisplay => $"{Stream.SourceEndpoint} ➔ {Stream.DestinationEndpoint}";
}

public partial class VoipAudioPlayerWindow : Window
{
    private static readonly System.Windows.Media.Brush BarBrushPlayable =
        new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(56, 217, 169));
    private static readonly System.Windows.Media.Brush BarBrushEncoded =
        new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(250, 176, 5));
    private static readonly System.Windows.Media.Brush BaselineBrush =
        new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(42, 54, 68));

    private readonly Func<IReadOnlyList<CapturedPacket>> _snapshotProvider;
    private readonly uint? _preferredSsrc;
    private SoundPlayer? _activePlayer;
    private MemoryStream? _activeAudioStream;

    public ObservableCollection<RtpStreamRow> StreamRows { get; } = new();

    public VoipAudioPlayerWindow(
        Func<IReadOnlyList<CapturedPacket>> snapshotProvider,
        CapturedPacket? seedPacket = null)
    {
        _snapshotProvider = snapshotProvider ?? throw new ArgumentNullException(nameof(snapshotProvider));
        if (seedPacket != null &&
            seedPacket.HostOrSni is { Length: > 0 } h &&
            h.Contains("0x", StringComparison.OrdinalIgnoreCase))
        {
            int idx = h.IndexOf("0x", StringComparison.OrdinalIgnoreCase);
            string hex = h[(idx + 2)..];
            int end = 0;
            while (end < hex.Length && Uri.IsHexDigit(hex[end])) end++;
            if (end > 0 && uint.TryParse(hex[..end], System.Globalization.NumberStyles.HexNumber, null, out uint parsed))
                _preferredSsrc = parsed;
        }

        InitializeComponent();
        DataContext = this;

        Loaded += (_, _) => ScanAndPopulate();
        Closed += (_, _) => StopActivePlayback();
    }

    private void OnScanCaptureClick(object sender, RoutedEventArgs e) => ScanAndPopulate();

    private void ScanAndPopulate()
    {
        StopActivePlayback();

        var packets = _snapshotProvider();
        var streams = RtpAudioEngine.ExtractRtpAudioStreams(packets);

        StreamRows.Clear();
        int totalPkts = 0;
        int totalLost = 0;
        RtpStreamRow? toSelect = null;

        foreach (var s in streams)
        {
            var row = new RtpStreamRow(s);
            StreamRows.Add(row);
            totalPkts += s.PacketCount;
            totalLost += s.LostPackets;

            if (toSelect == null || (_preferredSsrc.HasValue && s.Ssrc == _preferredSsrc.Value))
            {
                toSelect = row;
            }
        }

        StreamCountBadge.Text = $"RTP Streams: {streams.Count}";
        StreamsHeaderText.Text = $"DETECTED RTP STREAMS ({streams.Count})";
        PacketLossBadge.Text = $"Total Packets: {totalPkts:N0} | Lost: {totalLost:N0}";
        PacketLossBadge.Foreground = totalLost > 0
            ? (System.Windows.Media.Brush)FindResource("Amber")
            : (System.Windows.Media.Brush)FindResource("Green");

        if (toSelect != null)
        {
            RtpStreamsGrid.SelectedItem = toSelect;
        }
        else
        {
            UpdateSelectedStreamUi(null);
        }
    }

    private void OnStreamSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        StopActivePlayback();
        var row = RtpStreamsGrid.SelectedItem as RtpStreamRow;
        UpdateSelectedStreamUi(row?.Stream);
    }

    private void UpdateSelectedStreamUi(RtpMediaSession? stream)
    {
        if (stream == null)
        {
            SelectedStreamTitle.Text = StreamRows.Count == 0
                ? "No VoIP / RTP streams detected in the active capture buffer."
                : "Select an RTP stream on the left to inspect its waveform and play audio.";
            SelectedStreamMeta.Text = "Supported lossless in-app WAV decoding: G.711 μ-law (PT 0), G.711 A-law (PT 8), and Linear PCM L16 (PT 10 / 11).";
            PlayBtn.IsEnabled = false;
            StopBtn.IsEnabled = false;
            ExportWavBtn.IsEnabled = false;
            PlaybackStatusText.Text = "Filter packets by 'VoIP / RTP Audio' or capture active voice/SIP media to analyze.";
            DrawWaveform(null);
            return;
        }

        SelectedStreamTitle.Text = $"{stream.CodecName}  |  SSRC 0x{stream.Ssrc:X8}  |  {stream.SourceEndpoint} ➔ {stream.DestinationEndpoint}";
        SelectedStreamMeta.Text = $"Process: {stream.ProcessDisplay}   •   {stream.PacketCount:N0} packets ({stream.LostPackets:N0} lost)   •   {stream.SampleRateHz:N0} Hz / {stream.Channels}ch   •   Duration: {stream.DurationSeconds:0.00} s";

        bool hasWav = stream.IsAudioPlayable && stream.WavFileBytes is { Length: > 44 };
        PlayBtn.IsEnabled = hasWav;
        ExportWavBtn.IsEnabled = hasWav;
        StopBtn.IsEnabled = hasWav;

        PlaybackStatusText.Text = hasWav
            ? $"Synthesized {stream.WavFileBytes!.Length:N0}-byte 16-bit PCM WAV ready for playback or export."
            : $"Stream uses compressed/dynamic payload ({stream.CodecName}, PT {stream.PayloadType}). Packet envelope and loss metrics shown; raw G.711 PCMU/PCMA/L16 required for native PCM WAV synthesis.";

        DrawWaveform(stream);
    }

    private void OnWaveformCanvasSizeChanged(object sender, SizeChangedEventArgs e)
    {
        var row = RtpStreamsGrid.SelectedItem as RtpStreamRow;
        DrawWaveform(row?.Stream);
    }

    private void DrawWaveform(RtpMediaSession? stream)
    {
        WaveformCanvas.Children.Clear();

        if (stream == null || stream.WaveformPeaks.Count == 0)
        {
            WaveformEmptyText.Visibility = Visibility.Visible;
            return;
        }

        WaveformEmptyText.Visibility = Visibility.Collapsed;
        double width = WaveformCanvas.ActualWidth;
        double height = WaveformCanvas.ActualHeight;
        if (width < 20 || height < 20) return;

        double midY = height / 2.0;
        var baseline = new System.Windows.Shapes.Line
        {
            X1 = 0,
            X2 = width,
            Y1 = midY,
            Y2 = midY,
            Stroke = BaselineBrush,
            StrokeThickness = 1
        };
        WaveformCanvas.Children.Add(baseline);

        int count = stream.WaveformPeaks.Count;
        double slot = width / count;
        double barWidth = Math.Max(1.5, slot * 0.72);
        var brush = stream.IsAudioPlayable ? BarBrushPlayable : BarBrushEncoded;

        for (int i = 0; i < count; i++)
        {
            float amp = Math.Clamp(stream.WaveformPeaks[i], 0.03f, 1.0f);
            double barHeight = Math.Max(4.0, amp * (height - 16.0));
            var bar = new System.Windows.Shapes.Rectangle
            {
                Width = barWidth,
                Height = barHeight,
                Fill = brush,
                RadiusX = 1,
                RadiusY = 1
            };
            Canvas.SetLeft(bar, i * slot + (slot - barWidth) / 2.0);
            Canvas.SetTop(bar, midY - barHeight / 2.0);
            WaveformCanvas.Children.Add(bar);
        }
    }

    private void OnPlayAudioClick(object sender, RoutedEventArgs e)
    {
        if (RtpStreamsGrid.SelectedItem is not RtpStreamRow row || row.Stream.WavFileBytes is not { Length: > 44 } wavBytes)
            return;

        try
        {
            StopActivePlayback();
            _activeAudioStream = new MemoryStream(wavBytes, writable: false);
            _activePlayer = new SoundPlayer(_activeAudioStream);
            _activePlayer.Play();
            PlaybackStatusText.Text = $"🔊 Playing SSRC 0x{row.Stream.Ssrc:X8} ({row.Stream.CodecName}, {row.Stream.DurationSeconds:0.00} s)...";
        }
        catch (Exception ex)
        {
            PlaybackStatusText.Text = $"Playback failed: {ex.Message}";
        }
    }

    private void OnStopAudioClick(object sender, RoutedEventArgs e)
    {
        StopActivePlayback();
        PlaybackStatusText.Text = "⏹ Playback stopped.";
    }

    private void OnExportWavClick(object sender, RoutedEventArgs e)
    {
        if (RtpStreamsGrid.SelectedItem is not RtpStreamRow row || row.Stream.WavFileBytes is not { Length: > 44 } wavBytes)
            return;

        var dlg = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Export Reconstructed VoIP RTP Audio",
            Filter = "WAV Audio (*.wav)|*.wav",
            FileName = $"rtp_0x{row.Stream.Ssrc:X8}_{row.Stream.SampleRateHz}Hz.wav"
        };

        if (dlg.ShowDialog(this) != true)
            return;

        File.WriteAllBytes(dlg.FileName, wavBytes);
        PlaybackStatusText.Text = $"💾 Exported {wavBytes.Length:N0} bytes to {Path.GetFileName(dlg.FileName)}.";
    }

    private void StopActivePlayback()
    {
        if (_activePlayer != null)
        {
            try { _activePlayer.Stop(); } catch { /* best-effort stop on close */ }
            _activePlayer.Dispose();
            _activePlayer = null;
        }
        _activeAudioStream?.Dispose();
        _activeAudioStream = null;
    }
}
