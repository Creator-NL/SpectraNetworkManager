using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Ui;

public partial class FollowTcpStreamWindow : Window
{
    private readonly TcpStreamReassemblyResult _result;
    private readonly Action? _openTlsDecryptCallback;
    private readonly StringBuilder _plainExportText = new();

    public FollowTcpStreamWindow(TcpStreamReassemblyResult result, Action? openTlsDecryptCallback = null)
    {
        InitializeComponent();
        _result = result;
        _openTlsDecryptCallback = openTlsDecryptCallback;

        StreamEndpointsText.Text = $"{result.ClientEndpoint} ⇄ {result.ServerEndpoint}   |   Host: {result.HostOrSni}   |   Process: {result.ProcessDisplay}";
        ClientBytesBadge.Text = $"Client Outbound: {FormatBytes(result.ClientBytes)}";
        ServerBytesBadge.Text = $"Server Inbound: {FormatBytes(result.ServerBytes)}";
        StreamMetaText.Text = $"{result.TotalMatchedPackets} TCP packet(s) • {result.Turns.Count} turn(s)";

        if (result.ContainsEncryptedTls)
        {
            TlsNoticeBanner.Visibility = Visibility.Visible;
            if (_openTlsDecryptCallback != null)
            {
                OpenTlsDecryptBtn.Visibility = Visibility.Visible;
            }
        }

        RenderStream();
    }

    private void OnOpenTlsDecryptClick(object sender, RoutedEventArgs e)
    {
        _openTlsDecryptCallback?.Invoke();
    }

    private void OnRenderOptionsChanged(object sender, RoutedEventArgs e)
    {
        if (StreamRichTextBox != null) RenderStream();
    }

    private void RenderStream()
    {
        var doc = new FlowDocument
        {
            PageWidth = 2400,
            Background = Brushes.Transparent
        };

        _plainExportText.Clear();

        if (_result.Turns.Count == 0)
        {
            var emptyPara = new Paragraph(new Run("(No TCP application payload bytes captured in this stream yet — only SYN/ACK control handshakes.)"))
            {
                Foreground = (Brush)FindResource("Muted")
            };
            doc.Blocks.Add(emptyPara);
            StreamRichTextBox.Document = doc;
            return;
        }

        int dirIndex = DirectionFilterCombo?.SelectedIndex ?? 0;
        var format = (FormatCombo?.SelectedIndex ?? 0) switch
        {
            1 => TcpStreamFormat.Utf8,
            2 => TcpStreamFormat.HexDump,
            3 => TcpStreamFormat.CArray,
            _ => TcpStreamFormat.Ascii
        };
        string search = StreamSearchBox?.Text?.Trim() ?? string.Empty;

        var cyanBrush = (Brush)FindResource("Cyan");
        var magentaBrush = (Brush)FindResource("Magenta");
        var mutedBrush = (Brush)FindResource("Muted");

        foreach (var turn in _result.Turns)
        {
            if (dirIndex == 1 && !turn.IsClientToServer) continue;
            if (dirIndex == 2 && turn.IsClientToServer) continue;

            string text = TcpStreamReassembler.FormatPayload(turn.Payload, format);
            if (!string.IsNullOrEmpty(search) &&
                !text.Contains(search, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string speakerHeader = turn.IsClientToServer
                ? $"━━ ➡️ CLIENT ({_result.ClientEndpoint}) [{turn.Timestamp.ToLocalTime():HH:mm:ss.fff} • {turn.PacketCount} pkt(s) • {turn.Payload.Length} B] ━━"
                : $"━━ ⬅️ SERVER ({_result.ServerEndpoint}) [{turn.Timestamp.ToLocalTime():HH:mm:ss.fff} • {turn.PacketCount} pkt(s) • {turn.Payload.Length} B] ━━";

            var headerPara = new Paragraph(new Run(speakerHeader))
            {
                Foreground = mutedBrush,
                Margin = new Thickness(0, 6, 0, 2),
                FontSize = 11
            };
            doc.Blocks.Add(headerPara);

            var payloadPara = new Paragraph(new Run(text))
            {
                Foreground = turn.IsClientToServer ? cyanBrush : magentaBrush,
                Margin = new Thickness(0, 0, 0, 8)
            };
            doc.Blocks.Add(payloadPara);

            _plainExportText.AppendLine(speakerHeader);
            _plainExportText.AppendLine(text);
            _plainExportText.AppendLine();
        }

        StreamRichTextBox.Document = doc;
    }

    private void OnCopyStreamClick(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Windows.Clipboard.SetText(_plainExportText.ToString());
            CopyConfirmText.Text = "✔ Copied reconstructed stream to clipboard!";
        }
        catch { }
    }

    private void OnSaveRawClick(object sender, RoutedEventArgs e)
    {
        try
        {
            var sfd = new Microsoft.Win32.SaveFileDialog
            {
                Title = "Save Raw TCP Stream Payload",
                FileName = $"tcp-stream-{DateTime.Now:yyyyMMdd-HHmmss}.bin",
                Filter = "Binary Stream (*.bin)|*.bin|Text Log (*.txt)|*.txt|All Files (*.*)|*.*"
            };

            if (sfd.ShowDialog(this) == true)
            {
                if (sfd.FileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                {
                    File.WriteAllText(sfd.FileName, _plainExportText.ToString(), Encoding.UTF8);
                }
                else
                {
                    using var fs = File.Create(sfd.FileName);
                    foreach (var turn in _result.Turns)
                    {
                        fs.Write(turn.Payload, 0, turn.Payload.Length);
                    }
                }
                CopyConfirmText.Text = $"✔ Saved stream to {Path.GetFileName(sfd.FileName)}";
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not save stream: {ex.Message}", "Save Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnCarveObjectsClick(object sender, RoutedEventArgs e)
    {
        var dlg = new FileCarvingWindow(_result) { Owner = this };
        dlg.Show();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F2} MB";
    }
}
