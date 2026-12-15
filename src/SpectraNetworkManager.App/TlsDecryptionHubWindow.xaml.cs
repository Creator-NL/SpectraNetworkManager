using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Platform.Windows;

namespace SpectraNetworkManager.Ui;

public sealed class TlsSessionRow
{
    public TlsDecryptionResult Result { get; }

    public TlsSessionRow(TlsDecryptionResult result)
    {
        Result = result;
    }

    public string StatusBadge => Result.DecryptedRecords > 0
        ? "🟢 DECRYPTED"
        : Result.KeysMatched ? "🟡 KEY MATCHED" : "🔒 NO KEY";

    public string HostOrSni => string.IsNullOrWhiteSpace(Result.HostOrSni) ? Result.ServerEndpoint : Result.HostOrSni;

    public string VersionAndAppDisplay
    {
        get
        {
            string app = Result.IsHttp2 ? "HTTP/2" : (Result.WebSocketFrames.Count > 0 ? "WebSocket" : "HTTPS/TLS");
            return $"{Result.NegotiatedTlsVersion} · {app}";
        }
    }

    public string PlaintextBytesDisplay => Result.DecryptedRecords > 0
        ? $"{(Result.ClientPlaintextBytes.Length + Result.ServerPlaintextBytes.Length):N0} B"
        : "-";

    public string ProcessDisplay => Result.ProcessDisplay;
    public string EndpointsDisplay => $"{Result.ClientEndpoint} ⇄ {Result.ServerEndpoint}";
}

public sealed class TlsRecordRow
{
    public TlsRecordInfo Info { get; }

    public TlsRecordRow(TlsRecordInfo info)
    {
        Info = info;
    }

    public long RecordIndex => Info.RecordIndex;
    public string DirectionDisplay => Info.IsClientToServer ? "C ➔ S" : "S ➔ C";
    public string ContentTypeName => Info.ContentTypeName;
    public int EncryptedLength => Info.EncryptedLength;
    public string StatusBadge => Info.Decrypted ? "🔓 DECRYPTED" : "🔒 ENCRYPTED";
    public string PlaintextPreview => Info.PlaintextPreview;
}

public partial class TlsDecryptionHubWindow : Window
{
    private readonly Func<IReadOnlyList<CapturedPacket>> _snapshotProvider;
    private readonly AppSettingsStore _appSettings;
    private readonly Action<CarvedStreamObject>? _aiTriageCallback;
    private readonly SslKeylogStore _keylogStore = new();
    private readonly string? _preferredFlowKey;
    private IReadOnlyList<DetectedKeylogBrowser> _browsers = Array.Empty<DetectedKeylogBrowser>();

    public ObservableCollection<TlsSessionRow> SessionRows { get; } = new();
    public ObservableCollection<TlsRecordRow> SelectedRecordRows { get; } = new();

    public TlsDecryptionHubWindow(
        Func<IReadOnlyList<CapturedPacket>> snapshotProvider,
        AppSettingsStore appSettings,
        CapturedPacket? seedPacket = null,
        Action<CarvedStreamObject>? aiTriageCallback = null)
    {
        _snapshotProvider = snapshotProvider ?? throw new ArgumentNullException(nameof(snapshotProvider));
        _appSettings = appSettings ?? throw new ArgumentNullException(nameof(appSettings));
        _aiTriageCallback = aiTriageCallback;
        _preferredFlowKey = seedPacket != null ? TcpLatencyAnalyzer.CanonicalFlowKey(seedPacket) : null;

        InitializeComponent();
        DataContext = this;

        Loaded += (_, _) =>
        {
            RefreshEnvironmentUi();
            ReloadKeysAndDecrypt();
        };
    }

    private void RefreshEnvironmentUi()
    {
        var env = SslKeylogManager.InspectEnvironment(_appSettings.Settings.SslKeylogFilePath);
        if (string.IsNullOrWhiteSpace(KeylogPathBox.Text))
            KeylogPathBox.Text = env.EffectivePath;

        bool envSet = !string.IsNullOrWhiteSpace(env.UserEnvValue) || !string.IsNullOrWhiteSpace(env.ProcessEnvValue);
        EnvStatusBadge.Text = envSet ? "SSLKEYLOGFILE Env: ACTIVE" : "SSLKEYLOGFILE Env: OFF";
        EnvStatusBadge.Foreground = (Brush)FindResource(envSet ? "Green" : "Amber");

        _browsers = env.InstalledBrowsers;
        BrowserLaunchCombo.Items.Clear();
        foreach (var b in _browsers)
        {
            BrowserLaunchCombo.Items.Add(b.IsCurrentlyRunning ? $"{b.DisplayName} (Running)" : b.DisplayName);
        }
        if (BrowserLaunchCombo.Items.Count > 0)
            BrowserLaunchCombo.SelectedIndex = 0;

        LaunchBrowserBtn.IsEnabled = _browsers.Count > 0;
        var runningNames = _browsers.Where(b => b.IsCurrentlyRunning).Select(b => b.DisplayName).ToList();
        BrowserHintText.Text = runningNames.Count > 0
            ? $"Note: {string.Join(", ", runningNames)} already running — click 'Launch Clean Session' for instant isolated keylogging, or restart those browsers after enabling the Env variable."
            : "Enable Windows SSLKEYLOGFILE Env (or launch a clean browser session on the right) while capturing packets to decrypt HTTPS in real time.";
    }

    private void ReloadKeysAndDecrypt()
    {
        string path = KeylogPathBox.Text.Trim();
        _keylogStore.Clear();
        if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
        {
            _keylogStore.LoadFromFile(path);
        }

        KeylogCountBadge.Text = $"Keylog Sessions: {_keylogStore.SessionCount:N0}";

        var snapshot = _snapshotProvider();
        var results = TlsStreamDecryptor.DecryptAllSessions(snapshot, _keylogStore);

        string? prevCr = (TlsSessionsGrid.SelectedItem as TlsSessionRow)?.Result.ClientRandomHex;
        SessionRows.Clear();
        foreach (var r in results)
        {
            SessionRows.Add(new TlsSessionRow(r));
        }
        TlsSessionsHeaderText.Text = $"CAPTURED TLS / HTTPS SESSIONS ({SessionRows.Count})";

        TlsSessionRow? pick = null;
        if (!string.IsNullOrEmpty(prevCr))
            pick = SessionRows.FirstOrDefault(r => r.Result.ClientRandomHex == prevCr);

        if (pick == null && !string.IsNullOrEmpty(_preferredFlowKey))
        {
            pick = SessionRows.FirstOrDefault(r =>
                $"{r.Result.ClientEndpoint}<->{r.Result.ServerEndpoint}" == _preferredFlowKey ||
                $"{r.Result.ServerEndpoint}<->{r.Result.ClientEndpoint}" == _preferredFlowKey);
        }

        if (pick == null && SessionRows.Count > 0)
            pick = SessionRows.FirstOrDefault(r => r.Result.DecryptedRecords > 0) ?? SessionRows[0];

        TlsSessionsGrid.SelectedItem = pick;
        ShowSelectedSession(pick?.Result);
    }

    private void ShowSelectedSession(TlsDecryptionResult? res)
    {
        SelectedRecordRows.Clear();
        if (res == null)
        {
            SelectedTlsTitle.Text = "Select a TLS session to inspect";
            SelectedTlsDiag.Text = "No TLS/HTTPS handshakes found in the current packet capture buffer yet.";
            Http2DecodedBox.Text = "";
            DecryptedRichTextBox.Document = new FlowDocument();
            CarveDecryptedBtn.IsEnabled = false;
            return;
        }

        SelectedTlsTitle.Text = $"{res.HostOrSni}  ({res.NegotiatedTlsVersion} · {res.CipherSuiteName})";
        string crBrief = string.IsNullOrEmpty(res.ClientRandomHex) ? "-" : $"{res.ClientRandomHex[..Math.Min(24, res.ClientRandomHex.Length)]}...";
        SelectedTlsDiag.Text = $"{res.DiagnosticStatus}  |  ClientRandom: {crBrief}  |  {res.DecryptedSummaryDisplay}";
        CarveDecryptedBtn.IsEnabled = res.ClientPlaintextBytes.Length > 0 || res.ServerPlaintextBytes.Length > 0;

        foreach (var rec in res.Records)
        {
            SelectedRecordRows.Add(new TlsRecordRow(rec));
        }

        // 1. Build Decoded HTTP/2 & HTTP/1.x Text
        var sb = new StringBuilder();
        if (res.Http2Frames.Count > 0)
        {
            sb.AppendLine($"=== DECODED HTTP/2 FRAMES ({res.Http2Frames.Count} frames) ===");
            sb.AppendLine();
            foreach (var f in res.Http2Frames)
            {
                string dir = f.IsClientToServer ? "[CLIENT ➔ SERVER]" : "[SERVER ➔ CLIENT]";
                sb.AppendLine($"{dir} Stream #{f.StreamId}  {f.FrameTypeName} (Len={f.Length}, Flags=0x{f.Flags:X2})");
                foreach (var (name, val) in f.Headers)
                {
                    sb.AppendLine($"    {name}: {val}");
                }
                if (!string.IsNullOrWhiteSpace(f.BodyPreview))
                {
                    sb.AppendLine("    --- Body / Info ---");
                    sb.AppendLine("    " + f.BodyPreview.Replace("\n", "\n    "));
                }
                sb.AppendLine();
            }
        }
        else if (res.WebSocketFrames.Count > 0)
        {
            sb.AppendLine($"=== DECODED WEBSOCKET FRAMES ({res.WebSocketFrames.Count} frames) ===");
            sb.AppendLine();
            foreach (var ws in res.WebSocketFrames)
            {
                string dir = ws.IsClientToServer ? "[CLIENT ➔ SERVER]" : "[SERVER ➔ CLIENT]";
                sb.AppendLine($"{dir} {ws.OpcodeName} (Fin={ws.Fin}, Len={ws.PayloadLength}):");
                sb.AppendLine(ws.TextOrHexPreview);
                sb.AppendLine();
            }
        }
        else if (res.ClientPlaintextBytes.Length > 0 || res.ServerPlaintextBytes.Length > 0)
        {
            sb.AppendLine("=== DECRYPTED APPLICATION PLAINTEXT (HTTP/1.x / Raw TLS App Data) ===");
            if (res.ClientPlaintextBytes.Length > 0)
            {
                sb.AppendLine("\n--- CLIENT OUTBOUND ---");
                sb.AppendLine(TcpStreamReassembler.FormatPayload(res.ClientPlaintextBytes, TcpStreamFormat.Utf8));
            }
            if (res.ServerPlaintextBytes.Length > 0)
            {
                sb.AppendLine("\n--- SERVER INBOUND ---");
                sb.AppendLine(TcpStreamReassembler.FormatPayload(res.ServerPlaintextBytes, TcpStreamFormat.Utf8));
            }
        }
        else
        {
            sb.AppendLine(res.DiagnosticStatus);
            sb.AppendLine("\nTip: Ensure Chrome / Edge / Brave / Firefox was started with SSLKEYLOGFILE before opening the connection so ClientRandom keys match the captured handshake.");
        }
        Http2DecodedBox.Text = sb.ToString();

        // 2. Build Dual-Color RichTextBox Dialogue
        var doc = new FlowDocument
        {
            PagePadding = new Thickness(4),
            FontFamily = new System.Windows.Media.FontFamily("Consolas"),
            FontSize = 12
        };

        void AddBlock(string title, byte[] payload, Brush color)
        {
            if (payload.Length == 0) return;
            var hdr = new Paragraph(new Run(title))
            {
                Foreground = color,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 6, 0, 2)
            };
            var body = new Paragraph(new Run(TcpStreamReassembler.FormatPayload(payload, TcpStreamFormat.Utf8)))
            {
                Foreground = color,
                Margin = new Thickness(0, 0, 0, 8)
            };
            doc.Blocks.Add(hdr);
            doc.Blocks.Add(body);
        }

        AddBlock($"──── CLIENT OUTBOUND DECRYPTED ({res.ClientPlaintextBytes.Length:N0} B) ────", res.ClientPlaintextBytes, (Brush)FindResource("Cyan"));
        AddBlock($"──── SERVER INBOUND DECRYPTED ({res.ServerPlaintextBytes.Length:N0} B) ────", res.ServerPlaintextBytes, (Brush)FindResource("Magenta"));
        DecryptedRichTextBox.Document = doc;
    }

    private void OnReloadAndDecryptClick(object sender, RoutedEventArgs e)
    {
        RefreshEnvironmentUi();
        ReloadKeysAndDecrypt();
    }

    private void OnBrowseKeylogClick(object sender, RoutedEventArgs e)
    {
        var ofd = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select SSLKEYLOGFILE",
            Filter = "Keylog / Log Files (*.log;*.txt)|*.log;*.txt|All Files (*.*)|*.*"
        };
        if (ofd.ShowDialog(this) != true) return;

        KeylogPathBox.Text = ofd.FileName;
        _appSettings.Save(_appSettings.Settings with { SslKeylogFilePath = ofd.FileName });
        ReloadKeysAndDecrypt();
    }

    private void OnEnableKeylogEnvClick(object sender, RoutedEventArgs e)
    {
        string targetPath = string.IsNullOrWhiteSpace(KeylogPathBox.Text)
            ? SslKeylogManager.DefaultKeylogFilePath
            : KeylogPathBox.Text.Trim();

        try
        {
            SslKeylogManager.EnableUserEnvironmentVariable(targetPath);
            KeylogPathBox.Text = targetPath;
            _appSettings.Save(_appSettings.Settings with { SslKeylogFilePath = targetPath });
            RefreshEnvironmentUi();
            ReloadKeysAndDecrypt();
            MessageBox.Show(this,
                $"Windows User environment variable SSLKEYLOGFILE enabled:\n\n{targetPath}\n\nNote: Already-open Chrome/Edge/Brave/Firefox windows must be restarted OR use 'Launch Clean Session' so new TLS sessions log keys cleanly.",
                "SSLKEYLOGFILE Enabled",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not configure SSLKEYLOGFILE: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnDisableKeylogEnvClick(object sender, RoutedEventArgs e)
    {
        SslKeylogManager.DisableUserEnvironmentVariable();
        _keylogStore.Clear();
        _appSettings.Save(_appSettings.Settings with { SslKeylogFilePath = string.Empty });
        RefreshEnvironmentUi();
        ReloadKeysAndDecrypt();
    }

    private void OnLaunchBrowserClick(object sender, RoutedEventArgs e)
    {
        int idx = BrowserLaunchCombo.SelectedIndex;
        if (idx < 0 || idx >= _browsers.Count) return;

        string targetPath = string.IsNullOrWhiteSpace(KeylogPathBox.Text)
            ? SslKeylogManager.DefaultKeylogFilePath
            : KeylogPathBox.Text.Trim();

        try
        {
            _appSettings.Save(_appSettings.Settings with { SslKeylogFilePath = targetPath });
            SslKeylogManager.LaunchBrowserWithKeylogging(_browsers[idx], targetPath);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not launch browser: {ex.Message}", "Browser Launch Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnSessionSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ShowSelectedSession((TlsSessionsGrid.SelectedItem as TlsSessionRow)?.Result);
    }

    private void OnSubTabChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || Http2DecodedBox == null || DialogueBorder == null || TlsRecordsGrid == null) return;
        Http2DecodedBox.Visibility = SubTabHttp2.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        DialogueBorder.Visibility = SubTabDialogue.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        TlsRecordsGrid.Visibility = SubTabRecords.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnCarveDecryptedClick(object sender, RoutedEventArgs e)
    {
        if (TlsSessionsGrid.SelectedItem is not TlsSessionRow row) return;
        var res = row.Result;

        var turns = new List<TcpStreamTurn>();
        if (res.Http2Frames.Count > 0)
        {
            foreach (var f in res.Http2Frames)
            {
                if (f.FrameTypeName == "DATA" && f.RawPayload.Length > 0)
                {
                    turns.Add(new TcpStreamTurn(f.IsClientToServer, DateTimeOffset.UtcNow, 1, f.RawPayload));
                }
            }
        }
        else
        {
            if (res.ClientPlaintextBytes.Length > 0)
                turns.Add(new TcpStreamTurn(true, DateTimeOffset.UtcNow, 1, res.ClientPlaintextBytes));
            if (res.ServerPlaintextBytes.Length > 0)
                turns.Add(new TcpStreamTurn(false, DateTimeOffset.UtcNow, 1, res.ServerPlaintextBytes));
        }

        var decryptedStream = new TcpStreamReassemblyResult(
            res.ClientEndpoint,
            res.ServerEndpoint,
            res.HostOrSni,
            res.ProcessDisplay,
            turns.Count,
            res.ClientPlaintextBytes.Length,
            res.ServerPlaintextBytes.Length,
            ContainsEncryptedTls: false,
            Turns: turns);

        var carver = new FileCarvingWindow(decryptedStream, _aiTriageCallback) { Owner = this };
        carver.Show();
    }
}
