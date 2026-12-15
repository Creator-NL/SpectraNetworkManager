using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media.Imaging;
using SpectraNetworkManager.Core;

namespace SpectraNetworkManager.Ui;

public partial class FileCarvingWindow : Window
{
    private readonly Func<IReadOnlyList<CapturedPacket>> _snapshotProvider;
    private readonly CapturedPacket? _streamSeed;
    private readonly TcpStreamReassemblyResult? _fixedStream;
    private readonly Action<CarvedStreamObject>? _aiTriageCallback;
    private IReadOnlyList<CarvedStreamObject> _allCarved = Array.Empty<CarvedStreamObject>();

    public ObservableCollection<CarvedStreamObject> FilteredObjects { get; } = new();

    public FileCarvingWindow(
        Func<IReadOnlyList<CapturedPacket>> snapshotProvider,
        CapturedPacket? streamSeed = null,
        Action<CarvedStreamObject>? aiTriageCallback = null)
    {
        _snapshotProvider = snapshotProvider ?? throw new ArgumentNullException(nameof(snapshotProvider));
        _streamSeed = streamSeed;
        _aiTriageCallback = aiTriageCallback;
        InitializeComponent();
        DataContext = this;

        if (aiTriageCallback == null)
        {
            SpectraAiBtn.Visibility = Visibility.Collapsed;
        }

        if (_streamSeed != null)
        {
            ScanAllStreamsCheck.IsChecked = false;
        }

        Loaded += (_, _) => Rescan();
    }

    public FileCarvingWindow(
        TcpStreamReassemblyResult singleStream,
        Action<CarvedStreamObject>? aiTriageCallback = null)
    {
        _fixedStream = singleStream ?? throw new ArgumentNullException(nameof(singleStream));
        _snapshotProvider = static () => Array.Empty<CapturedPacket>();
        _aiTriageCallback = aiTriageCallback;
        InitializeComponent();
        DataContext = this;

        ScanAllStreamsCheck.IsChecked = false;
        ScanAllStreamsCheck.IsEnabled = false;
        if (aiTriageCallback == null)
        {
            SpectraAiBtn.Visibility = Visibility.Collapsed;
        }

        Loaded += (_, _) => Rescan();
    }

    private void Rescan()
    {
        if (_fixedStream != null)
        {
            _allCarved = StreamFileCarver.CarveFromStream(_fixedStream);
            CarverSubtitleText.Text = $"Stream {_fixedStream.ClientEndpoint} ⇄ {_fixedStream.ServerEndpoint} ({_fixedStream.HostOrSni}): carved {_allCarved.Count} object(s).";
            ApplyFilter();
            return;
        }

        var snapshot = _snapshotProvider();
        bool scanAll = ScanAllStreamsCheck.IsChecked == true || _streamSeed == null;

        if (scanAll)
        {
            _allCarved = StreamFileCarver.CarveFromPackets(snapshot);
            CarverSubtitleText.Text = $"Scanned {snapshot.Count:N0} captured packet(s) across all TCP/HTTP streams. Extracted {_allCarved.Count} object(s).";
        }
        else
        {
            var stream = TcpStreamReassembler.Reassemble(_streamSeed!, snapshot);
            _allCarved = StreamFileCarver.CarveFromStream(stream);
            CarverSubtitleText.Text = $"Stream {stream.ClientEndpoint} ⇄ {stream.ServerEndpoint} ({stream.HostOrSni}): carved {_allCarved.Count} object(s).";
        }

        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (!IsLoaded) return;

        int catIdx = CategoryFilterCombo.SelectedIndex;
        string term = SearchBox.Text.Trim();

        FilteredObjects.Clear();
        int highRisk = 0;

        foreach (var obj in _allCarved)
        {
            bool catOk = catIdx switch
            {
                1 => obj.Category == CarvedObjectCategory.Image,
                2 => obj.Category == CarvedObjectCategory.WebAsset,
                3 => obj.Category is CarvedObjectCategory.Executable or CarvedObjectCategory.Archive,
                _ => true
            };
            if (!catOk) continue;

            if (!string.IsNullOrEmpty(term))
            {
                bool textMatch =
                    obj.SuggestedFileName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    obj.Extension.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    obj.HostOrSni.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    obj.ProcessDisplay.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    obj.Sha256.Contains(term, StringComparison.OrdinalIgnoreCase);
                if (!textMatch) continue;
            }

            FilteredObjects.Add(obj);
            if (obj.IsHighRiskBinary) highRisk++;
        }

        CarverCountBadge.Text = $"Objects: {FilteredObjects.Count}";
        CarverExecBadge.Text = $"High-Risk Binaries: {highRisk}";

        if (FilteredObjects.Count > 0)
            CarvedObjectsGrid.SelectedIndex = 0;
        else
            ShowInspector(null);
    }

    private void ShowInspector(CarvedStreamObject? obj)
    {
        if (obj == null)
        {
            ExecWarningBanner.Visibility = Visibility.Collapsed;
            InspectorTitleText.Text = "Select a carved object to inspect";
            InspectorMetaText.Text = "No matching extracted objects found in buffer.";
            InspectorShaBox.Text = "-";
            VirusTotalBtn.IsEnabled = false;
            SpectraAiBtn.IsEnabled = false;
            CopyShaBtn.IsEnabled = false;
            SaveObjBtn.IsEnabled = false;
            ImagePreviewControl.Visibility = Visibility.Collapsed;
            ImagePreviewControl.Source = null;
            TextOrHexPreviewBox.Visibility = Visibility.Visible;
            TextOrHexPreviewBox.Text = "Select an extracted file to inspect its safe in-memory preview, headers, or hex dump.";
            return;
        }

        ExecWarningBanner.Visibility = obj.IsHighRiskBinary ? Visibility.Visible : Visibility.Collapsed;
        InspectorTitleText.Text = $"{obj.CategoryBadge}  {obj.SuggestedFileName}";
        InspectorMetaText.Text =
            $"MIME: {obj.ContentType}  •  Size: {obj.SizeBytes:N0} bytes ({obj.SizeDisplay})  •  Method: {obj.SourceMethod}\n" +
            $"Flow: {obj.ClientEndpoint} ⇄ {obj.ServerEndpoint} ({obj.Direction})  •  Host: {obj.HostOrSni}  •  Process: {obj.ProcessDisplay}\n" +
            $"Analysis: {obj.DetailSummary}";
        InspectorShaBox.Text = obj.Sha256;

        VirusTotalBtn.IsEnabled = true;
        SpectraAiBtn.IsEnabled = _aiTriageCallback != null;
        CopyShaBtn.IsEnabled = true;
        SaveObjBtn.IsEnabled = true;

        if (obj.Category == CarvedObjectCategory.Image && !obj.Extension.Equals(".svg", StringComparison.OrdinalIgnoreCase))
        {
            if (TryLoadImagePreview(obj.Data, out var bitmap))
            {
                ImagePreviewControl.Source = bitmap;
                ImagePreviewControl.Visibility = Visibility.Visible;
                TextOrHexPreviewBox.Visibility = Visibility.Collapsed;
                return;
            }
        }

        ImagePreviewControl.Visibility = Visibility.Collapsed;
        ImagePreviewControl.Source = null;
        TextOrHexPreviewBox.Visibility = Visibility.Visible;

        if (obj.Category == CarvedObjectCategory.WebAsset || obj.Extension.Equals(".svg", StringComparison.OrdinalIgnoreCase))
        {
            int previewLen = Math.Min(obj.Data.Length, 32768);
            string text = Encoding.UTF8.GetString(obj.Data, 0, previewLen);
            if (obj.Data.Length > previewLen)
                text += $"\n\n... ({obj.Data.Length - previewLen:N0} additional bytes omitted from preview)";
            TextOrHexPreviewBox.Text = text;
        }
        else
        {
            TextOrHexPreviewBox.Text = BuildHexPreview(obj.Data);
        }
    }

    private static bool TryLoadImagePreview(byte[] data, out BitmapImage? bitmap)
    {
        bitmap = null;
        try
        {
            using var ms = new MemoryStream(data);
            var img = new BitmapImage();
            img.BeginInit();
            img.CacheOption = BitmapCacheOption.OnLoad;
            img.StreamSource = ms;
            img.EndInit();
            img.Freeze();
            bitmap = img;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string BuildHexPreview(byte[] data)
    {
        int len = Math.Min(data.Length, 2048);
        var sb = new StringBuilder();
        for (int i = 0; i < len; i += 16)
        {
            sb.Append($"{i:X6}  ");
            for (int j = 0; j < 16; j++)
            {
                sb.Append(i + j < len ? $"{data[i + j]:X2} " : "   ");
                if (j == 7) sb.Append(' ');
            }
            sb.Append(" |");
            for (int j = 0; j < 16 && i + j < len; j++)
            {
                byte b = data[i + j];
                sb.Append(b is >= 32 and <= 126 ? (char)b : '.');
            }
            sb.AppendLine("|");
        }
        if (data.Length > len)
            sb.AppendLine($"\n... ({data.Length - len:N0} more bytes; click 'Save Object...' to export complete binary)");
        return sb.ToString();
    }

    private CarvedStreamObject? SelectedObject => CarvedObjectsGrid.SelectedItem as CarvedStreamObject;

    private void OnSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded) return;
        ShowInspector(SelectedObject);
    }

    private void OnFilterChanged(object sender, SelectionChangedEventArgs e) => ApplyFilter();
    private void OnSearchTextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();
    private void OnScopeChanged(object sender, RoutedEventArgs e) { if (IsLoaded) Rescan(); }
    private void OnRescanClick(object sender, RoutedEventArgs e) => Rescan();

    private void OnVirusTotalClick(object sender, RoutedEventArgs e)
    {
        var obj = SelectedObject;
        if (obj == null) return;
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = obj.VirusTotalUrl,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not open VirusTotal URL:\n{ex.Message}", "VirusTotal Audit", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void OnTriageWithAiClick(object sender, RoutedEventArgs e)
    {
        var obj = SelectedObject;
        if (obj == null || _aiTriageCallback == null) return;
        _aiTriageCallback(obj);
    }

    private void OnCopySha256Click(object sender, RoutedEventArgs e)
    {
        var obj = SelectedObject;
        if (obj == null) return;
        try
        {
            System.Windows.Clipboard.SetText(obj.Sha256);
            MessageBox.Show(this, $"Copied SHA-256 hash to clipboard:\n\n{obj.Sha256}", "Hash Copied", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch { }
    }

    private void OnSaveFileClick(object sender, RoutedEventArgs e)
    {
        var obj = SelectedObject;
        if (obj == null) return;

        if (obj.IsHighRiskBinary)
        {
            var confirm = MessageBox.Show(this,
                $"Security Warning: '{obj.SuggestedFileName}' appears to be an executable/installer ({obj.Extension}).\n\nSHA-256: {obj.Sha256}\n\nAre you sure you want to write this carved binary to disk?",
                "High-Risk Carved Binary",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (confirm != MessageBoxResult.Yes) return;
        }

        var sfd = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Save Carved Stream Object",
            FileName = obj.SuggestedFileName,
            DefaultExt = obj.Extension,
            Filter = $"Extracted File (*{obj.Extension})|*{obj.Extension}|All Files (*.*)|*.*"
        };

        if (sfd.ShowDialog(this) == true)
        {
            File.WriteAllBytes(sfd.FileName, obj.Data);
            MessageBox.Show(this, $"Saved {obj.SizeBytes:N0} bytes to:\n{sfd.FileName}", "Object Saved", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void OnExportAllClick(object sender, RoutedEventArgs e)
    {
        if (FilteredObjects.Count == 0)
        {
            MessageBox.Show(this, "No filtered objects available to export.", "Export Objects", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        int execCount = FilteredObjects.Count(o => o.IsHighRiskBinary);
        bool includeExec = false;
        if (execCount > 0)
        {
            var ans = MessageBox.Show(this,
                $"Filtered list contains {execCount} high-risk executable(s)/installer(s).\n\nClick YES to include them, or NO to export ONLY safe images/web assets/documents.",
                "Batch Export Safety Check",
                MessageBoxButton.YesNoCancel,
                MessageBoxImage.Warning);
            if (ans == MessageBoxResult.Cancel) return;
            includeExec = ans == MessageBoxResult.Yes;
        }

        var dlg = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "Select Folder for Carved Stream Objects"
        };
        if (dlg.ShowDialog(this) != true) return;

        int saved = 0;
        foreach (var obj in FilteredObjects)
        {
            if (obj.IsHighRiskBinary && !includeExec) continue;
            string dest = Path.Combine(dlg.FolderName, $"{obj.Index:D3}_{obj.SuggestedFileName}");
            File.WriteAllBytes(dest, obj.Data);
            saved++;
        }

        MessageBox.Show(this, $"Exported {saved} carved stream object(s) to:\n{dlg.FolderName}", "Batch Export Complete", MessageBoxButton.OK, MessageBoxImage.Information);
    }
}
