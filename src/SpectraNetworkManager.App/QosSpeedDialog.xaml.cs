using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Platform.Windows;

namespace SpectraNetworkManager.Ui;

public partial class QosSpeedDialog : Window
{
    private readonly string _exePath;
    private readonly bool _canThrottleDownload;
    private readonly string _downloadProtectedReason;

    private TrafficDirectionMode _activeTab;
    private bool _suppressUiEvents;

    public long SelectedUploadBitsPerSec { get; private set; }
    public long SelectedDownloadBitsPerSec { get; private set; }

    // Backward compatibility property
    public long SelectedBitsPerSec => _activeTab == TrafficDirectionMode.Download
        ? SelectedDownloadBitsPerSec
        : SelectedUploadBitsPerSec;

    public QosSpeedDialog(
        string exePath,
        long currentUploadBitsPerSec,
        long currentDownloadBitsPerSec = 0,
        TrafficDirectionMode initialMode = TrafficDirectionMode.Upload)
    {
        InitializeComponent();

        _exePath = exePath;
        _canThrottleDownload = DownloadRateLimiter.CanThrottleDownload(exePath, out string protReason);
        _downloadProtectedReason = protReason;

        SelectedUploadBitsPerSec = Math.Max(0L, currentUploadBitsPerSec);
        SelectedDownloadBitsPerSec = _canThrottleDownload ? Math.Max(0L, currentDownloadBitsPerSec) : 0L;

        TargetProgramText.Text = $"Target: {Path.GetFileName(exePath)} ({exePath})";
        TargetProgramText.ToolTip = exePath;

        _suppressUiEvents = true;
        _activeTab = initialMode;
        ModeDownloadRadio.IsChecked = initialMode == TrafficDirectionMode.Download;
        ModeUploadRadio.IsChecked = initialMode == TrafficDirectionMode.Upload;
        _suppressUiEvents = false;

        LoadActiveTabIntoControls();
        RefreshSummaryBanner();
    }

    private void OnDirectionTabChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressUiEvents) return;

        // Commit current tab value first if valid (non-blocking while switching tabs)
        if (TryReadCurrentControlsBitsPerSec(showValidationDialog: false, out long currentVal))
        {
            SaveBitsForMode(_activeTab, currentVal);
        }

        _activeTab = ModeDownloadRadio.IsChecked == true
            ? TrafficDirectionMode.Download
            : TrafficDirectionMode.Upload;

        LoadActiveTabIntoControls();
        RefreshSummaryBanner();
    }

    private void LoadActiveTabIntoControls()
    {
        _suppressUiEvents = true;
        try
        {
            bool isDownload = _activeTab == TrafficDirectionMode.Download;

            if (isDownload)
            {
                SectionHeadingText.Text = "CHOOSE MAXIMUM DOWNLOAD SPEED";
                ModeDescriptionText.Text = "Applies user-mode ETW TCP Receive-Window pacing to smoothly cap inbound download speed without kernel drivers.";

                if (!_canThrottleDownload)
                {
                    ProtectedWarningBanner.Visibility = Visibility.Visible;
                    ProtectedWarningText.Text = _downloadProtectedReason;
                    OptionsContainer.IsEnabled = false;
                }
                else
                {
                    ProtectedWarningBanner.Visibility = Visibility.Collapsed;
                    OptionsContainer.IsEnabled = true;
                }
            }
            else
            {
                SectionHeadingText.Text = "CHOOSE MAXIMUM UPLOAD SPEED";
                ModeDescriptionText.Text = "Applies an outbound throttle policy via native Windows NetQoS to restrict maximum upload bandwidth.";
                ProtectedWarningBanner.Visibility = Visibility.Collapsed;
                OptionsContainer.IsEnabled = true;
            }

            long bits = isDownload ? SelectedDownloadBitsPerSec : SelectedUploadBitsPerSec;
            SelectRadioForBits(bits);
            CurrentLimitNoticeText.Text = isDownload
                ? $"Download limit: {QosLimitEntry.FormatRate(bits)}"
                : $"Upload limit: {QosLimitEntry.FormatRate(bits)}";
        }
        finally
        {
            _suppressUiEvents = false;
        }
    }

    private void SelectRadioForBits(long bitsPerSec)
    {
        if (bitsPerSec <= 0)
        {
            OptNoLimit.IsChecked = true;
            return;
        }

        switch (bitsPerSec)
        {
            case 256_000: Opt256k.IsChecked = true; break;
            case 512_000: Opt512k.IsChecked = true; break;
            case 1_000_000: Opt1M.IsChecked = true; break;
            case 2_000_000: Opt2M.IsChecked = true; break;
            case 5_000_000: Opt5M.IsChecked = true; break;
            case 10_000_000: Opt10M.IsChecked = true; break;
            case 25_000_000: Opt25M.IsChecked = true; break;
            case 50_000_000: Opt50M.IsChecked = true; break;
            case 100_000_000: Opt100M.IsChecked = true; break;
            default:
                OptCustom.IsChecked = true;
                if (bitsPerSec % 8_000_000 == 0 && bitsPerSec >= 8_000_000)
                {
                    CustomSpeedBox.Text = (bitsPerSec / 8_000_000.0).ToString("0.##", CultureInfo.InvariantCulture);
                    CustomUnitCombo.SelectedIndex = 2; // MB/s
                }
                else if (bitsPerSec >= 1_000_000)
                {
                    CustomSpeedBox.Text = (bitsPerSec / 1_000_000.0).ToString("0.##", CultureInfo.InvariantCulture);
                    CustomUnitCombo.SelectedIndex = 1; // Mbps
                }
                else
                {
                    CustomSpeedBox.Text = (bitsPerSec / 1_000.0).ToString("0.##", CultureInfo.InvariantCulture);
                    CustomUnitCombo.SelectedIndex = 0; // Kbps
                }
                break;
        }
    }

    private void OnCustomInputFocused(object sender, RoutedEventArgs e)
    {
        if (_suppressUiEvents) return;
        OptCustom.IsChecked = true;
    }

    private void OnCustomValueChanged(object sender, TextChangedEventArgs e)
    {
        if (!IsLoaded || _suppressUiEvents) return;
        if (OptCustom.IsChecked == true && TryReadCurrentControlsBitsPerSec(showValidationDialog: false, out long bits))
        {
            SaveBitsForMode(_activeTab, bits);
            RefreshSummaryBanner();
        }
    }

    private void OnCustomUnitChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || _suppressUiEvents) return;
        OptCustom.IsChecked = true;
        if (TryReadCurrentControlsBitsPerSec(showValidationDialog: false, out long bits))
        {
            SaveBitsForMode(_activeTab, bits);
            RefreshSummaryBanner();
        }
    }

    private void OnPresetSelectionChanged(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded || _suppressUiEvents) return;
        if (TryReadCurrentControlsBitsPerSec(showValidationDialog: false, out long bits))
        {
            SaveBitsForMode(_activeTab, bits);
            RefreshSummaryBanner();
        }
    }

    private void SaveBitsForMode(TrafficDirectionMode mode, long bits)
    {
        if (mode == TrafficDirectionMode.Download)
        {
            SelectedDownloadBitsPerSec = _canThrottleDownload ? Math.Max(0L, bits) : 0L;
        }
        else
        {
            SelectedUploadBitsPerSec = Math.Max(0L, bits);
        }
    }

    private void RefreshSummaryBanner()
    {
        string dl = QosLimitEntry.FormatRate(SelectedDownloadBitsPerSec);
        string ul = QosLimitEntry.FormatRate(SelectedUploadBitsPerSec);
        SummaryLimitsText.Text = $"⬇️ Download: {dl}   •   ⬆️ Upload: {ul}";

        long activeBits = _activeTab == TrafficDirectionMode.Download ? SelectedDownloadBitsPerSec : SelectedUploadBitsPerSec;
        string dirLabel = _activeTab == TrafficDirectionMode.Download ? "Download" : "Upload";
        CurrentLimitNoticeText.Text = $"{dirLabel}: {QosLimitEntry.FormatRate(activeBits)}";
    }

    private bool TryReadCurrentControlsBitsPerSec(bool showValidationDialog, out long bitsPerSec)
    {
        bitsPerSec = 0;

        if (_activeTab == TrafficDirectionMode.Download && !_canThrottleDownload)
        {
            bitsPerSec = 0;
            return true;
        }

        if (OptNoLimit.IsChecked == true) { bitsPerSec = 0; return true; }
        if (Opt256k.IsChecked == true) { bitsPerSec = 256_000; return true; }
        if (Opt512k.IsChecked == true) { bitsPerSec = 512_000; return true; }
        if (Opt1M.IsChecked == true) { bitsPerSec = 1_000_000; return true; }
        if (Opt2M.IsChecked == true) { bitsPerSec = 2_000_000; return true; }
        if (Opt5M.IsChecked == true) { bitsPerSec = 5_000_000; return true; }
        if (Opt10M.IsChecked == true) { bitsPerSec = 10_000_000; return true; }
        if (Opt25M.IsChecked == true) { bitsPerSec = 25_000_000; return true; }
        if (Opt50M.IsChecked == true) { bitsPerSec = 50_000_000; return true; }
        if (Opt100M.IsChecked == true) { bitsPerSec = 100_000_000; return true; }

        if (OptCustom.IsChecked == true)
        {
            string raw = CustomSpeedBox.Text.Trim().Replace(',', '.');
            if (!double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double val) || val <= 0)
            {
                if (showValidationDialog)
                {
                    MessageBox.Show(
                        this,
                        "Please enter a valid positive number for the custom speed (e.g. 5 or 12.5).",
                        "Invalid Speed",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                }
                return false;
            }

            double multiplier = CustomUnitCombo.SelectedIndex switch
            {
                2 => 8_000_000.0, // MB/s -> bits/sec
                1 => 1_000_000.0, // Mbps -> bits/sec
                _ => 1_000.0      // Kbps -> bits/sec
            };

            bitsPerSec = (long)Math.Round(val * multiplier);
            return bitsPerSec > 0;
        }

        return true;
    }

    private void OnResetBothClick(object sender, RoutedEventArgs e)
    {
        SelectedDownloadBitsPerSec = 0;
        SelectedUploadBitsPerSec = 0;
        LoadActiveTabIntoControls();
        RefreshSummaryBanner();
    }

    private void OnApplyClick(object sender, RoutedEventArgs e)
    {
        if (!TryReadCurrentControlsBitsPerSec(showValidationDialog: true, out long activeBits))
            return;

        SaveBitsForMode(_activeTab, activeBits);
        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
