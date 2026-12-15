using System.Windows;
using SpectraNetworkManager.Sinkhole;

namespace SpectraNetworkManager.Ui;

public partial class DeviceCurfewDialog : Window
{
    private readonly string _deviceIp;
    private readonly string _deviceName;

    public DeviceCurfewRule? ResultingRule { get; private set; }
    public bool RemoveRequested { get; private set; }

    public DeviceCurfewDialog(string deviceIp, string deviceName, DeviceCurfewRule? existing)
    {
        InitializeComponent();
        _deviceIp = deviceIp;
        _deviceName = deviceName;

        DeviceTargetText.Text = string.IsNullOrWhiteSpace(deviceName)
            ? $"Device IP: {deviceIp}"
            : $"Device: {deviceName} ({deviceIp})";

        if (existing != null)
        {
            CurfewEnabledCheck.IsChecked = existing.Enabled;
            StartTimeBox.Text = existing.StartTime;
            EndTimeBox.Text = existing.EndTime;
            BlockAllRadio.IsChecked = existing.BlockAllTraffic;
            BlockMediaRadio.IsChecked = !existing.BlockAllTraffic;
            RemoveRuleButton.Visibility = Visibility.Visible;
        }
        else
        {
            RemoveRuleButton.Visibility = Visibility.Collapsed;
        }
    }

    private void OnPresetEarlyClick(object sender, RoutedEventArgs e)
    {
        StartTimeBox.Text = "21:00";
        EndTimeBox.Text = "07:00";
    }

    private void OnPresetStandardClick(object sender, RoutedEventArgs e)
    {
        StartTimeBox.Text = "22:00";
        EndTimeBox.Text = "07:00";
    }

    private void OnPresetLateClick(object sender, RoutedEventArgs e)
    {
        StartTimeBox.Text = "23:30";
        EndTimeBox.Text = "06:30";
    }

    private void OnRemoveClick(object sender, RoutedEventArgs e)
    {
        RemoveRequested = true;
        ResultingRule = null;
        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        if (!TimeSpan.TryParse(StartTimeBox.Text.Trim(), out var s) || s < TimeSpan.Zero || s >= TimeSpan.FromHours(24))
        {
            MessageBox.Show(this, "Enter a valid 24-hour Start Time in HH:mm format (e.g. 22:00).", "Invalid Time", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!TimeSpan.TryParse(EndTimeBox.Text.Trim(), out var end) || end < TimeSpan.Zero || end >= TimeSpan.FromHours(24))
        {
            MessageBox.Show(this, "Enter a valid 24-hour End Time in HH:mm format (e.g. 07:00).", "Invalid Time", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        ResultingRule = new DeviceCurfewRule
        {
            DeviceIp = _deviceIp.Trim(),
            DeviceName = _deviceName,
            Enabled = CurfewEnabledCheck.IsChecked == true,
            StartTime = $"{s:hh\\:mm}",
            EndTime = $"{end:hh\\:mm}",
            BlockAllTraffic = BlockAllRadio.IsChecked == true
        };

        DialogResult = true;
        Close();
    }
}
