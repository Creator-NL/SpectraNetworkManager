using System.Windows;
using System.Windows.Media;
using SpectraCommitManager.Core.Models;
using Controls = System.Windows.Controls;

namespace SpectraCommitManager.Desktop;

/// <summary>Compact dark-themed modal dialog to add a custom application profile.</summary>
public sealed class AddProfileDialog : Window
{
    private readonly Controls.TextBox _processBox;
    private readonly Controls.TextBox _displayBox;
    private readonly Controls.ComboBox _modeCombo;

    public string ProcessNameInput => _processBox.Text.Trim();
    public string DisplayNameInput => _displayBox.Text.Trim();
    public PolicyMode SelectedPolicyMode => _modeCombo.SelectedItem is PolicyMode mode ? mode : PolicyMode.Observe;

    public AddProfileDialog(string? initialProcessName = null)
    {
        Title = "Add Custom Application Profile";
        Width = 430;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        Background = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Bg");
        Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Text");
        FontFamily = new System.Windows.Media.FontFamily("Segoe UI");

        var root = new Controls.StackPanel { Margin = new Thickness(16) };

        root.Children.Add(new Controls.TextBlock
        {
            Text = "ADD APPLICATION PROFILE",
            FontFamily = new System.Windows.Media.FontFamily("Bahnschrift"),
            FontSize = 14,
            FontWeight = FontWeights.Bold,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Cyan"),
            Margin = new Thickness(0, 0, 0, 10),
        });

        root.Children.Add(new Controls.TextBlock
        {
            Text = "Process Executable Name (without .exe, e.g. firefox, obs64):",
            FontSize = 11.5,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Muted"),
            Margin = new Thickness(0, 0, 0, 4),
        });

        _processBox = new Controls.TextBox
        {
            Text = initialProcessName ?? string.Empty,
            FontFamily = new System.Windows.Media.FontFamily("Consolas"),
            Margin = new Thickness(0, 0, 0, 10),
        };
        root.Children.Add(_processBox);

        root.Children.Add(new Controls.TextBlock
        {
            Text = "Display Name (optional):",
            FontSize = 11.5,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Muted"),
            Margin = new Thickness(0, 0, 0, 4),
        });

        _displayBox = new Controls.TextBox
        {
            Margin = new Thickness(0, 0, 0, 10),
        };
        root.Children.Add(_displayBox);

        root.Children.Add(new Controls.TextBlock
        {
            Text = "Initial Policy Mode:",
            FontSize = 11.5,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Muted"),
            Margin = new Thickness(0, 0, 0, 4),
        });

        _modeCombo = new Controls.ComboBox
        {
            ItemsSource = MainWindow.AvailablePolicyModes,
            SelectedItem = PolicyMode.Observe,
            Margin = new Thickness(0, 0, 0, 14),
        };
        root.Children.Add(_modeCombo);

        var buttons = new Controls.StackPanel
        {
            Orientation = Controls.Orientation.Horizontal,
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right,
        };

        var addBtn = new Controls.Button
        {
            Content = "➕ Add Profile",
            IsDefault = true,
            FontWeight = FontWeights.Bold,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Green"),
            Margin = new Thickness(0, 0, 8, 0),
        };
        addBtn.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(_processBox.Text))
            {
                System.Windows.MessageBox.Show(this, "Enter a process name first (for example: firefox).", Title, MessageBoxButton.OK, MessageBoxImage.Information);
                _processBox.Focus();
                return;
            }
            DialogResult = true;
        };

        var cancelBtn = new Controls.Button
        {
            Content = "Cancel",
            IsCancel = true,
            Foreground = (System.Windows.Media.Brush)System.Windows.Application.Current.FindResource("Muted"),
        };

        buttons.Children.Add(addBtn);
        buttons.Children.Add(cancelBtn);
        root.Children.Add(buttons);

        Content = root;
        Loaded += (_, _) =>
        {
            _processBox.Focus();
            _processBox.SelectAll();
        };
    }
}
