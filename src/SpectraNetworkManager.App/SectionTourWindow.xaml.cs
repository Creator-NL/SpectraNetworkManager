using System.Windows;
using System.Windows.Controls;

namespace SpectraNetworkManager.Ui;

public partial class SectionTourWindow : Window
{
    private readonly Action<string>? _navigateToSection;
    private readonly Action? _openQuickStart;

    public SectionTourWindow(
        string? initialSectionKey = null,
        Action<string>? navigateToSection = null,
        Action? openQuickStart = null)
    {
        InitializeComponent();
        _navigateToSection = navigateToSection;
        _openQuickStart = openQuickStart;

        SectionListBox.ItemsSource = SectionTourCatalog.Steps;
        int idx = SectionTourCatalog.FindIndex(initialSectionKey);
        SectionListBox.SelectedIndex = idx;
        SectionListBox.ScrollIntoView(SectionListBox.SelectedItem);
        RenderStep(idx);
    }

    public void SelectSection(string sectionKey)
    {
        int idx = SectionTourCatalog.FindIndex(sectionKey);
        SectionListBox.SelectedIndex = idx;
        SectionListBox.ScrollIntoView(SectionListBox.SelectedItem);
    }

    private void RenderStep(int idx)
    {
        if (idx < 0 || idx >= SectionTourCatalog.Steps.Count) return;
        var s = SectionTourCatalog.Steps[idx];

        TourProgressText.Text = $"Section {idx + 1} of {SectionTourCatalog.Steps.Count}";
        StepTitleText.Text = s.Title;
        StepSubtitleText.Text = s.Subtitle;
        StepOverviewText.Text = s.Overview;
        StepControlsText.Text = s.KeyControls;
        StepWorkflowText.Text = s.RecommendedWorkflow;
        StepSafetyText.Text = s.SafetyNote;

        PrevBtn.IsEnabled = idx > 0;
        NextBtn.IsEnabled = idx < SectionTourCatalog.Steps.Count - 1;
        JumpToTabBtn.IsEnabled = _navigateToSection != null;
    }

    private void OnSectionSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        RenderStep(SectionListBox.SelectedIndex);
    }

    private void OnPrevClick(object sender, RoutedEventArgs e)
    {
        if (SectionListBox.SelectedIndex > 0)
        {
            SectionListBox.SelectedIndex--;
            SectionListBox.ScrollIntoView(SectionListBox.SelectedItem);
        }
    }

    private void OnNextClick(object sender, RoutedEventArgs e)
    {
        if (SectionListBox.SelectedIndex < SectionTourCatalog.Steps.Count - 1)
        {
            SectionListBox.SelectedIndex++;
            SectionListBox.ScrollIntoView(SectionListBox.SelectedItem);
        }
    }

    private void OnJumpToSectionClick(object sender, RoutedEventArgs e)
    {
        if (SectionListBox.SelectedItem is SectionTourStep step)
        {
            _navigateToSection?.Invoke(step.Key);
        }
    }

    private void OnOpenQuickStartClick(object sender, RoutedEventArgs e)
    {
        Close();
        _openQuickStart?.Invoke();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();
}
