using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.BrowserGuard;

namespace SpectraNetworkManager.Ui;

public sealed class AdInvestigationGridRow
{
    public AdInvestigationRecord Record { get; }

    public AdInvestigationGridRow(AdInvestigationRecord record)
    {
        Record = record;
    }

    public string TimeDisplay => Record.TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
    public string Domain => Record.Domain;
    public string Classification => Record.Classification;
    public string CssSelector => string.IsNullOrWhiteSpace(Record.CssSelector) ? "(none)" : Record.CssSelector;
    public string NetworkBlockDomain => string.IsNullOrWhiteSpace(Record.NetworkBlockDomain) ? "(none)" : Record.NetworkBlockDomain;
    public string ScrollFixBadge => Record.RestoreBodyScroll ? "🔓 Restored" : "—";
    public string EngineUsed => Record.EngineUsed;
}

public partial class AiAdInvestigatorWindow : Window
{
    private readonly BrowserGuardManager _guardManager;
    private readonly AppSettingsStore _settingsStore;
    private readonly OllamaClient _ollamaClient;
    private readonly Action? _onRulesChangedCallback;

    public ObservableCollection<AdInvestigationGridRow> InvestigationRows { get; } = new();

    public AiAdInvestigatorWindow(
        BrowserGuardManager guardManager,
        AppSettingsStore settingsStore,
        OllamaClient ollamaClient,
        Action? onRulesChangedCallback = null)
    {
        _guardManager = guardManager ?? throw new ArgumentNullException(nameof(guardManager));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _ollamaClient = ollamaClient ?? throw new ArgumentNullException(nameof(ollamaClient));
        _onRulesChangedCallback = onRulesChangedCallback;

        InitializeComponent();
        DataContext = this;

        Loaded += async (_, _) =>
        {
            LoadSettingsUi();
            ReloadInvestigationsList();
            await UpdateEngineStatusBadgesAsync();
        };
    }

    private void LoadSettingsUi()
    {
        var s = _settingsStore.Settings;
        foreach (ComboBoxItem item in ProviderPrefCombo.Items)
        {
            if (string.Equals(item.Tag?.ToString(), s.AiProviderPreference, StringComparison.OrdinalIgnoreCase))
            {
                ProviderPrefCombo.SelectedItem = item;
                break;
            }
        }
        if (ProviderPrefCombo.SelectedItem == null)
            ProviderPrefCombo.SelectedIndex = 0;

        GeminiModelCombo.Text = string.IsNullOrWhiteSpace(s.GeminiModel) ? "gemini-2.5-flash" : s.GeminiModel;
        GeminiKeyBox.Password = s.GeminiApiKey ?? "";
    }

    private async Task UpdateEngineStatusBadgesAsync()
    {
        bool localOnline = false;
        try { localOnline = await _ollamaClient.IsAvailableAsync(); } catch { }

        bool hasGemini = !string.IsNullOrWhiteSpace(_settingsStore.Settings.GeminiApiKey);

        LocalAiStatusBadge.Text = localOnline
            ? $"Local AI: Online ({_settingsStore.Settings.OllamaModel})"
            : "Local AI: Heuristic / Standby";
        LocalAiStatusBadge.Foreground = localOnline
            ? (System.Windows.Media.Brush)FindResource("Green")
            : (System.Windows.Media.Brush)FindResource("Cyan");

        GeminiStatusBadge.Text = hasGemini
            ? $"Cloud Gemini: Key Ready ({_settingsStore.Settings.GeminiModel})"
            : "Cloud Gemini: Optional (No Key)";
        GeminiStatusBadge.Foreground = hasGemini
            ? (System.Windows.Media.Brush)FindResource("Green")
            : (System.Windows.Media.Brush)FindResource("Amber");
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        _guardManager.Load();
        ReloadInvestigationsList();
        await UpdateEngineStatusBadgesAsync();
    }

    private async void OnSaveAiConfigClick(object sender, RoutedEventArgs e)
    {
        string pref = (ProviderPrefCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Auto";
        string gemModel = string.IsNullOrWhiteSpace(GeminiModelCombo.Text) ? "gemini-2.5-flash" : GeminiModelCombo.Text.Trim();
        string gemKey = GeminiKeyBox.Password?.Trim() ?? "";

        _settingsStore.Save(_settingsStore.Settings with
        {
            AiProviderPreference = pref,
            GeminiModel = gemModel,
            GeminiApiKey = gemKey
        });

        await UpdateEngineStatusBadgesAsync();
        StatusBannerText.Text = $"Saved AI Ad Investigator config: Engine={pref}, GeminiModel={gemModel}.";
    }

    private void ReloadInvestigationsList()
    {
        string? selectedId = (InvestigationsGrid.SelectedItem as AdInvestigationGridRow)?.Record.Id;
        InvestigationRows.Clear();

        var records = _guardManager.Config.RecentAdInvestigations ?? new List<AdInvestigationRecord>();
        AdInvestigationGridRow? reselect = null;
        foreach (var rec in records)
        {
            var row = new AdInvestigationGridRow(rec);
            InvestigationRows.Add(row);
            if (reselect == null || rec.Id == selectedId)
                reselect = row;
        }

        InvestigationsHeaderText.Text = $"AI AD & OVERLAY INVESTIGATIONS ({InvestigationRows.Count})";
        if (reselect != null)
            InvestigationsGrid.SelectedItem = reselect;
        else
            ShowReport(null);
    }

    private void OnInvestigationSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        var row = InvestigationsGrid.SelectedItem as AdInvestigationGridRow;
        ShowReport(row?.Record);
    }

    private void ShowReport(AdInvestigationRecord? rec)
    {
        if (rec == null)
        {
            ReportTitleText.Text = "Select an investigation record or run a DOM analysis";
            ReportMetaText.Text = "Right-click any element in Chrome/Edge/Firefox -> 'Investigate Element with Spectra AI', or test a DOM bundle in the Sandbox tab.";
            IdentifiedBodyText.Text = "-";
            ActionTakenBodyText.Text = "-";
            SelectorCodeText.Text = "CSS Selector: (none)";
            NetworkRuleCodeText.Text = "Network Domain Rule: (none)";
            LayoutRepairBodyText.Text = "-";
            CopySelectorBtn.IsEnabled = false;
            RemoveGeneratedRulesBtn.IsEnabled = false;
            return;
        }

        ReportTitleText.Text = $"{rec.Domain} — {rec.Classification}";
        ReportMetaText.Text = $"Captured: {rec.TimestampUtc.ToLocalTime():g}  •  Element: {rec.ElementSummary}  •  Engine: {rec.EngineUsed}";
        IdentifiedBodyText.Text = rec.IdentifiedSummary;
        ActionTakenBodyText.Text = rec.ActionTakenSummary;
        SelectorCodeText.Text = string.IsNullOrWhiteSpace(rec.CssSelector) ? "CSS Selector: (none)" : $"CSS Selector: {rec.CssSelector}";
        NetworkRuleCodeText.Text = string.IsNullOrWhiteSpace(rec.NetworkBlockDomain)
            ? "Network Domain Rule: (none)"
            : $"Network Domain Rule: *://*.{rec.NetworkBlockDomain}/*";
        LayoutRepairBodyText.Text = rec.LayoutRepairSummary;

        CopySelectorBtn.IsEnabled = !string.IsNullOrWhiteSpace(rec.CssSelector);
        RemoveGeneratedRulesBtn.IsEnabled = !string.IsNullOrWhiteSpace(rec.CosmeticRuleId) || !string.IsNullOrWhiteSpace(rec.NetworkRuleId);
    }

    private void OnLoadAdSampleClick(object sender, RoutedEventArgs e)
    {
        SandboxDomainBox.Text = "dailynews.example";
        SandboxOverflowCombo.SelectedIndex = 0;
        SandboxTagBox.Text = "div";
        SandboxIdBox.Text = "";
        SandboxClassesBox.Text = "css-98f2a1 sponsored-feed-tile promo-wrapper";
        SandboxScriptsBox.Text = "https://adservice.example/native-loader.js\nhttps://dailynews.example/app.js";
        SandboxHtmlBox.Text = "<div class=\"css-98f2a1 sponsored-feed-tile\"><a href=\"https://adservice.example/click?offer=9\">Sponsored Offer</a></div>";
    }

    private void OnLoadAntiAdblockSampleClick(object sender, RoutedEventArgs e)
    {
        SandboxDomainBox.Text = "articles.example";
        SandboxOverflowCombo.SelectedIndex = 1; // hidden!
        SandboxTagBox.Text = "div";
        SandboxIdBox.Text = "adblock-wall-modal";
        SandboxClassesBox.Text = "anti-adblock-overlay modal-backdrop";
        SandboxScriptsBox.Text = "https://cdn.blockadblock.example/detect.min.js\nhttps://articles.example/main.js";
        SandboxHtmlBox.Text = "<div id=\"adblock-wall-modal\" class=\"anti-adblock-overlay modal-backdrop\">Please turn off your adblocker to keep reading!</div>";
    }

    private async void OnRunSandboxAnalysisClick(object sender, RoutedEventArgs e)
    {
        string domain = string.IsNullOrWhiteSpace(SandboxDomainBox.Text) ? "example.com" : SandboxDomainBox.Text.Trim();
        var classes = (SandboxClassesBox.Text ?? "")
            .Split(new[] { ' ', '\t', ',' }, StringSplitOptions.RemoveEmptyEntries)
            .ToList();
        var scripts = (SandboxScriptsBox.Text ?? "")
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim())
            .Where(x => x.Length > 0)
            .ToList();
        string overflow = (SandboxOverflowCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "visible";

        var bundle = new AdDiagnosticBundle
        {
            Domain = domain,
            PageUrl = $"https://{domain}/",
            PageTitle = $"Test Page ({domain})",
            ElementTag = string.IsNullOrWhiteSpace(SandboxTagBox.Text) ? "div" : SandboxTagBox.Text.Trim(),
            ElementId = SandboxIdBox.Text?.Trim() ?? "",
            ElementClasses = classes,
            BodyOverflow = overflow,
            FullscreenBackdropDetected = overflow == "hidden",
            ComputedPosition = overflow == "hidden" ? "fixed" : "relative",
            ComputedZIndex = overflow == "hidden" ? "2147483647" : "1",
            ScriptUrls = scripts,
            ThirdPartyUrls = scripts,
            ElementHtmlSnippet = SandboxHtmlBox.Text?.Trim() ?? ""
        };

        SandboxRunBtn.IsEnabled = false;
        StatusBannerText.Text = "Analyzing DOM bundle via Dual AI engine...";
        try
        {
            var res = await AdCountermeasureInvestigator.InvestigateAndApplyAsync(
                bundle, _guardManager, _settingsStore.Settings, _ollamaClient);

            ReloadInvestigationsList();
            if (InvestigationRows.Count > 0)
            {
                InvestigationsGrid.SelectedItem = InvestigationRows[0];
                LeftWorkspaceTabs.SelectedIndex = 0;
            }
            _onRulesChangedCallback?.Invoke();
            StatusBannerText.Text = $"✅ Saved validated AI rules ({res.EngineUsed}). Extensions pick them up dynamically via spectra_rules_updated!";
        }
        catch (Exception ex)
        {
            StatusBannerText.Text = $"Analysis failed: {ex.Message}";
        }
        finally
        {
            SandboxRunBtn.IsEnabled = true;
        }
    }

    private void OnCopyCssSelectorClick(object sender, RoutedEventArgs e)
    {
        if (InvestigationsGrid.SelectedItem is AdInvestigationGridRow row && !string.IsNullOrWhiteSpace(row.Record.CssSelector))
        {
            System.Windows.Clipboard.SetText(row.Record.CssSelector);
            StatusBannerText.Text = $"Copied CSS selector: {row.Record.CssSelector}";
        }
    }

    private void OnRemoveGeneratedRulesClick(object sender, RoutedEventArgs e)
    {
        if (InvestigationsGrid.SelectedItem is not AdInvestigationGridRow row) return;

        bool removed = false;
        if (!string.IsNullOrWhiteSpace(row.Record.CosmeticRuleId))
            removed |= _guardManager.RemoveRule(row.Record.CosmeticRuleId);
        if (!string.IsNullOrWhiteSpace(row.Record.NetworkRuleId))
            removed |= _guardManager.RemoveRule(row.Record.NetworkRuleId);

        if (removed)
        {
            _onRulesChangedCallback?.Invoke();
            StatusBannerText.Text = "Removed generated rule(s) from Browser Guard.";
        }
        else
        {
            StatusBannerText.Text = "Generated rules were already removed from Browser Guard.";
        }
    }
}
