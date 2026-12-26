using System.Windows;
using System.Windows.Controls;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;

namespace SpectraNetworkManager.Ui;

public partial class TwoStepSentinelSetupWindow : Window
{
    public bool Confirmed { get; private set; }
    public string SelectedGatekeeperModel { get; private set; } = "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf";
    public string SelectedSpecialistModel { get; private set; } = "Qwen2.5-14B-Instruct-Q6_K.gguf";
    public int SelectedSleepTimeoutMinutes { get; private set; } = 5;
    public string SelectedComputeDevice { get; private set; } = "Auto";

    public TwoStepSentinelSetupWindow(AppSettings settings, IReadOnlyList<string>? discoveredModels)
    {
        InitializeComponent();

        // 1. Populate Discovered Models + Common Presets
        var allModels = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (discoveredModels != null)
        {
            foreach (var m in discoveredModels)
            {
                if (!string.IsNullOrWhiteSpace(m) && seen.Add(m))
                    allModels.Add(m);
            }
        }

        foreach (var disk in OllamaClient.DiscoverDiskGgufModels())
        {
            if (!string.IsNullOrWhiteSpace(disk.Name) && seen.Add(disk.Name))
                allModels.Add(disk.Name);
        }

        // Add standard SLM & LLM preset options if not present
        var presets = new[]
        {
            "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf",
            "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf",
            "Llama-3.2-1B-Instruct-Q4_K_M.gguf",
            "Qwen2.5-14B-Instruct-Q6_K.gguf",
            "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf"
        };
        foreach (var p in presets)
        {
            if (seen.Add(p))
                allModels.Add(p);
        }

        // Populate Gatekeeper ComboBox (prioritize lightweight SLMs)
        GatekeeperModelCombo.Items.Clear();
        foreach (var m in allModels)
        {
            GatekeeperModelCombo.Items.Add(m);
        }
        string preferredGatekeeper = !string.IsNullOrWhiteSpace(settings.GatekeeperModel)
            ? settings.GatekeeperModel
            : "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf";
        GatekeeperModelCombo.SelectedItem = allModels.FirstOrDefault(m => m.Equals(preferredGatekeeper, StringComparison.OrdinalIgnoreCase)) ?? preferredGatekeeper;
        GatekeeperModelCombo.Text = preferredGatekeeper;

        // Populate Specialist ComboBox (prioritize deep 14B / 8B models)
        SpecialistModelCombo.Items.Clear();
        foreach (var m in allModels)
        {
            SpecialistModelCombo.Items.Add(m);
        }
        string preferredSpecialist = !string.IsNullOrWhiteSpace(settings.OllamaModel)
            ? settings.OllamaModel
            : "Qwen2.5-14B-Instruct-Q6_K.gguf";
        SpecialistModelCombo.SelectedItem = allModels.FirstOrDefault(m => m.Equals(preferredSpecialist, StringComparison.OrdinalIgnoreCase)) ?? preferredSpecialist;
        SpecialistModelCombo.Text = preferredSpecialist;

        // Populate Sleep Timeout ComboBox
        SleepTimeoutCombo.Items.Clear();
        var timeoutOptions = new (string Label, int Minutes)[]
        {
            ("1 minute (Aggressive VRAM saver)", 1),
            ("2 minutes", 2),
            ("5 minutes (Recommended Default)", 5),
            ("10 minutes", 10),
            ("15 minutes", 15),
            ("30 minutes", 30),
            ("Always On (Never Sleep — Maximum Speed)", 0)
        };

        ComboBoxItem? selectedSleepItem = null;
        int currentMinutes = settings.SpectraGravitySleepTimeoutMinutes;
        foreach (var opt in timeoutOptions)
        {
            var item = new ComboBoxItem
            {
                Content = opt.Label,
                Tag = opt.Minutes
            };
            SleepTimeoutCombo.Items.Add(item);

            if (opt.Minutes == currentMinutes || (currentMinutes <= 0 && opt.Minutes == 0))
            {
                selectedSleepItem = item;
            }
        }
        SleepTimeoutCombo.SelectedItem = selectedSleepItem ?? SleepTimeoutCombo.Items[2];

        // Populate Compute / Memory Target ComboBox
        ComputeDeviceCombo.Items.Clear();
        var computeOptions = new (string Label, string Mode)[]
        {
            ("Auto (NVIDIA CUDA GPU → CPU Normal RAM Fallback)", "Auto"),
            ("CPU / Normal System RAM Only (0 VRAM — Laptops / Non-RTX)", "Cpu"),
            ("GPU VRAM (NVIDIA CUDA)", "Gpu")
        };
        ComboBoxItem? selectedComputeItem = null;
        string currentMode = string.IsNullOrWhiteSpace(settings.AiComputeDevice) ? "Auto" : settings.AiComputeDevice;
        foreach (var opt in computeOptions)
        {
            var item = new ComboBoxItem { Content = opt.Label, Tag = opt.Mode };
            ComputeDeviceCombo.Items.Add(item);
            if (string.Equals(opt.Mode, currentMode, StringComparison.OrdinalIgnoreCase))
            {
                selectedComputeItem = item;
            }
        }
        ComputeDeviceCombo.SelectedItem = selectedComputeItem ?? ComputeDeviceCombo.Items[0];
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        string gatekeeper = !string.IsNullOrWhiteSpace(GatekeeperModelCombo.Text)
            ? GatekeeperModelCombo.Text.Trim()
            : (GatekeeperModelCombo.SelectedItem as string ?? "").Trim();
        if (string.IsNullOrWhiteSpace(gatekeeper)) gatekeeper = "Qwen2.5-0.5B-Instruct-Q4_K_M.gguf";

        string specialist = !string.IsNullOrWhiteSpace(SpecialistModelCombo.Text)
            ? SpecialistModelCombo.Text.Trim()
            : (SpecialistModelCombo.SelectedItem as string ?? "").Trim();
        if (string.IsNullOrWhiteSpace(specialist)) specialist = "Qwen2.5-14B-Instruct-Q6_K.gguf";

        int minutes = 5;
        if (SleepTimeoutCombo.SelectedItem is ComboBoxItem item && item.Tag is int tagMinutes)
        {
            minutes = tagMinutes;
        }

        string computeMode = "Auto";
        if (ComputeDeviceCombo.SelectedItem is ComboBoxItem cItem && cItem.Tag is string tagMode)
        {
            computeMode = tagMode;
        }

        SelectedGatekeeperModel = gatekeeper;
        SelectedSpecialistModel = specialist;
        SelectedSleepTimeoutMinutes = minutes;
        SelectedComputeDevice = computeMode;
        Confirmed = true;

        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        Confirmed = false;
        DialogResult = false;
        Close();
    }
}
