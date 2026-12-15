using System.Windows;

namespace SpectraNetworkManager.Ui;

public partial class SysMonTweakGuideWindow : Window
{
    public SysMonTweakGuideWindow(string? selectedProcessName = null)
    {
        InitializeComponent();

        if (!string.IsNullOrWhiteSpace(selectedProcessName))
        {
            string lower = selectedProcessName.ToLowerInvariant();
            if (lower is "chrome" or "msedge" or "brave" or "firefox" or "opera" or "steam" or "steamwebhelper" or "spotify")
            {
                GuideTabControl.SelectedItem = BrowserTab;
            }
            else if (lower is "dwm" or "system" or "svchost" or "explorer" or "memcompression")
            {
                GuideTabControl.SelectedItem = WindowsTab;
            }
            else
            {
                GuideTabControl.SelectedItem = DiscordTab;
            }
        }
    }

    private void OnCopyDiscordStepsClick(object sender, RoutedEventArgs e)
    {
        try
        {
            string guide = """
How to cut Discord's VRAM & RAM footprint right down:

1. Disable UI Hardware Acceleration (Biggest VRAM Saver):
   In Discord: User Settings -> System -> General -> Enable Hardware Acceleration -> OFF (Discord will restart).
   Forces Discord's UI onto a lightweight software layer instead of holding persistent GPU DirectX framebuffers — typically frees hundreds of MB of VRAM while staying buttery smooth for voice chat.

2. Disable the In-Game Overlay:
   User Settings -> Game Overlay -> Enable in-game overlay -> OFF.
   Stops Discord from hooking DirectX/Vulkan buffers across your system and games.

3. Video Hardware Codec Toggles (Optional - Client Dependent):
   User Settings -> Voice & Video -> Video tab (if shown: OpenH264 / H.264 / AV1 Hardware Acceleration -> OFF).
   Note: Recent Discord builds streamlined/removed manual codec switches for most users; Step 1 already handles the main GPU pipeline.

4. Stop Background Animated Textures:
   User Settings -> Accessibility -> disable Automatically play GIFs when Discord is focused and Play animated emoji, and set Stickers to On Interaction.

5. Minimize Discord to System Tray or Trim:
   Enable System -> General -> Minimize Discord to System Tray, click (X) to close to tray so Windows & Chromium discard visible window backbuffers, and click 'Trim All Instances' in SysMon's Process Inspector to flush idle cached pages immediately.
""";
            System.Windows.Clipboard.SetText(guide);
            CopyStatusText.Text = "✔ Copied Discord tweak checklist to clipboard!";
        }
        catch { }
    }

    private void OnCloseClick(object sender, RoutedEventArgs e)
    {
        Close();
    }
}
