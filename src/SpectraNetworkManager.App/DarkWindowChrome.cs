using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;

namespace SpectraNetworkManager.Ui;

/// <summary>
/// Enables native Windows 10/11 dark titlebars (DWMWA_USE_IMMERSIVE_DARK_MODE + custom caption color)
/// globally across every WPF Window and floating popup, and wires safe Esc-to-close on secondary dialogs.
/// </summary>
internal static class DarkWindowChrome
{
    private const int DwmwaUseImmersiveDarkModeBefore20H1 = 19;
    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;

    // COLORREF is 0x00BBGGRR: #0B0D14 (Bg) -> 0x00140D0B, #D7E3FF (Text) -> 0x00FFE3D7
    private const int CaptionColorRef = 0x00140D0B;
    private const int CaptionTextColorRef = 0x00FFE3D7;

    private static bool _registered;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void EnableGlobally()
    {
        if (_registered) return;
        _registered = true;

        EventManager.RegisterClassHandler(
            typeof(Window),
            FrameworkElement.LoadedEvent,
            new RoutedEventHandler(OnAnyWindowLoaded));

        EventManager.RegisterClassHandler(
            typeof(Window),
            UIElement.PreviewKeyDownEvent,
            new System.Windows.Input.KeyEventHandler(OnAnyWindowPreviewKeyDown));
    }

    public static void ApplyTo(Window window)
    {
        try
        {
            var handle = new WindowInteropHelper(window).Handle;
            if (handle == IntPtr.Zero)
            {
                window.SourceInitialized += (_, _) => ApplyHandle(new WindowInteropHelper(window).Handle);
                return;
            }
            ApplyHandle(handle);
        }
        catch
        {
            // Safe fallback on unsupported Windows builds
        }
    }

    private static void OnAnyWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (sender is Window w)
        {
            ApplyTo(w);
        }
    }

    private static void OnAnyWindowPreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key != Key.Escape || sender is not Window w) return;

        // Do not auto-close the main window, safety confirmation countdowns, first-run wizard, or interactive toast.
        if (w is MainWindow
            or FirstRunWizardWindow
            or StrictConfirmDialog
            or SystemDnsConfirmDialog
            or NetworkPromptToastWindow)
        {
            return;
        }

        // If a ComboBox dropdown or ContextMenu is open, let WPF dismiss that first instead of closing the window.
        if (Keyboard.FocusedElement is System.Windows.Controls.ComboBox { IsDropDownOpen: true })
        {
            return;
        }

        e.Handled = true;
        try { w.Close(); } catch { }
    }

    private static void ApplyHandle(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero) return;
        try
        {
            int useDark = 1;
            if (DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int)) != 0)
            {
                _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkModeBefore20H1, ref useDark, sizeof(int));
            }

            // Windows 11 22000+ supports exact caption background & text colors matching Spectra's #0B0D14 theme
            int caption = CaptionColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaCaptionColor, ref caption, sizeof(int));
            int text = CaptionTextColorRef;
            _ = DwmSetWindowAttribute(hwnd, DwmwaTextColor, ref text, sizeof(int));
        }
        catch
        {
            // Non-fatal on older OS builds
        }
    }
}
