using System.Drawing;
using System.IO;
using System.Windows;
using Forms = System.Windows.Forms;
using SpectraGravity.Core.Interfaces;
using SpectraGravity.Core.Services;
using SpectraGravity.Engine.Llama;
using SpectraGravity.Engine.Native;
using SpectraGravity.Server;

namespace SpectraGravity.App;

public partial class App : System.Windows.Application
{
    private Forms.NotifyIcon? _notifyIcon;
    private Icon? _trayIconHandle;
    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _wakeEvent;
    private bool _balloonShownOnce;

    public bool IsExiting { get; private set; }
    public static IProfileManager Profiles { get; private set; } = null!;
    public static ILLMEngine Engine { get; private set; } = null!;
    public static IMCPRegistry MCP { get; private set; } = null!;
    public static SpectraServer Server { get; private set; } = null!;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        SetupUnhandledExceptionLogging();

        if (e.Args.Contains("--verify-native", StringComparer.OrdinalIgnoreCase))
        {
            string summary = LlamaNative.VerifyNativeSummary();
            Console.WriteLine(summary);
            Environment.Exit(LlamaNative.IsDllLoaded ? 0 : 2);
            return;
        }

        // Single-Instance Guard: If already running in System Tray, wake existing window and exit this duplicate launch
        _singleInstanceMutex = new Mutex(true, "Local\\SpectraGravity_SingleInstance_Mutex", out bool isNewInstance);
        if (!isNewInstance)
        {
            try
            {
                using var wake = EventWaitHandle.OpenExisting("Local\\SpectraGravity_SingleInstance_WakeEvent");
                wake.Set();
            }
            catch { }
            IsExiting = true;
            Shutdown();
            Environment.Exit(0);
            return;
        }

        _wakeEvent = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\SpectraGravity_SingleInstance_WakeEvent");
        _ = Task.Run(() =>
        {
            while (!IsExiting)
            {
                try
                {
                    if (_wakeEvent.WaitOne(1000) && !IsExiting)
                    {
                        Dispatcher.Invoke(ShowMainWindow);
                    }
                }
                catch { break; }
            }
        });

        SessionEnding += (_, _) => ShutdownApp();

        // Initialize Core Services
        Profiles = new ProfileManager();
        Engine = new LlamaEngine();
        MCP = new MCPRegistry();

        var defaultSettings = Profiles.LoadProfile("Spectra System") ?? Profiles.GetDefaultSettings();
        Engine.ConfigureDynamicVram(defaultSettings.DynamicVram, defaultSettings.IdleTimeoutMinutes);

        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            if (Engine is IDisposable disp)
            {
                try { disp.Dispose(); } catch { }
            }
        };

        // Start Kestrel Server
        Server = new SpectraServer(Engine, Profiles, MCP, primaryPort: 8080, ollamaPort: 11434);
        try
        {
            await Server.StartAsync();
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(
                $"SpectraGravity server failed to start: {ex.Message}",
                "SpectraGravity Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }

        // Initialize System Tray Icon & optionally start minimized
        InitializeTrayIcon();
        Engine.OnStatusChanged += _ => Dispatcher.InvokeAsync(RefreshTrayTooltip);
        RefreshTrayTooltip();

        if (!e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase) &&
            !e.Args.Contains("--headless", StringComparer.OrdinalIgnoreCase))
        {
            ShowMainWindow();
        }
    }

    private void SetupUnhandledExceptionLogging()
    {
        DispatcherUnhandledException += (_, args) =>
        {
            LogCrashDiagnostics("DispatcherUnhandledException", args.Exception);
            args.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            LogCrashDiagnostics("AppDomain.UnhandledException", args.ExceptionObject as Exception);
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            LogCrashDiagnostics("TaskScheduler.UnobservedTaskException", args.Exception);
            args.SetObserved();
        };
    }

    private static void LogCrashDiagnostics(string source, Exception? ex)
    {
        try
        {
            string logDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SpectraGravity",
                "logs");
            Directory.CreateDirectory(logDir);
            string logFile = Path.Combine(logDir, "crash.log");
            string entry = $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz}] [{source}] {ex?.ToString() ?? "Unknown unmanaged error"}{Environment.NewLine}";
            File.AppendAllText(logFile, entry);
        }
        catch
        {
        }
    }

    private void InitializeTrayIcon()
    {
        _trayIconHandle = LoadTrayIcon();
        _notifyIcon = new Forms.NotifyIcon
        {
            Text = "SpectraGravity AI Hub (Ready)",
            Visible = true,
            Icon = _trayIconHandle
        };

        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("Open Spectra Hub", null, (_, _) => ShowMainWindow());
        menu.Items.Add("Unload Model (Free VRAM)", null, async (_, _) =>
        {
            if (Engine != null && Engine.IsLoaded)
            {
                await Engine.UnloadModelAsync();
            }
        });
        menu.Items.Add("Open in Browser (localhost:8080)", null, (_, _) =>
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
            {
                FileName = "http://127.0.0.1:8080/",
                UseShellExecute = true
            });
        });
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Exit SpectraGravity", null, (_, _) => ShutdownApp());

        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => ShowMainWindow();
        _notifyIcon.BalloonTipClicked += (_, _) => ShowMainWindow();
    }

    private void RefreshTrayTooltip()
    {
        if (_notifyIcon == null || Engine == null) return;

        string tip = Engine.IsLoaded
            ? $"SpectraGravity AI Hub • {Engine.CurrentModelName}"
            : Engine.IsStandby
                ? $"SpectraGravity AI Hub • Standby ({Engine.StandbyModelName})"
                : "SpectraGravity AI Hub • Offline (Standby)";

        if (tip.Length > 63)
        {
            tip = tip[..60] + "...";
        }

        if (!string.Equals(_notifyIcon.Text, tip, StringComparison.Ordinal))
        {
            _notifyIcon.Text = tip;
        }
    }

    private static Icon LoadTrayIcon()
    {
        try
        {
            var streamInfo = GetResourceStream(new Uri("pack://application:,,,/app.ico"));
            if (streamInfo != null)
            {
                using var s = streamInfo.Stream;
                return new Icon(s, new System.Drawing.Size(32, 32));
            }
        }
        catch { }

        try
        {
            string? processPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(processPath))
            {
                return Icon.ExtractAssociatedIcon(processPath) ?? SystemIcons.Application;
            }
        }
        catch { }

        return SystemIcons.Application;
    }

    public void NotifyMinimizedToTray()
    {
        if (_notifyIcon == null || _balloonShownOnce) return;
        _balloonShownOnce = true;
        try
        {
            _notifyIcon.ShowBalloonTip(
                2500,
                "SpectraGravity Running in System Tray",
                "Double-click the tray icon to reopen, or right-click to Exit.",
                Forms.ToolTipIcon.Info);
        }
        catch { }
    }

    public void ShowMainWindow()
    {
        if (MainWindow == null)
        {
            MainWindow = new MainWindow();
        }

        MainWindow.Show();
        if (MainWindow.WindowState == WindowState.Minimized)
        {
            MainWindow.WindowState = WindowState.Normal;
        }
        MainWindow.Activate();
    }

    public void ShutdownApp()
    {
        if (IsExiting) return;
        IsExiting = true;

        try { _wakeEvent?.Set(); } catch { }

        // 1. Immediately terminate llama-server.exe and free GPU VRAM synchronously
        if (Engine is IDisposable disp)
        {
            try { disp.Dispose(); } catch { }
        }

        // 2. Remove tray icon immediately so it never lingers in the system tray
        if (_notifyIcon != null)
        {
            try
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Dispose();
            }
            catch { }
            _notifyIcon = null;
        }
        try { _trayIconHandle?.Dispose(); } catch { }
        _trayIconHandle = null;

        // 3. Stop Kestrel server with a strict 800ms timeout so active external polling (e.g. SpectraNetworkManager) cannot hang exit
        if (Server != null)
        {
            try
            {
                _ = Task.Run(() => Server.StopAsync()).Wait(800);
            }
            catch { }
        }

        try { _wakeEvent?.Dispose(); } catch { }
        try { _singleInstanceMutex?.ReleaseMutex(); } catch { }
        try { _singleInstanceMutex?.Dispose(); } catch { }

        // 4. Force immediate process exit so WebView2 / Kestrel background threads never keep SpectraGravity.App.exe alive in Task Manager
        Environment.Exit(0);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        ShutdownApp();
        base.OnExit(e);
    }
}
