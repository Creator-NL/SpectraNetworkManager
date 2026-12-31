using System.Diagnostics;
using System.Security.Principal;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Documents;
using System.Windows.Input;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ipc;
using SpectraNetworkManager.Platform.Windows;

namespace SpectraNetworkManager.Ui;

public partial class App : System.Windows.Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Ensure all local assemblies (like zxing.dll) resolve seamlessly in self-contained mode
        AppDomain.CurrentDomain.AssemblyResolve += (sender, args) =>
        {
            try
            {
                var an = new System.Reflection.AssemblyName(args.Name).Name;
                if (!string.IsNullOrEmpty(an))
                {
                    string candidate = System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, an + ".dll");
                    if (System.IO.File.Exists(candidate))
                    {
                        return System.Reflection.Assembly.LoadFrom(candidate);
                    }
                }
            }
            catch { }
            return null;
        };

        // 0. Prevent WPF controls (TextBox overtype and DataGrid row edit) from swallowing Push-To-Talk keys like Insert
        DisableBuiltInInsertKeyCapture();

        // 0.5 Enable native dark Windows titlebars & Esc-to-close on secondary windows globally
        DarkWindowChrome.EnableGlobally();
        ColumnHeaderTooltipRegistry.EnableGlobally();

        // 1. Global crash and unhandled exception logging
        SetupGlobalExceptionHandling();

        // 2. Command-line argument inspection: Safe Recovery Mode
        if (IsSafeRecoveryRequested(e.Args))
        {
            bool silentRecovery = e.Args.Any(a =>
                string.Equals(a, "--silent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "-silent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "/silent", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(a, "--quiet", StringComparison.OrdinalIgnoreCase));
            await ExecuteSafeRecoveryAsync(silentRecovery);
            return;
        }

        // 2.5 Single Instance Enforcement: Prevent duplicate processes and socket conflicts
        bool isFirstInstance = SingleInstanceManager.InitializeAsFirstInstance(() =>
        {
            Dispatcher.InvokeAsync(() =>
            {
                if (MainWindow is MainWindow mw)
                {
                    mw.BringToFront(showNotification: true);
                }
                else
                {
                    foreach (Window win in Windows)
                    {
                        if (win.IsVisible)
                        {
                            win.Activate();
                            win.Focus();
                        }
                    }
                }
            });
        }, e.Args);

        if (!isFirstInstance)
        {
            Shutdown(0);
            return;
        }

        if (ElevationHelper.IsAdministrator())
        {
            // Keep shared %ProgramData% ACLs writable by standard users across Admin <-> Standard launches.
            WindowsStorageSecurityHelper.EnsureSharedDataPermissions();
        }

        // 3. First-Run Wizard check
        ShutdownMode = ShutdownMode.OnExplicitShutdown;
        var settingsStore = new AppSettingsStore();
        if (!settingsStore.Settings.FirstRunCompleted)
        {
            var wizard = new FirstRunWizardWindow();
            bool? completed = wizard.ShowDialog();
            if (completed != true && !settingsStore.Settings.FirstRunCompleted)
            {
                Shutdown(0);
                return;
            }
        }

        // 4. Check for 'Always start as administrator' preference
        bool forceStandard = e.Args.Any(a =>
            string.Equals(a, "--normal", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "--standard", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "-normal", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(a, "-standard", StringComparison.OrdinalIgnoreCase));

        if (!forceStandard && settingsStore.Settings.AlwaysStartAsAdministrator && !ElevationHelper.IsAdministrator())
        {
            string exe = Environment.ProcessPath ?? "SpectraNetworkManager.exe";
            SingleInstanceManager.PrepareForRestart();
            var restartArgs = $"--restart-from={Environment.ProcessId} {string.Join(" ", e.Args)}".Trim();
            if (ElevationHelper.StartProcessElevated(exe, restartArgs))
            {
                Shutdown(0);
                return;
            }
            RotatingFileLogger.LogInfo("Administrator elevation prompt declined by user; continuing in standard user mode.");
        }

        // 5. Launch main application window
        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        ShutdownMode = ShutdownMode.OnMainWindowClose;
        mainWindow.Show();
    }

    private static void DisableBuiltInInsertKeyCapture()
    {
        try
        {
            // Prevent TextBox/RichTextBox from consuming Insert key for overtype mode
            CommandManager.RegisterClassCommandBinding(
                typeof(System.Windows.Controls.Primitives.TextBoxBase),
                new CommandBinding(
                    EditingCommands.ToggleInsert,
                    (_, _) => { },
                    (_, args) =>
                    {
                        args.CanExecute = false;
                        args.ContinueRouting = false;
                    }));

            // Prevent DataGrid from consuming Insert key for row editing
            CommandManager.RegisterClassCommandBinding(
                typeof(DataGrid),
                new CommandBinding(
                    DataGrid.BeginEditCommand,
                    (_, _) => { },
                    (_, args) =>
                    {
                        if (args.Parameter is System.Windows.Input.KeyEventArgs ke && (ke.Key == Key.Insert || ke.SystemKey == Key.Insert))
                        {
                            args.CanExecute = false;
                            args.ContinueRouting = false;
                        }
                    }));

            // Ensure unmodified Insert / Pause / ScrollLock / F13-F24 Push-To-Talk keys are never swallowed by WPF controls
            EventManager.RegisterClassHandler(
                typeof(UIElement),
                UIElement.PreviewKeyDownEvent,
                new System.Windows.Input.KeyEventHandler(OnPassThroughPushToTalkKey),
                handledEventsToo: true);

            EventManager.RegisterClassHandler(
                typeof(UIElement),
                UIElement.KeyDownEvent,
                new System.Windows.Input.KeyEventHandler(OnPassThroughPushToTalkKey),
                handledEventsToo: true);

            EventManager.RegisterClassHandler(
                typeof(UIElement),
                UIElement.PreviewKeyUpEvent,
                new System.Windows.Input.KeyEventHandler(OnPassThroughPushToTalkKey),
                handledEventsToo: true);

            EventManager.RegisterClassHandler(
                typeof(UIElement),
                UIElement.KeyUpEvent,
                new System.Windows.Input.KeyEventHandler(OnPassThroughPushToTalkKey),
                handledEventsToo: true);
        }
        catch (Exception ex)
        {
            RotatingFileLogger.LogWarn($"Could not register Insert key passthrough handlers: {ex.Message}");
        }
    }

    private static void OnPassThroughPushToTalkKey(object sender, System.Windows.Input.KeyEventArgs e)
    {
        Key key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (key == Key.Insert && (Keyboard.Modifiers & (ModifierKeys.Control | ModifierKeys.Shift)) == ModifierKeys.None)
        {
            e.Handled = false;
        }
    }

    private static bool IsSafeRecoveryRequested(string[] args)
    {
        foreach (var arg in args)
        {
            if (string.Equals(arg, "--safe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "-safe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "--recovery", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "-recovery", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "/safe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(arg, "/recovery", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static async Task ExecuteSafeRecoveryAsync(bool silent = false)
    {
        RotatingFileLogger.LogInfo("Safe Recovery Mode triggered via command line.");

        bool restoredViaIpc = false;
        try
        {
            using var ipcClient = new IpcClient();
            await ipcClient.ConnectAsync(TimeSpan.FromSeconds(2));
            if (ipcClient.IsConnected)
            {
                var res = await ipcClient.SendRequestAsync(IpcConstants.Actions.Panic, timeout: TimeSpan.FromSeconds(5));
                if (res.Success)
                {
                    restoredViaIpc = true;
                    RotatingFileLogger.LogInfo("Safe Recovery executed via SpectraNetworkManager Engine service.");
                }
            }
        }
        catch (Exception ex)
        {
            RotatingFileLogger.LogWarn($"Engine service IPC unreachable for recovery: {ex.Message}");
        }

        int removedRules = 0;
        int removedLockouts = 0;
        if (!restoredViaIpc)
        {
            if (!IsAdministrator())
            {
                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = Environment.ProcessPath ?? "SpectraNetworkManager.exe",
                        Arguments = "--safe",
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    Process.Start(psi);
                    Current.Shutdown(0);
                    return;
                }
                catch (Exception ex)
                {
                    MessageBox.Show(
                        "Administrator permissions are required to restore Windows Firewall rules and system DNS settings in Safe Recovery Mode.\n\n" + ex.Message,
                        "SpectraNetworkManager Safe Recovery - Elevation Required", MessageBoxButton.OK, MessageBoxImage.Warning);
                    Current.Shutdown(1);
                    return;
                }
            }

            // Revert strict mode defaults
            try
            {
                var strictStore = new StrictModeStore(StrictModeStore.DefaultPath);
                var enforcer = new WindowsFirewallEnforcer();
                var prev = strictStore.State.Previous ?? ProfileDefaults.StandardWindows;
                enforcer.SetDefaultOutbound(prev);
                enforcer.RemoveAllAllowRules();
                strictStore.Save(StrictModeState.Off);
                RotatingFileLogger.LogInfo("Safe Recovery: Strict mode defaults reverted to Standard Windows.");
            }
            catch (Exception ex)
            {
                RotatingFileLogger.LogError("Safe Recovery: Failed to revert strict mode defaults", ex);
            }

            // Restore system DNS
            try
            {
                var dnsSwitch = new SystemDnsSwitchManager(null, null, null);
                await dnsSwitch.RestoreAllAsync();
                RotatingFileLogger.LogInfo("Safe Recovery: System DNS restored on all adapters.");
            }
            catch (Exception ex)
            {
                RotatingFileLogger.LogError("Safe Recovery: Failed to restore system DNS", ex);
            }

            // Remove all SpectraNetworkManager rules
            try
            {
                var enforcer = new WindowsFirewallEnforcer();
                removedRules = enforcer.RemoveAll();
                RotatingFileLogger.LogInfo($"Safe Recovery: Removed {removedRules} SpectraNetworkManager firewall rules.");
            }
            catch (Exception ex)
            {
                RotatingFileLogger.LogError("Safe Recovery: Failed to remove firewall rules", ex);
            }

            // Clear block decisions from rule store
            try
            {
                var ruleStore = new RuleStore(RuleStore.DefaultPath);
                ruleStore.RemoveWhere(r => r.Action == RuleAction.Block);
                RotatingFileLogger.LogInfo("Safe Recovery: Cleared block decisions.");
            }
            catch (Exception ex)
            {
                RotatingFileLogger.LogError("Safe Recovery: Failed to clear block decisions", ex);
            }

            // Clear all IFEO execution lockouts (unblocks any quarantined programs & temp uninstall locks)
            try
            {
                removedLockouts = QuarantineManager.RemoveAllExecutionLockouts();
                SpectraNetworkManager.Platform.Windows.ControlledUninstall.UninstallAirGapController.TryRecoverOrphanedAirGapAndLocks();
                RotatingFileLogger.LogInfo($"Safe Recovery: Removed {removedLockouts} IFEO execution lockouts and any orphaned Controlled Uninstall Air-Gap locks.");
            }
            catch (Exception ex)
            {
                RotatingFileLogger.LogError("Safe Recovery: Failed to remove IFEO execution lockouts", ex);
            }
        }

        if (!silent)
        {
            MessageBox.Show(
                "SpectraNetworkManager Safe Recovery Mode Completed:\n\n" +
                (restoredViaIpc
                    ? "• All defaults and network configurations restored via SpectraNetworkManager Engine service.\n"
                    : $"• Removed {removedRules} SpectraNetworkManager firewall rules.\n" +
                      $"• Cleared {removedLockouts} kernel execution lockouts (IFEO).\n" +
                      "• Firewall outbound default restored to Allow.\n" +
                      "• System DNS restored to original network adapter configuration.\n" +
                      "• Temporary block decisions cleared.\n\n") +
                "Your network connectivity is restored.",
                "SpectraNetworkManager Safe Recovery", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        Current.Shutdown(0);
    }

    private void SetupGlobalExceptionHandling()
    {
        DispatcherUnhandledException += (s, e) =>
        {
            RotatingFileLogger.LogError("CRASH (DispatcherUnhandledException)", e.Exception);
            MessageBox.Show(
                $"An unexpected error occurred in SpectraNetworkManager:\n\n{e.Exception.Message}\n\n" +
                $"Details have been logged to:\n{EngineStoragePaths.LogFilePath}\n\n" +
                "If you are experiencing network connectivity issues, start SpectraNetworkManager in Safe Recovery Mode (SpectraNetworkManager.exe --safe).",
                "SpectraNetworkManager Error", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
        {
            if (e.ExceptionObject is Exception ex)
            {
                RotatingFileLogger.LogError("CRASH (AppDomain UnhandledException)", ex);
            }
            else
            {
                RotatingFileLogger.LogError($"CRASH (AppDomain UnhandledException): {e.ExceptionObject}");
            }
        };

        TaskScheduler.UnobservedTaskException += (s, e) =>
        {
            RotatingFileLogger.LogError("CRASH (UnobservedTaskException)", e.Exception);
            e.SetObserved();
        };
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SingleInstanceManager.Dispose();
        base.OnExit(e);
    }
}
