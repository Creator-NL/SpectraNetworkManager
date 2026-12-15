using System.IO;
using System.Windows;
using SpectraCommitManager.Core.Settings;

namespace SpectraCommitManager.Desktop;

public partial class App : System.Windows.Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        DispatcherUnhandledException += (_, args) =>
        {
            LogAndNotifyCrash("UI Dispatcher Error", args.Exception);
            args.Handled = true;
            Shutdown(-1);
        };

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
            {
                LogAndNotifyCrash("Fatal Startup/Domain Error", ex);
            }
        };

        base.OnStartup(e);
    }

    private static void LogAndNotifyCrash(string title, Exception ex)
    {
        try
        {
            string logPath = Path.Combine(CommitStoragePaths.BaseDirectory, "app-crash.log");
            File.AppendAllText(logPath, $"[{DateTimeOffset.Now:O}] {title}:{Environment.NewLine}{ex}{Environment.NewLine}{Environment.NewLine}");
        }
        catch (IOException)
        {
            // Ignore secondary logging failure.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore secondary logging failure.
        }

        try
        {
            System.Windows.MessageBox.Show(
                $"SpectraCommitManager encountered an unexpected error:\n\n{ex.Message}",
                $"SpectraCommitManager — {title}",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch (InvalidOperationException)
        {
            // Ignore if dispatcher cannot show dialog during shutdown.
        }
    }
}
