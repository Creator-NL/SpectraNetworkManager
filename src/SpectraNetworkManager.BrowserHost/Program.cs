using System;
using System.Threading;
using System.Threading.Tasks;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.BrowserGuard;
using SpectraNetworkManager.Platform.Windows.BrowserGuard;

namespace SpectraNetworkManager.BrowserHost;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        AppDomain.CurrentDomain.UnhandledException += (_, ev) =>
        {
            if (ev.ExceptionObject is Exception uex)
            {
                try { RotatingFileLogger.LogError("BrowserHost UnhandledException", uex); } catch { }
            }
        };

        TaskScheduler.UnobservedTaskException += (_, ev) =>
        {
            try { RotatingFileLogger.LogWarn($"BrowserHost UnobservedTaskException: {ev.Exception.GetBaseException().Message}"); } catch { }
            ev.SetObserved();
        };

        try
        {
            var guardManager = new BrowserGuardManager();
            using var cts = new CancellationTokenSource();
            await BrowserExtensionHost.RunStdioLoopAsync(guardManager, cts.Token);
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            try { RotatingFileLogger.LogError("BrowserHost fatal error", ex); } catch { }
            try { await Console.Error.WriteLineAsync($"[BrowserHost] Fatal error: {ex.Message}"); } catch { }
            return 1;
        }
    }
}
