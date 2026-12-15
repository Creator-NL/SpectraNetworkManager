using System.Diagnostics;
using System.Runtime.Versioning;

namespace SpectraNetworkManager.Platform.Windows;

public sealed record DetectedKeylogBrowser(
    string Id,
    string DisplayName,
    string ExecutablePath,
    string ProcessName,
    bool IsChromium,
    bool IsCurrentlyRunning);

public sealed record SslKeylogEnvironmentStatus(
    string EffectivePath,
    string? UserEnvValue,
    string? MachineEnvValue,
    string? ProcessEnvValue,
    bool FileExists,
    long FileSizeBytes,
    IReadOnlyList<DetectedKeylogBrowser> InstalledBrowsers);

/// <summary>
/// Manages Windows SSLKEYLOGFILE browser configuration, auto-detection of Chrome/Edge/Brave/Firefox,
/// and isolated keylogged browser launches for TLS 1.2 / 1.3 inspection.
/// </summary>
[SupportedOSPlatform("windows")]
public static class SslKeylogManager
{
    public static string DefaultKeylogFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SpectraNetworkManager",
        "sslkeylog.log");

    public static SslKeylogEnvironmentStatus InspectEnvironment(string? configuredPath = null)
    {
        string? userVal = null;
        string? machineVal = null;
        string? procVal = null;
        try { userVal = Environment.GetEnvironmentVariable("SSLKEYLOGFILE", EnvironmentVariableTarget.User); } catch { }
        try { machineVal = Environment.GetEnvironmentVariable("SSLKEYLOGFILE", EnvironmentVariableTarget.Machine); } catch { }
        try { procVal = Environment.GetEnvironmentVariable("SSLKEYLOGFILE"); } catch { }

        string effective = !string.IsNullOrWhiteSpace(configuredPath)
            ? configuredPath.Trim()
            : !string.IsNullOrWhiteSpace(procVal)
                ? procVal.Trim()
                : !string.IsNullOrWhiteSpace(userVal)
                    ? userVal.Trim()
                    : !string.IsNullOrWhiteSpace(machineVal)
                        ? machineVal.Trim()
                        : DefaultKeylogFilePath;

        bool exists = File.Exists(effective);
        long size = 0;
        if (exists)
        {
            try { size = new FileInfo(effective).Length; } catch { }
        }

        var browsers = DetectInstalledBrowsers();
        return new SslKeylogEnvironmentStatus(effective, userVal, machineVal, procVal, exists, size, browsers);
    }

    public static void EnableUserEnvironmentVariable(string keylogPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keylogPath);
        string full = Path.GetFullPath(keylogPath.Trim());
        string? dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        if (!File.Exists(full))
            File.WriteAllText(full, "# SSL/TLS key log file created by SpectraNetworkManager\n");

        Environment.SetEnvironmentVariable("SSLKEYLOGFILE", full, EnvironmentVariableTarget.User);
        Environment.SetEnvironmentVariable("SSLKEYLOGFILE", full, EnvironmentVariableTarget.Process);
    }

    public static void DisableUserEnvironmentVariable()
    {
        try { Environment.SetEnvironmentVariable("SSLKEYLOGFILE", null, EnvironmentVariableTarget.User); } catch { }
        try { Environment.SetEnvironmentVariable("SSLKEYLOGFILE", null, EnvironmentVariableTarget.Process); } catch { }
    }

    public static IReadOnlyList<DetectedKeylogBrowser> DetectInstalledBrowsers()
    {
        var specs = new (string Id, string Name, string ProcName, bool IsChromium, string[] CandidatePaths)[]
        {
            ("chrome", "Google Chrome", "chrome", true, [
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Google", "Chrome", "Application", "chrome.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Google", "Chrome", "Application", "chrome.exe")
            ]),
            ("edge", "Microsoft Edge", "msedge", true, [
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft", "Edge", "Application", "msedge.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft", "Edge", "Application", "msedge.exe")
            ]),
            ("brave", "Brave Browser", "brave", true, [
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BraveSoftware", "Brave-Browser", "Application", "brave.exe")
            ]),
            ("firefox", "Mozilla Firefox", "firefox", false, [
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Mozilla Firefox", "firefox.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Mozilla Firefox", "firefox.exe")
            ])
        };

        var found = new List<DetectedKeylogBrowser>();
        foreach (var spec in specs)
        {
            string? exe = spec.CandidatePaths.FirstOrDefault(File.Exists);
            if (exe == null) continue;

            bool running = false;
            try { running = Process.GetProcessesByName(spec.ProcName).Length > 0; } catch { }

            found.Add(new DetectedKeylogBrowser(spec.Id, spec.Name, exe, spec.ProcName, spec.IsChromium, running));
        }
        return found;
    }

    public static void LaunchBrowserWithKeylogging(DetectedKeylogBrowser browser, string keylogPath, string? initialUrl = null)
    {
        ArgumentNullException.ThrowIfNull(browser);
        ArgumentException.ThrowIfNullOrWhiteSpace(keylogPath);

        string fullKeyPath = Path.GetFullPath(keylogPath.Trim());
        string? dir = Path.GetDirectoryName(fullKeyPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);
        if (!File.Exists(fullKeyPath))
            File.WriteAllText(fullKeyPath, "# SSL/TLS key log file created by SpectraNetworkManager\n");

        string profileDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SpectraNetworkManager",
            "BrowserKeylogProfiles",
            browser.Id);
        Directory.CreateDirectory(profileDir);

        string urlArg = string.IsNullOrWhiteSpace(initialUrl) ? "https://example.com" : initialUrl;
        string args = browser.IsChromium
            ? $"--ssl-key-log-file=\"{fullKeyPath}\" --user-data-dir=\"{profileDir}\" --no-first-run \"{urlArg}\""
            : $"-no-remote -profile \"{profileDir}\" \"{urlArg}\"";

        var psi = new ProcessStartInfo
        {
            FileName = browser.ExecutablePath,
            Arguments = args,
            UseShellExecute = false
        };
        psi.Environment["SSLKEYLOGFILE"] = fullKeyPath;

        Process.Start(psi);
    }
}
