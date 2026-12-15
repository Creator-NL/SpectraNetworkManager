using System.Text.RegularExpressions;
using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

/// <summary>Pure logic: derives Chromium/Electron and Firefox/Gecko worker roles from command-line flags.</summary>
public static partial class ChromiumRoleClassifier
{
    [GeneratedRegex(@"--type=([A-Za-z0-9_\-\.]+)", RegexOptions.CultureInvariant)]
    private static partial Regex TypeRegex();

    [GeneratedRegex(@"--utility-sub-type=([A-Za-z0-9_\-\.]+)", RegexOptions.CultureInvariant)]
    private static partial Regex SubTypeRegex();

    [GeneratedRegex(@"(?:^|\s)-contentproc(?:\s|$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex GeckoContentProcRegex();

    public static WorkerRole Classify(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return WorkerRole.Unknown; // unreadable (access denied) - never assume safe
        }

        Match m = TypeRegex().Match(commandLine);
        if (m.Success)
        {
            return m.Groups[1].Value.ToLowerInvariant() switch
            {
                "gpu-process" => WorkerRole.GpuHelper,
                "renderer" => WorkerRole.Renderer,
                "utility" => WorkerRole.Utility,
                "crashpad-handler" => WorkerRole.Crashpad,
                _ => WorkerRole.Other,
            };
        }

        if (TryGetGeckoChildType(commandLine, out string geckoType))
        {
            return geckoType switch
            {
                "gpu" => WorkerRole.GpuHelper,
                "tab" => WorkerRole.Renderer,
                "crashhelper" => WorkerRole.Crashpad,
                "rdd" or "socket" or "utility" or "gmplugin" or "plugin" or "vr" => WorkerRole.Utility,
                _ => WorkerRole.Other,
            };
        }

        return WorkerRole.RootHost;
    }

    public static string? GetUtilitySubType(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return null;
        }

        Match m = SubTypeRegex().Match(commandLine);
        if (m.Success)
        {
            return m.Groups[1].Value;
        }

        if (TryGetGeckoChildType(commandLine, out string geckoType) &&
            geckoType is "rdd" or "socket" or "utility" or "gmplugin" or "plugin" or "vr")
        {
            return $"gecko:{geckoType}";
        }

        return null;
    }

    public static bool IsAudioUtilitySubType(string? utilitySubType)
    {
        if (string.IsNullOrWhiteSpace(utilitySubType))
        {
            return false;
        }

        return utilitySubType.Contains("audio", StringComparison.OrdinalIgnoreCase) ||
               utilitySubType.Contains("voice", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsGeckoContentProc(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) && GeckoContentProcRegex().IsMatch(commandLine);

    public static bool IsChromiumFlagged(string? commandLine) =>
        !string.IsNullOrWhiteSpace(commandLine) &&
        (commandLine.Contains("--type=", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--user-data-dir=", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--enable-features=", StringComparison.OrdinalIgnoreCase) ||
         commandLine.Contains("--js-flags=", StringComparison.OrdinalIgnoreCase));

    public static bool IsMultiProcessWorkerFlagged(string? commandLine) =>
        IsChromiumFlagged(commandLine) || IsGeckoContentProc(commandLine);

    private static bool TryGetGeckoChildType(string commandLine, out string geckoType)
    {
        geckoType = string.Empty;
        if (!GeckoContentProcRegex().IsMatch(commandLine))
        {
            return false;
        }

        // Gecko's XRE_InitChildProcess appends the child process type (tab/gpu/rdd/socket/utility) as the final token.
        ReadOnlySpan<char> span = commandLine.AsSpan().Trim();
        if (span.Length >= 2 && span[^1] == '"' && span[^2] != '\\')
        {
            int openQuote = span[..^1].LastIndexOf('"');
            if (openQuote >= 0)
            {
                span = span[(openQuote + 1)..^1];
            }
        }
        else
        {
            int lastWs = span.LastIndexOfAny(' ', '\t');
            if (lastWs >= 0)
            {
                span = span[(lastWs + 1)..];
            }
        }

        string candidate = span.Trim('"').ToString().ToLowerInvariant();
        if (string.IsNullOrEmpty(candidate) ||
            candidate.StartsWith('-') ||
            candidate.Contains('\\') ||
            candidate.Contains('/'))
        {
            return true;
        }

        geckoType = candidate;
        return true;
    }
}
