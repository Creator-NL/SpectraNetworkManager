using System.Globalization;
using System.Text;
using SpectraCommitManager.Core.Models;

namespace SpectraCommitManager.Core.Services;

public sealed record FirefoxDietStatus(
    int ProfileCount,
    int ActiveProfileCount,
    string Summary);

/// <summary>
/// Safely applies or removes Firefox/Gecko content process caps via per-profile user.js
/// using delimited marker blocks (never modifying prefs.js while Firefox is running).
/// </summary>
public static class FirefoxDietService
{
    public const string BlockStartMarker = "// >>> SpectraCommitManager Firefox Diet Start";
    public const string BlockEndMarker = "// <<< SpectraCommitManager Firefox Diet End";

    public static IReadOnlyList<string> FindProfileDirectories(string? profilesRootOverride = null)
    {
        var roots = new List<string>();
        if (!string.IsNullOrWhiteSpace(profilesRootOverride))
        {
            roots.Add(profilesRootOverride);
        }
        else
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            if (!string.IsNullOrWhiteSpace(appData))
            {
                roots.Add(Path.Combine(appData, "Mozilla", "Firefox", "Profiles"));
                roots.Add(Path.Combine(appData, "librewolf", "Profiles"));
                roots.Add(Path.Combine(appData, "Waterfox", "Profiles"));
            }
        }

        var found = new List<string>();
        foreach (string root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(root)) continue;
            foreach (string dir in Directory.EnumerateDirectories(root))
            {
                if (File.Exists(Path.Combine(dir, "prefs.js")) ||
                    File.Exists(Path.Combine(dir, "times.json")) ||
                    File.Exists(Path.Combine(dir, "user.js")))
                {
                    found.Add(dir);
                }
            }
        }

        return found;
    }

    public static FirefoxDietStatus GetStatus(string? profilesRootOverride = null)
    {
        IReadOnlyList<string> dirs = FindProfileDirectories(profilesRootOverride);
        if (dirs.Count == 0)
        {
            return new FirefoxDietStatus(0, 0, "No Firefox profile folders found.");
        }

        int active = 0;
        foreach (string dir in dirs)
        {
            string userJs = Path.Combine(dir, "user.js");
            if (File.Exists(userJs))
            {
                string content = File.ReadAllText(userJs);
                if (content.Contains(BlockStartMarker, StringComparison.Ordinal))
                {
                    active++;
                }
            }
        }

        string summary = active > 0
            ? $"Active in {active}/{dirs.Count} Firefox profile(s) (restart Firefox to apply changes)."
            : $"Not applied ({dirs.Count} Firefox profile(s) found — using Firefox default).";
        return new FirefoxDietStatus(dirs.Count, active, summary);
    }

    public static CommitActionResult ApplyContentProcessLimit(
        int processCount = 4,
        int webIsolatedCount = 1,
        bool dryRun = false,
        string? profilesRootOverride = null)
    {
        processCount = Math.Clamp(processCount, 1, 16);
        webIsolatedCount = Math.Clamp(webIsolatedCount, 1, 8);

        IReadOnlyList<string> dirs = FindProfileDirectories(profilesRootOverride);
        if (dirs.Count == 0)
        {
            return new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = dryRun ? "[DRY-RUN] Firefox Process Cap" : "Firefox Process Cap",
                TargetProcessName = "firefox",
                Message = "No Firefox profile folders found under %APPDATA%\\Mozilla\\Firefox\\Profiles.",
            };
        }

        if (dryRun)
        {
            return new CommitActionResult
            {
                Success = true,
                DryRun = true,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "[DRY-RUN] Firefox Process Cap",
                TargetProcessName = "firefox",
                Message = $"[DRY-RUN] Would write dom.ipc.processCount={processCount} and dom.ipc.processCount.webIsolated={webIsolatedCount} to user.js in {dirs.Count} Firefox profile(s).",
            };
        }

        string block = string.Join(
            Environment.NewLine,
            BlockStartMarker,
            string.Format(CultureInfo.InvariantCulture, "user_pref(\"dom.ipc.processCount\", {0});", processCount),
            string.Format(CultureInfo.InvariantCulture, "user_pref(\"dom.ipc.processCount.webIsolated\", {0});", webIsolatedCount),
            BlockEndMarker);

        int updated = 0;
        foreach (string dir in dirs)
        {
            string userJsPath = Path.Combine(dir, "user.js");
            string existing = File.Exists(userJsPath) ? File.ReadAllText(userJsPath) : string.Empty;
            if (File.Exists(userJsPath))
            {
                string backupPath = userJsPath + ".spectra.bak";
                if (!File.Exists(backupPath))
                {
                    File.Copy(userJsPath, backupPath, overwrite: false);
                }
            }

            string cleaned = StripManagedBlock(existing).TrimEnd();
            string next = string.IsNullOrEmpty(cleaned)
                ? block + Environment.NewLine
                : cleaned + Environment.NewLine + Environment.NewLine + block + Environment.NewLine;

            WriteAtomic(userJsPath, next);
            updated++;
        }

        return new CommitActionResult
        {
            Success = true,
            DryRun = false,
            ActionKind = ActionKind.LaunchWithDiet,
            ActionName = "Firefox Process Cap",
            TargetProcessName = "firefox",
            Message = $"Applied Firefox content process cap (processCount={processCount}, webIsolated={webIsolatedCount}) in {updated} profile(s) via user.js. Restart Firefox for it to take effect.",
        };
    }

    public static CommitActionResult RemoveContentProcessLimit(
        bool isFirefoxRunning,
        bool dryRun = false,
        string? profilesRootOverride = null)
    {
        IReadOnlyList<string> dirs = FindProfileDirectories(profilesRootOverride);
        if (dirs.Count == 0)
        {
            return new CommitActionResult
            {
                Success = false,
                DryRun = dryRun,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = dryRun ? "[DRY-RUN] Restore Firefox Default" : "Restore Firefox Default",
                TargetProcessName = "firefox",
                Message = "No Firefox profile folders found.",
            };
        }

        if (dryRun)
        {
            return new CommitActionResult
            {
                Success = true,
                DryRun = true,
                ActionKind = ActionKind.LaunchWithDiet,
                ActionName = "[DRY-RUN] Restore Firefox Default",
                TargetProcessName = "firefox",
                Message = $"[DRY-RUN] Would remove SpectraCommitManager block from user.js across {dirs.Count} Firefox profile(s).",
            };
        }

        int modifiedUserJs = 0;
        int cleanedPrefsJs = 0;
        foreach (string dir in dirs)
        {
            string userJsPath = Path.Combine(dir, "user.js");
            if (File.Exists(userJsPath))
            {
                string existing = File.ReadAllText(userJsPath);
                if (existing.Contains(BlockStartMarker, StringComparison.Ordinal))
                {
                    string stripped = StripManagedBlock(existing).Trim();
                    if (string.IsNullOrEmpty(stripped))
                    {
                        File.Delete(userJsPath);
                    }
                    else
                    {
                        WriteAtomic(userJsPath, stripped + Environment.NewLine);
                    }
                    modifiedUserJs++;
                }
            }

            if (!isFirefoxRunning)
            {
                string prefsJsPath = Path.Combine(dir, "prefs.js");
                if (File.Exists(prefsJsPath))
                {
                    string[] lines = File.ReadAllLines(prefsJsPath);
                    string[] kept = lines.Where(l =>
                        !l.Contains("\"dom.ipc.processCount\"", StringComparison.Ordinal) &&
                        !l.Contains("\"dom.ipc.processCount.webIsolated\"", StringComparison.Ordinal))
                        .ToArray();
                    if (kept.Length != lines.Length)
                    {
                        WriteAtomic(prefsJsPath, string.Join(Environment.NewLine, kept) + Environment.NewLine);
                        cleanedPrefsJs++;
                    }
                }
            }
        }

        string runningNote = isFirefoxRunning
            ? " Note: Firefox is currently running, so close Firefox and click Restore again (or reset dom.ipc.processCount in about:config) if cached prefs remain."
            : (cleanedPrefsJs > 0 ? $" Cleared cached entries from {cleanedPrefsJs} prefs.js file(s)." : string.Empty);

        return new CommitActionResult
        {
            Success = true,
            DryRun = false,
            ActionKind = ActionKind.LaunchWithDiet,
            ActionName = "Restore Firefox Default",
            TargetProcessName = "firefox",
            Message = $"Removed SpectraCommitManager Firefox cap from {modifiedUserJs} user.js file(s).{runningNote}",
        };
    }

    private static string StripManagedBlock(string content)
    {
        if (string.IsNullOrEmpty(content)) return string.Empty;
        var sb = new StringBuilder();
        bool inBlock = false;
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (line.Trim().Equals(BlockStartMarker, StringComparison.Ordinal))
            {
                inBlock = true;
                continue;
            }
            if (inBlock)
            {
                if (line.Trim().Equals(BlockEndMarker, StringComparison.Ordinal))
                {
                    inBlock = false;
                }
                continue;
            }
            sb.AppendLine(line);
        }
        return sb.ToString();
    }

    private static void WriteAtomic(string path, string content)
    {
        string temp = path + ".tmp";
        File.WriteAllText(temp, content, Encoding.UTF8);
        File.Move(temp, path, overwrite: true);
    }
}
