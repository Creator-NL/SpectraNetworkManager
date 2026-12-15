using System.Text.RegularExpressions;

namespace SpectraNetworkManager.Core.Hunting;

public sealed record CommandLineThreatResult(
    int RiskScore,
    bool IsCriticalLolBin,
    IReadOnlyList<string> Flags,
    IReadOnlyList<string> Findings,
    string NormalizedPattern);

/// <summary>
/// Deterministic LOLBin, fileless script obfuscation, parent-child lineage, and ransomware indicator analyzer.
/// Evaluates process launches before or alongside AI inspection to provide unbypassable floor scoring.
/// </summary>
public static partial class CommandLineThreatAnalyzer
{
    private static readonly HashSet<string> OfficeAndDocHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
        "acrord32.exe", "acrobat.exe", "foxitreader.exe"
    };

    private static readonly HashSet<string> ScriptAndLolBinInterpreters = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe",
        "wmic.exe", "installutil.exe", "msbuild.exe", "forfiles.exe"
    };

    [GeneratedRegex(@"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")]
    private static partial Regex GuidRegex();

    [GeneratedRegex(@"[A-Za-z0-9+/]{36,}={0,2}")]
    private static partial Regex Base64BlobRegex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{10,}\b")]
    private static partial Regex HexTokenRegex();

    [GeneratedRegex(@"\b\d{3,}\b")]
    private static partial Regex LongNumberRegex();

    public static CommandLineThreatResult Analyze(
        string? processName,
        string? exePath,
        string? commandLine,
        string? parentName,
        bool isBackground,
        bool hasVisibleWindow,
        SignatureInfo? signature = null)
    {
        string proc = (!string.IsNullOrWhiteSpace(processName)
            ? processName
            : BehaviorBaselineStore.ExtractFileNameCrossPlatform(exePath)).Trim();
        string procLower = proc.ToLowerInvariant();
        string parentLower = (parentName ?? string.Empty).Trim().ToLowerInvariant();
        string cmd = commandLine ?? string.Empty;
        string cmdLower = cmd.ToLowerInvariant();
        string pathLower = (exePath ?? string.Empty).ToLowerInvariant();

        int score = 0;
        bool isCritical = false;
        var flags = new List<string>();
        var findings = new List<string>();

        // 1. Ransomware shadow-copy / recovery destruction commands -> immediate critical stop
        if ((cmdLower.Contains("vssadmin", StringComparison.Ordinal) && cmdLower.Contains("delete", StringComparison.Ordinal) && cmdLower.Contains("shadows", StringComparison.Ordinal)) ||
            (cmdLower.Contains("wbadmin", StringComparison.Ordinal) && cmdLower.Contains("delete", StringComparison.Ordinal) && cmdLower.Contains("catalog", StringComparison.Ordinal)) ||
            (cmdLower.Contains("bcdedit", StringComparison.Ordinal) && cmdLower.Contains("recoveryenabled", StringComparison.Ordinal) && cmdLower.Contains("no", StringComparison.Ordinal)))
        {
            score += 90;
            isCritical = true;
            flags.Add("RansomwareShadowDeletion");
            findings.Add("Attempted deletion of Volume Shadow Copies or Windows recovery configuration.");
        }

        // 2. Office document or Acrobat spawning a script engine / LOLBin
        if (OfficeAndDocHosts.Contains(parentLower) && ScriptAndLolBinInterpreters.Contains(procLower))
        {
            score += 55;
            isCritical = true;
            flags.Add("OfficeSpawningShellOrLolBin");
            findings.Add($"Document viewer '{parentName}' spawned scripting/system interpreter '{proc}'.");
        }

        // 3. Obfuscated or download-cradle PowerShell / pwsh
        if (procLower is "powershell.exe" or "pwsh.exe")
        {
            bool encoded = cmdLower.Contains(" -enc", StringComparison.Ordinal) ||
                           cmdLower.Contains(" -encodedcommand", StringComparison.Ordinal) ||
                           cmdLower.Contains("frombase64string", StringComparison.Ordinal);
            bool hidden = cmdLower.Contains(" -w hidden", StringComparison.Ordinal) ||
                          cmdLower.Contains("-windowstyle hidden", StringComparison.Ordinal);
            bool cradle = cmdLower.Contains("downloadstring(", StringComparison.Ordinal) ||
                          cmdLower.Contains("downloadfile(", StringComparison.Ordinal) ||
                          cmdLower.Contains("invoke-expression", StringComparison.Ordinal) ||
                          cmdLower.Contains("iex(", StringComparison.Ordinal) ||
                          cmdLower.Contains("iex ", StringComparison.Ordinal) ||
                          cmdLower.Contains("net.webclient", StringComparison.Ordinal);

            if (encoded)
            {
                score += 40;
                flags.Add("EncodedPowerShell");
                findings.Add("PowerShell launched with Base64 / encoded command payload.");
            }
            if (hidden)
            {
                score += 25;
                flags.Add("HiddenWindowPowerShell");
                findings.Add("PowerShell configured to hide its console window.");
            }
            if (cradle)
            {
                score += 40;
                flags.Add("PowerShellDownloadCradle");
                findings.Add("PowerShell command references in-memory script evaluation or web download cradle.");
            }
            if (encoded && (hidden || cradle))
            {
                isCritical = true;
            }
        }

        // 4. Classic LOLBin weaponization
        if (procLower == "mshta.exe" &&
            (cmdLower.Contains("http://", StringComparison.Ordinal) ||
             cmdLower.Contains("https://", StringComparison.Ordinal) ||
             cmdLower.Contains("javascript:", StringComparison.Ordinal) ||
             cmdLower.Contains("vbscript:", StringComparison.Ordinal)))
        {
            score += 60;
            isCritical = true;
            flags.Add("LolBinMshtaRemoteScript");
            findings.Add("mshta.exe executing remote URL or inline scripting protocol.");
        }

        if (procLower == "certutil.exe" &&
            (cmdLower.Contains("-urlcache", StringComparison.Ordinal) ||
             cmdLower.Contains("-decode", StringComparison.Ordinal) ||
             cmdLower.Contains("http://", StringComparison.Ordinal) ||
             cmdLower.Contains("https://", StringComparison.Ordinal)))
        {
            score += 55;
            isCritical = true;
            flags.Add("LolBinCertutilTransfer");
            findings.Add("certutil.exe invoked with URL download or Base64 decode flags.");
        }

        if (procLower == "regsvr32.exe" &&
            (cmdLower.Contains("scrobj.dll", StringComparison.Ordinal) ||
             cmdLower.Contains("/i:http", StringComparison.Ordinal)))
        {
            score += 65;
            isCritical = true;
            flags.Add("LolBinSquiblydoo");
            findings.Add("regsvr32.exe invoked with remote scriptlet registration (/i:http / scrobj.dll).");
        }

        if (procLower == "rundll32.exe" &&
            (cmdLower.Contains("comsvcs.dll", StringComparison.Ordinal) && cmdLower.Contains("minidump", StringComparison.Ordinal) ||
             cmdLower.Contains("javascript:", StringComparison.Ordinal) ||
             cmdLower.Contains(@"\temp\", StringComparison.Ordinal) ||
             cmdLower.Contains(@"\appdata\", StringComparison.Ordinal)))
        {
            score += 70;
            isCritical = true;
            flags.Add("LolBinRundll32Abuse");
            findings.Add("rundll32.exe executing suspicious DLL/script or memory dump routine.");
        }

        if (procLower is "wscript.exe" or "cscript.exe" &&
            (cmdLower.Contains(@"\temp\", StringComparison.Ordinal) ||
             cmdLower.Contains(@"\downloads\", StringComparison.Ordinal) ||
             cmdLower.Contains(@"\appdata\", StringComparison.Ordinal)))
        {
            score += 45;
            flags.Add("ScriptEngineFromUserWritableDir");
            findings.Add($"Script engine '{proc}' running script from Temp/Downloads/AppData.");
        }

        // 5. Execution path & signing baseline modifiers
        bool inTempOrDownloads = pathLower.Contains(@"\temp\", StringComparison.Ordinal) ||
                                 pathLower.Contains(@"\downloads\", StringComparison.Ordinal);
        bool inProgramDataOrPublic = pathLower.Contains(@"\users\public\", StringComparison.Ordinal) ||
                                     pathLower.Contains(@"\programdata\", StringComparison.Ordinal);
        bool unsigned = signature is null || signature.Status != SignatureStatus.Valid;

        if (inTempOrDownloads && unsigned)
        {
            score += 30;
            flags.Add("UnsignedBinaryInTempOrDownloads");
            findings.Add("Unsigned binary started from Temp or Downloads folder.");
        }
        else if (inProgramDataOrPublic && unsigned)
        {
            score += 20;
            flags.Add("UnsignedBinaryInPublicOrProgramData");
            findings.Add("Unsigned binary started from ProgramData or Users\\Public.");
        }

        // 6. Silent background start modifier (only when an actual file path is known and unsigned outside Windows/Program Files)
        if ((isBackground || !hasVisibleWindow) && unsigned && !string.IsNullOrWhiteSpace(pathLower) && !ScriptAndLolBinInterpreters.Contains(procLower))
        {
            // Only add mild nudge if unsigned/non-Windows
            if (!pathLower.StartsWith(@"c:\windows\", StringComparison.OrdinalIgnoreCase) &&
                !pathLower.StartsWith(@"c:\program files\", StringComparison.OrdinalIgnoreCase) &&
                !pathLower.StartsWith(@"c:\program files (x86)\", StringComparison.OrdinalIgnoreCase))
            {
                score += 12;
                flags.Add("SilentBackgroundStartup");
            }
        }

        return new CommandLineThreatResult(
            RiskScore: Math.Clamp(score, 0, 100),
            IsCriticalLolBin: isCritical,
            Flags: flags,
            Findings: findings,
            NormalizedPattern: NormalizeCommandPattern(cmd));
    }

    public static string NormalizeCommandPattern(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return string.Empty;

        string cleaned = Ai.PromptSanitizer.Sanitize(commandLine, 300);
        cleaned = GuidRegex().Replace(cleaned, "<guid>");
        cleaned = Base64BlobRegex().Replace(cleaned, "<b64>");
        cleaned = HexTokenRegex().Replace(cleaned, "<hex>");
        cleaned = LongNumberRegex().Replace(cleaned, "<num>");
        return cleaned;
    }
}
