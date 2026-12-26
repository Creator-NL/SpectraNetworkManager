using System;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using SpectraNetworkManager.Core;
using SpectraNetworkManager.Core.Ai;
using SpectraNetworkManager.Core.BrowserGuard;

namespace SpectraNetworkManager.Platform.Windows.BrowserGuard;

/// <summary>
/// Implements the Chrome, Edge, and Firefox standard Native Messaging Host protocol
/// and Windows Registry registration for the Spectra Browser Guard extension.
/// </summary>
[SupportedOSPlatform("windows")]
public static class BrowserExtensionHost
{
    private static readonly JsonSerializerOptions IndentedJsonOpts = new() { WriteIndented = true };

    public const string HostName = "com.spectranetworkmanager.browser_host";
    public const string ChromeExtensionId = "kndcdcampgmfjgniielafdiblkfhdklk";
    public const string FirefoxExtensionId = "browserguard@biohazard-corp.nl";
    public const string LegacyFirefoxExtensionId = "browserguard@spectranetworkmanager.com";

    /// <summary>
    /// Registers the Native Messaging Host in current user's registry for Chrome, Edge, and Firefox.
    /// </summary>
    public static bool RegisterHost(string hostExePath, out string error)
    {
        error = "";
        try
        {
            string manifestDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SpectraNetworkManager", "BrowserHost");
            if (!Directory.Exists(manifestDir)) Directory.CreateDirectory(manifestDir);

            string chromeManifestPath = Path.Combine(manifestDir, $"{HostName}.chrome.json");
            string firefoxManifestPath = Path.Combine(manifestDir, $"{HostName}.firefox.json");

            // 1. Chrome / Edge manifest (uses exact deterministic extension ID derived from manifest.json 'key')
            var chromeManifest = new
            {
                name = HostName,
                description = "Spectra Browser Guard Host for Chrome and Edge",
                path = hostExePath,
                type = "stdio",
                allowed_origins = new[]
                {
                    $"chrome-extension://{ChromeExtensionId}/"
                }
            };
            File.WriteAllText(chromeManifestPath, JsonSerializer.Serialize(chromeManifest, IndentedJsonOpts));

            // 2. Firefox manifest (uses allowed_extensions)
            var firefoxManifest = new
            {
                name = HostName,
                description = "Spectra Browser Guard Host for Mozilla Firefox",
                path = hostExePath,
                type = "stdio",
                allowed_extensions = new[]
                {
                    FirefoxExtensionId,
                    LegacyFirefoxExtensionId
                }
            };
            File.WriteAllText(firefoxManifestPath, JsonSerializer.Serialize(firefoxManifest, IndentedJsonOpts));

            // 3. Register in Chrome registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Google\Chrome\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            // 4. Register in Chromium registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Chromium\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            // 5. Register in Edge registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            // 6. Register in Firefox registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Mozilla\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", firefoxManifestPath, RegistryValueKind.String);
            }

            // 7. Register in Brave registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            // 8. Register in Vivaldi registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Vivaldi\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            // 9. Register in Opera registry
            using (var k = Registry.CurrentUser.CreateSubKey($@"Software\Opera Software\Opera Stable\NativeMessagingHosts\{HostName}"))
            {
                k?.SetValue("", chromeManifestPath, RegistryValueKind.String);
            }

            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Unregisters the Native Messaging Host from Chrome, Edge, Firefox, Brave, Vivaldi, and Opera.
    /// </summary>
    public static bool UnregisterHost(out string error)
    {
        error = "";
        try
        {
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Google\Chrome\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Chromium\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Mozilla\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Vivaldi\NativeMessagingHosts\{HostName}", false);
            Registry.CurrentUser.DeleteSubKeyTree($@"Software\Opera Software\Opera Stable\NativeMessagingHosts\{HostName}", false);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    /// <summary>
    /// Checks whether the Native Messaging Host is registered in the registry.
    /// </summary>
    public static bool IsHostRegistered()
    {
        try
        {
            using var c = Registry.CurrentUser.OpenSubKey($@"Software\Google\Chrome\NativeMessagingHosts\{HostName}");
            using var e = Registry.CurrentUser.OpenSubKey($@"Software\Microsoft\Edge\NativeMessagingHosts\{HostName}");
            using var f = Registry.CurrentUser.OpenSubKey($@"Software\Mozilla\NativeMessagingHosts\{HostName}");
            using var b = Registry.CurrentUser.OpenSubKey($@"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HostName}");
            using var v = Registry.CurrentUser.OpenSubKey($@"Software\Vivaldi\NativeMessagingHosts\{HostName}");
            using var o = Registry.CurrentUser.OpenSubKey($@"Software\Opera Software\Opera Stable\NativeMessagingHosts\{HostName}");
            return c != null || e != null || f != null || b != null || v != null || o != null;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Runs the stdio message pump for the browser Native Messaging protocol.
    /// Reads 4-byte little-endian message length headers, parses JSON, and replies via stdout.
    /// </summary>
    public static async Task RunStdioLoopAsync(BrowserGuardManager guardManager, CancellationToken ct)
    {
        using var stdin = Console.OpenStandardInput();
        using var stdout = Console.OpenStandardOutput();
        await RunStreamLoopAsync(stdin, stdout, guardManager, ct);
    }

    internal static async Task RunStreamLoopAsync(
        Stream stdin,
        Stream stdout,
        BrowserGuardManager guardManager,
        CancellationToken ct)
    {
        byte[] lengthBuffer = new byte[4];

        try
        {
            while (!ct.IsCancellationRequested)
            {
                // 1. Read 4-byte message length
                int bytesRead = 0;
                while (bytesRead < 4)
                {
                    int r = await stdin.ReadAsync(lengthBuffer.AsMemory(bytesRead, 4 - bytesRead), ct);
                    if (r == 0) return; // Stdin closed by browser
                    bytesRead += r;
                }

                int messageLength = BitConverter.ToInt32(lengthBuffer, 0);
                if (messageLength <= 0 || messageLength > 10 * 1024 * 1024) return; // Malformed length

                // 2. Read UTF-8 payload
                byte[] messageBuffer = new byte[messageLength];
                bytesRead = 0;
                while (bytesRead < messageLength)
                {
                    int r = await stdin.ReadAsync(messageBuffer.AsMemory(bytesRead, messageLength - bytesRead), ct);
                    if (r == 0) return;
                    bytesRead += r;
                }

                string requestJson = Encoding.UTF8.GetString(messageBuffer);

                // 3. Process message
                string responseJson = await ProcessNativeMessageAsync(requestJson, guardManager, ct);

                // 4. Send 4-byte length + UTF-8 payload to browser
                byte[] responseBytes = Encoding.UTF8.GetBytes(responseJson);
                byte[] outLength = BitConverter.GetBytes(responseBytes.Length);

                await stdout.WriteAsync(outLength, ct);
                await stdout.WriteAsync(responseBytes, ct);
                await stdout.FlushAsync(ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
        catch (IOException)
        {
            // Browser closed native messaging pipe (broken pipe / tab or browser shutdown)
        }
        catch (ObjectDisposedException)
        {
            // Pipe already disposed during teardown
        }
    }

    private static readonly JsonSerializerOptions CaseInsensitiveJsonOpts = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private static object BuildRulesUpdatePayload(BrowserGuardManager guardManager)
    {
        return new
        {
            type = "rules_update",
            enabled = guardManager.Config.ExtensionEnabled,
            blockYouTubeAds = guardManager.Config.BlockYouTubeAds,
            blockYouTubeAnnotations = guardManager.Config.BlockYouTubeAnnotations,
            blockYouTubeShorts = guardManager.Config.BlockYouTubeShorts && guardManager.Config.CustomRules.Any(r => r.Id == "yt-shorts" && r.Enabled),
            blockYouTubeStreams = guardManager.Config.BlockYouTubeVideoStreams && guardManager.Config.CustomRules.Any(r => r.Id == "yt-video-stream" && r.Enabled),
            autoSkipBlockedOnAutoplay = guardManager.Config.AutoSkipBlockedYouTubeAutoplay,
            placeholder = guardManager.Config.ShowInPagePlaceholder,
            autoApprovePicker = guardManager.Config.AutoApproveElementPickerBlocks,
            rulesJson = guardManager.ExportMv3DynamicRulesJson(),
            customRules = guardManager.Config.CustomRules.Where(r => r.Enabled).Select(r =>
            {
                bool hasPattern = !string.IsNullOrWhiteSpace(r.Pattern);
                bool hasCss = !string.IsNullOrWhiteSpace(r.CssSelector);
                string videoId = "";
                bool hasVideoId = hasPattern && BrowserGuardManager.TryExtractYouTubeVideoId(r.Pattern, out videoId);

                string cHandle = r.CreatorHandle ?? "";
                string cChanId = r.CreatorChannelId ?? "";
                if (hasPattern && string.IsNullOrWhiteSpace(cHandle) && string.IsNullOrWhiteSpace(cChanId) &&
                    BrowserGuardManager.TryExtractYouTubeCreator(r.Pattern, out string parsedLabel, out _, out bool parsedIsChan))
                {
                    if (parsedIsChan) cChanId = parsedLabel;
                    else cHandle = parsedLabel.ToLowerInvariant();
                }

                bool isCreatorRule = !string.IsNullOrWhiteSpace(cHandle)
                                  || !string.IsNullOrWhiteSpace(cChanId)
                                  || string.Equals(r.ResourceType, "creator", StringComparison.OrdinalIgnoreCase);

                bool isPageNavRule = hasPattern && (hasVideoId
                    || isCreatorRule
                    || string.Equals(r.ResourceType, "all", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(r.ResourceType, "main_frame", StringComparison.OrdinalIgnoreCase));

                return new
                {
                    id = r.Id,
                    pattern = r.Pattern,
                    url = isPageNavRule ? r.Pattern : "",
                    videoId = hasVideoId ? videoId : null,
                    creatorHandle = !string.IsNullOrWhiteSpace(cHandle) ? cHandle : null,
                    creatorChannelId = !string.IsNullOrWhiteSpace(cChanId) ? cChanId : null,
                    creatorName = !string.IsNullOrWhiteSpace(r.CreatorName) ? r.CreatorName : null,
                    title = r.Title,
                    action = r.Action.ToString().ToLowerInvariant(),
                    resourceType = r.ResourceType,
                    cssSelector = r.CssSelector,
                    // Never send domain on URL/pattern rules so older/signed extensions never treat a single
                    // picked YouTube video or creator rule as a whole-domain block for youtube.com.
                    domain = (!hasPattern && (hasCss || !string.IsNullOrWhiteSpace(r.Domain))) ? r.Domain : "",
                    restoreBodyScroll = r.RestoreBodyScroll,
                    source = r.Source
                };
            }).ToList()
        };
    }

    internal static async Task<string> ProcessNativeMessageAsync(
        string requestJson,
        BrowserGuardManager guardManager,
        CancellationToken ct,
        BrowserGuardSessionStore? sessionStore = null)
    {
        try
        {
            using var doc = JsonDocument.Parse(requestJson);
            var root = doc.RootElement;
            string type = root.TryGetProperty("type", out var tProp) ? tProp.GetString() ?? "" : "";

            switch (type)
            {
                case "ping":
                    return JsonSerializer.Serialize(new { type = "pong", timestamp = DateTime.UtcNow });

                case "get_rules":
                    guardManager.Load();
                    return JsonSerializer.Serialize(BuildRulesUpdatePayload(guardManager));

                case "toggle_rule":
                    if (root.TryGetProperty("id", out var idProp) && root.TryGetProperty("enabled", out var enProp))
                    {
                        string toggleId = idProp.GetString() ?? "";
                        bool toggleOn = enProp.GetBoolean();
                        if (toggleId == "yt-ads")
                            guardManager.ToggleYouTubeAdRules(toggleOn);
                        else if (toggleId == "yt-autoskip-blocked")
                        {
                            guardManager.Config.AutoSkipBlockedYouTubeAutoplay = toggleOn;
                            guardManager.Save();
                        }
                        else
                            guardManager.ToggleRule(toggleId, toggleOn);

                        WindowsPipeSecurityHelper.TrySendSingleInstanceCommand("BROWSER_GUARD_CHANGED");
                    }
                    return JsonSerializer.Serialize(new { type = "ok" });

                case "element_picked":
                    string pUrl = root.TryGetProperty("url", out var uP) ? uP.GetString() ?? "" : "";
                    string pTitle = root.TryGetProperty("title", out var tP) ? tP.GetString() ?? "" : "";
                    string pDomain = root.TryGetProperty("domain", out var dP) ? dP.GetString() ?? "" : "";
                    string pCreatorHandle = root.TryGetProperty("creatorHandle", out var chP) ? chP.GetString() ?? "" : "";
                    string pCreatorChanId = root.TryGetProperty("creatorChannelId", out var ccP) ? ccP.GetString() ?? "" : "";
                    string pCreatorName = root.TryGetProperty("creatorName", out var cnP) ? cnP.GetString() ?? "" : "";

                    guardManager.Load();
                    bool autoApproved = guardManager.HandleElementPickerRequest(
                        pUrl,
                        pTitle,
                        pDomain,
                        out string rId,
                        pCreatorHandle,
                        pCreatorChanId,
                        pCreatorName);

                    WindowsPipeSecurityHelper.TrySendSingleInstanceCommand("BROWSER_GUARD_CHANGED");

                    return JsonSerializer.Serialize(new
                    {
                        type = "element_picked_ack",
                        autoApproved = autoApproved,
                        ruleId = rId,
                        url = pUrl,
                        title = pTitle,
                        pendingCount = guardManager.Config.PendingBlockRequests.Count
                    });

                case "ai_investigate_ad":
                {
                    var bundleEl = root.TryGetProperty("bundle", out var bProp) ? bProp : root;
                    var bundle = JsonSerializer.Deserialize<AdDiagnosticBundle>(bundleEl.GetRawText(), CaseInsensitiveJsonOpts)
                                 ?? new AdDiagnosticBundle();

                    guardManager.Load();
                    var settings = new AppSettingsStore().Settings;
                    var result = await AdCountermeasureInvestigator.InvestigateAndApplyAsync(
                        bundle, guardManager, settings, ct: ct).ConfigureAwait(false);

                    WindowsPipeSecurityHelper.TrySendSingleInstanceCommand("AI_AD_INVESTIGATION");

                    return JsonSerializer.Serialize(new
                    {
                        type = "ai_investigate_ad_result",
                        ok = true,
                        classification = result.Classification.ToString(),
                        ruleTitle = result.RuleTitle,
                        cssSelector = result.CssSelector,
                        networkBlockDomain = result.NetworkBlockDomain,
                        networkBlockPattern = result.NetworkBlockPattern,
                        restoreBodyScroll = result.RestoreBodyScroll,
                        engineUsed = result.EngineUsed,
                        identifiedSummary = result.IdentifiedSummary,
                        actionTakenSummary = result.ActionTakenSummary,
                        layoutRepairSummary = result.LayoutRepairSummary,
                        rulesUpdate = BuildRulesUpdatePayload(guardManager)
                    });
                }

                case "save_diagnostic_session":
                {
                    var sessionEl = root.TryGetProperty("session", out var sProp) ? sProp : root;
                    var session = JsonSerializer.Deserialize<BrowserGuardDiagnosticSession>(sessionEl.GetRawText(), CaseInsensitiveJsonOpts)
                                  ?? new BrowserGuardDiagnosticSession();

                    var store = sessionStore ?? new BrowserGuardSessionStore();
                    var saved = store.SaveSession(session);

                    WindowsPipeSecurityHelper.TrySendSingleInstanceCommand("BROWSER_SESSION_SAVED");

                    return JsonSerializer.Serialize(new
                    {
                        type = "save_diagnostic_session_ack",
                        ok = true,
                        sessionId = saved.SessionId,
                        fileName = saved.FileName,
                        eventCount = saved.EventCount,
                        anomalies = saved.AnomaliesDetected
                    });
                }

                default:
                    return JsonSerializer.Serialize(new { type = "unknown", received = type });
            }
        }
        catch (Exception ex)
        {
            return JsonSerializer.Serialize(new { type = "error", message = ex.Message });
        }
    }
}
