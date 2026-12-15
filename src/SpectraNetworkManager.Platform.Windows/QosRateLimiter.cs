using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SpectraNetworkManager.Platform.Windows;

public sealed record QosLimitEntry(
    string ExePath,
    string ProgramName,
    long ThrottleRateBitsPerSec,
    string PolicyName,
    DateTime SetAtUtc,
    long DownloadThrottleRateBitsPerSec = 0)
{
    public long UploadThrottleRateBitsPerSec => ThrottleRateBitsPerSec;

    public bool HasAnyLimit => ThrottleRateBitsPerSec > 0 || DownloadThrottleRateBitsPerSec > 0;

    public string RateDisplay => FormatRate(ThrottleRateBitsPerSec);

    public string UploadRateDisplay => FormatRate(ThrottleRateBitsPerSec);

    public string DownloadRateDisplay => FormatRate(DownloadThrottleRateBitsPerSec);

    public static string FormatRate(long bitsPerSec) => bitsPerSec switch
    {
        <= 0 => "Unrestricted",
        >= 1_000_000_000 => $"{bitsPerSec / 1_000_000_000.0:F1} Gbps",
        >= 1_000_000 => $"{bitsPerSec / 1_000_000.0:F1} Mbps ({bitsPerSec / 8_000_000.0:F2} MB/s)",
        >= 1_000 => $"{bitsPerSec / 1_000.0:F0} Kbps ({bitsPerSec / 8_000.0:F0} KB/s)",
        _ => $"{bitsPerSec} bps"
    };
}

public static class QosRateLimiter
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private static readonly string DefaultStorePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SpectraNetworkManager",
        "qos-limits.json");

    public static string GeneratePolicyName(string exePath)
    {
        string name = Path.GetFileNameWithoutExtension(exePath);
        if (string.IsNullOrWhiteSpace(name)) name = "app";
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(exePath.ToLowerInvariant()));
        string hex = Convert.ToHexString(hash, 0, 4).ToLowerInvariant();
        return $"Spectra_QoS_{name}_{hex}";
    }

    public static QosLimitEntry? GetEntry(string exePath, string? customStorePath = null)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return null;
        return LoadStore(customStorePath)
            .FirstOrDefault(x => string.Equals(x.ExePath, exePath, StringComparison.OrdinalIgnoreCase));
    }

    public static Task<bool> SetLimitAsync(string exePath, long uploadBitsPerSec, CancellationToken ct = default) =>
        SetUploadLimitAsync(exePath, uploadBitsPerSec, customStorePath: null, ct);

    public static async Task<bool> SetUploadLimitAsync(
        string exePath,
        long uploadBitsPerSec,
        string? customStorePath = null,
        CancellationToken ct = default)
    {
        string policyName = GeneratePolicyName(exePath);
        string exeName = Path.GetFileName(exePath);

        string removeScript = $"try {{ Remove-NetQosPolicy -Name '{policyName}' -Confirm:$false -ErrorAction SilentlyContinue }} catch {{ }}";
        await RunPowerShellAsync(removeScript, ct).ConfigureAwait(false);

        if (uploadBitsPerSec > 0)
        {
            string script =
                $"try {{ New-NetQosPolicy -Name '{policyName}' -AppPathNameMatchCondition '{exeName}' -ThrottleRateActionBitsPerSecond {uploadBitsPerSec} -ErrorAction Stop | Out-Null; $true }} catch {{ Write-Error $_; $false }}";
            await RunPowerShellAsync(script, ct).ConfigureAwait(false);
        }

        UpsertStoreEntry(
            exePath,
            uploadBitsPerSec: Math.Max(0L, uploadBitsPerSec),
            downloadBitsPerSec: null,
            customStorePath: customStorePath);

        return true;
    }

    public static void SetDownloadLimitInStore(
        string exePath,
        long downloadBitsPerSec,
        string? customStorePath = null)
    {
        UpsertStoreEntry(
            exePath,
            uploadBitsPerSec: null,
            downloadBitsPerSec: Math.Max(0L, downloadBitsPerSec),
            customStorePath: customStorePath);
    }

    public static void UpsertStoreEntry(
        string exePath,
        long? uploadBitsPerSec,
        long? downloadBitsPerSec,
        string? customStorePath = null)
    {
        string exeName = Path.GetFileName(exePath);
        string policyName = GeneratePolicyName(exePath);
        var list = LoadStore(customStorePath);
        var existing = list.FirstOrDefault(x => string.Equals(x.ExePath, exePath, StringComparison.OrdinalIgnoreCase));

        long finalUpload = uploadBitsPerSec ?? existing?.ThrottleRateBitsPerSec ?? 0L;
        long finalDownload = downloadBitsPerSec ?? existing?.DownloadThrottleRateBitsPerSec ?? 0L;

        list.RemoveAll(x => string.Equals(x.ExePath, exePath, StringComparison.OrdinalIgnoreCase));
        if (finalUpload > 0 || finalDownload > 0)
        {
            list.Add(new QosLimitEntry(
                exePath,
                exeName,
                finalUpload,
                policyName,
                DateTime.UtcNow,
                finalDownload));
        }

        SaveStore(list, customStorePath);
    }

    public static async Task<bool> RemoveLimitAsync(string exePath, CancellationToken ct = default)
    {
        string policyName = GeneratePolicyName(exePath);
        string script = $"try {{ Remove-NetQosPolicy -Name '{policyName}' -Confirm:$false -ErrorAction SilentlyContinue }} catch {{ }}";
        await RunPowerShellAsync(script, ct).ConfigureAwait(false);

        var list = LoadStore();
        list.RemoveAll(x => string.Equals(x.ExePath, exePath, StringComparison.OrdinalIgnoreCase));
        SaveStore(list);
        return true;
    }

    public static async Task<int> RemoveAllLimitsAsync(CancellationToken ct = default)
    {
        string script = "try { Get-NetQosPolicy -PolicyStore ActiveStore | Where-Object { $_.Name -like 'Spectra_QoS_*' } | Remove-NetQosPolicy -Confirm:$false -ErrorAction SilentlyContinue } catch { }";
        await RunPowerShellAsync(script, ct).ConfigureAwait(false);
        var list = LoadStore();
        int count = list.Count;
        list.Clear();
        SaveStore(list);
        return count;
    }

    public static async Task<int> ReapplySavedLimitsAsync(CancellationToken ct = default)
    {
        var list = LoadStore();
        if (list.Count == 0) return 0;
        int applied = 0;
        foreach (var entry in list)
        {
            if (entry.ThrottleRateBitsPerSec > 0 && File.Exists(entry.ExePath))
            {
                string policyName = entry.PolicyName;
                string exeName = Path.GetFileName(entry.ExePath);
                string script =
                    $"try {{ New-NetQosPolicy -Name '{policyName}' -AppPathNameMatchCondition '{exeName}' -ThrottleRateActionBitsPerSecond {entry.ThrottleRateBitsPerSec} -ErrorAction SilentlyContinue | Out-Null; $true }} catch {{ $false }}";
                await RunPowerShellAsync(script, ct).ConfigureAwait(false);
                applied++;
            }
        }
        return applied;
    }

    public static List<QosLimitEntry> LoadStore(string? customStorePath = null)
    {
        string path = customStorePath ?? DefaultStorePath;
        try
        {
            if (File.Exists(path))
            {
                string json = File.ReadAllText(path);
                return JsonSerializer.Deserialize<List<QosLimitEntry>>(json) ?? new List<QosLimitEntry>();
            }
        }
        catch { }
        return new List<QosLimitEntry>();
    }

    private static void SaveStore(List<QosLimitEntry> entries, string? customStorePath = null)
    {
        string path = customStorePath ?? DefaultStorePath;
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (dir != null && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(path, JsonSerializer.Serialize(entries, JsonOptions));
        }
        catch { }
    }

    private static async Task<string> RunPowerShellAsync(string script, CancellationToken ct)
    {
        var psi = new ProcessStartInfo("powershell.exe")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));

        using var proc = Process.Start(psi);
        if (proc is null) return "";
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(linked.Token);
            await proc.WaitForExitAsync(linked.Token).ConfigureAwait(false);
            return await stdoutTask.ConfigureAwait(false);
        }
        catch
        {
            return "";
        }
    }
}
