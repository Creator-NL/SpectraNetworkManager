using System.Diagnostics;
using System.IO;
using System.Net.Http;

namespace SpectraGravity.Engine.Downloader;

public record DownloadProgress(
    string ModelName,
    long BytesDownloaded,
    long TotalBytes,
    double ProgressPercentage,
    double SpeedMbPerSecond);

public class ModelDownloader
{
    private static readonly HttpClient _httpClient;

    static ModelDownloader()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 10,
            ConnectTimeout = TimeSpan.FromSeconds(30)
        };

        _httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromHours(6)
        };

        // HuggingFace / Cloudflare requires a standard browser User-Agent
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36 SpectraGravity/2.6");
        _httpClient.DefaultRequestHeaders.Accept.ParseAdd("*/*");
    }

    public async Task<string> DownloadModelAsync(
        string downloadUrl,
        string destinationDir,
        string? targetFileName = null,
        IProgress<DownloadProgress>? progress = null,
        CancellationToken ct = default)
    {
        Directory.CreateDirectory(destinationDir);

        var fileName = targetFileName ?? Path.GetFileName(new Uri(downloadUrl).LocalPath);
        var destinationPath = Path.Combine(destinationDir, fileName);
        var tempDestinationPath = destinationPath + ".downloading";

        using var request = new HttpRequestMessage(HttpMethod.Get, downloadUrl);
        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"HTTP {(int)response.StatusCode} ({response.ReasonPhrase}) from model host.");
        }

        var totalBytes = response.Content.Headers.ContentLength ?? -1L;

        await using var contentStream = await response.Content.ReadAsStreamAsync(ct);
        await using (var fileStream = new FileStream(tempDestinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 1024 * 1024, useAsync: true))
        {
            var buffer = new byte[1024 * 1024]; // 1MB buffer for fast downloads
            long bytesReadTotal = 0;
            var stopwatch = Stopwatch.StartNew();
            var lastReport = DateTime.UtcNow;

            int bytesRead;
            while ((bytesRead = await contentStream.ReadAsync(buffer, ct)) > 0)
            {
                await fileStream.WriteAsync(buffer.AsMemory(0, bytesRead), ct);
                bytesReadTotal += bytesRead;

                if (progress != null && totalBytes > 0 && (DateTime.UtcNow - lastReport).TotalMilliseconds >= 120)
                {
                    lastReport = DateTime.UtcNow;
                    var percent = Math.Round((double)bytesReadTotal / totalBytes * 100.0, 1);
                    var speed = stopwatch.Elapsed.TotalSeconds > 0
                        ? (bytesReadTotal / (1024.0 * 1024.0)) / stopwatch.Elapsed.TotalSeconds
                        : 0.0;

                    progress.Report(new DownloadProgress(
                        fileName,
                        bytesReadTotal,
                        totalBytes,
                        percent,
                        Math.Round(speed, 2)));
                }
            }
        }

        // Rename temp file to final target
        if (File.Exists(destinationPath))
        {
            File.Delete(destinationPath);
        }
        File.Move(tempDestinationPath, destinationPath);

        return destinationPath;
    }
}
