using System.Collections.Concurrent;

namespace SpectraNetworkManager.Core;

public sealed class SslSessionSecrets
{
    public required string ClientRandomHex { get; init; }
    public byte[]? MasterSecret { get; set; }
    public byte[]? ClientHandshakeTrafficSecret { get; set; }
    public byte[]? ServerHandshakeTrafficSecret { get; set; }
    public byte[]? ClientTrafficSecret0 { get; set; }
    public byte[]? ServerTrafficSecret0 { get; set; }
    public byte[]? ExporterSecret { get; set; }
}

/// <summary>
/// Thread-safe parser and in-memory index for NSS SSLKEYLOGFILE format secrets
/// written by Chrome, Edge, Brave, Firefox, curl, OpenSSL, and BoringSSL.
/// </summary>
public sealed class SslKeylogStore
{
    private readonly ConcurrentDictionary<string, SslSessionSecrets> _sessions = new(StringComparer.OrdinalIgnoreCase);

    public int SessionCount => _sessions.Count;
    public string? LoadedFilePath { get; private set; }

    public void Clear()
    {
        _sessions.Clear();
        LoadedFilePath = null;
    }

    public int LoadFromFile(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return 0;

        LoadedFilePath = filePath;
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(fs);
        return LoadFromText(reader.ReadToEnd());
    }

    public int LoadFromText(string content)
    {
        if (string.IsNullOrWhiteSpace(content)) return 0;

        int parsedLines = 0;
        using var sr = new StringReader(content);
        string? line;
        while ((line = sr.ReadLine()) != null)
        {
            if (TryParseLine(line))
                parsedLines++;
        }
        return parsedLines;
    }

    public bool TryGetSecrets(ReadOnlySpan<byte> clientRandom, out SslSessionSecrets? secrets)
    {
        secrets = null;
        if (clientRandom.Length != 32) return false;
        string key = Convert.ToHexString(clientRandom).ToLowerInvariant();
        return _sessions.TryGetValue(key, out secrets);
    }

    public bool TryGetSecrets(string clientRandomHex, out SslSessionSecrets? secrets)
    {
        secrets = null;
        if (string.IsNullOrWhiteSpace(clientRandomHex)) return false;
        return _sessions.TryGetValue(clientRandomHex.Trim(), out secrets);
    }

    public bool TryParseLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line)) return false;
        string trimmed = line.Trim();
        if (trimmed.StartsWith('#')) return false;

        var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) return false;

        string label = parts[0].ToUpperInvariant();
        string clientRandomHex = parts[1].ToLowerInvariant();
        string secretHex = parts[2].ToLowerInvariant();

        if (clientRandomHex.Length != 64 || secretHex.Length < 64 || (secretHex.Length % 2) != 0)
            return false;

        byte[]? secretBytes;
        try
        {
            secretBytes = Convert.FromHexString(secretHex);
        }
        catch (FormatException)
        {
            return false;
        }

        var entry = _sessions.GetOrAdd(clientRandomHex, static cr => new SslSessionSecrets { ClientRandomHex = cr });
        switch (label)
        {
            case "CLIENT_RANDOM":
                entry.MasterSecret = secretBytes;
                return true;
            case "CLIENT_HANDSHAKE_TRAFFIC_SECRET":
                entry.ClientHandshakeTrafficSecret = secretBytes;
                return true;
            case "SERVER_HANDSHAKE_TRAFFIC_SECRET":
                entry.ServerHandshakeTrafficSecret = secretBytes;
                return true;
            case "CLIENT_TRAFFIC_SECRET_0":
                entry.ClientTrafficSecret0 = secretBytes;
                return true;
            case "SERVER_TRAFFIC_SECRET_0":
                entry.ServerTrafficSecret0 = secretBytes;
                return true;
            case "EXPORTER_SECRET":
                entry.ExporterSecret = secretBytes;
                return true;
            default:
                return false;
        }
    }
}
