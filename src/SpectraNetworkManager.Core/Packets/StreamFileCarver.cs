using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace SpectraNetworkManager.Core;

public enum CarvedObjectCategory
{
    Image = 0,
    WebAsset = 1,
    Executable = 2,
    Archive = 3,
    Document = 4,
    Other = 5
}

public sealed record CarvedStreamObject(
    int Index,
    string SuggestedFileName,
    string Extension,
    string ContentType,
    CarvedObjectCategory Category,
    int SizeBytes,
    string Sha256,
    string SourceMethod,
    string Direction,
    string ClientEndpoint,
    string ServerEndpoint,
    string HostOrSni,
    string ProcessDisplay,
    DateTimeOffset TimestampUtc,
    string DetailSummary,
    byte[] Data)
{
    public bool IsHighRiskBinary =>
        Category == CarvedObjectCategory.Executable ||
        Extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
        Extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
        Extension.Equals(".msi", StringComparison.OrdinalIgnoreCase);

    public string CategoryBadge => Category switch
    {
        CarvedObjectCategory.Image => "🖼️ IMAGE",
        CarvedObjectCategory.WebAsset => "🌐 WEB ASSET",
        CarvedObjectCategory.Executable => "⚠️ EXECUTABLE",
        CarvedObjectCategory.Archive => "📦 ARCHIVE",
        CarvedObjectCategory.Document => "📄 DOCUMENT",
        _ => "📁 OBJECT"
    };

    public string SizeDisplay => SizeBytes >= 1024 * 1024
        ? $"{SizeBytes / (1024.0 * 1024.0):F2} MB"
        : SizeBytes >= 1024
            ? $"{SizeBytes / 1024.0:F1} KB"
            : $"{SizeBytes} B";

    public string VirusTotalUrl => ExecutableHashCache.GetVirusTotalUrl(Sha256);
}

/// <summary>
/// Reconstructs unencrypted HTTP objects and carves embedded binary file formats
/// (PNG, JPEG, WEBP, GIF, HTML, JS, CSS, JSON, EXE/DLL PE, MSI, ZIP, PDF) from captured TCP streams.
/// </summary>
public static class StreamFileCarver
{
    private const int MaxDecompressedBytes = 25 * 1024 * 1024;
    private const int MaxCarvedObjectBytes = 32 * 1024 * 1024;

    private sealed record HttpRequestContext(string Method, string Path, DateTimeOffset Timestamp);

    public static IReadOnlyList<CarvedStreamObject> CarveFromPackets(IReadOnlyList<CapturedPacket> packets)
    {
        ArgumentNullException.ThrowIfNull(packets);
        if (packets.Count == 0) return Array.Empty<CarvedStreamObject>();

        var flowGroups = new Dictionary<string, List<CapturedPacket>>(StringComparer.Ordinal);
        foreach (var pkt in packets)
        {
            if (!pkt.Protocol.IsTcpFamily())
                continue;
            if (pkt.SourcePort <= 0 || pkt.DestinationPort <= 0)
                continue;

            string key = TcpLatencyAnalyzer.CanonicalFlowKey(pkt);
            if (!flowGroups.TryGetValue(key, out var list))
            {
                list = new List<CapturedPacket>();
                flowGroups[key] = list;
            }
            list.Add(pkt);
        }

        var carved = new List<CarvedStreamObject>();
        var dedupKeys = new HashSet<string>(StringComparer.Ordinal);
        int nextIdx = 1;

        foreach (var flowPackets in flowGroups.Values)
        {
            var stream = TcpStreamReassembler.Reassemble(flowPackets[0], flowPackets);
            if (stream.Turns.Count == 0) continue;

            CarveFromReassembledStream(stream, carved, dedupKeys, ref nextIdx);
        }

        return carved;
    }

    public static IReadOnlyList<CarvedStreamObject> CarveFromStream(TcpStreamReassemblyResult stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var carved = new List<CarvedStreamObject>();
        var dedupKeys = new HashSet<string>(StringComparer.Ordinal);
        int nextIdx = 1;
        CarveFromReassembledStream(stream, carved, dedupKeys, ref nextIdx);
        return carved;
    }

    private static void CarveFromReassembledStream(
        TcpStreamReassemblyResult stream,
        List<CarvedStreamObject> output,
        HashSet<string> dedupKeys,
        ref int nextIdx)
    {
        var reqQueue = new Queue<HttpRequestContext>();
        using var clientRawStream = new MemoryStream();
        using var serverRawStream = new MemoryStream();

        foreach (var turn in stream.Turns)
        {
            if (turn.Payload.Length == 0) continue;
            if (turn.IsClientToServer)
            {
                clientRawStream.Write(turn.Payload, 0, turn.Payload.Length);
                CollectHttpRequestsFromBuffer(turn.Payload, turn.Timestamp, reqQueue);
            }
            else
            {
                serverRawStream.Write(turn.Payload, 0, turn.Payload.Length);
            }
        }

        byte[] serverBytes = serverRawStream.ToArray();
        byte[] clientBytes = clientRawStream.ToArray();
        var baseTs = stream.Turns[0].Timestamp;

        // Stage A: Extract structured HTTP/1.x responses (de-chunked + optionally gzip/deflate inflated)
        int serverHttpExtracted = 0;
        if (serverBytes.Length > 0)
        {
            serverHttpExtracted = ExtractHttpResponses(serverBytes, stream, reqQueue, baseTs, output, dedupKeys, ref nextIdx);
        }

        // Stage B: Carve raw binary file signatures from Server->Client stream (handles chunked raw / non-HTTP / FTP / raw TCP binaries)
        if (serverBytes.Length > 0 && serverHttpExtracted == 0)
        {
            CarveRawSignatures(serverBytes, stream, "Server -> Client", baseTs, output, dedupKeys, ref nextIdx);
        }

        // Also check Client->Server stream for uploaded artifacts (multipart/raw binary uploads)
        if (clientBytes.Length > 0)
        {
            CarveRawSignatures(clientBytes, stream, "Client -> Server", baseTs, output, dedupKeys, ref nextIdx);
        }
    }

    private static void CollectHttpRequestsFromBuffer(byte[] payload, DateTimeOffset ts, Queue<HttpRequestContext> queue)
    {
        string text = Encoding.ASCII.GetString(payload, 0, Math.Min(payload.Length, 4096));
        string[] lines = text.Split('\n');
        foreach (var rawLine in lines)
        {
            string line = rawLine.TrimEnd('\r');
            int sp1 = line.IndexOf(' ');
            if (sp1 <= 0) continue;
            string method = line[..sp1];
            if (method is "GET" or "POST" or "PUT" or "HEAD" or "PATCH" or "DELETE")
            {
                int sp2 = line.IndexOf(' ', sp1 + 1);
                if (sp2 > sp1 + 1 && line[(sp2 + 1)..].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                {
                    queue.Enqueue(new HttpRequestContext(method, line[(sp1 + 1)..sp2], ts));
                }
            }
        }
    }

    private static int ExtractHttpResponses(
        byte[] streamBytes,
        TcpStreamReassemblyResult stream,
        Queue<HttpRequestContext> requests,
        DateTimeOffset fallbackTs,
        List<CarvedStreamObject> output,
        HashSet<string> dedupKeys,
        ref int nextIdx)
    {
        int count = 0;
        int pos = 0;
        ReadOnlySpan<byte> prefix = "HTTP/1."u8;

        while (pos < streamBytes.Length)
        {
            int hdrStart = IndexOfSequence(streamBytes, prefix, pos);
            if (hdrStart < 0) break;

            int hdrEnd = IndexOfHeaderEnd(streamBytes, hdrStart, out int separatorLen);
            if (hdrEnd < 0) break;

            string headerBlock = Encoding.ASCII.GetString(streamBytes, hdrStart, hdrEnd - hdrStart);
            int bodyStart = hdrEnd + separatorLen;

            var headers = ParseHttpHeaders(headerBlock, out int statusCode);
            var matchedReq = requests.Count > 0 ? requests.Dequeue() : null;

            headers.TryGetValue("content-type", out string? contentType);
            headers.TryGetValue("content-encoding", out string? contentEncoding);
            headers.TryGetValue("transfer-encoding", out string? transferEncoding);
            headers.TryGetValue("content-disposition", out string? contentDisp);

            byte[] rawBody;
            int nextPos;
            bool isChunked = transferEncoding?.Contains("chunked", StringComparison.OrdinalIgnoreCase) == true;

            if (isChunked)
            {
                rawBody = DecodeChunkedBody(streamBytes, bodyStart, out nextPos);
            }
            else if (headers.TryGetValue("content-length", out string? lenStr) && int.TryParse(lenStr.Trim(), out int contentLen) && contentLen >= 0)
            {
                int available = Math.Min(contentLen, streamBytes.Length - bodyStart);
                rawBody = new byte[available];
                if (available > 0) Buffer.BlockCopy(streamBytes, bodyStart, rawBody, 0, available);
                nextPos = bodyStart + available;
            }
            else
            {
                int nextHdr = IndexOfSequence(streamBytes, prefix, bodyStart);
                int endPos = nextHdr >= 0 ? nextHdr : streamBytes.Length;
                int available = Math.Max(0, endPos - bodyStart);
                rawBody = new byte[available];
                if (available > 0) Buffer.BlockCopy(streamBytes, bodyStart, rawBody, 0, available);
                nextPos = endPos;
            }

            if (rawBody.Length > 0 && statusCode is >= 200 and < 400)
            {
                byte[] decoded = TryDecompressBody(rawBody, contentEncoding);
                if (decoded.Length > 0)
                {
                    var (ext, category, magicNote) = IdentifyContent(decoded, contentType, matchedReq?.Path, contentDisp);
                    string fileName = BuildSuggestedFileName(nextIdx, matchedReq?.Path, contentDisp, ext, stream.HostOrSni);
                    string mime = string.IsNullOrWhiteSpace(contentType) ? InferMimeFromExtension(ext) : contentType.Split(';')[0].Trim();
                    string detail = $"HTTP {statusCode} {(matchedReq != null ? $"({matchedReq.Method} {matchedReq.Path}) " : "")}{magicNote}".Trim();

                    if (TryAddCarvedObject(
                        output, dedupKeys, ref nextIdx,
                        fileName, ext, mime, category, decoded,
                        "HTTP Object Extraction", "Server -> Client", stream,
                        matchedReq?.Timestamp ?? fallbackTs, detail))
                    {
                        count++;
                    }
                }
            }

            pos = Math.Max(nextPos, bodyStart + 1);
        }

        return count;
    }

    private static void CarveRawSignatures(
        byte[] buffer,
        TcpStreamReassemblyResult stream,
        string direction,
        DateTimeOffset ts,
        List<CarvedStreamObject> output,
        HashSet<string> dedupKeys,
        ref int nextIdx)
    {
        int i = 0;
        while (i < buffer.Length - 8)
        {
            // 1. PNG: 89 50 4E 47 0D 0A 1A 0A ... IEND AE 42 60 82
            if (StartsWithAt(buffer, i, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
            {
                int end = IndexOfSequence(buffer, [0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82], i + 8);
                int len = end >= 0 ? (end + 8 - i) : Math.Min(buffer.Length - i, MaxCarvedObjectBytes);
                if (len >= 24 && EmitSlice(buffer, i, len, ".png", "image/png", CarvedObjectCategory.Image, "PNG signature + IEND trailer", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 2. JPEG: FF D8 FF (E0/E1/DB/EE/FE/D8/C0) ... FF D9
            if (buffer[i] == 0xFF && buffer[i + 1] == 0xD8 && buffer[i + 2] == 0xFF)
            {
                int eoi = FindJpegEnd(buffer, i + 3);
                int len = eoi >= 0 ? (eoi + 2 - i) : Math.Min(buffer.Length - i, MaxCarvedObjectBytes);
                if (len >= 32 && EmitSlice(buffer, i, len, ".jpg", "image/jpeg", CarvedObjectCategory.Image, "JPEG SOI/EOI carve", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 3. WEBP: RIFF <len> WEBP
            if (i + 12 <= buffer.Length &&
                buffer[i] == 'R' && buffer[i + 1] == 'I' && buffer[i + 2] == 'F' && buffer[i + 3] == 'F' &&
                buffer[i + 8] == 'W' && buffer[i + 9] == 'E' && buffer[i + 10] == 'B' && buffer[i + 11] == 'P')
            {
                uint riffSize = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(i + 4, 4));
                int len = (int)Math.Min((long)riffSize + 8, Math.Min(buffer.Length - i, MaxCarvedObjectBytes));
                if (len >= 16 && EmitSlice(buffer, i, len, ".webp", "image/webp", CarvedObjectCategory.Image, "RIFF/WEBP container", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 4. GIF: GIF87a / GIF89a ... 0x3B trailer
            if (i + 6 <= buffer.Length && (StartsWithAt(buffer, i, "GIF89a"u8) || StartsWithAt(buffer, i, "GIF87a"u8)))
            {
                int end = IndexOfSequence(buffer, [0x00, 0x3B], i + 6);
                int len = end >= 0 ? (end + 2 - i) : Math.Min(buffer.Length - i, MaxCarvedObjectBytes);
                if (len >= 20 && EmitSlice(buffer, i, len, ".gif", "image/gif", CarvedObjectCategory.Image, "GIF89a/87a signature carve", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 5. ZIP / OOXML: PK\x03\x04 ... PK\x05\x06 + 22 + commentLen
            if (StartsWithAt(buffer, i, [0x50, 0x4B, 0x03, 0x04]))
            {
                int eocd = IndexOfSequence(buffer, [0x50, 0x4B, 0x05, 0x06], i + 4);
                int len = buffer.Length - i;
                if (eocd >= 0 && eocd + 22 <= buffer.Length)
                {
                    ushort commentLen = BinaryPrimitives.ReadUInt16LittleEndian(buffer.AsSpan(eocd + 20, 2));
                    len = Math.Min(eocd + 22 + commentLen - i, buffer.Length - i);
                }
                if (len >= 30 && EmitSlice(buffer, i, len, ".zip", "application/zip", CarvedObjectCategory.Archive, "ZIP PK header + EOCD", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 6. PE Executable / DLL: MZ + valid PE\0\0 + COFF/Section size check
            if (buffer[i] == (byte)'M' && buffer[i + 1] == (byte)'Z' && TryMeasurePeBinary(buffer, i, out int peLen, out bool isDll, out string peSummary))
            {
                string ext = isDll ? ".dll" : ".exe";
                string mime = "application/x-msdownload";
                if (EmitSlice(buffer, i, peLen, ext, mime, CarvedObjectCategory.Executable, peSummary, stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += peLen;
                    continue;
                }
            }

            // 7. MSI / OLE2 Compound Binary: D0 CF 11 E0 A1 B1 1A E1
            if (StartsWithAt(buffer, i, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]))
            {
                int len = Math.Min(buffer.Length - i, MaxCarvedObjectBytes);
                if (len >= 512 && EmitSlice(buffer, i, len, ".msi", "application/x-msi", CarvedObjectCategory.Executable, "OLE2 Compound / MSI header", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            // 8. PDF: %PDF- ... %%EOF
            if (StartsWithAt(buffer, i, "%PDF-"u8))
            {
                int eof = IndexOfSequence(buffer, "%%EOF"u8, i + 5);
                int len = eof >= 0 ? Math.Min(eof + 7 - i, buffer.Length - i) : Math.Min(buffer.Length - i, MaxCarvedObjectBytes);
                if (len >= 32 && EmitSlice(buffer, i, len, ".pdf", "application/pdf", CarvedObjectCategory.Document, "PDF header + EOF", stream, direction, ts, output, dedupKeys, ref nextIdx))
                {
                    i += len;
                    continue;
                }
            }

            i++;
        }
    }

    private static bool EmitSlice(
        byte[] buffer, int offset, int length,
        string ext, string mime, CarvedObjectCategory category, string detail,
        TcpStreamReassemblyResult stream, string direction, DateTimeOffset ts,
        List<CarvedStreamObject> output, HashSet<string> dedupKeys, ref int nextIdx)
    {
        if (length <= 0 || offset + length > buffer.Length) return false;
        var slice = new byte[length];
        Buffer.BlockCopy(buffer, offset, slice, 0, length);
        string fileName = BuildSuggestedFileName(nextIdx, null, null, ext, stream.HostOrSni);
        return TryAddCarvedObject(output, dedupKeys, ref nextIdx, fileName, ext, mime, category, slice, "Raw Signature Carve", direction, stream, ts, detail);
    }

    private static bool TryAddCarvedObject(
        List<CarvedStreamObject> output,
        HashSet<string> dedupKeys,
        ref int nextIdx,
        string fileName,
        string ext,
        string contentType,
        CarvedObjectCategory category,
        byte[] data,
        string sourceMethod,
        string direction,
        TcpStreamReassemblyResult stream,
        DateTimeOffset ts,
        string detailSummary)
    {
        if (data.Length == 0) return false;
        string sha256 = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        string dedup = $"{stream.ClientEndpoint}|{stream.ServerEndpoint}|{sha256}";
        if (!dedupKeys.Add(dedup)) return false;

        output.Add(new CarvedStreamObject(
            nextIdx++,
            fileName,
            ext,
            contentType,
            category,
            data.Length,
            sha256,
            sourceMethod,
            direction,
            stream.ClientEndpoint,
            stream.ServerEndpoint,
            stream.HostOrSni,
            stream.ProcessDisplay,
            ts,
            detailSummary,
            data));
        return true;
    }

    private static bool TryMeasurePeBinary(byte[] buf, int offset, out int sizeBytes, out bool isDll, out string summary)
    {
        sizeBytes = 0;
        isDll = false;
        summary = "";

        int remaining = buf.Length - offset;
        if (remaining < 0x80) return false;

        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(buf.AsSpan(offset + 0x3C, 4));
        if (peOffset < 0x40 || peOffset > 4096 || peOffset + 24 > remaining)
            return false;

        if (buf[offset + peOffset] != (byte)'P' || buf[offset + peOffset + 1] != (byte)'E' ||
            buf[offset + peOffset + 2] != 0 || buf[offset + peOffset + 3] != 0)
            return false;

        ushort numSections = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(offset + peOffset + 6, 2));
        ushort optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(offset + peOffset + 20, 2));
        ushort characteristics = BinaryPrimitives.ReadUInt16LittleEndian(buf.AsSpan(offset + peOffset + 22, 2));
        isDll = (characteristics & 0x2000) != 0;

        int sectionTableOffset = peOffset + 24 + optionalSize;
        if (numSections == 0 || numSections > 96 || sectionTableOffset + numSections * 40 > remaining)
        {
            sizeBytes = Math.Min(remaining, MaxCarvedObjectBytes);
            summary = $"Valid PE Header ({(isDll ? "DLL" : "EXE")}, {numSections} sections)";
            return true;
        }

        long maxSectionEnd = sectionTableOffset + numSections * 40;
        for (int s = 0; s < numSections; s++)
        {
            int secOff = offset + sectionTableOffset + s * 40;
            uint rawSize = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(secOff + 16, 4));
            uint rawPtr = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(secOff + 20, 4));
            long end = (long)rawPtr + rawSize;
            if (end > maxSectionEnd) maxSectionEnd = end;
        }

        sizeBytes = (int)Math.Min(remaining, Math.Min(maxSectionEnd, MaxCarvedObjectBytes));
        summary = $"Valid PE32/PE+ Binary ({(isDll ? "DLL" : "EXE")}, {numSections} sections, {sizeBytes:N0} B)";
        return sizeBytes >= 128;
    }

    private static (string Extension, CarvedObjectCategory Category, string MagicNote) IdentifyContent(
        byte[] data, string? contentType, string? urlPath, string? contentDisp)
    {
        // 1. Magic bytes override Content-Type spoofing
        if (data.Length >= 8 && StartsWithAt(data, 0, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
            return (".png", CarvedObjectCategory.Image, "PNG signature verified");
        if (data.Length >= 4 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF)
            return (".jpg", CarvedObjectCategory.Image, "JPEG signature verified");
        if (data.Length >= 12 && StartsWithAt(data, 0, "RIFF"u8) && StartsWithAt(data, 8, "WEBP"u8))
            return (".webp", CarvedObjectCategory.Image, "WEBP signature verified");
        if (data.Length >= 6 && (StartsWithAt(data, 0, "GIF89a"u8) || StartsWithAt(data, 0, "GIF87a"u8)))
            return (".gif", CarvedObjectCategory.Image, "GIF signature verified");
        if (data.Length >= 0x80 && data[0] == (byte)'M' && data[1] == (byte)'Z' && TryMeasurePeBinary(data, 0, out _, out bool isDll, out string peSummary))
            return (isDll ? ".dll" : ".exe", CarvedObjectCategory.Executable, peSummary);
        if (data.Length >= 8 && StartsWithAt(data, 0, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]))
            return (".msi", CarvedObjectCategory.Executable, "OLE2 / MSI signature");
        if (data.Length >= 4 && StartsWithAt(data, 0, [0x50, 0x4B, 0x03, 0x04]))
            return (".zip", CarvedObjectCategory.Archive, "ZIP PK archive signature");
        if (data.Length >= 5 && StartsWithAt(data, 0, "%PDF-"u8))
            return (".pdf", CarvedObjectCategory.Document, "PDF signature verified");

        // 2. Content-Type & URL extension heuristics for text/web assets
        string ct = (contentType ?? "").ToLowerInvariant();
        if (ct.Contains("json")) return (".json", CarvedObjectCategory.WebAsset, "JSON payload");
        if (ct.Contains("javascript") || ct.Contains("ecmascript")) return (".js", CarvedObjectCategory.WebAsset, "JavaScript asset");
        if (ct.Contains("text/css")) return (".css", CarvedObjectCategory.WebAsset, "CSS stylesheet");
        if (ct.Contains("text/html")) return (".html", CarvedObjectCategory.WebAsset, "HTML document");
        if (ct.Contains("svg")) return (".svg", CarvedObjectCategory.Image, "SVG vector image");
        if (ct.Contains("xml")) return (".xml", CarvedObjectCategory.WebAsset, "XML payload");
        if (ct.Contains("image/png")) return (".png", CarvedObjectCategory.Image, "PNG Content-Type");
        if (ct.Contains("image/jpeg")) return (".jpg", CarvedObjectCategory.Image, "JPEG Content-Type");
        if (ct.Contains("image/webp")) return (".webp", CarvedObjectCategory.Image, "WEBP Content-Type");

        string pathExt = TryExtractExtension(contentDisp) ?? TryExtractExtension(urlPath) ?? "";
        if (pathExt is ".js" or ".mjs") return (".js", CarvedObjectCategory.WebAsset, "JavaScript URL asset");
        if (pathExt == ".css") return (".css", CarvedObjectCategory.WebAsset, "CSS URL asset");
        if (pathExt == ".json") return (".json", CarvedObjectCategory.WebAsset, "JSON URL asset");
        if (pathExt is ".html" or ".htm") return (".html", CarvedObjectCategory.WebAsset, "HTML URL document");
        if (pathExt is ".exe" or ".dll" or ".msi") return (pathExt, CarvedObjectCategory.Executable, $"Binary extension ({pathExt})");

        // Sniff UTF-8 prefix for HTML/JSON/XML if headers lacked Content-Type
        string head = Encoding.UTF8.GetString(data, 0, Math.Min(data.Length, 128)).TrimStart();
        if (head.StartsWith("<!DOCTYPE html", StringComparison.OrdinalIgnoreCase) || head.StartsWith("<html", StringComparison.OrdinalIgnoreCase))
            return (".html", CarvedObjectCategory.WebAsset, "HTML content sniff");
        if ((head.StartsWith('{') || head.StartsWith('[')) && !head.Contains('\0'))
            return (".json", CarvedObjectCategory.WebAsset, "JSON content sniff");

        return (".bin", CarvedObjectCategory.Other, "Unclassified binary payload");
    }

    private static string BuildSuggestedFileName(int index, string? urlPath, string? contentDisp, string ext, string host)
    {
        if (!string.IsNullOrWhiteSpace(contentDisp))
        {
            int fnIdx = contentDisp.IndexOf("filename=", StringComparison.OrdinalIgnoreCase);
            if (fnIdx >= 0)
            {
                string rawName = contentDisp[(fnIdx + 9)..].Trim().Trim('"');
                int semi = rawName.IndexOf(';');
                if (semi > 0) rawName = rawName[..semi].Trim().Trim('"');
                string safe = SanitizeFileName(rawName);
                if (!string.IsNullOrEmpty(safe)) return safe;
            }
        }

        if (!string.IsNullOrWhiteSpace(urlPath))
        {
            int q = urlPath.IndexOf('?');
            string cleanPath = q >= 0 ? urlPath[..q] : urlPath;
            string leaf = cleanPath.Split('/', StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";
            string safe = SanitizeFileName(leaf);
            if (!string.IsNullOrEmpty(safe))
            {
                return safe.Contains('.') ? safe : safe + ext;
            }
        }

        string safeHost = SanitizeFileName(host);
        if (string.IsNullOrWhiteSpace(safeHost)) safeHost = "stream";
        return $"carved-{index:D3}-{safeHost}{ext}";
    }

    private static string? TryExtractExtension(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        int q = text.IndexOf('?');
        string clean = (q >= 0 ? text[..q] : text).Trim().Trim('"');
        string ext = Path.GetExtension(clean);
        return string.IsNullOrEmpty(ext) || ext.Length > 8 ? null : ext.ToLowerInvariant();
    }

    private static string SanitizeFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "";
        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(name.Length);
        foreach (char ch in Path.GetFileName(name))
        {
            if (Array.IndexOf(invalid, ch) < 0) sb.Append(ch);
        }
        return sb.ToString().Trim();
    }

    private static string InferMimeFromExtension(string ext) => ext.ToLowerInvariant() switch
    {
        ".png" => "image/png",
        ".jpg" or ".jpeg" => "image/jpeg",
        ".webp" => "image/webp",
        ".gif" => "image/gif",
        ".html" => "text/html",
        ".js" => "application/javascript",
        ".css" => "text/css",
        ".json" => "application/json",
        ".exe" or ".dll" => "application/x-msdownload",
        ".msi" => "application/x-msi",
        ".zip" => "application/zip",
        ".pdf" => "application/pdf",
        _ => "application/octet-stream"
    };

    private static byte[] TryDecompressBody(byte[] raw, string? encoding)
    {
        if (string.IsNullOrWhiteSpace(encoding)) return raw;
        try
        {
            using var src = new MemoryStream(raw);
            using var dst = new MemoryStream();
            if (encoding.Contains("gzip", StringComparison.OrdinalIgnoreCase))
            {
                using var gz = new GZipStream(src, CompressionMode.Decompress);
                CopyBounded(gz, dst, MaxDecompressedBytes);
                return dst.ToArray();
            }
            if (encoding.Contains("deflate", StringComparison.OrdinalIgnoreCase))
            {
                using var df = new DeflateStream(src, CompressionMode.Decompress);
                CopyBounded(df, dst, MaxDecompressedBytes);
                return dst.ToArray();
            }
        }
        catch { }
        return raw;
    }

    private static void CopyBounded(Stream input, Stream output, int maxBytes)
    {
        byte[] buf = new byte[16384];
        int total = 0;
        int read;
        while ((read = input.Read(buf, 0, Math.Min(buf.Length, maxBytes - total))) > 0)
        {
            output.Write(buf, 0, read);
            total += read;
            if (total >= maxBytes) break;
        }
    }

    private static byte[] DecodeChunkedBody(byte[] buf, int start, out int endOffset)
    {
        using var ms = new MemoryStream();
        int p = start;
        while (p < buf.Length)
        {
            int lineEnd = IndexOfSequence(buf, "\r\n"u8, p);
            if (lineEnd < 0) break;

            string lenHex = Encoding.ASCII.GetString(buf, p, lineEnd - p);
            int semi = lenHex.IndexOf(';');
            if (semi >= 0) lenHex = lenHex[..semi];
            if (!int.TryParse(lenHex.Trim(), System.Globalization.NumberStyles.HexNumber, null, out int chunkSize) || chunkSize < 0)
                break;

            p = lineEnd + 2;
            if (chunkSize == 0)
            {
                if (p + 2 <= buf.Length && buf[p] == '\r' && buf[p + 1] == '\n') p += 2;
                break;
            }

            int take = Math.Min(chunkSize, buf.Length - p);
            if (take > 0) ms.Write(buf, p, take);
            p += take;
            if (p + 2 <= buf.Length && buf[p] == '\r' && buf[p + 1] == '\n') p += 2;
        }
        endOffset = p;
        return ms.ToArray();
    }

    private static Dictionary<string, string> ParseHttpHeaders(string headerBlock, out int statusCode)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        statusCode = 0;
        string[] lines = headerBlock.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].TrimEnd('\r');
            if (i == 0)
            {
                var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length >= 2) int.TryParse(parts[1], out statusCode);
                continue;
            }
            int colon = line.IndexOf(':');
            if (colon > 0)
            {
                dict[line[..colon].Trim()] = line[(colon + 1)..].Trim();
            }
        }
        return dict;
    }

    private static int IndexOfHeaderEnd(byte[] buf, int start, out int sepLen)
    {
        int crlf = IndexOfSequence(buf, "\r\n\r\n"u8, start);
        if (crlf >= 0) { sepLen = 4; return crlf; }
        int lf = IndexOfSequence(buf, "\n\n"u8, start);
        if (lf >= 0) { sepLen = 2; return lf; }
        sepLen = 0;
        return -1;
    }

    private static int FindJpegEnd(byte[] buf, int start)
    {
        for (int i = start; i < buf.Length - 1; i++)
        {
            if (buf[i] == 0xFF && buf[i + 1] == 0xD9)
                return i;
        }
        return -1;
    }

    private static int IndexOfSequence(byte[] haystack, ReadOnlySpan<byte> needle, int start)
    {
        if (needle.Length == 0 || start < 0 || start >= haystack.Length) return -1;
        int rel = haystack.AsSpan(start).IndexOf(needle);
        return rel >= 0 ? start + rel : -1;
    }

    private static bool StartsWithAt(byte[] buf, int offset, ReadOnlySpan<byte> prefix) =>
        offset + prefix.Length <= buf.Length && buf.AsSpan(offset, prefix.Length).SequenceEqual(prefix);
}
