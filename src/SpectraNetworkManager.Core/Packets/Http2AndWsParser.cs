using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace SpectraNetworkManager.Core;

public sealed record DecodedHttp2Frame(
    bool IsClientToServer,
    int StreamId,
    string FrameTypeName,
    byte Flags,
    int Length,
    IReadOnlyList<(string Name, string Value)> Headers,
    string BodyPreview,
    byte[] RawPayload);

public sealed record DecodedWebSocketFrame(
    bool IsClientToServer,
    bool Fin,
    string OpcodeName,
    int PayloadLength,
    string TextOrHexPreview,
    byte[] UnmaskedPayload);

/// <summary>
/// Parses HTTP/2 binary frames (including RFC 7541 HPACK static/dynamic headers &amp; canonical Huffman strings)
/// and RFC 6455 WebSocket frames recovered from decrypted TLS traffic.
/// </summary>
public static class Http2AndWsParser
{
    public static ReadOnlySpan<byte> Http2ConnectionPreface => "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8;

    private static readonly (string Name, string Value)[] HpackStaticTable =
    [
        ("", ""),
        (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"),
        (":scheme", "http"), (":scheme", "https"), (":status", "200"), (":status", "204"), (":status", "206"),
        (":status", "304"), (":status", "400"), (":status", "404"), (":status", "500"),
        ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""),
        ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""),
        ("cache-control", ""), ("content-disposition", ""), ("content-encoding", ""), ("content-language", ""),
        ("content-length", ""), ("content-location", ""), ("content-range", ""), ("content-type", ""),
        ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
        ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""),
        ("last-modified", ""), ("link", ""), ("location", ""), ("max-forwards", ""),
        ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""), ("referer", ""), ("refresh", ""),
        ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
        ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", "")
    ];

    public static bool LooksLikeHttp2(byte[] clientPlaintext, byte[] serverPlaintext)
    {
        if (clientPlaintext.Length >= 24 && clientPlaintext.AsSpan(0, 24).SequenceEqual(Http2ConnectionPreface))
            return true;

        // Check valid first HTTP/2 server frame (SETTINGS=0x04 or WINDOW_UPDATE=0x08 on Stream 0)
        if (serverPlaintext.Length >= 9 && serverPlaintext[3] is 0x04 or 0x08)
        {
            int len = (serverPlaintext[0] << 16) | (serverPlaintext[1] << 8) | serverPlaintext[2];
            int streamId = BinaryPrimitives.ReadInt32BigEndian(serverPlaintext.AsSpan(5, 4)) & 0x7FFF_FFFF;
            if (streamId == 0 && 9 + len <= serverPlaintext.Length && len <= 16384)
                return true;
        }
        return false;
    }

    public static IReadOnlyList<DecodedHttp2Frame> ParseHttp2Frames(byte[] streamBytes, bool isClientToServer)
    {
        var frames = new List<DecodedHttp2Frame>();
        if (streamBytes.Length < 9) return frames;

        int pos = 0;
        if (isClientToServer && streamBytes.Length >= 24 && streamBytes.AsSpan(0, 24).SequenceEqual(Http2ConnectionPreface))
        {
            pos = 24;
        }

        var dynamicTable = new List<(string Name, string Value)>();
        var headersByStream = new Dictionary<int, Dictionary<string, string>>();

        while (pos + 9 <= streamBytes.Length)
        {
            int len = (streamBytes[pos] << 16) | (streamBytes[pos + 1] << 8) | streamBytes[pos + 2];
            byte type = streamBytes[pos + 3];
            byte flags = streamBytes[pos + 4];
            int streamId = BinaryPrimitives.ReadInt32BigEndian(streamBytes.AsSpan(pos + 5, 4)) & 0x7FFF_FFFF;

            if (len < 0 || pos + 9 + len > streamBytes.Length || len > 4 * 1024 * 1024)
                break;

            var payload = streamBytes.AsSpan(pos + 9, len);
            pos += 9 + len;

            string typeName = type switch
            {
                0x0 => "DATA",
                0x1 => "HEADERS",
                0x2 => "PRIORITY",
                0x3 => "RST_STREAM",
                0x4 => "SETTINGS",
                0x5 => "PUSH_PROMISE",
                0x6 => "PING",
                0x7 => "GOAWAY",
                0x8 => "WINDOW_UPDATE",
                0x9 => "CONTINUATION",
                _ => $"FRAME_0x{type:X2}"
            };

            IReadOnlyList<(string Name, string Value)> decodedHeaders = Array.Empty<(string, string)>();
            string bodyPreview = "";
            byte[] rawCopy = payload.ToArray();

            if (type == 0x1) // HEADERS
            {
                var hpackBlock = ExtractHeadersPayload(payload, flags);
                decodedHeaders = DecodeHpackBlock(hpackBlock, dynamicTable);
                if (!headersByStream.TryGetValue(streamId, out var hdrDict))
                {
                    hdrDict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    headersByStream[streamId] = hdrDict;
                }
                foreach (var (hn, hv) in decodedHeaders)
                    hdrDict[hn] = hv;
            }
            else if (type == 0x0) // DATA
            {
                var dataSpan = ExtractDataPayload(payload, flags);
                byte[] dataBytes = dataSpan.ToArray();
                if (headersByStream.TryGetValue(streamId, out var hdrs) &&
                    hdrs.TryGetValue("content-encoding", out var ce) &&
                    ce.Contains("gzip", StringComparison.OrdinalIgnoreCase))
                {
                    dataBytes = TryGunzip(dataBytes);
                }

                bodyPreview = FormatDataPreview(dataBytes);
                rawCopy = dataBytes;
            }
            else if (type == 0x4)
            {
                bodyPreview = (flags & 0x1) != 0 ? "SETTINGS ACK" : $"SETTINGS ({len / 6} param(s))";
            }
            else if (type == 0x7 && payload.Length >= 8)
            {
                int lastStream = BinaryPrimitives.ReadInt32BigEndian(payload[..4]) & 0x7FFF_FFFF;
                uint err = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4));
                bodyPreview = $"LastStream={lastStream}, ErrorCode=0x{err:X}";
            }
            else if (type == 0x8 && payload.Length >= 4)
            {
                int inc = BinaryPrimitives.ReadInt32BigEndian(payload[..4]) & 0x7FFF_FFFF;
                bodyPreview = $"WindowIncrement=+{inc:N0} B";
            }

            frames.Add(new DecodedHttp2Frame(isClientToServer, streamId, typeName, flags, len, decodedHeaders, bodyPreview, rawCopy));
        }

        return frames;
    }

    public static IReadOnlyList<DecodedWebSocketFrame> TryParseWebSocketFrames(byte[] streamBytes, bool isClientToServer)
    {
        var list = new List<DecodedWebSocketFrame>();
        int p = 0;

        // Skip HTTP 101 Switching Protocols header if present at start
        int hdrEnd = streamBytes.AsSpan().IndexOf("\r\n\r\n"u8);
        if (hdrEnd >= 0 && hdrEnd < 1024 && Encoding.ASCII.GetString(streamBytes, 0, hdrEnd).Contains("websocket", StringComparison.OrdinalIgnoreCase))
        {
            p = hdrEnd + 4;
        }

        while (p + 2 <= streamBytes.Length)
        {
            byte b0 = streamBytes[p++];
            byte b1 = streamBytes[p++];
            bool fin = (b0 & 0x80) != 0;
            int opcode = b0 & 0x0F;
            bool masked = (b1 & 0x80) != 0;
            long payloadLen = b1 & 0x7F;

            if (payloadLen == 126)
            {
                if (p + 2 > streamBytes.Length) break;
                payloadLen = BinaryPrimitives.ReadUInt16BigEndian(streamBytes.AsSpan(p, 2));
                p += 2;
            }
            else if (payloadLen == 127)
            {
                if (p + 8 > streamBytes.Length) break;
                payloadLen = (long)BinaryPrimitives.ReadUInt64BigEndian(streamBytes.AsSpan(p, 8));
                p += 8;
            }

            if (payloadLen < 0 || payloadLen > 4 * 1024 * 1024) break;

            byte[] mask = new byte[4];
            if (masked)
            {
                if (p + 4 > streamBytes.Length) break;
                Buffer.BlockCopy(streamBytes, p, mask, 0, 4);
                p += 4;
            }

            int take = (int)Math.Min(payloadLen, streamBytes.Length - p);
            var payload = new byte[take];
            Buffer.BlockCopy(streamBytes, p, payload, 0, take);
            p += take;

            if (masked)
            {
                for (int i = 0; i < payload.Length; i++)
                    payload[i] ^= mask[i & 3];
            }

            string opName = opcode switch
            {
                0x0 => "CONT",
                0x1 => "TEXT",
                0x2 => "BINARY",
                0x8 => "CLOSE",
                0x9 => "PING",
                0xA => "PONG",
                _ => $"OP_{opcode}"
            };

            string preview = opcode == 0x1 ? Encoding.UTF8.GetString(payload) : FormatDataPreview(payload);
            list.Add(new DecodedWebSocketFrame(isClientToServer, fin, opName, payload.Length, preview, payload));
        }

        return list;
    }

    private static ReadOnlySpan<byte> ExtractHeadersPayload(ReadOnlySpan<byte> payload, byte flags)
    {
        int start = 0;
        int end = payload.Length;
        bool padded = (flags & 0x08) != 0;
        bool priority = (flags & 0x20) != 0;

        int padLen = 0;
        if (padded && start < payload.Length)
        {
            padLen = payload[start++];
        }
        if (priority && start + 5 <= end)
        {
            start += 5;
        }
        end = Math.Max(start, end - padLen);
        return payload.Slice(start, end - start);
    }

    private static ReadOnlySpan<byte> ExtractDataPayload(ReadOnlySpan<byte> payload, byte flags)
    {
        bool padded = (flags & 0x08) != 0;
        if (!padded || payload.Length == 0) return payload;
        int padLen = payload[0];
        int len = Math.Max(0, payload.Length - 1 - padLen);
        return payload.Slice(1, len);
    }

    private static List<(string Name, string Value)> DecodeHpackBlock(ReadOnlySpan<byte> data, List<(string Name, string Value)> dynamicTable)
    {
        var result = new List<(string, string)>();
        int p = 0;

        while (p < data.Length)
        {
            byte b = data[p];
            if ((b & 0x80) != 0) // Indexed Header Field (§6.1)
            {
                int idx = DecodeInt(data, ref p, 7);
                var kv = ResolveIndex(idx, dynamicTable);
                if (!string.IsNullOrEmpty(kv.Name)) result.Add(kv);
            }
            else if ((b & 0x40) != 0) // Literal Header with Incremental Indexing (§6.2.1)
            {
                int nameIdx = DecodeInt(data, ref p, 6);
                string name = nameIdx > 0 ? ResolveIndex(nameIdx, dynamicTable).Name : DecodeHpackString(data, ref p);
                string value = DecodeHpackString(data, ref p);
                result.Add((name, value));
                dynamicTable.Insert(0, (name, value));
                if (dynamicTable.Count > 128) dynamicTable.RemoveAt(dynamicTable.Count - 1);
            }
            else if ((b & 0x20) != 0) // Dynamic Table Size Update (§6.3)
            {
                int newMax = DecodeInt(data, ref p, 5);
                if (newMax == 0) dynamicTable.Clear();
            }
            else // Literal without indexing / never indexed (§6.2.2 / §6.2.3)
            {
                int nameIdx = DecodeInt(data, ref p, 4);
                string name = nameIdx > 0 ? ResolveIndex(nameIdx, dynamicTable).Name : DecodeHpackString(data, ref p);
                string value = DecodeHpackString(data, ref p);
                result.Add((name, value));
            }
        }

        return result;
    }

    private static (string Name, string Value) ResolveIndex(int index, List<(string Name, string Value)> dynamicTable)
    {
        if (index <= 0) return ("", "");
        if (index <= 61) return HpackStaticTable[index];
        int dynIdx = index - 62;
        return dynIdx < dynamicTable.Count ? dynamicTable[dynIdx] : ($"dyn[{index}]", "");
    }

    private static int DecodeInt(ReadOnlySpan<byte> data, ref int p, int prefixBits)
    {
        int mask = (1 << prefixBits) - 1;
        int val = data[p++] & mask;
        if (val < mask) return val;

        int m = 0;
        while (p < data.Length)
        {
            byte b = data[p++];
            val += (b & 0x7F) << m;
            m += 7;
            if ((b & 0x80) == 0 || m > 28) break;
        }
        return val;
    }

    private static string DecodeHpackString(ReadOnlySpan<byte> data, ref int p)
    {
        if (p >= data.Length) return "";
        bool huffman = (data[p] & 0x80) != 0;
        int len = DecodeInt(data, ref p, 7);
        if (len <= 0 || p + len > data.Length)
        {
            p = data.Length;
            return "";
        }
        var slice = data.Slice(p, len);
        p += len;
        return huffman ? HpackHuffman.Decode(slice) : Encoding.UTF8.GetString(slice);
    }

    private static byte[] TryGunzip(byte[] raw)
    {
        try
        {
            using var src = new MemoryStream(raw);
            using var gz = new GZipStream(src, CompressionMode.Decompress);
            using var dst = new MemoryStream();
            gz.CopyTo(dst);
            return dst.ToArray();
        }
        catch { return raw; }
    }

    private static string FormatDataPreview(byte[] data)
    {
        if (data.Length == 0) return "";
        int printable = 0;
        int checkLen = Math.Min(data.Length, 256);
        for (int i = 0; i < checkLen; i++)
        {
            byte c = data[i];
            if (c is >= 9 and <= 13 or >= 32 and <= 126 || c >= 0x80)
                printable++;
        }

        if (printable >= checkLen * 0.7)
        {
            int cap = Math.Min(data.Length, 4096);
            return Encoding.UTF8.GetString(data, 0, cap) + (data.Length > cap ? $" ... (+{data.Length - cap:N0} B)" : "");
        }

        return $"[Binary Payload {data.Length:N0} B: {Convert.ToHexString(data, 0, Math.Min(32, data.Length))}]";
    }

    /// <summary>
    /// Canonical RFC 7541 Appendix B Huffman decoder constructed cleanly from the standard bit-length specification.
    /// </summary>
    internal static class HpackHuffman
    {
        private sealed class Node
        {
            public Node? Zero;
            public Node? One;
            public int Symbol = -1;
        }

        // Exact RFC 7541 Appendix B symbol bit-lengths (indices 0..256, 256=EOS)
        private static readonly byte[] BitLengths =
        [
            13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,
            6,10,10,12,13,6,8,11,10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,
            13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,6,
            15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,
            20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,
            22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,23,20,22,22,22,23,22,22,23,
            26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,27,27,
            20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,
            30
        ];

        private static readonly Node Root = BuildCanonicalTree();

        private static Node BuildCanonicalTree()
        {
            var sorted = Enumerable.Range(0, BitLengths.Length)
                .Select(sym => (Symbol: sym, Len: (int)BitLengths[sym]))
                .OrderBy(x => x.Len)
                .ThenBy(x => x.Symbol)
                .ToArray();

            var root = new Node();
            uint code = 0;
            int prevLen = 0;

            foreach (var (symbol, len) in sorted)
            {
                code <<= (len - prevLen);
                prevLen = len;

                var cur = root;
                for (int bit = len - 1; bit >= 0; bit--)
                {
                    bool isOne = ((code >> bit) & 1) != 0;
                    if (isOne)
                    {
                        cur.One ??= new Node();
                        cur = cur.One;
                    }
                    else
                    {
                        cur.Zero ??= new Node();
                        cur = cur.Zero;
                    }
                }
                cur.Symbol = symbol;
                code++;
            }

            return root;
        }

        public static string Decode(ReadOnlySpan<byte> encoded)
        {
            using var ms = new MemoryStream(encoded.Length * 2);
            var node = Root;

            foreach (byte b in encoded)
            {
                for (int bit = 7; bit >= 0; bit--)
                {
                    bool isOne = ((b >> bit) & 1) != 0;
                    node = isOne ? node.One : node.Zero;
                    if (node == null) return Encoding.UTF8.GetString(encoded);
                    if (node.Symbol >= 0)
                    {
                        if (node.Symbol == 256) goto Done; // EOS
                        ms.WriteByte((byte)node.Symbol);
                        node = Root;
                    }
                }
            }

        Done:
            return Encoding.UTF8.GetString(ms.ToArray());
        }
    }
}
