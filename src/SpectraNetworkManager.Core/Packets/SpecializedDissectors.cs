using System.Buffers.Binary;
using System.Text;

namespace SpectraNetworkManager.Core;

public sealed record SpecializedProtocolInfo(
    PacketProtocol Protocol,
    string ProtocolDisplay,
    string? HostOrTarget,
    string Summary);

/// <summary>
/// Specialized protocol dissectors for Windows SMB2/SMB3 shares, enterprise databases
/// (Microsoft SQL Server TDS, MySQL, PostgreSQL), and VoIP/RTP media streams.
/// </summary>
public static class SpecializedDissectors
{
    // ---- 1. Windows SMB2 / SMB3 (Port 445) -------------------------------------------------

    public static bool TryDissectSmb(ReadOnlySpan<byte> tcpPayload, int srcPort, int dstPort, out SpecializedProtocolInfo? result)
    {
        result = null;
        if (srcPort != 445 && dstPort != 445)
        {
            // Still allow signature detection if mid-stream without standard port
            if (tcpPayload.Length < 12) return false;
        }

        // Skip optional 4-byte NetBIOS Session Service framing (0x00 + 3-byte BE length)
        ReadOnlySpan<byte> smb = tcpPayload;
        if (smb.Length >= 8 && smb[0] == 0x00 &&
            ((smb[4] == 0xFE && smb[5] == (byte)'S' && smb[6] == (byte)'M' && smb[7] == (byte)'B') ||
             (smb[4] == 0xFF && smb[5] == (byte)'S' && smb[6] == (byte)'M' && smb[7] == (byte)'B')))
        {
            smb = smb[4..];
        }

        if (smb.Length < 4) return false;

        // Legacy SMB1 Negotiate
        if (smb[0] == 0xFF && smb[1] == (byte)'S' && smb[2] == (byte)'M' && smb[3] == (byte)'B' && smb.Length >= 32)
        {
            byte cmd1 = smb[4];
            bool isResp1 = (smb[9] & 0x80) != 0;
            result = new SpecializedProtocolInfo(
                PacketProtocol.Smb,
                "SMB1",
                null,
                cmd1 == 0x72 ? (isResp1 ? "SMB1 Negotiate Response" : "SMB1 Negotiate Request (Dialect Probe)") : $"SMB1 Command 0x{cmd1:X2}");
            return true;
        }

        // SMB2 / SMB3 (\xFESMB)
        if (smb.Length < 64 || smb[0] != 0xFE || smb[1] != (byte)'S' || smb[2] != (byte)'M' || smb[3] != (byte)'B')
            return false;

        ushort cmd = BinaryPrimitives.ReadUInt16LittleEndian(smb.Slice(12, 2));
        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(smb.Slice(16, 4));
        uint status = BinaryPrimitives.ReadUInt32LittleEndian(smb.Slice(8, 4));
        bool isResponse = (flags & 0x0000_0001) != 0;
        uint treeId = BinaryPrimitives.ReadUInt32LittleEndian(smb.Slice(36, 4));

        string cmdName = cmd switch
        {
            0x0000 => "NEGOTIATE",
            0x0001 => "SESSION_SETUP",
            0x0002 => "LOGOFF",
            0x0003 => "TREE_CONNECT",
            0x0004 => "TREE_DISCONNECT",
            0x0005 => "CREATE",
            0x0006 => "CLOSE",
            0x0007 => "FLUSH",
            0x0008 => "READ",
            0x0009 => "WRITE",
            0x000B => "IOCTL",
            0x000E => "QUERY_DIRECTORY",
            0x000F => "CHANGE_NOTIFY",
            0x0010 => "QUERY_INFO",
            0x0011 => "SET_INFO",
            _ => $"CMD_0x{cmd:X4}"
        };

        string? hostOrTarget = null;
        var body = smb[64..];
        string detail = isResponse ? $"Response Status=0x{status:X8}" : "Request";
        string protoLabel = "SMB2";

        if (cmd == 0x0000) // NEGOTIATE
        {
            if (isResponse && body.Length >= 6)
            {
                ushort dialect = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(4, 2));
                string ver = FormatSmbDialect(dialect);
                if (dialect >= 0x0300) protoLabel = "SMB3";
                detail = $"Response Dialect={ver} (Status=0x{status:X8})";
            }
            else if (!isResponse && body.Length >= 38)
            {
                ushort dialectCount = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(2, 2));
                var dialects = new List<string>();
                for (int d = 0; d < Math.Min((int)dialectCount, 8) && 36 + d * 2 + 2 <= body.Length; d++)
                {
                    ushort dial = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(36 + d * 2, 2));
                    if (dial >= 0x0300) protoLabel = "SMB3";
                    dialects.Add(FormatSmbDialect(dial));
                }
                detail = dialects.Count > 0 ? $"Request Dialects: {string.Join(", ", dialects)}" : "Negotiate Request";
            }
        }
        else if (cmd == 0x0003 && !isResponse && body.Length >= 8) // TREE_CONNECT Request
        {
            ushort pathOff = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(4, 2));
            ushort pathLen = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(6, 2));
            int relOff = pathOff - 64;
            if (relOff >= 0 && pathLen > 0 && relOff + pathLen <= body.Length)
            {
                string sharePath = Encoding.Unicode.GetString(body.Slice(relOff, pathLen)).TrimEnd('\0');
                hostOrTarget = sharePath;
                detail = $"Connect Share: {sharePath}";
            }
        }
        else if (cmd == 0x0005 && !isResponse && body.Length >= 56) // CREATE Request (file / pipe open)
        {
            ushort nameOff = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(44, 2));
            ushort nameLen = BinaryPrimitives.ReadUInt16LittleEndian(body.Slice(46, 2));
            int relOff = nameOff - 64;
            if (relOff >= 0 && nameLen > 0 && relOff + nameLen <= body.Length)
            {
                string fileName = Encoding.Unicode.GetString(body.Slice(relOff, nameLen)).TrimEnd('\0');
                hostOrTarget = fileName;
                detail = $"Open Path: '{fileName}'";
            }
        }
        else if (cmd == 0x0008 && !isResponse && body.Length >= 16) // READ Request
        {
            uint readLen = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(4, 4));
            ulong fileOff = BinaryPrimitives.ReadUInt64LittleEndian(body.Slice(8, 8));
            detail = $"Read {readLen:N0} B @ Offset 0x{fileOff:X}";
        }
        else if (cmd == 0x0009 && !isResponse && body.Length >= 16) // WRITE Request
        {
            uint writeLen = BinaryPrimitives.ReadUInt32LittleEndian(body.Slice(8, 4));
            ulong fileOff = BinaryPrimitives.ReadUInt64LittleEndian(body.Slice(12, 8));
            detail = $"Write {writeLen:N0} B @ Offset 0x{fileOff:X}";
        }

        string treeSuffix = treeId != 0 ? $" (TID=0x{treeId:X})" : "";
        result = new SpecializedProtocolInfo(
            PacketProtocol.Smb,
            protoLabel,
            hostOrTarget,
            $"{protoLabel} {cmdName}{treeSuffix}: {detail}");
        return true;
    }

    private static string FormatSmbDialect(ushort dialect) => dialect switch
    {
        0x0202 => "2.0.2",
        0x0210 => "2.1",
        0x0300 => "3.0",
        0x0302 => "3.0.2",
        0x0311 => "3.1.1",
        _ => $"0x{dialect:X4}"
    };

    // ---- 2. Database Protocols (SQL Server TDS / MySQL / PostgreSQL) -----------------------

    public static bool TryDissectDatabase(ReadOnlySpan<byte> tcpPayload, int srcPort, int dstPort, out SpecializedProtocolInfo? result)
    {
        result = null;
        if (tcpPayload.Length < 4) return false;

        if (srcPort == 1433 || dstPort == 1433)
        {
            if (TryDissectTds(tcpPayload, out result)) return true;
        }

        if (srcPort == 3306 || dstPort == 3306)
        {
            if (TryDissectMySql(tcpPayload, out result)) return true;
        }

        if (srcPort == 5432 || dstPort == 5432)
        {
            if (TryDissectPostgreSql(tcpPayload, out result)) return true;
        }

        return false;
    }

    private static bool TryDissectTds(ReadOnlySpan<byte> payload, out SpecializedProtocolInfo? result)
    {
        result = null;
        if (payload.Length < 8) return false;

        byte type = payload[0];
        if (type is not (0x01 or 0x03 or 0x04 or 0x06 or 0x0E or 0x10 or 0x12))
            return false;

        ushort tdsLen = BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(2, 2));
        if (tdsLen < 8 || tdsLen > payload.Length + 4096)
            return false;

        string typeName = type switch
        {
            0x01 => "SQL_BATCH",
            0x03 => "RPC_REQUEST",
            0x04 => "TABULAR_RESPONSE",
            0x06 => "ATTENTION",
            0x0E => "TRANSACTION_MGR",
            0x10 => "TDS7_LOGIN",
            0x12 => "PRELOGIN",
            _ => $"TDS_0x{type:X2}"
        };

        string detail = typeName;
        string? querySnippet = null;

        if (type == 0x01 && payload.Length > 8) // SQL Batch (UTF-16LE after optional ALL_HEADERS)
        {
            int sqlOffset = 8;
            if (payload.Length >= 16)
            {
                uint allHeadersTotal = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(8, 4));
                if (allHeadersTotal >= 4 && allHeadersTotal <= 256 && 8 + (int)allHeadersTotal < payload.Length)
                {
                    sqlOffset = 8 + (int)allHeadersTotal;
                }
            }

            int byteLen = payload.Length - sqlOffset;
            if (byteLen >= 4)
            {
                string sql = CleanControlWhitespace(Encoding.Unicode.GetString(payload.Slice(sqlOffset, Math.Min(byteLen, 512))));
                if (!string.IsNullOrWhiteSpace(sql))
                {
                    querySnippet = Truncate(sql, 90);
                    detail = $"SQL: {Truncate(sql, 180)}";
                }
            }
        }
        else if (type == 0x04)
        {
            detail = $"Tabular Data Response ({tdsLen} B)";
        }

        result = new SpecializedProtocolInfo(PacketProtocol.Sql, "SQL-TDS", querySnippet ?? "MS SQL Server", $"MSSQL TDS {typeName}: {detail}");
        return true;
    }

    private static bool TryDissectMySql(ReadOnlySpan<byte> payload, out SpecializedProtocolInfo? result)
    {
        result = null;
        if (payload.Length < 5) return false;

        int pktLen = payload[0] | (payload[1] << 8) | (payload[2] << 16);
        byte seqId = payload[3];
        if (pktLen <= 0 || pktLen > 16 * 1024 * 1024 || seqId > 20)
            return false;

        var body = payload[4..];
        byte cmd = body[0];

        // Server Greeting Handshake v10 (proto byte = 0x0A followed by null-terminated version string)
        if (seqId == 0 && cmd == 0x0A && body.Length >= 12)
        {
            int nul = body[1..].IndexOf((byte)0);
            if (nul > 1 && nul < 64)
            {
                string ver = Encoding.ASCII.GetString(body.Slice(1, nul));
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "MySQL", ver, $"MySQL Greeting v10 (Server: {ver})");
                return true;
            }
        }

        // Client Command Requests (seqId == 0)
        if (seqId == 0)
        {
            if (cmd is 0x03 or 0x16 && body.Length > 1) // COM_QUERY / COM_STMT_PREPARE
            {
                string sql = CleanControlWhitespace(Encoding.UTF8.GetString(body.Slice(1, Math.Min(body.Length - 1, 512))));
                string op = cmd == 0x03 ? "COM_QUERY" : "COM_STMT_PREPARE";
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "MySQL", Truncate(sql, 90), $"MySQL {op}: {Truncate(sql, 180)}");
                return true;
            }
            if (cmd == 0x02 && body.Length > 1) // COM_INIT_DB
            {
                string db = Encoding.UTF8.GetString(body[1..]).TrimEnd('\0');
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "MySQL", db, $"MySQL USE DATABASE '{db}'");
                return true;
            }
            if (cmd == 0x01)
            {
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "MySQL", "MySQL", "MySQL COM_QUIT");
                return true;
            }
        }

        if (pktLen + 4 <= payload.Length)
        {
            string tag = cmd == 0x00 ? "OK" : cmd == 0xFF ? "ERR" : $"Packet (0x{cmd:X2})";
            result = new SpecializedProtocolInfo(PacketProtocol.Sql, "MySQL", "MySQL", $"MySQL {tag} (Seq={seqId}, Len={pktLen} B)");
            return true;
        }

        return false;
    }

    private static bool TryDissectPostgreSql(ReadOnlySpan<byte> payload, out SpecializedProtocolInfo? result)
    {
        result = null;
        if (payload.Length < 5) return false;

        // 1. Check untyped StartupMessage / SSLRequest (length BE + version/code BE)
        if (payload.Length >= 8)
        {
            int startupLen = BinaryPrimitives.ReadInt32BigEndian(payload[..4]);
            uint code = BinaryPrimitives.ReadUInt32BigEndian(payload.Slice(4, 4));
            if (code == 80877103 && startupLen == 8) // SSLRequest
            {
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "PgSQL", "PostgreSQL", "PostgreSQL SSLRequest");
                return true;
            }
            if (code == 196608 && startupLen >= 8 && startupLen <= payload.Length + 64) // Protocol 3.0
            {
                string pairs = CleanControlWhitespace(Encoding.UTF8.GetString(payload[8..Math.Min(payload.Length, 256)]).Replace('\0', ' '));
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "PgSQL", "PostgreSQL v3", $"PostgreSQL Startup ({Truncate(pairs, 120)})");
                return true;
            }
        }

        // 2. Typed v3 Wire Message: 1-byte ASCII type + 4-byte BE length
        byte msgType = payload[0];
        int msgLen = BinaryPrimitives.ReadInt32BigEndian(payload.Slice(1, 4));
        if (msgLen < 4 || msgLen > 16 * 1024 * 1024) return false;

        var msgBody = payload[5..];
        if (msgType == (byte)'Q' && msgBody.Length > 0) // Simple Query
        {
            string sql = CleanControlWhitespace(Encoding.UTF8.GetString(msgBody).TrimEnd('\0'));
            result = new SpecializedProtocolInfo(PacketProtocol.Sql, "PgSQL", Truncate(sql, 90), $"PostgreSQL Query: {Truncate(sql, 180)}");
            return true;
        }
        if (msgType == (byte)'P' && msgBody.Length > 2) // Extended Parse
        {
            int nul = msgBody.IndexOf((byte)0);
            if (nul >= 0 && nul + 1 < msgBody.Length)
            {
                string stmt = Encoding.UTF8.GetString(msgBody[..nul]);
                var rest = msgBody[(nul + 1)..];
                int nul2 = rest.IndexOf((byte)0);
                string sql = nul2 >= 0 ? Encoding.UTF8.GetString(rest[..nul2]) : Encoding.UTF8.GetString(rest);
                sql = CleanControlWhitespace(sql);
                result = new SpecializedProtocolInfo(PacketProtocol.Sql, "PgSQL", Truncate(sql, 90), $"PostgreSQL Parse ({(string.IsNullOrEmpty(stmt) ? "unnamed" : stmt)}): {Truncate(sql, 160)}");
                return true;
            }
        }

        string knownType = (char)msgType switch
        {
            'E' => "Execute / Error",
            'B' => "Bind Params",
            'T' => "RowDescription",
            'D' => "DataRow",
            'C' => "CommandComplete",
            'R' => "Auth Request",
            'Z' => "ReadyForQuery",
            'X' => "Terminate",
            _ => ""
        };

        if (knownType.Length > 0 && msgLen + 1 <= payload.Length)
        {
            result = new SpecializedProtocolInfo(PacketProtocol.Sql, "PgSQL", "PostgreSQL", $"PostgreSQL {knownType} ({msgLen} B)");
            return true;
        }

        return false;
    }

    // ---- 3. VoIP / RTP Audio Detection (RFC 3550) ------------------------------------------

    public readonly record struct RtpHeaderInfo(
        byte PayloadType,
        string CodecName,
        bool Marker,
        ushort SequenceNumber,
        uint RtpTimestamp,
        uint Ssrc,
        int HeaderLength);

    public static bool TryDissectRtp(ReadOnlySpan<byte> udpPayload, int srcPort, int dstPort, out RtpHeaderInfo rtp, out SpecializedProtocolInfo? info)
    {
        rtp = default;
        info = null;

        // Minimum 12-byte RFC 3550 fixed header + meaningful media frame
        if (udpPayload.Length < 28) return false;

        // Never classify known control/discovery/QUIC ports falsely
        if (srcPort is 53 or 67 or 68 or 123 or 443 or 500 or 1900 or 4500 or 5353 or 5355 ||
            dstPort is 53 or 67 or 68 or 123 or 443 or 500 or 1900 or 4500 or 5353 or 5355)
            return false;

        // Exclude STUN/TURN magic cookie (0x2112A442 at bytes 4..8) often multiplexed on ICE ports
        if (BinaryPrimitives.ReadUInt32BigEndian(udpPayload.Slice(4, 4)) == 0x2112A442)
            return false;

        byte b0 = udpPayload[0];
        int version = (b0 >> 6) & 0x03;
        if (version != 2) return false;

        bool hasExtension = (b0 & 0x10) != 0;
        int csrcCount = b0 & 0x0F;
        int hdrLen = 12 + csrcCount * 4;
        if (hdrLen >= udpPayload.Length) return false;

        if (hasExtension)
        {
            if (hdrLen + 4 > udpPayload.Length) return false;
            ushort extWords = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(hdrLen + 2, 2));
            hdrLen += 4 + extWords * 4;
            if (hdrLen >= udpPayload.Length) return false;
        }

        byte b1 = udpPayload[1];
        bool marker = (b1 & 0x80) != 0;
        byte pt = (byte)(b1 & 0x7F);

        // Distinguish genuine VoIP payloads cleanly:
        // Static Audio RTP Payload Types: 0 (PCMU), 3 (GSM), 4 (G723), 8 (PCMA), 9 (G722), 10/11 (L16), 18 (G729)
        // Dynamic 96..127 (Opus/WebRTC) accepted on common VoIP/media port ranges (even ports / >= 1024) when non-RTCP (PT != 72..76)
        string? codec = pt switch
        {
            0 => "PCMU (G.711 u-law 8kHz)",
            3 => "GSM 8kHz",
            8 => "PCMA (G.711 A-law 8kHz)",
            9 => "G.722 16kHz",
            10 => "L16 Stereo PCM 44.1kHz",
            11 => "L16 Mono PCM 44.1kHz",
            18 => "G.729 8kHz",
            >= 96 and <= 127 when IsLikelyMediaPort(srcPort) && IsLikelyMediaPort(dstPort) => $"Dynamic PT-{pt} (Opus/WebRTC)",
            _ => null
        };

        if (codec == null) return false;

        ushort seq = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(2, 2));
        uint ts = BinaryPrimitives.ReadUInt32BigEndian(udpPayload.Slice(4, 4));
        uint ssrc = BinaryPrimitives.ReadUInt32BigEndian(udpPayload.Slice(8, 4));
        if (ssrc == 0) return false;

        rtp = new RtpHeaderInfo(pt, codec, marker, seq, ts, ssrc, hdrLen);
        int mediaBytes = udpPayload.Length - hdrLen;
        string ssrcTag = $"SSRC=0x{ssrc:X8}";
        info = new SpecializedProtocolInfo(
            PacketProtocol.Rtp,
            "RTP",
            $"{ssrcTag} ({codec})",
            $"RTP {codec} | {ssrcTag} Seq={seq} TS={ts} Audio={mediaBytes}B{(marker ? " [M]" : "")}");
        return true;
    }

    private static bool IsLikelyMediaPort(int port) => port >= 1024;

    private static string CleanControlWhitespace(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length);
        bool prevSpace = false;
        foreach (char ch in s)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch))
            {
                if (!prevSpace) sb.Append(' ');
                prevSpace = true;
            }
            else
            {
                sb.Append(ch);
                prevSpace = false;
            }
        }
        return sb.ToString().Trim();
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 3)] + "...";
}
