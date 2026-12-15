using System.Net;
using System.Text;

namespace SpectraNetworkManager.Core;

public enum TcpStreamFormat
{
    Ascii = 0,
    Utf8 = 1,
    HexDump = 2,
    CArray = 3,
}

public sealed record TcpStreamTurn(
    bool IsClientToServer,
    DateTimeOffset Timestamp,
    int PacketCount,
    byte[] Payload);

public sealed record TcpStreamReassemblyResult(
    string ClientEndpoint,
    string ServerEndpoint,
    string HostOrSni,
    string ProcessDisplay,
    int TotalMatchedPackets,
    long ClientBytes,
    long ServerBytes,
    bool ContainsEncryptedTls,
    IReadOnlyList<TcpStreamTurn> Turns);

/// <summary>
/// Reconstructs bidirectional TCP socket conversations ("Follow TCP Stream")
/// from captured packets in memory, deduplicating retransmissions and separating client vs server turns.
/// </summary>
public static class TcpStreamReassembler
{
    public static TcpStreamReassemblyResult Reassemble(CapturedPacket seed, IReadOnlyList<CapturedPacket> packets)
    {
        ArgumentNullException.ThrowIfNull(seed);
        ArgumentNullException.ThrowIfNull(packets);

        // Canonical orientation: Client = local outbound originator, Server = remote destination
        IPAddress clientIp = seed.IsInbound ? seed.DestinationAddress : seed.SourceAddress;
        int clientPort = seed.IsInbound ? seed.DestinationPort : seed.SourcePort;
        IPAddress serverIp = seed.IsInbound ? seed.SourceAddress : seed.DestinationAddress;
        int serverPort = seed.IsInbound ? seed.SourcePort : seed.DestinationPort;

        var matched = new List<(CapturedPacket Packet, bool IsClient, byte[] Payload)>();
        var seenSeqs = new HashSet<(bool IsClient, uint Seq, int Len)>();

        string host = seed.HostOrSni ?? string.Empty;
        string proc = seed.ProcessDisplay;
        bool hasTls = seed.Protocol == PacketProtocol.Tls;

        foreach (var pkt in packets)
        {
            if (!pkt.Protocol.IsTcpFamily() && pkt.Protocol != PacketProtocol.Dns)
                continue;
            if (pkt.SourcePort == 0 || pkt.DestinationPort == 0)
                continue;

            bool isClientToServer = pkt.SourceAddress.Equals(clientIp) && pkt.SourcePort == clientPort &&
                                    pkt.DestinationAddress.Equals(serverIp) && pkt.DestinationPort == serverPort;
            bool isServerToClient = pkt.SourceAddress.Equals(serverIp) && pkt.SourcePort == serverPort &&
                                    pkt.DestinationAddress.Equals(clientIp) && pkt.DestinationPort == clientPort;

            if (!isClientToServer && !isServerToClient)
                continue;

            if (string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(pkt.HostOrSni))
                host = pkt.HostOrSni;
            if ((string.IsNullOrEmpty(proc) || proc == "-") && !string.IsNullOrEmpty(pkt.ProcessDisplay) && pkt.ProcessDisplay != "-")
                proc = pkt.ProcessDisplay;
            if (pkt.Protocol == PacketProtocol.Tls)
                hasTls = true;

            byte[] payload = ExtractTcpPayload(pkt.RawData);
            if (payload.Length == 0)
            {
                matched.Add((pkt, isClientToServer, Array.Empty<byte>()));
                continue;
            }

            // Skip exact duplicate/retransmitted segments on identical seq + payload length
            if (pkt.TcpSequenceNumber != 0 && !seenSeqs.Add((isClientToServer, pkt.TcpSequenceNumber, payload.Length)))
                continue;

            matched.Add((pkt, isClientToServer, payload));
        }

        // Order chronologically; for ties within identical tick, preserve capture Id order
        var ordered = matched
            .OrderBy(m => m.Packet.Timestamp)
            .ThenBy(m => m.Packet.Id)
            .ToList();

        var turns = new List<TcpStreamTurn>();
        long clientBytes = 0;
        long serverBytes = 0;

        bool? currentSpeaker = null;
        DateTimeOffset turnStart = DateTimeOffset.MinValue;
        int turnPacketCount = 0;
        using var ms = new MemoryStream();

        foreach (var item in ordered)
        {
            if (item.Payload.Length == 0) continue;

            if (item.IsClient) clientBytes += item.Payload.Length;
            else serverBytes += item.Payload.Length;

            if (currentSpeaker.HasValue && currentSpeaker.Value != item.IsClient)
            {
                turns.Add(new TcpStreamTurn(currentSpeaker.Value, turnStart, turnPacketCount, ms.ToArray()));
                ms.SetLength(0);
                turnPacketCount = 0;
                currentSpeaker = item.IsClient;
                turnStart = item.Packet.Timestamp;
            }
            else if (!currentSpeaker.HasValue)
            {
                currentSpeaker = item.IsClient;
                turnStart = item.Packet.Timestamp;
            }

            ms.Write(item.Payload, 0, item.Payload.Length);
            turnPacketCount++;
        }

        if (currentSpeaker.HasValue && ms.Length > 0)
        {
            turns.Add(new TcpStreamTurn(currentSpeaker.Value, turnStart, turnPacketCount, ms.ToArray()));
        }

        return new TcpStreamReassemblyResult(
            ClientEndpoint: $"{clientIp}:{clientPort}",
            ServerEndpoint: $"{serverIp}:{serverPort}",
            HostOrSni: string.IsNullOrEmpty(host) ? serverIp.ToString() : host,
            ProcessDisplay: proc,
            TotalMatchedPackets: ordered.Count,
            ClientBytes: clientBytes,
            ServerBytes: serverBytes,
            ContainsEncryptedTls: hasTls,
            Turns: turns);
    }

    public static byte[] ExtractTcpPayload(byte[]? rawIpPacket)
    {
        if (rawIpPacket == null || rawIpPacket.Length < 40) return Array.Empty<byte>();

        byte ipVersion = (byte)(rawIpPacket[0] >> 4);
        int tcpOffset;
        if (ipVersion == 4)
        {
            int ihl = (rawIpPacket[0] & 0x0F) * 4;
            if (ihl < 20 || rawIpPacket.Length < ihl + 20) return Array.Empty<byte>();
            if (rawIpPacket[9] != 6) return Array.Empty<byte>(); // Not TCP
            tcpOffset = ihl;
        }
        else if (ipVersion == 6)
        {
            if (rawIpPacket[6] != 6) return Array.Empty<byte>(); // NextHeader != TCP
            tcpOffset = 40;
        }
        else
        {
            return Array.Empty<byte>();
        }

        int dataOffset = (rawIpPacket[tcpOffset + 12] >> 4) * 4;
        if (dataOffset < 20) dataOffset = 20;

        int payloadStart = tcpOffset + dataOffset;
        if (payloadStart >= rawIpPacket.Length) return Array.Empty<byte>();

        int payloadLen = rawIpPacket.Length - payloadStart;
        var result = new byte[payloadLen];
        Buffer.BlockCopy(rawIpPacket, payloadStart, result, 0, payloadLen);
        return result;
    }

    public static string FormatPayload(byte[] payload, TcpStreamFormat format)
    {
        if (payload == null || payload.Length == 0) return string.Empty;

        return format switch
        {
            TcpStreamFormat.Utf8 => Encoding.UTF8.GetString(payload),
            TcpStreamFormat.HexDump => BuildHexDump(payload),
            TcpStreamFormat.CArray => BuildCString(payload),
            _ => BuildAscii(payload),
        };
    }

    private static string BuildAscii(byte[] data)
    {
        var sb = new StringBuilder(data.Length);
        foreach (byte b in data)
        {
            if (b is (byte)'\r' or (byte)'\n' or (byte)'\t' or (>= 32 and <= 126))
                sb.Append((char)b);
            else
                sb.Append('.');
        }
        return sb.ToString();
    }

    private static string BuildHexDump(byte[] data)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < data.Length; i += 16)
        {
            sb.Append($"{i:X6}  ");
            for (int j = 0; j < 16; j++)
            {
                if (i + j < data.Length) sb.Append($"{data[i + j]:X2} ");
                else sb.Append("   ");
                if (j == 7) sb.Append(' ');
            }
            sb.Append(" |");
            for (int j = 0; j < 16 && i + j < data.Length; j++)
            {
                byte b = data[i + j];
                sb.Append(b is >= 32 and <= 126 ? (char)b : '.');
            }
            sb.AppendLine("|");
        }
        return sb.ToString();
    }

    private static string BuildCString(byte[] data)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < data.Length; i++)
        {
            sb.Append($"\\x{data[i]:x2}");
            if ((i + 1) % 24 == 0) sb.AppendLine();
        }
        return sb.ToString();
    }
}
