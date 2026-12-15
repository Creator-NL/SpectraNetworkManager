using System.Buffers.Binary;
using System.Net;
using System.Text;
using SpectraNetworkManager.Core;
using Xunit;

namespace SpectraNetworkManager.Tests;

public sealed class ProtocolDissectorsTests
{
    [Fact]
    public void Dissect_Ipv4TcpSynPacket_DecodesAccurately()
    {
        // Construct standard 40-byte IPv4 + TCP packet (20 byte IPv4, 20 byte TCP SYN)
        byte[] raw = new byte[40];

        // IPv4 Header
        raw[0] = 0x45; // Version 4, IHL 5 (20 bytes)
        raw[1] = 0x00; // DSCP / ECN
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), 40); // Total length
        raw[8] = 64;   // TTL
        raw[9] = 6;    // Protocol 6 (TCP)
        // Src IP: 192.168.1.50
        raw[12] = 192; raw[13] = 168; raw[14] = 1; raw[15] = 50;
        // Dst IP: 142.250.179.206 (Google)
        raw[16] = 142; raw[17] = 250; raw[18] = 179; raw[19] = 206;

        // TCP Header (starts at offset 20)
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), 54321); // Src Port
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), 443);   // Dst Port
        BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), 1000);  // Seq
        BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), 0);     // Ack
        raw[32] = 0x50; // Data offset 5 (20 bytes)
        raw[33] = 0x02; // Flags: SYN (0x02)

        var pkt = ProtocolDissectors.Dissect(raw, 1, DateTimeOffset.UtcNow, isInbound: false);

        Assert.Equal(PacketProtocol.Tcp, pkt.Protocol);
        Assert.Equal(IPAddress.Parse("192.168.1.50"), pkt.SourceAddress);
        Assert.Equal(54321, pkt.SourcePort);
        Assert.Equal(IPAddress.Parse("142.250.179.206"), pkt.DestinationAddress);
        Assert.Equal(443, pkt.DestinationPort);
        Assert.Equal(40, pkt.TotalLength);
        Assert.Contains("SYN", pkt.TcpFlags);
    }

    [Fact]
    public void Dissect_DnsUdpQuery_DecodesHostnameAndType()
    {
        // 20 byte IPv4 + 8 byte UDP + DNS payload
        byte[] dnsWire = CreateSampleDnsQuery("api.github.com", 1); // QType A
        int totalLen = 20 + 8 + dnsWire.Length;
        byte[] raw = new byte[totalLen];

        // IPv4
        raw[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)totalLen);
        raw[9] = 17; // UDP
        raw[12] = 192; raw[13] = 168; raw[14] = 1; raw[15] = 10;
        raw[16] = 192; raw[17] = 168; raw[18] = 1; raw[19] = 1;

        // UDP
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), 61234);
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), 53); // DNS port
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(24, 2), (ushort)(8 + dnsWire.Length));

        // DNS
        dnsWire.CopyTo(raw, 28);

        var pkt = ProtocolDissectors.Dissect(raw, 2, DateTimeOffset.UtcNow, isInbound: false);

        Assert.Equal(PacketProtocol.Dns, pkt.Protocol);
        Assert.Equal("api.github.com", pkt.HostOrSni);
        Assert.Contains("DNS Query: api.github.com", pkt.Info);
    }

    [Fact]
    public void Dissect_TlsClientHello_ExtractsServerNameIndication()
    {
        // Create sample TLS ClientHello with SNI extension for "www.youtube.com"
        byte[] tlsPayload = CreateSampleTlsClientHello("www.youtube.com");
        int totalLen = 20 + 20 + tlsPayload.Length;
        byte[] raw = new byte[totalLen];

        // IPv4
        raw[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)totalLen);
        raw[9] = 6; // TCP
        raw[12] = 192; raw[13] = 168; raw[14] = 1; raw[15] = 100;
        raw[16] = 142; raw[17] = 250; raw[18] = 180; raw[19] = 206;

        // TCP
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), 55555);
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), 443);
        raw[32] = 0x50; // Data offset 20
        raw[33] = 0x18; // PSH, ACK

        tlsPayload.CopyTo(raw, 40);

        var pkt = ProtocolDissectors.Dissect(raw, 3, DateTimeOffset.UtcNow, isInbound: false);

        Assert.Equal(PacketProtocol.Tls, pkt.Protocol);
        Assert.Equal("www.youtube.com", pkt.HostOrSni);
        Assert.Contains("SNI: www.youtube.com", pkt.Info);
    }

    [Fact]
    public void Dissect_HttpRequest_ExtractsMethodAndHost()
    {
        string httpText = "GET /index.html HTTP/1.1\r\nHost: example.org\r\nUser-Agent: SpectraTest\r\n\r\n";
        byte[] httpBytes = Encoding.ASCII.GetBytes(httpText);
        int totalLen = 20 + 20 + httpBytes.Length;
        byte[] raw = new byte[totalLen];

        raw[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)totalLen);
        raw[9] = 6; // TCP
        raw[12] = 192; raw[13] = 168; raw[14] = 1; raw[15] = 100;
        raw[16] = 93; raw[17] = 184; raw[18] = 216; raw[19] = 34;

        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), 52100);
        BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), 80);
        raw[32] = 0x50;
        raw[33] = 0x18; // PSH, ACK

        httpBytes.CopyTo(raw, 40);

        var pkt = ProtocolDissectors.Dissect(raw, 4, DateTimeOffset.UtcNow, isInbound: false);

        Assert.Equal(PacketProtocol.Http, pkt.Protocol);
        Assert.Equal("example.org", pkt.HostOrSni);
        Assert.Contains("HTTP GET http://example.org/index.html", pkt.Info);
    }

    [Fact]
    public async Task PcapngWriter_WritesStandardBlocksAndCanBeVerified()
    {
        string tempPcap = Path.Combine(Path.GetTempPath(), $"pcapng-test-{Guid.NewGuid():N}.pcapng");
        try
        {
            var p1 = new CapturedPacket
            {
                Id = 1,
                Timestamp = DateTimeOffset.UtcNow,
                Protocol = PacketProtocol.Tcp,
                SourceAddress = IPAddress.Parse("192.168.1.10"),
                SourcePort = 50000,
                DestinationAddress = IPAddress.Parse("1.1.1.1"),
                DestinationPort = 53,
                TotalLength = 40,
                RawData = new byte[40]
            };

            await PcapngWriter.WriteAsync(tempPcap, new[] { p1 });

            Assert.True(File.Exists(tempPcap));
            byte[] bytes = await File.ReadAllBytesAsync(tempPcap);

            // Verify Section Header Block magic (0x0A0D0D0A)
            uint shb = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(0, 4));
            Assert.Equal(0x0A0D0D0Au, shb);

            // Verify Byte Order Magic (0x1A2B3C4D)
            uint bom = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(8, 4));
            Assert.Equal(0x1A2B3C4Du, bom);
        }
        finally
        {
            try { if (File.Exists(tempPcap)) File.Delete(tempPcap); } catch { }
        }
    }

    [Fact]
    public void PacketRingBuffer_RespectsCapacityAndFilters()
    {
        var buffer = new PacketRingBuffer(capacity: 50);

        for (int i = 1; i <= 80; i++)
        {
            buffer.Add(new CapturedPacket
            {
                Id = i,
                Timestamp = DateTimeOffset.UtcNow,
                Protocol = (i % 2 == 0) ? PacketProtocol.Tls : PacketProtocol.Dns,
                ProtocolDisplay = (i % 2 == 0) ? "TLS" : "DNS",
                HostOrSni = (i % 2 == 0) ? "youtube.com" : "github.com",
                TotalLength = 100
            });
        }

        Assert.Equal(50, buffer.Count);
        Assert.Equal(80, buffer.TotalPackets);

        // Filter TLS only
        var tlsOnly = buffer.GetSnapshot(new PacketFilterOptions(Protocol: "TLS"));
        Assert.All(tlsOnly, p => Assert.Equal(PacketProtocol.Tls, p.Protocol));

        // Filter Search Text
        var searchYoutube = buffer.GetSnapshot(new PacketFilterOptions(SearchText: "youtube"));
        Assert.All(searchYoutube, p => Assert.Equal("youtube.com", p.HostOrSni));
    }

    private static byte[] CreateSampleDnsQuery(string domain, ushort qtype)
    {
        var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);

        w.Write((ushort)0x1234); // TxId
        w.Write((ushort)0x0100); // Standard query
        w.Write(BinaryPrimitives.ReverseEndianness((ushort)1)); // QDCount = 1
        w.Write((ushort)0);      // ANCount
        w.Write((ushort)0);      // NSCount
        w.Write((ushort)0);      // ARCount

        foreach (var label in domain.Split('.'))
        {
            byte[] bytes = Encoding.ASCII.GetBytes(label);
            w.Write((byte)bytes.Length);
            w.Write(bytes);
        }
        w.Write((byte)0); // Null terminator

        w.Write(BinaryPrimitives.ReverseEndianness(qtype)); // QType
        w.Write(BinaryPrimitives.ReverseEndianness((ushort)1)); // QClass IN

        return ms.ToArray();
    }

    private static byte[] CreateSampleTlsClientHello(string sniHostname)
    {
        byte[] sniBytes = Encoding.ASCII.GetBytes(sniHostname);
        var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);

        // TLS Record Header: 0x16 (Handshake), Version 0x0303, Length (calculate at end)
        w.Write((byte)0x16);
        w.Write((byte)0x03);
        w.Write((byte)0x03);
        w.Write((ushort)0); // Placeholder for record length

        // Handshake Message Header: 0x01 (ClientHello), Length (3 bytes placeholder)
        w.Write((byte)0x01);
        w.Write((byte)0x00);
        w.Write((ushort)0); // Placeholder for handshake length

        // Client Version: 0x0303
        w.Write((byte)0x03);
        w.Write((byte)0x03);

        // Random: 32 bytes
        w.Write(new byte[32]);

        // Session ID: 0 length
        w.Write((byte)0x00);

        // Cipher Suites: 2 bytes length + 1 cipher (0x1301)
        w.Write(BinaryPrimitives.ReverseEndianness((ushort)2));
        w.Write((ushort)0x0113);

        // Compression: 1 byte length + 0x00
        w.Write((byte)0x01);
        w.Write((byte)0x00);

        // Extensions
        ushort sniExtLen = (ushort)(5 + sniBytes.Length);
        ushort extensionsTotalLen = (ushort)(4 + sniExtLen);

        w.Write(BinaryPrimitives.ReverseEndianness(extensionsTotalLen));

        // Extension: server_name (0x0000)
        w.Write((ushort)0x0000);
        w.Write(BinaryPrimitives.ReverseEndianness(sniExtLen));

        // ServerNameListLength (2 bytes) + ServerNameType (1 byte = 0) + HostNameLength (2 bytes)
        ushort listLen = (ushort)(3 + sniBytes.Length);
        w.Write(BinaryPrimitives.ReverseEndianness(listLen));
        w.Write((byte)0x00); // host_name
        w.Write(BinaryPrimitives.ReverseEndianness((ushort)sniBytes.Length));
        w.Write(sniBytes);

        byte[] result = ms.ToArray();

        // Fill in Handshake length (result.Length - 9)
        int hsLen = result.Length - 9;
        result[7] = (byte)(hsLen >> 8);
        result[8] = (byte)(hsLen & 0xFF);

        // Fill in Record length (result.Length - 5)
        int recLen = result.Length - 5;
        result[3] = (byte)(recLen >> 8);
        result[4] = (byte)(recLen & 0xFF);

        return result;
    }

    [Fact]
    public void TcpStreamReassembler_ReconstructsBidirectionalTurnsAndDeduplicatesRetransmits()
    {
        byte[] BuildTcpDataPacket(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, uint seq, uint ack, string asciiPayload)
        {
            byte[] payload = Encoding.ASCII.GetBytes(asciiPayload);
            byte[] raw = new byte[40 + payload.Length];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 6; // TCP
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), seq);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), ack);
            raw[32] = 0x50; // IHL 5 = 20 bytes
            raw[33] = 0x18; // PSH + ACK
            payload.CopyTo(raw, 40);
            return raw;
        }

        byte[] clientIp = [192, 168, 178, 50];
        byte[] serverIp = [93, 184, 216, 34];
        var t0 = DateTimeOffset.UtcNow;

        var p1 = ProtocolDissectors.Dissect(
            BuildTcpDataPacket(clientIp, 51234, serverIp, 80, 1001, 2001, "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            1, t0, isInbound: false);
        var p1Retransmit = ProtocolDissectors.Dissect(
            BuildTcpDataPacket(clientIp, 51234, serverIp, 80, 1001, 2001, "GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            2, t0.AddMilliseconds(5), isInbound: false);
        var p2 = ProtocolDissectors.Dissect(
            BuildTcpDataPacket(serverIp, 80, clientIp, 51234, 2001, 1043, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
            3, t0.AddMilliseconds(25), isInbound: true);

        Assert.Equal(1001u, p1.TcpSequenceNumber);
        var result = TcpStreamReassembler.Reassemble(p1, new[] { p1, p1Retransmit, p2 });

        Assert.Equal(2, result.TotalMatchedPackets);
        Assert.Equal(2, result.Turns.Count);
        Assert.True(result.Turns[0].IsClientToServer);
        Assert.False(result.Turns[1].IsClientToServer);

        string req = TcpStreamReassembler.FormatPayload(result.Turns[0].Payload, TcpStreamFormat.Ascii);
        string resp = TcpStreamReassembler.FormatPayload(result.Turns[1].Payload, TcpStreamFormat.Ascii);
        Assert.Contains("GET /hello HTTP/1.1", req);
        Assert.Equal(Encoding.ASCII.GetByteCount("GET /hello HTTP/1.1\r\nHost: example.com\r\n\r\n"), result.ClientBytes);
        Assert.Contains("HTTP/1.1 200 OK", resp);
        Assert.Contains(@"\x48\x54", TcpStreamReassembler.FormatPayload(result.Turns[1].Payload, TcpStreamFormat.CArray));
    }

    [Fact]
    public void TcpLatencyAnalyzer_MeasuresRttWindowScalingRetransmissionsAndLadderSteps()
    {
        byte[] BuildRawTcp(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, uint seq, uint ack, byte flags, ushort win, byte[]? options = null, byte[]? payload = null)
        {
            options ??= Array.Empty<byte>();
            payload ??= Array.Empty<byte>();
            int optPadded = (options.Length + 3) / 4 * 4;
            int tcpLen = 20 + optPadded + payload.Length;
            byte[] raw = new byte[20 + tcpLen];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 6;
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);

            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), seq);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), ack);
            raw[32] = (byte)(((20 + optPadded) / 4) << 4);
            raw[33] = flags;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(34, 2), win);
            options.CopyTo(raw, 40);
            payload.CopyTo(raw, 20 + 20 + optPadded);
            return raw;
        }

        byte[] clientIp = [192, 168, 1, 50];
        byte[] serverIp = [93, 184, 216, 34];
        var t0 = DateTimeOffset.UtcNow;

        // SYN with MSS=1460 & WindowScale=8 (256x)
        byte[] synOpts = [0x02, 0x04, 0x05, 0xB4, 0x01, 0x03, 0x03, 0x08];
        var syn = ProtocolDissectors.Dissect(BuildRawTcp(clientIp, 50000, serverIp, 443, 100, 0, 0x02, 64240, synOpts), 1, t0, false);
        syn.ProcessId = 777;
        syn.ProcessName = "app.exe";

        // SYN/ACK at +15ms with WindowScale=7 (128x)
        byte[] synAckOpts = [0x02, 0x04, 0x05, 0x78, 0x01, 0x03, 0x03, 0x07];
        var synAck = ProtocolDissectors.Dissect(BuildRawTcp(serverIp, 443, clientIp, 50000, 500, 101, 0x12, 65160, synAckOpts), 2, t0.AddMilliseconds(15), true);

        // ACK at +16ms with scaled window (1000 << 8 = 256,000)
        var ackPkt = ProtocolDissectors.Dissect(BuildRawTcp(clientIp, 50000, serverIp, 443, 101, 501, 0x10, 1000), 3, t0.AddMilliseconds(16), false);

        // Data + Retransmission + ZeroWindow + Server ACK + FIN/ACK
        byte[] dataBytes = Encoding.ASCII.GetBytes("PING");
        var data1 = ProtocolDissectors.Dissect(BuildRawTcp(clientIp, 50000, serverIp, 443, 101, 501, 0x18, 1000, payload: dataBytes), 4, t0.AddMilliseconds(20), false);
        var data1Retrans = ProtocolDissectors.Dissect(BuildRawTcp(clientIp, 50000, serverIp, 443, 101, 501, 0x18, 1000, payload: dataBytes), 5, t0.AddMilliseconds(40), false);
        var srvZeroWin = ProtocolDissectors.Dissect(BuildRawTcp(serverIp, 443, clientIp, 50000, 501, 105, 0x10, 0), 6, t0.AddMilliseconds(55), true);
        var finAck = ProtocolDissectors.Dissect(BuildRawTcp(clientIp, 50000, serverIp, 443, 105, 501, 0x11, 1000), 7, t0.AddMilliseconds(70), false);

        Assert.Equal(8, syn.TcpWindowScaleShift);
        Assert.Equal(1460, syn.TcpMss);

        var bundle = TcpLatencyAnalyzer.AnalyzeAll(new[] { syn, synAck, ackPkt, data1, data1Retrans, srvZeroWin, finAck });
        var flow = Assert.Single(bundle.Flows);
        var proc = Assert.Single(bundle.Processes);

        Assert.Equal(7, flow.PacketCount);
        Assert.Equal(8, flow.ClientWindowScaleShift);
        Assert.Equal(7, flow.ServerWindowScaleShift);
        Assert.Equal(1, flow.RetransmissionCount);
        Assert.Equal(1, flow.ZeroWindowCount);
        Assert.Equal(1000L << 8, flow.MaxScaledWindowBytes);
        // Handshake SYN->SYN/ACK (15ms) must be measured; retransmitted data1->srvZeroWin excluded by Karn's algorithm!
        Assert.Contains(flow.RttSamples, r => r.IsHandshakeSynAck && Math.Abs(r.RttMs - 15.0) < 0.2);
        Assert.DoesNotContain(flow.RttSamples, r => r.PacketId == 6);
        Assert.True(flow.BufferBloatScore >= 25);
        Assert.Equal(LadderEventKind.Syn, flow.LadderSteps[0].Kind);
        Assert.Equal(LadderEventKind.SynAck, flow.LadderSteps[1].Kind);
        Assert.Equal(LadderEventKind.Retransmit, flow.LadderSteps[4].Kind);
        Assert.Equal(LadderEventKind.ZeroWindow, flow.LadderSteps[5].Kind);
        Assert.Equal(LadderEventKind.Fin, flow.LadderSteps[6].Kind);
        Assert.Contains("app.exe", proc.ProcessDisplay);
    }

    [Fact]
    public void StreamFileCarver_CarvesHttpGzipJsonPngZipAndPeWithAccurateSha256()
    {
        byte[] BuildTcpData(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, uint seq, uint ack, bool inbound, byte[] payload)
        {
            byte[] raw = new byte[40 + payload.Length];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 6;
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), seq);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), ack);
            raw[32] = 0x50;
            raw[33] = 0x18;
            payload.CopyTo(raw, 40);
            var pkt = ProtocolDissectors.Dissect(raw, (long)seq, DateTimeOffset.UtcNow.AddMilliseconds(seq), inbound);
            pkt.ProcessId = 321;
            pkt.ProcessName = "downloader.exe";
            return raw;
        }

        byte[] clientIp = [10, 0, 0, 15];
        byte[] serverIp = [198, 51, 100, 88];
        var t0 = DateTimeOffset.UtcNow;

        // 1. HTTP GZIP JSON response
        byte[] jsonBytes = Encoding.UTF8.GetBytes("{\"status\":\"ok\",\"beacon_interval\":60}");
        byte[] gzipped;
        using (var msGz = new MemoryStream())
        {
            using (var gz = new System.IO.Compression.GZipStream(msGz, System.IO.Compression.CompressionMode.Compress, leaveOpen: true))
            {
                gz.Write(jsonBytes, 0, jsonBytes.Length);
            }
            gzipped = msGz.ToArray();
        }

        byte[] httpReq = Encoding.ASCII.GetBytes("GET /api/config.json HTTP/1.1\r\nHost: api.example.org\r\n\r\n");
        byte[] httpHdr = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {gzipped.Length}\r\n\r\n");
        byte[] httpResp = [.. httpHdr, .. gzipped];

        var pReq = ProtocolDissectors.Dissect(BuildTcpData(clientIp, 41001, serverIp, 80, 100, 200, false, httpReq), 1, t0, false);
        var pResp = ProtocolDissectors.Dissect(BuildTcpData(serverIp, 80, clientIp, 41001, 200, 100 + (uint)httpReq.Length, true, httpResp), 2, t0.AddMilliseconds(10), true);

        // 2. Raw non-HTTP stream carrying PNG + WEBP + ZIP + minimal PE EXE
        byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0xAA, 0xBB, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82];
        byte[] webp = [0x52, 0x49, 0x46, 0x46, 12, 0, 0, 0, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20, 0, 0, 0, 0];
        byte[] zip = [0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        // Minimal valid DOS/PE executable header (1 section)
        byte[] pe = new byte[256];
        pe[0] = (byte)'M'; pe[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C, 4), 0x80);
        pe[0x80] = (byte)'P'; pe[0x81] = (byte)'E';
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x80 + 6, 2), 1);   // 1 section
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x80 + 20, 2), 0);  // optional header size 0 for compact layout
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x80 + 24 + 16, 4), 32);  // SizeOfRawData
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(0x80 + 24 + 20, 4), 224); // PointerToRawData -> total 256

        byte[] combinedRaw = [.. png, .. webp, .. zip, .. pe];
        var pRaw = ProtocolDissectors.Dissect(BuildTcpData(serverIp, 9000, clientIp, 41002, 500, 600, true, combinedRaw), 3, t0.AddMilliseconds(20), true);

        var carved = StreamFileCarver.CarveFromPackets(new[] { pReq, pResp, pRaw });

        Assert.Equal(5, carved.Count);

        var carvedJson = Assert.Single(carved, o => o.Extension == ".json");
        Assert.Equal("config.json", carvedJson.SuggestedFileName);
        Assert.Equal(jsonBytes, carvedJson.Data);

        var carvedPng = Assert.Single(carved, o => o.Extension == ".png");
        Assert.Equal(png, carvedPng.Data);

        var carvedWebp = Assert.Single(carved, o => o.Extension == ".webp");
        Assert.Equal(webp, carvedWebp.Data);

        var carvedZip = Assert.Single(carved, o => o.Extension == ".zip");
        Assert.Equal(zip, carvedZip.Data);

        var carvedPe = Assert.Single(carved, o => o.Extension == ".exe");
        Assert.True(carvedPe.IsHighRiskBinary);
        Assert.Equal(256, carvedPe.SizeBytes);
        Assert.StartsWith("https://www.virustotal.com/gui/file/", carvedPe.VirusTotalUrl);
    }

    [Fact]
    public void TlsStreamDecryptor_DecryptsTls13Http2WithHuffmanAndTls12AesGcm()
    {
        byte[] WrapTcp(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, uint seq, uint ack, byte[] tcpPayload)
        {
            byte[] raw = new byte[40 + tcpPayload.Length];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 6;
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), seq);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), ack);
            raw[32] = 0x50;
            raw[33] = 0x18;
            tcpPayload.CopyTo(raw, 40);
            return raw;
        }

        byte[] WrapTlsRecord(byte contentType, byte[] payload)
        {
            byte[] rec = new byte[5 + payload.Length];
            rec[0] = contentType;
            rec[1] = 0x03;
            rec[2] = 0x03;
            BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(3, 2), (ushort)payload.Length);
            payload.CopyTo(rec, 5);
            return rec;
        }

        byte[] EncryptTls13AppRecord(byte[] trafficSecret, ulong seq, byte[] appPlaintext)
        {
            byte[] key = TlsStreamDecryptor.Tls13HkdfExpandLabel(System.Security.Cryptography.HashAlgorithmName.SHA256, trafficSecret, "key", Array.Empty<byte>(), 16);
            byte[] iv = TlsStreamDecryptor.Tls13HkdfExpandLabel(System.Security.Cryptography.HashAlgorithmName.SHA256, trafficSecret, "iv", Array.Empty<byte>(), 12);
            Span<byte> nonce = stackalloc byte[12];
            iv.CopyTo(nonce);
            Span<byte> seqBe = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(seqBe, seq);
            for (int i = 0; i < 8; i++) nonce[4 + i] ^= seqBe[i];

            byte[] inner = [.. appPlaintext, 0x17];
            byte[] cipher = new byte[inner.Length];
            byte[] tag = new byte[16];
            byte[] aad = [0x17, 0x03, 0x03, (byte)((inner.Length + 16) >> 8), (byte)((inner.Length + 16) & 0xFF)];
            using (var aes = new System.Security.Cryptography.AesGcm(key, 16))
            {
                aes.Encrypt(nonce, inner, cipher, tag, aad);
            }
            return [.. aad, .. cipher, .. tag];
        }

        // 1. Test TLS 1.3 + HTTP/2 with RFC 7541 Appendix C.4.1 Huffman ":authority: www.example.com"
        byte[] clientIp = [192, 168, 1, 20];
        byte[] serverIp = [93, 184, 216, 34];
        byte[] clientRandom = Enumerable.Range(0, 32).Select(i => (byte)(i + 1)).ToArray();
        byte[] serverRandom = Enumerable.Range(0, 32).Select(i => (byte)(0x80 + i)).ToArray();
        byte[] cSecret = Enumerable.Range(0, 32).Select(i => (byte)(0xA0 + i)).ToArray();
        byte[] sSecret = Enumerable.Range(0, 32).Select(i => (byte)(0xC0 + i)).ToArray();

        string keylogText =
            $"CLIENT_TRAFFIC_SECRET_0 {Convert.ToHexString(clientRandom).ToLowerInvariant()} {Convert.ToHexString(cSecret).ToLowerInvariant()}\n" +
            $"SERVER_TRAFFIC_SECRET_0 {Convert.ToHexString(clientRandom).ToLowerInvariant()} {Convert.ToHexString(sSecret).ToLowerInvariant()}\n";
        var keylogStore = new SslKeylogStore();
        Assert.Equal(2, keylogStore.LoadFromText(keylogText));

        byte[] clientHelloHs = new byte[4 + 2 + 32 + 1 + 2 + 2 + 1 + 1];
        clientHelloHs[0] = 0x01; // ClientHello
        BinaryPrimitives.WriteUInt16BigEndian(clientHelloHs.AsSpan(2, 2), (ushort)(clientHelloHs.Length - 4));
        clientHelloHs[4] = 0x03; clientHelloHs[5] = 0x03;
        clientRandom.CopyTo(clientHelloHs, 6);
        clientHelloHs[40] = 0x13; clientHelloHs[41] = 0x01;

        // ServerHello with TLS 1.3 supported_versions extension (0x002B -> 0x0304)
        byte[] serverHelloHs = new byte[4 + 2 + 32 + 1 + 2 + 1 + 2 + 6];
        serverHelloHs[0] = 0x02;
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(2, 2), (ushort)(serverHelloHs.Length - 4));
        serverHelloHs[4] = 0x03; serverHelloHs[5] = 0x03;
        serverRandom.CopyTo(serverHelloHs, 6);
        int p = 6 + 32 + 1; // sessLen=0
        serverHelloHs[p] = 0x13; serverHelloHs[p + 1] = 0x01; // TLS_AES_128_GCM_SHA256
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(p + 3, 2), 6);
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(p + 5, 2), 0x002B);
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(p + 7, 2), 2);
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(p + 9, 2), 0x0304);

        // HTTP/2 HEADERS frame: Indexed GET(0x82), HTTPS(0x87), Literal :authority (0x41) + Huffman "www.example.com" (RFC C.4.1)
        byte[] hpackReq = [0x82, 0x87, 0x41, 0x8C, 0xF1, 0xE3, 0xC2, 0xE5, 0xF2, 0x3A, 0x6B, 0xA0, 0xAB, 0x90, 0xF4, 0xFF];
        byte[] h2HdrFrame = [0x00, 0x00, (byte)hpackReq.Length, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01, .. hpackReq];
        byte[] cAppPlain = [.. Http2AndWsParser.Http2ConnectionPreface.ToArray(), .. h2HdrFrame];
        byte[] cAppEnc = EncryptTls13AppRecord(cSecret, 0, cAppPlain);

        // Server HTTP/2 SETTINGS(empty) + HEADERS(:status 200 = 0x88) + DATA({"tls":13})
        byte[] h2Settings = [0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];
        byte[] h2SrvHdr = [0x00, 0x00, 0x01, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01, 0x88];
        byte[] h2BodyBytes = Encoding.UTF8.GetBytes("{\"tls\":13}");
        byte[] h2Data = [0x00, 0x00, (byte)h2BodyBytes.Length, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, .. h2BodyBytes];
        byte[] sAppEnc = EncryptTls13AppRecord(sSecret, 0, [.. h2Settings, .. h2SrvHdr, .. h2Data]);

        var t0 = DateTimeOffset.UtcNow;
        var pkts13 = new[]
        {
            ProtocolDissectors.Dissect(WrapTcp(clientIp, 55001, serverIp, 443, 1, 1, WrapTlsRecord(0x16, clientHelloHs)), 1, t0, false),
            ProtocolDissectors.Dissect(WrapTcp(serverIp, 443, clientIp, 55001, 1, 100, WrapTlsRecord(0x16, serverHelloHs)), 2, t0.AddMilliseconds(5), true),
            ProtocolDissectors.Dissect(WrapTcp(clientIp, 55001, serverIp, 443, 100, 200, cAppEnc), 3, t0.AddMilliseconds(10), false),
            ProtocolDissectors.Dissect(WrapTcp(serverIp, 443, clientIp, 55001, 200, 300, sAppEnc), 4, t0.AddMilliseconds(20), true),
        };

        var stream13 = TcpStreamReassembler.Reassemble(pkts13[0], pkts13);
        var res13 = TlsStreamDecryptor.DecryptStream(stream13, keylogStore);

        Assert.True(res13.KeysMatched);
        Assert.Equal("TLS 1.3", res13.NegotiatedTlsVersion);
        Assert.Equal(2, res13.DecryptedRecords);
        Assert.True(res13.IsHttp2);
        Assert.Contains(res13.Http2Frames, f => f.FrameTypeName == "HEADERS" && f.Headers.Any(h => h.Name == ":authority" && h.Value == "www.example.com"));
        Assert.Contains(res13.Http2Frames, f => f.FrameTypeName == "DATA" && f.BodyPreview.Contains("{\"tls\":13}"));

        // 2. Test TLS 1.2 AES-128-GCM (0xC02F) CLIENT_RANDOM decryption
        byte[] master12 = Enumerable.Range(0, 48).Select(i => (byte)(0x40 + i)).ToArray();
        byte[] cr12 = Enumerable.Range(0, 32).Select(i => (byte)(0x55 + i)).ToArray();
        keylogStore.TryParseLine($"CLIENT_RANDOM {Convert.ToHexString(cr12).ToLowerInvariant()} {Convert.ToHexString(master12).ToLowerInvariant()}");

        clientHelloHs.AsSpan(6, 32).Clear();
        cr12.CopyTo(clientHelloHs, 6);
        serverHelloHs[p] = 0xC0; serverHelloHs[p + 1] = 0x2F; // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        BinaryPrimitives.WriteUInt16BigEndian(serverHelloHs.AsSpan(p + 9, 2), 0x0303); // TLS 1.2 (no 0x0304 supported_versions)

        byte[] kb = TlsStreamDecryptor.Tls12Prf(master12, "key expansion", [.. serverRandom, .. cr12], 2 * (16 + 4), false);
        byte[] srvKey12 = kb.AsSpan(16, 16).ToArray();
        byte[] srvIv12 = kb.AsSpan(36, 4).ToArray();
        byte[] expNonce = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] nonce12 = [.. srvIv12, .. expNonce];
        byte[] http12Plain = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nHELLO-TLS12");
        byte[] aad12 = [0, 0, 0, 0, 0, 0, 0, 0, 0x17, 0x03, 0x03, (byte)(http12Plain.Length >> 8), (byte)(http12Plain.Length & 0xFF)];
        byte[] cipher12 = new byte[http12Plain.Length];
        byte[] tag12 = new byte[16];
        using (var aes12 = new System.Security.Cryptography.AesGcm(srvKey12, 16))
        {
            aes12.Encrypt(nonce12, http12Plain, cipher12, tag12, aad12);
        }
        byte[] tls12Rec = WrapTlsRecord(0x17, [.. expNonce, .. cipher12, .. tag12]);

        var pkts12 = new[]
        {
            ProtocolDissectors.Dissect(WrapTcp(clientIp, 55002, serverIp, 443, 1, 1, WrapTlsRecord(0x16, clientHelloHs)), 11, t0, false),
            ProtocolDissectors.Dissect(WrapTcp(serverIp, 443, clientIp, 55002, 1, 100, WrapTlsRecord(0x16, serverHelloHs)), 12, t0.AddMilliseconds(5), true),
            ProtocolDissectors.Dissect(WrapTcp(serverIp, 443, clientIp, 55002, 100, 100, WrapTlsRecord(0x14, [0x01])), 13, t0.AddMilliseconds(6), true),
            ProtocolDissectors.Dissect(WrapTcp(serverIp, 443, clientIp, 55002, 106, 100, tls12Rec), 14, t0.AddMilliseconds(12), true),
        };

        var stream12 = TcpStreamReassembler.Reassemble(pkts12[0], pkts12);
        var res12 = TlsStreamDecryptor.DecryptStream(stream12, keylogStore);

        Assert.True(res12.KeysMatched);
        Assert.Equal("TLS 1.2", res12.NegotiatedTlsVersion);
        Assert.Equal(1, res12.DecryptedRecords);
        Assert.Contains("HELLO-TLS12", Encoding.ASCII.GetString(res12.ServerPlaintextBytes));
    }

    [Fact]
    public void SpecializedDissectors_DecodeSmbSqlTdsMySqlPgSqlAndRtpWavAudio()
    {
        byte[] WrapTcp(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, uint seq, uint ack, byte[] tcpPayload)
        {
            byte[] raw = new byte[40 + tcpPayload.Length];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 6;
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(24, 4), seq);
            BinaryPrimitives.WriteUInt32BigEndian(raw.AsSpan(28, 4), ack);
            raw[32] = 0x50;
            raw[33] = 0x18;
            tcpPayload.CopyTo(raw, 40);
            return raw;
        }

        byte[] WrapUdp(byte[] srcIp, ushort srcPort, byte[] dstIp, ushort dstPort, byte[] udpPayload)
        {
            byte[] raw = new byte[28 + udpPayload.Length];
            raw[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(2, 2), (ushort)raw.Length);
            raw[8] = 64;
            raw[9] = 17;
            srcIp.CopyTo(raw, 12);
            dstIp.CopyTo(raw, 16);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(20, 2), srcPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(22, 2), dstPort);
            BinaryPrimitives.WriteUInt16BigEndian(raw.AsSpan(24, 2), (ushort)(8 + udpPayload.Length));
            udpPayload.CopyTo(raw, 28);
            return raw;
        }

        byte[] clientIp = [192, 168, 1, 50];
        byte[] serverIp = [192, 168, 1, 10];
        var t0 = DateTimeOffset.UtcNow;

        // 1. SMB3 Negotiate (0x0311) & SMB2 TREE_CONNECT (\\fileserver\finance) & CREATE (report.xlsx)
        byte[] smbNeg = new byte[4 + 64 + 38];
        smbNeg[3] = (byte)(64 + 38);
        smbNeg[4] = 0xFE; smbNeg[5] = (byte)'S'; smbNeg[6] = (byte)'M'; smbNeg[7] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(smbNeg.AsSpan(4 + 12, 2), 0x0000); // NEGOTIATE
        BinaryPrimitives.WriteUInt16LittleEndian(smbNeg.AsSpan(4 + 64, 2), 36);
        BinaryPrimitives.WriteUInt16LittleEndian(smbNeg.AsSpan(4 + 66, 2), 1); // 1 dialect
        BinaryPrimitives.WriteUInt16LittleEndian(smbNeg.AsSpan(4 + 64 + 36, 2), 0x0311); // SMB 3.1.1
        var pktSmbNeg = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50100, serverIp, 445, 1, 1, smbNeg), 1, t0, false);
        Assert.Equal(PacketProtocol.Smb, pktSmbNeg.Protocol);
        Assert.Equal("SMB3", pktSmbNeg.ProtocolDisplay);
        Assert.Contains("3.1.1", pktSmbNeg.Info);

        byte[] shareBytes = Encoding.Unicode.GetBytes(@"\\fileserver\finance");
        byte[] smbTree = new byte[4 + 64 + 8 + shareBytes.Length];
        smbTree[3] = (byte)(64 + 8 + shareBytes.Length);
        smbTree[4] = 0xFE; smbTree[5] = (byte)'S'; smbTree[6] = (byte)'M'; smbTree[7] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(smbTree.AsSpan(4 + 12, 2), 0x0003); // TREE_CONNECT
        BinaryPrimitives.WriteUInt16LittleEndian(smbTree.AsSpan(4 + 64, 2), 9);
        BinaryPrimitives.WriteUInt16LittleEndian(smbTree.AsSpan(4 + 68, 2), 72); // PathOffset (64 + 8)
        BinaryPrimitives.WriteUInt16LittleEndian(smbTree.AsSpan(4 + 70, 2), (ushort)shareBytes.Length);
        shareBytes.CopyTo(smbTree, 4 + 72);
        var pktSmbTree = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50100, serverIp, 445, 200, 1, smbTree), 2, t0.AddMilliseconds(5), false);
        Assert.Equal(PacketProtocol.Smb, pktSmbTree.Protocol);
        Assert.Equal(@"\\fileserver\finance", pktSmbTree.HostOrSni);
        Assert.Contains("TREE_CONNECT", pktSmbTree.Info);

        byte[] fileBytes = Encoding.Unicode.GetBytes(@"confidential\report.xlsx");
        byte[] smbCreate = new byte[4 + 64 + 56 + fileBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(smbCreate.AsSpan(2, 2), (ushort)(64 + 56 + fileBytes.Length));
        smbCreate[4] = 0xFE; smbCreate[5] = (byte)'S'; smbCreate[6] = (byte)'M'; smbCreate[7] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(smbCreate.AsSpan(4 + 12, 2), 0x0005); // CREATE
        BinaryPrimitives.WriteUInt32LittleEndian(smbCreate.AsSpan(4 + 36, 4), 0x05); // TreeId
        BinaryPrimitives.WriteUInt16LittleEndian(smbCreate.AsSpan(4 + 64, 2), 57);
        BinaryPrimitives.WriteUInt16LittleEndian(smbCreate.AsSpan(4 + 64 + 44, 2), 120); // NameOffset (64 + 56)
        BinaryPrimitives.WriteUInt16LittleEndian(smbCreate.AsSpan(4 + 64 + 46, 2), (ushort)fileBytes.Length);
        fileBytes.CopyTo(smbCreate, 4 + 120);
        var pktSmbCreate = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50100, serverIp, 445, 400, 1, smbCreate), 3, t0.AddMilliseconds(8), false);
        Assert.Equal(PacketProtocol.Smb, pktSmbCreate.Protocol);
        Assert.Equal(@"confidential\report.xlsx", pktSmbCreate.HostOrSni);
        Assert.Contains("CREATE", pktSmbCreate.Info);
        Assert.True(pktSmbCreate.Protocol.IsTcpFamily());

        // 2. Databases: SQL Server TDS (:1433), MySQL (:3306), PostgreSQL (:5432)
        byte[] tdsSqlBytes = Encoding.Unicode.GetBytes("SELECT id, email FROM Users WHERE active = 1;");
        byte[] tds = new byte[12 + tdsSqlBytes.Length];
        tds[0] = 0x01; // SQL_BATCH
        tds[1] = 0x01; // EOM
        BinaryPrimitives.WriteUInt16BigEndian(tds.AsSpan(2, 2), (ushort)tds.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(tds.AsSpan(8, 4), 4); // ALL_HEADERS = 4 bytes
        tdsSqlBytes.CopyTo(tds, 12);
        var pktTds = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50101, serverIp, 1433, 1, 1, tds), 4, t0.AddMilliseconds(10), false);
        Assert.Equal(PacketProtocol.Sql, pktTds.Protocol);
        Assert.Equal("SQL-TDS", pktTds.ProtocolDisplay);
        Assert.Contains("SELECT id, email FROM Users", pktTds.Info);

        byte[] mySqlBytes = Encoding.UTF8.GetBytes("SHOW TABLES LIKE 'orders_%';");
        int myBodyLen = 1 + mySqlBytes.Length;
        byte[] mySql = new byte[4 + myBodyLen];
        mySql[0] = (byte)(myBodyLen & 0xFF);
        mySql[1] = (byte)((myBodyLen >> 8) & 0xFF);
        mySql[2] = (byte)((myBodyLen >> 16) & 0xFF);
        mySql[3] = 0; // seq 0
        mySql[4] = 0x03; // COM_QUERY
        mySqlBytes.CopyTo(mySql, 5);
        var pktMySql = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50102, serverIp, 3306, 1, 1, mySql), 5, t0.AddMilliseconds(12), false);
        Assert.Equal(PacketProtocol.Sql, pktMySql.Protocol);
        Assert.Equal("MySQL", pktMySql.ProtocolDisplay);
        Assert.Contains("COM_QUERY", pktMySql.Info);
        Assert.Contains("SHOW TABLES", pktMySql.Info);

        byte[] pgSqlBytes = Encoding.UTF8.GetBytes("SELECT version();\0");
        byte[] pgSql = new byte[5 + pgSqlBytes.Length];
        pgSql[0] = (byte)'Q';
        BinaryPrimitives.WriteInt32BigEndian(pgSql.AsSpan(1, 4), 4 + pgSqlBytes.Length);
        pgSqlBytes.CopyTo(pgSql, 5);
        var pktPgSql = ProtocolDissectors.Dissect(WrapTcp(clientIp, 50103, serverIp, 5432, 1, 1, pgSql), 6, t0.AddMilliseconds(14), false);
        Assert.Equal(PacketProtocol.Sql, pktPgSql.Protocol);
        Assert.Equal("PgSQL", pktPgSql.ProtocolDisplay);
        Assert.Contains("SELECT version()", pktPgSql.Info);

        // 3. VoIP RTP Audio Detection (PCMU PT=0 & PCMA PT=8), False-Positive Rejection, & WAV Synthesis
        byte[] BuildRtpPacket(byte pt, ushort seq, uint ts, uint ssrc, int audioLen, byte fill)
        {
            byte[] p = new byte[12 + audioLen];
            p[0] = 0x80; // V=2
            p[1] = pt;
            BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2, 2), seq);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(4, 4), ts);
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(8, 4), ssrc);
            for (int i = 0; i < audioLen; i++) p[12 + i] = (byte)(fill + (i % 7));
            return p;
        }

        // Non-RTP checks: STUN cookie on ICE port + QUIC on 443 must remain generic UDP
        byte[] stun = new byte[36];
        stun[0] = 0x80; stun[1] = 0x00;
        BinaryPrimitives.WriteUInt32BigEndian(stun.AsSpan(4, 4), 0x2112A442);
        var pktStun = ProtocolDissectors.Dissect(WrapUdp(clientIp, 51000, serverIp, 3478, stun), 7, t0.AddMilliseconds(20), false);
        Assert.Equal(PacketProtocol.Udp, pktStun.Protocol);

        var pktQuic = ProtocolDissectors.Dissect(WrapUdp(clientIp, 51001, serverIp, 443, BuildRtpPacket(96, 1, 100, 0xAABBCCDD, 40, 0x20)), 8, t0.AddMilliseconds(21), false);
        Assert.Equal(PacketProtocol.Udp, pktQuic.Protocol);

        // PCMU stream SSRC 0x11223344 delivered out of order (seq 100, 103, 101 -> 1 lost packet at 102)
        var rtp100 = ProtocolDissectors.Dissect(WrapUdp(clientIp, 16384, serverIp, 16386, BuildRtpPacket(0, 100, 1600, 0x11223344, 160, 0x10)), 9, t0.AddMilliseconds(30), false);
        var rtp103 = ProtocolDissectors.Dissect(WrapUdp(clientIp, 16384, serverIp, 16386, BuildRtpPacket(0, 103, 2080, 0x11223344, 160, 0x18)), 10, t0.AddMilliseconds(35), false);
        var rtp101 = ProtocolDissectors.Dissect(WrapUdp(clientIp, 16384, serverIp, 16386, BuildRtpPacket(0, 101, 1760, 0x11223344, 160, 0x12)), 11, t0.AddMilliseconds(40), false);

        // PCMA stream SSRC 0x55667788 (2 packets, 0 lost)
        var rtpPcma1 = ProtocolDissectors.Dissect(WrapUdp(serverIp, 18000, clientIp, 18002, BuildRtpPacket(8, 500, 3200, 0x55667788, 160, 0x40)), 12, t0.AddMilliseconds(50), true);
        var rtpPcma2 = ProtocolDissectors.Dissect(WrapUdp(serverIp, 18000, clientIp, 18002, BuildRtpPacket(8, 501, 3360, 0x55667788, 160, 0x45)), 13, t0.AddMilliseconds(70), true);

        Assert.Equal(PacketProtocol.Rtp, rtp100.Protocol);
        Assert.Equal(PacketProtocol.Rtp, rtpPcma1.Protocol);
        Assert.True(rtp100.Protocol.IsUdpFamily());
        Assert.Equal(28 + 12 + 160, rtp100.RawData.Length); // Full audio payload preserved!

        var streams = RtpAudioEngine.ExtractRtpAudioStreams(new[] { pktSmbNeg, pktTds, rtp100, rtp103, rtp101, rtpPcma1, rtpPcma2 });
        Assert.Equal(2, streams.Count);

        var pcmuStream = Assert.Single(streams, s => s.Ssrc == 0x11223344);
        Assert.True(pcmuStream.IsAudioPlayable);
        Assert.Equal(3, pcmuStream.PacketCount);
        Assert.Equal(1, pcmuStream.LostPackets);
        Assert.Equal(8000, pcmuStream.SampleRateHz);
        Assert.NotNull(pcmuStream.WavFileBytes);
        Assert.Equal(44 + 3 * 160 * 2, pcmuStream.WavFileBytes!.Length);
        Assert.Equal("RIFF", Encoding.ASCII.GetString(pcmuStream.WavFileBytes, 0, 4));
        Assert.Equal("WAVEfmt ", Encoding.ASCII.GetString(pcmuStream.WavFileBytes, 8, 8));
        Assert.Equal("data", Encoding.ASCII.GetString(pcmuStream.WavFileBytes, 36, 4));
        Assert.True(pcmuStream.WaveformPeaks.Count > 0);

        var pcmaStream = Assert.Single(streams, s => s.Ssrc == 0x55667788);
        Assert.True(pcmaStream.IsAudioPlayable);
        Assert.Equal(0, pcmaStream.LostPackets);
        Assert.Equal(44 + 2 * 160 * 2, pcmaStream.WavFileBytes!.Length);

        // G.711 ITU zero/silence verification & PacketProtocol filter helper verification
        Assert.Equal((short)0, RtpAudioEngine.MuLawToLinear16(0xFF));
        Assert.InRange(Math.Abs((int)RtpAudioEngine.ALawToLinear16(0xD5)), 0, 16);
        Assert.True(PacketProtocol.Smb.MatchesFilter("SMB"));
        Assert.True(PacketProtocol.Smb.MatchesFilter("TCP"));
        Assert.True(PacketProtocol.Sql.MatchesFilter("SQL"));
        Assert.True(PacketProtocol.Rtp.MatchesFilter("RTP"));
        Assert.True(PacketProtocol.Rtp.MatchesFilter("UDP"));
        Assert.False(PacketProtocol.Udp.MatchesFilter("RTP"));
    }
}
