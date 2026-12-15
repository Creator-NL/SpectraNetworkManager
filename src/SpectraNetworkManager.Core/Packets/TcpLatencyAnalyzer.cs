using System.Net;

namespace SpectraNetworkManager.Core;

public enum LadderEventKind
{
    Syn,
    SynAck,
    Ack,
    TlsClientHello,
    TlsHandshake,
    HttpPayload,
    Data,
    Retransmit,
    ZeroWindow,
    Fin,
    Rst
}

public sealed record RttSample(
    long PacketId,
    DateTimeOffset TimestampUtc,
    double RelativeSeconds,
    double RttMs,
    string Label,
    bool IsHandshakeSynAck);

public sealed record WindowSample(
    long PacketId,
    DateTimeOffset TimestampUtc,
    double RelativeSeconds,
    long ScaledWindowBytes,
    ushort RawWindow,
    bool IsClientToServer,
    bool IsZeroWindow);

public sealed record RetransmissionMarker(
    long PacketId,
    double RelativeSeconds,
    bool IsClientToServer,
    uint SequenceNumber,
    int PayloadLength);

public sealed record LadderStep(
    long PacketId,
    int SequenceIndex,
    DateTimeOffset TimestampUtc,
    double RelativeMs,
    bool IsClientToServer,
    string StageLabel,
    string Flags,
    uint Seq,
    uint Ack,
    long EffectiveWindowBytes,
    int PayloadLength,
    string Summary,
    LadderEventKind Kind,
    double? MeasuredRttMs);

public sealed record TcpFlowDiagnosticsReport(
    string FlowKey,
    string ClientEndpoint,
    string ServerEndpoint,
    string HostOrSni,
    string ProcessDisplay,
    int PacketCount,
    int? ClientWindowScaleShift,
    int? ServerWindowScaleShift,
    int? ClientMss,
    int? ServerMss,
    double MinRttMs,
    double AvgRttMs,
    double MaxRttMs,
    double P95RttMs,
    double JitterMs,
    int RetransmissionCount,
    int ZeroWindowCount,
    long MinScaledWindowBytes,
    long MaxScaledWindowBytes,
    long AvgScaledWindowBytes,
    int BufferBloatScore,
    string BufferBloatVerdict,
    string BufferBloatDetail,
    IReadOnlyList<RttSample> RttSamples,
    IReadOnlyList<WindowSample> WindowSamples,
    IReadOnlyList<RetransmissionMarker> Retransmissions,
    IReadOnlyList<LadderStep> LadderSteps,
    IReadOnlyList<CapturedPacket> FlowPackets);

public sealed record ProcessLatencySummary(
    string ProcessDisplay,
    int FlowCount,
    int PacketCount,
    int RttSampleCount,
    double AvgRttMs,
    double MinRttMs,
    double MaxRttMs,
    double P95RttMs,
    double JitterMs,
    int Retransmissions,
    int ZeroWindowEvents,
    long MinWindowBytes,
    long MaxWindowBytes,
    string BufferBloatVerdict);

public sealed record CaptureLatencyBundle(
    IReadOnlyList<ProcessLatencySummary> Processes,
    IReadOnlyList<TcpFlowDiagnosticsReport> Flows);

/// <summary>
/// Analyzes captured TCP/HTTP/TLS streams to compute accurate per-flow and per-process RTT latencies,
/// RFC 7323 window scaling, zero-window/retransmission anomalies (buffer bloat), and SYN-to-FIN ladder timelines.
/// </summary>
public static class TcpLatencyAnalyzer
{
    private sealed record OutstandingSegment(
        bool IsClient,
        uint SeqStart,
        uint ExpectedAck,
        int PayloadLength,
        DateTimeOffset SentUtc,
        bool IsSynOrSynAck,
        bool Retransmitted);

    public static CaptureLatencyBundle AnalyzeAll(IReadOnlyList<CapturedPacket> packets)
    {
        ArgumentNullException.ThrowIfNull(packets);

        var flowGroups = new Dictionary<string, List<CapturedPacket>>(StringComparer.Ordinal);
        foreach (var p in packets)
        {
            if (!p.Protocol.IsTcpFamily() && p.Protocol != PacketProtocol.Dns)
                continue;
            if (p.SourcePort <= 0 || p.DestinationPort <= 0)
                continue;

            string key = CanonicalFlowKey(p);
            if (!flowGroups.TryGetValue(key, out var list))
            {
                list = new List<CapturedPacket>();
                flowGroups[key] = list;
            }
            list.Add(p);
        }

        var reports = new List<TcpFlowDiagnosticsReport>(flowGroups.Count);
        foreach (var (key, flowPackets) in flowGroups)
        {
            reports.Add(AnalyzeSingleFlowPackets(key, flowPackets));
        }

        reports.Sort(static (a, b) =>
        {
            int c = b.PacketCount.CompareTo(a.PacketCount);
            return c != 0 ? c : b.MaxRttMs.CompareTo(a.MaxRttMs);
        });

        var byProc = new Dictionary<string, List<TcpFlowDiagnosticsReport>>(StringComparer.OrdinalIgnoreCase);
        foreach (var rep in reports)
        {
            string procKey = string.IsNullOrWhiteSpace(rep.ProcessDisplay) || rep.ProcessDisplay == "-"
                ? "(Unattributed / Kernel)"
                : rep.ProcessDisplay;
            if (!byProc.TryGetValue(procKey, out var procList))
            {
                procList = new List<TcpFlowDiagnosticsReport>();
                byProc[procKey] = procList;
            }
            procList.Add(rep);
        }

        var procSummaries = new List<ProcessLatencySummary>(byProc.Count);
        foreach (var (proc, list) in byProc)
        {
            var allRtts = list.SelectMany(f => f.RttSamples).Select(r => r.RttMs).OrderBy(x => x).ToList();
            int totalPkts = list.Sum(f => f.PacketCount);
            int totalRetrans = list.Sum(f => f.RetransmissionCount);
            int totalZeroWin = list.Sum(f => f.ZeroWindowCount);
            long minWin = list.Where(f => f.MinScaledWindowBytes > 0).Select(f => f.MinScaledWindowBytes).DefaultIfEmpty(0).Min();
            long maxWin = list.Select(f => f.MaxScaledWindowBytes).DefaultIfEmpty(0).Max();

            double minRtt = allRtts.Count > 0 ? allRtts[0] : 0;
            double maxRtt = allRtts.Count > 0 ? allRtts[^1] : 0;
            double avgRtt = allRtts.Count > 0 ? allRtts.Average() : 0;
            double p95Rtt = allRtts.Count > 0 ? Percentile(allRtts, 0.95) : 0;
            double jitter = ComputeJitter(allRtts);

            string verdict = ClassifyProcessVerdict(avgRtt, p95Rtt, jitter, totalRetrans, totalZeroWin, totalPkts, allRtts.Count);
            procSummaries.Add(new ProcessLatencySummary(
                proc,
                list.Count,
                totalPkts,
                allRtts.Count,
                Math.Round(avgRtt, 2),
                Math.Round(minRtt, 2),
                Math.Round(maxRtt, 2),
                Math.Round(p95Rtt, 2),
                Math.Round(jitter, 2),
                totalRetrans,
                totalZeroWin,
                minWin,
                maxWin,
                verdict));
        }

        procSummaries.Sort(static (a, b) =>
        {
            int c = b.Retransmissions.CompareTo(a.Retransmissions);
            if (c != 0) return c;
            c = b.P95RttMs.CompareTo(a.P95RttMs);
            return c != 0 ? c : b.PacketCount.CompareTo(a.PacketCount);
        });

        return new CaptureLatencyBundle(procSummaries, reports);
    }

    public static TcpFlowDiagnosticsReport AnalyzeFlow(CapturedPacket seed, IReadOnlyList<CapturedPacket> allPackets)
    {
        ArgumentNullException.ThrowIfNull(seed);
        ArgumentNullException.ThrowIfNull(allPackets);

        string targetKey = CanonicalFlowKey(seed);
        var matched = allPackets
            .Where(p => (p.Protocol.IsTcpFamily() || p.Protocol == PacketProtocol.Dns)
                        && p.SourcePort > 0 && p.DestinationPort > 0
                        && CanonicalFlowKey(p) == targetKey)
            .ToList();

        if (matched.Count == 0)
            matched.Add(seed);

        return AnalyzeSingleFlowPackets(targetKey, matched);
    }

    public static string CanonicalFlowKey(CapturedPacket p)
    {
        var src = NormalizeIp(p.SourceAddress);
        var dst = NormalizeIp(p.DestinationAddress);
        string epA = $"{src}:{p.SourcePort}";
        string epB = $"{dst}:{p.DestinationPort}";
        return string.CompareOrdinal(epA, epB) <= 0
            ? $"{epA}<->{epB}"
            : $"{epB}<->{epA}";
    }

    private static TcpFlowDiagnosticsReport AnalyzeSingleFlowPackets(string flowKey, List<CapturedPacket> rawList)
    {
        var packets = rawList.OrderBy(p => p.Timestamp).ThenBy(p => p.Id).ToList();

        // Determine canonical client vs server using SYN initiator first, else outbound packet heuristic
        var synPacket = packets.FirstOrDefault(p => HasFlag(p.TcpFlags, "SYN") && !HasFlag(p.TcpFlags, "ACK"));
        var refPacket = synPacket ?? packets.FirstOrDefault(p => !p.IsInbound) ?? packets[0];

        bool swapForOutboundHeuristic = synPacket == null && refPacket.IsInbound;
        var clientIp = NormalizeIp(swapForOutboundHeuristic ? refPacket.DestinationAddress : refPacket.SourceAddress);
        int clientPort = swapForOutboundHeuristic ? refPacket.DestinationPort : refPacket.SourcePort;
        var serverIp = NormalizeIp(swapForOutboundHeuristic ? refPacket.SourceAddress : refPacket.DestinationAddress);
        int serverPort = swapForOutboundHeuristic ? refPacket.SourcePort : refPacket.DestinationPort;

        int? clientWs = null;
        int? serverWs = null;
        int? clientMss = null;
        int? serverMss = null;
        string host = "";
        string proc = "-";

        // Discover negotiated SYN / SYN-ACK options and identity
        foreach (var p in packets)
        {
            bool isClient = IsClientPacket(p, clientIp, clientPort);
            if (HasFlag(p.TcpFlags, "SYN"))
            {
                if (isClient)
                {
                    if (p.TcpWindowScaleShift.HasValue) clientWs = p.TcpWindowScaleShift.Value;
                    if (p.TcpMss.HasValue) clientMss = p.TcpMss.Value;
                }
                else
                {
                    if (p.TcpWindowScaleShift.HasValue) serverWs = p.TcpWindowScaleShift.Value;
                    if (p.TcpMss.HasValue) serverMss = p.TcpMss.Value;
                }
            }

            if (string.IsNullOrEmpty(host) && !string.IsNullOrEmpty(p.HostOrSni))
                host = p.HostOrSni;
            if (proc == "-" && !string.IsNullOrEmpty(p.ProcessDisplay) && p.ProcessDisplay != "-")
                proc = p.ProcessDisplay;
        }

        var t0 = packets[0].Timestamp;
        var rttSamples = new List<RttSample>();
        var winSamples = new List<WindowSample>();
        var retransMarkers = new List<RetransmissionMarker>();
        var ladderSteps = new List<LadderStep>(packets.Count);

        var outstandingClient = new List<OutstandingSegment>();
        var outstandingServer = new List<OutstandingSegment>();
        var seenSentSegments = new Dictionary<(bool IsClient, uint Seq, int PayloadLen), OutstandingSegment>();

        int retransCount = 0;
        int zeroWinCount = 0;
        long minWin = long.MaxValue;
        long maxWin = 0;
        long winSum = 0;
        int winCount = 0;

        for (int idx = 0; idx < packets.Count; idx++)
        {
            var p = packets[idx];
            bool isClient = IsClientPacket(p, clientIp, clientPort);
            bool isSyn = HasFlag(p.TcpFlags, "SYN");
            bool isAck = HasFlag(p.TcpFlags, "ACK");
            bool isFin = HasFlag(p.TcpFlags, "FIN");
            bool isRst = HasFlag(p.TcpFlags, "RST");
            double relMs = Math.Max(0, (p.Timestamp - t0).TotalMilliseconds);
            double relSec = relMs / 1000.0;

            int wsShift = isSyn ? 0 : ((isClient ? clientWs : serverWs) ?? 0);
            long scaledWindow = (long)p.TcpWindowSize << wsShift;
            bool isZeroWin = p.TcpWindowSize == 0 && !isRst && !isFin;

            if (!isRst)
            {
                if (isZeroWin) zeroWinCount++;
                winSamples.Add(new WindowSample(p.Id, p.Timestamp, relSec, scaledWindow, p.TcpWindowSize, isClient, isZeroWin));
                if (scaledWindow > 0)
                {
                    if (scaledWindow < minWin) minWin = scaledWindow;
                    if (scaledWindow > maxWin) maxWin = scaledWindow;
                    winSum += scaledWindow;
                    winCount++;
                }
            }

            // Karn/Partridge tracking for retransmissions & RTT matching
            bool isRetrans = false;
            int seqConsume = p.PayloadLength + (isSyn ? 1 : 0) + (isFin ? 1 : 0);

            if (seqConsume > 0 && p.TcpSequenceNumber != 0)
            {
                var segKey = (isClient, p.TcpSequenceNumber, p.PayloadLength);
                if (seenSentSegments.TryGetValue(segKey, out var prior) && (p.Timestamp - prior.SentUtc).TotalMilliseconds >= 1.5)
                {
                    isRetrans = true;
                    retransCount++;
                    retransMarkers.Add(new RetransmissionMarker(p.Id, relSec, isClient, p.TcpSequenceNumber, p.PayloadLength));
                    // Mark matching unacked segment as ambiguous per Karn's algorithm
                    var peerOutstanding = isClient ? outstandingClient : outstandingServer;
                    for (int k = 0; k < peerOutstanding.Count; k++)
                    {
                        if (peerOutstanding[k].SeqStart == p.TcpSequenceNumber)
                        {
                            peerOutstanding[k] = peerOutstanding[k] with { Retransmitted = true };
                        }
                    }
                }
                else
                {
                    uint expectedAck = unchecked(p.TcpSequenceNumber + (uint)seqConsume);
                    var seg = new OutstandingSegment(isClient, p.TcpSequenceNumber, expectedAck, p.PayloadLength, p.Timestamp, isSyn, false);
                    seenSentSegments[segKey] = seg;
                    (isClient ? outstandingClient : outstandingServer).Add(seg);
                }
            }

            double? matchedRttMs = null;
            if (isAck && p.TcpAckNumber != 0)
            {
                var remoteSent = isClient ? outstandingServer : outstandingClient;
                double? latestRtt = null;
                bool synAckMatch = false;

                for (int k = remoteSent.Count - 1; k >= 0; k--)
                {
                    var seg = remoteSent[k];
                    if (SeqReached(p.TcpAckNumber, seg.ExpectedAck))
                    {
                        double rtt = (p.Timestamp - seg.SentUtc).TotalMilliseconds;
                        if (!seg.Retransmitted && rtt >= 0.05 && rtt <= 15000.0)
                        {
                            latestRtt = latestRtt.HasValue ? Math.Min(latestRtt.Value, rtt) : rtt;
                            if (seg.IsSynOrSynAck) synAckMatch = true;
                        }
                        remoteSent.RemoveAt(k);
                    }
                }

                if (latestRtt.HasValue)
                {
                    matchedRttMs = Math.Round(latestRtt.Value, 2);
                    string rttLabel = synAckMatch
                        ? (isClient ? "Handshake ACK" : "SYN/ACK RTT")
                        : $"Seq ACK (#{p.Id})";
                    rttSamples.Add(new RttSample(p.Id, p.Timestamp, relSec, matchedRttMs.Value, rttLabel, synAckMatch && !isClient));
                }
            }

            var (kind, stageLabel, summary) = ClassifyLadderEvent(p, isSyn, isAck, isFin, isRst, isRetrans, isZeroWin, matchedRttMs);
            ladderSteps.Add(new LadderStep(
                p.Id,
                idx + 1,
                p.Timestamp,
                Math.Round(relMs, 2),
                isClient,
                stageLabel,
                p.TcpFlags,
                p.TcpSequenceNumber,
                p.TcpAckNumber,
                scaledWindow,
                p.PayloadLength,
                summary,
                kind,
                matchedRttMs));
        }

        if (minWin == long.MaxValue) minWin = 0;
        long avgWin = winCount > 0 ? winSum / winCount : 0;

        var sortedRtts = rttSamples.Select(s => s.RttMs).OrderBy(x => x).ToList();
        double minRtt = sortedRtts.Count > 0 ? sortedRtts[0] : 0;
        double maxRtt = sortedRtts.Count > 0 ? sortedRtts[^1] : 0;
        double avgRtt = sortedRtts.Count > 0 ? sortedRtts.Average() : 0;
        double p95Rtt = sortedRtts.Count > 0 ? Percentile(sortedRtts, 0.95) : 0;
        double jitter = ComputeJitter(sortedRtts);

        var (bloatScore, verdict, detail) = EvaluateBufferBloat(
            packets.Count, minRtt, avgRtt, maxRtt, p95Rtt, jitter,
            retransCount, zeroWinCount, minWin, maxWin, sortedRtts.Count);

        return new TcpFlowDiagnosticsReport(
            flowKey,
            $"{clientIp}:{clientPort}",
            $"{serverIp}:{serverPort}",
            string.IsNullOrEmpty(host) ? serverIp.ToString() : host,
            proc,
            packets.Count,
            clientWs,
            serverWs,
            clientMss,
            serverMss,
            Math.Round(minRtt, 2),
            Math.Round(avgRtt, 2),
            Math.Round(maxRtt, 2),
            Math.Round(p95Rtt, 2),
            Math.Round(jitter, 2),
            retransCount,
            zeroWinCount,
            minWin,
            maxWin,
            avgWin,
            bloatScore,
            verdict,
            detail,
            rttSamples,
            winSamples,
            retransMarkers,
            ladderSteps,
            packets);
    }

    private static (LadderEventKind Kind, string StageLabel, string Summary) ClassifyLadderEvent(
        CapturedPacket p, bool isSyn, bool isAck, bool isFin, bool isRst, bool isRetrans, bool isZeroWin, double? rttMs)
    {
        if (isRst)
            return (LadderEventKind.Rst, "RST", "Connection forcefully reset");
        if (isRetrans)
            return (LadderEventKind.Retransmit, "RETRANSMIT", $"Retransmitted {p.PayloadLength} B segment (Seq={p.TcpSequenceNumber})");
        if (isZeroWin)
            return (LadderEventKind.ZeroWindow, "ZERO WINDOW", "Receiver advertised Win=0 (buffer full / stall)");
        if (isSyn && !isAck)
            return (LadderEventKind.Syn, "SYN", FormatOptionsNote(p, "Connection initiation"));
        if (isSyn && isAck)
            return (LadderEventKind.SynAck, "SYN/ACK", FormatOptionsNote(p, rttMs.HasValue ? $"Handshake reply ({rttMs.Value:F2} ms RTT)" : "Handshake reply"));
        if (isFin)
            return (LadderEventKind.Fin, isAck ? "FIN/ACK" : "FIN", "Graceful stream teardown");
        if (p.Protocol == PacketProtocol.Tls)
            return (LadderEventKind.TlsClientHello, "TLS ClientHello", string.IsNullOrEmpty(p.HostOrSni) ? "TLS negotiation start" : $"SNI: {p.HostOrSni}");
        if (p.Protocol == PacketProtocol.Http)
            return (LadderEventKind.HttpPayload, "HTTP", p.Info);

        // Inspect TLS record header inside raw TCP payload if available
        var payload = TcpStreamReassembler.ExtractTcpPayload(p.RawData);
        if (payload.Length >= 5 && payload[1] == 0x03)
        {
            if (payload[0] == 0x16)
                return (LadderEventKind.TlsHandshake, "TLS Handshake", $"TLS v1.x handshake record ({p.PayloadLength} B)");
            if (payload[0] == 0x17)
                return (LadderEventKind.Data, "TLS App Data", $"Encrypted application record ({p.PayloadLength} B)");
        }

        if (p.PayloadLength > 0)
            return (LadderEventKind.Data, "TCP DATA", $"Payload {p.PayloadLength} B (Seq={p.TcpSequenceNumber})");

        string ackSuffix = rttMs.HasValue ? $" (ΔRTT {rttMs.Value:F2} ms)" : "";
        return (LadderEventKind.Ack, "ACK", $"Pure acknowledgment Ack={p.TcpAckNumber}{ackSuffix}");
    }

    private static string FormatOptionsNote(CapturedPacket p, string fallback)
    {
        var opts = new List<string>(2);
        if (p.TcpMss.HasValue) opts.Add($"MSS={p.TcpMss.Value}");
        if (p.TcpWindowScaleShift.HasValue) opts.Add($"WS=2^{p.TcpWindowScaleShift.Value} ({1 << p.TcpWindowScaleShift.Value}x)");
        return opts.Count > 0 ? $"{fallback} [{string.Join(", ", opts)}]" : fallback;
    }

    private static (int Score, string Verdict, string Detail) EvaluateBufferBloat(
        int totalPackets,
        double minRtt,
        double avgRtt,
        double maxRtt,
        double p95Rtt,
        double jitter,
        int retrans,
        int zeroWin,
        long minWin,
        long maxWin,
        int rttCount)
    {
        double score = 0;
        var notes = new List<string>();

        if (zeroWin > 0)
        {
            score += Math.Min(45, zeroWin * 22);
            notes.Add($"{zeroWin} Zero-Window stall(s) detected (receiver buffer exhausted)");
        }

        double retransRate = totalPackets > 0 ? (double)retrans / totalPackets : 0;
        if (retrans > 0)
        {
            score += Math.Min(35, retransRate * 400 + retrans * 4);
            notes.Add($"{retrans} TCP retransmission(s) ({retransRate * 100:F1}% of frames)");
        }

        if (rttCount >= 3 && minRtt > 0)
        {
            double bloatRatio = p95Rtt / Math.Max(1.0, minRtt);
            if (bloatRatio >= 3.0 && p95Rtt >= 60.0)
            {
                score += 28;
                notes.Add($"latency inflation {minRtt:F1}ms -> {p95Rtt:F1}ms p95 (possible buffer bloat)");
            }
            else if (jitter >= 25.0)
            {
                score += 15;
                notes.Add($"elevated RTT jitter ({jitter:F1}ms)");
            }
        }

        if (maxWin > 32768 && minWin > 0 && minWin < 4096)
        {
            score += 14;
            notes.Add($"receive window collapsed to {minWin:N0} B from {maxWin:N0} B");
        }

        int finalScore = (int)Math.Clamp(Math.Round(score), 0, 100);
        string verdict = finalScore switch
        {
            >= 60 => "🔴 CONGESTION / BLOAT",
            >= 25 => "🟠 MILD ANOMALIES",
            _ => rttCount > 0 ? "🟢 HEALTHY FLOW" : "⚪ INSUFFICIENT RTT DATA"
        };

        string detail = notes.Count > 0
            ? string.Join("; ", notes) + "."
            : rttCount > 0
                ? $"Stable RTT ({avgRtt:F1}ms avg, {jitter:F1}ms jitter) with zero retransmissions and healthy receive windows."
                : "Capture more bidirectional traffic (SYN through data/ACKs) to build full RTT and window scaling profiles.";

        return (finalScore, verdict, detail);
    }

    private static string ClassifyProcessVerdict(double avgRtt, double p95Rtt, double jitter, int retrans, int zeroWin, int pkts, int rttCount)
    {
        if (zeroWin > 0 || (pkts > 5 && (double)retrans / pkts > 0.05))
            return "🔴 BUFFER STALL / DROPS";
        if (retrans > 0 || jitter >= 30 || p95Rtt >= 180)
            return "🟠 ELEVATED LATENCY";
        if (rttCount == 0)
            return "⚪ AWAITING ACKS";
        return avgRtt <= 40 ? "🟢 LOW LATENCY" : "🔵 STABLE";
    }

    private static bool IsClientPacket(CapturedPacket p, IPAddress clientIp, int clientPort) =>
        NormalizeIp(p.SourceAddress).Equals(clientIp) && p.SourcePort == clientPort;

    private static IPAddress NormalizeIp(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static bool HasFlag(string flags, string flag) =>
        !string.IsNullOrEmpty(flags) && flags.Contains(flag, StringComparison.Ordinal);

    private static bool SeqReached(uint ack, uint expectedAck) =>
        unchecked((int)(ack - expectedAck)) >= 0;

    private static double ComputeJitter(IReadOnlyList<double> sortedOrOrderedRtts)
    {
        if (sortedOrOrderedRtts.Count < 2) return 0;
        double avg = sortedOrOrderedRtts.Average();
        double variance = 0;
        foreach (double v in sortedOrOrderedRtts)
        {
            double d = v - avg;
            variance += d * d;
        }
        return Math.Sqrt(variance / sortedOrOrderedRtts.Count);
    }

    private static double Percentile(List<double> sortedAsc, double p)
    {
        if (sortedAsc.Count == 0) return 0;
        double idx = p * (sortedAsc.Count - 1);
        int lo = (int)Math.Floor(idx);
        int hi = Math.Min(sortedAsc.Count - 1, lo + 1);
        double frac = idx - lo;
        return sortedAsc[lo] * (1 - frac) + sortedAsc[hi] * frac;
    }
}
