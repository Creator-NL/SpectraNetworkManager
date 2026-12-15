using System.Buffers.Binary;

namespace SpectraNetworkManager.Core;

public sealed record RtpMediaSession(
    string StreamId,
    uint Ssrc,
    byte PayloadType,
    string CodecName,
    bool IsAudioPlayable,
    string SourceEndpoint,
    string DestinationEndpoint,
    string ProcessDisplay,
    int PacketCount,
    int LostPackets,
    int SampleRateHz,
    int Channels,
    double DurationSeconds,
    IReadOnlyList<float> WaveformPeaks,
    byte[]? WavFileBytes);

/// <summary>
/// Reconstructs RTP VoIP audio streams from captured UDP packets, tracks sequence loss,
/// and decodes G.711 PCMU (u-law), PCMA (A-law), and Linear16 PCM into playable RIFF/WAV files.
/// </summary>
public static class RtpAudioEngine
{
    public static IReadOnlyList<RtpMediaSession> ExtractRtpAudioStreams(IReadOnlyList<CapturedPacket> packets)
    {
        ArgumentNullException.ThrowIfNull(packets);

        var buckets = new Dictionary<string, List<(CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)>>(StringComparer.Ordinal);

        foreach (var pkt in packets)
        {
            if (pkt.Protocol != PacketProtocol.Rtp) continue;
            if (!TryExtractUdpPayload(pkt.RawData, out var udpPayload)) continue;
            if (!SpecializedDissectors.TryDissectRtp(udpPayload, pkt.SourcePort, pkt.DestinationPort, out var rtp, out _))
                continue;

            int audioLen = udpPayload.Length - rtp.HeaderLength;
            if (audioLen <= 0) continue;

            byte[] audio = new byte[audioLen];
            Buffer.BlockCopy(udpPayload, rtp.HeaderLength, audio, 0, audioLen);

            string key = $"{pkt.SourceAddress}:{pkt.SourcePort}->{pkt.DestinationAddress}:{pkt.DestinationPort}|0x{rtp.Ssrc:X8}";
            if (!buckets.TryGetValue(key, out var list))
            {
                list = new List<(CapturedPacket, SpecializedDissectors.RtpHeaderInfo, byte[])>();
                buckets[key] = list;
            }
            list.Add((pkt, rtp, audio));
        }

        var streams = new List<RtpMediaSession>(buckets.Count);
        foreach (var (key, entries) in buckets)
        {
            var ordered = OrderByRtpSequence(entries);
            if (ordered.Count == 0) continue;

            var first = ordered[0];
            uint ssrc = first.Rtp.Ssrc;
            byte pt = first.Rtp.PayloadType;
            string codec = first.Rtp.CodecName;
            string proc = ordered.FirstOrDefault(e => !string.IsNullOrEmpty(e.Pkt.ProcessDisplay) && e.Pkt.ProcessDisplay != "-").Pkt?.ProcessDisplay ?? "-";

            int lost = CountSequenceGaps(ordered);
            int sampleRate = pt == 10 || pt == 11 ? 44100 : (pt == 9 ? 16000 : 8000);
            int channels = pt == 10 ? 2 : 1;

            byte[]? wavBytes = null;
            IReadOnlyList<float> waveform;
            double durationSec = 0;

            if (pt is 0 or 8 or 10 or 11)
            {
                byte[] pcm16 = DecodeToLinear16Pcm(ordered, pt);
                durationSec = pcm16.Length / (2.0 * sampleRate * channels);
                wavBytes = BuildWavFile(pcm16, sampleRate, (short)channels, 16);
                waveform = ComputeWaveformPeaks(pcm16, 120);
            }
            else
            {
                // Compressed payload (Opus/G722/G729): compute envelope proxy for visualization
                durationSec = ordered.Count * 0.020; // typical 20ms ptime
                waveform = ordered.Take(120).Select(e => Math.Clamp(e.AudioPayload.Length / 160f, 0.1f, 1.0f)).ToList();
            }

            streams.Add(new RtpMediaSession(
                key,
                ssrc,
                pt,
                codec,
                wavBytes != null,
                first.Pkt.SourceEndpointDisplay,
                first.Pkt.DestinationEndpointDisplay,
                proc,
                ordered.Count,
                lost,
                sampleRate,
                channels,
                Math.Round(durationSec, 2),
                waveform,
                wavBytes));
        }

        streams.Sort(static (a, b) => b.PacketCount.CompareTo(a.PacketCount));
        return streams;
    }

    public static byte[] BuildWavFile(byte[] pcm16LittleEndian, int sampleRate = 8000, short channels = 1, short bitsPerSample = 16)
    {
        ArgumentNullException.ThrowIfNull(pcm16LittleEndian);

        int dataSize = pcm16LittleEndian.Length;
        byte[] wav = new byte[44 + dataSize];

        "RIFF"u8.CopyTo(wav.AsSpan(0, 4));
        BinaryPrimitives.WriteInt32LittleEndian(wav.AsSpan(4, 4), 36 + dataSize);
        "WAVE"u8.CopyTo(wav.AsSpan(8, 4));
        "fmt "u8.CopyTo(wav.AsSpan(12, 4));
        BinaryPrimitives.WriteInt32LittleEndian(wav.AsSpan(16, 4), 16); // PCM fmt chunk size
        BinaryPrimitives.WriteInt16LittleEndian(wav.AsSpan(20, 2), 1);  // AudioFormat = PCM
        BinaryPrimitives.WriteInt16LittleEndian(wav.AsSpan(22, 2), channels);
        BinaryPrimitives.WriteInt32LittleEndian(wav.AsSpan(24, 4), sampleRate);
        int byteRate = sampleRate * channels * (bitsPerSample / 8);
        short blockAlign = (short)(channels * (bitsPerSample / 8));
        BinaryPrimitives.WriteInt32LittleEndian(wav.AsSpan(28, 4), byteRate);
        BinaryPrimitives.WriteInt16LittleEndian(wav.AsSpan(32, 2), blockAlign);
        BinaryPrimitives.WriteInt16LittleEndian(wav.AsSpan(34, 2), bitsPerSample);
        "data"u8.CopyTo(wav.AsSpan(36, 4));
        BinaryPrimitives.WriteInt32LittleEndian(wav.AsSpan(40, 4), dataSize);

        Buffer.BlockCopy(pcm16LittleEndian, 0, wav, 44, dataSize);
        return wav;
    }

    public static short MuLawToLinear16(byte muLawByte)
    {
        int u = (~muLawByte) & 0xFF;
        int sign = (u & 0x80) != 0 ? -1 : 1;
        int exponent = (u >> 4) & 0x07;
        int mantissa = u & 0x0F;
        int sample = (((mantissa << 3) + 0x84) << exponent) - 0x84;
        return (short)(sign * sample);
    }

    public static short ALawToLinear16(byte aLawByte)
    {
        int a = aLawByte ^ 0x55;
        int sign = (a & 0x80) != 0 ? -1 : 1;
        int exponent = (a & 0x70) >> 4;
        int mantissa = (a & 0x0F) << 4;
        int sample = exponent == 0
            ? mantissa + 8
            : (mantissa + 0x108) << (exponent - 1);
        return (short)(sign * sample);
    }

    private static byte[] DecodeToLinear16Pcm(
        List<(CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)> ordered,
        byte payloadType)
    {
        int totalSamples = payloadType is 10 or 11
            ? ordered.Sum(e => e.AudioPayload.Length / 2)
            : ordered.Sum(e => e.AudioPayload.Length);

        byte[] pcm = new byte[totalSamples * 2];
        int outOff = 0;

        foreach (var (_, _, raw) in ordered)
        {
            if (payloadType == 0) // G.711 PCMU u-law
            {
                for (int i = 0; i < raw.Length; i++)
                {
                    BinaryPrimitives.WriteInt16LittleEndian(pcm.AsSpan(outOff, 2), MuLawToLinear16(raw[i]));
                    outOff += 2;
                }
            }
            else if (payloadType == 8) // G.711 PCMA A-law
            {
                for (int i = 0; i < raw.Length; i++)
                {
                    BinaryPrimitives.WriteInt16LittleEndian(pcm.AsSpan(outOff, 2), ALawToLinear16(raw[i]));
                    outOff += 2;
                }
            }
            else // L16 network byte order (big-endian) -> WAV little-endian
            {
                for (int i = 0; i + 1 < raw.Length; i += 2)
                {
                    short val = BinaryPrimitives.ReadInt16BigEndian(raw.AsSpan(i, 2));
                    BinaryPrimitives.WriteInt16LittleEndian(pcm.AsSpan(outOff, 2), val);
                    outOff += 2;
                }
            }
        }

        return pcm;
    }

    private static List<(CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)> OrderByRtpSequence(
        List<(CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)> entries)
    {
        var dedup = new Dictionary<ushort, (CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)>();
        foreach (var item in entries)
        {
            dedup.TryAdd(item.Rtp.SequenceNumber, item);
        }

        ushort baseSeq = entries.OrderBy(e => e.Pkt.Timestamp).First().Rtp.SequenceNumber;
        return dedup.Values
            .OrderBy(e => unchecked((short)(e.Rtp.SequenceNumber - baseSeq)))
            .ThenBy(e => e.Pkt.Timestamp)
            .ToList();
    }

    private static int CountSequenceGaps(List<(CapturedPacket Pkt, SpecializedDissectors.RtpHeaderInfo Rtp, byte[] AudioPayload)> ordered)
    {
        int lost = 0;
        for (int i = 1; i < ordered.Count; i++)
        {
            int delta = unchecked((ushort)(ordered[i].Rtp.SequenceNumber - ordered[i - 1].Rtp.SequenceNumber));
            if (delta > 1 && delta < 500)
                lost += delta - 1;
        }
        return lost;
    }

    private static IReadOnlyList<float> ComputeWaveformPeaks(byte[] pcm16, int buckets)
    {
        int totalSamples = pcm16.Length / 2;
        if (totalSamples == 0) return Array.Empty<float>();

        int step = Math.Max(1, totalSamples / buckets);
        var peaks = new List<float>(buckets);
        for (int i = 0; i < totalSamples; i += step)
        {
            int end = Math.Min(totalSamples, i + step);
            int maxAbs = 0;
            for (int s = i; s < end; s++)
            {
                short val = BinaryPrimitives.ReadInt16LittleEndian(pcm16.AsSpan(s * 2, 2));
                int abs = val == short.MinValue ? short.MaxValue : Math.Abs((int)val);
                if (abs > maxAbs) maxAbs = abs;
            }
            peaks.Add(Math.Clamp(maxAbs / 32767.0f, 0.03f, 1.0f));
            if (peaks.Count >= buckets) break;
        }
        return peaks;
    }

    private static bool TryExtractUdpPayload(byte[] rawIpPacket, out byte[] udpPayload)
    {
        udpPayload = Array.Empty<byte>();
        if (rawIpPacket == null || rawIpPacket.Length < 28) return false;

        byte ver = (byte)(rawIpPacket[0] >> 4);
        int l4Offset;
        if (ver == 4)
        {
            int ihl = (rawIpPacket[0] & 0x0F) * 4;
            if (ihl < 20 || rawIpPacket[9] != 17 || rawIpPacket.Length < ihl + 8) return false;
            l4Offset = ihl;
        }
        else if (ver == 6)
        {
            if (rawIpPacket[6] != 17 || rawIpPacket.Length < 48) return false;
            l4Offset = 40;
        }
        else
        {
            return false;
        }

        int payStart = l4Offset + 8;
        int len = rawIpPacket.Length - payStart;
        if (len <= 0) return false;
        udpPayload = new byte[len];
        Buffer.BlockCopy(rawIpPacket, payStart, udpPayload, 0, len);
        return true;
    }
}
