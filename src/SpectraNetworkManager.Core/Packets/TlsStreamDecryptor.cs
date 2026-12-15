using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SpectraNetworkManager.Core;

public sealed record TlsRecordInfo(
    long RecordIndex,
    bool IsClientToServer,
    byte ContentType,
    string ContentTypeName,
    ushort RecordVersion,
    int EncryptedLength,
    bool Decrypted,
    string PlaintextPreview);

public sealed record TlsDecryptionResult(
    string ClientEndpoint,
    string ServerEndpoint,
    string HostOrSni,
    string ProcessDisplay,
    string ClientRandomHex,
    string NegotiatedTlsVersion,
    string CipherSuiteName,
    bool KeysMatched,
    string DiagnosticStatus,
    int TotalRecords,
    int DecryptedRecords,
    byte[] ClientPlaintextBytes,
    byte[] ServerPlaintextBytes,
    IReadOnlyList<DecodedHttp2Frame> Http2Frames,
    IReadOnlyList<DecodedWebSocketFrame> WebSocketFrames,
    IReadOnlyList<TlsRecordInfo> Records)
{
    public bool IsHttp2 => Http2Frames.Count > 0;
    public string DecryptedSummaryDisplay =>
        $"Client {ClientPlaintextBytes.Length:N0} B / Server {ServerPlaintextBytes.Length:N0} B plaintext";
}

/// <summary>
/// Pure managed .NET 8 TLS 1.2 &amp; TLS 1.3 record decryptor powered by <see cref="SslKeylogStore"/>.
/// Supports AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, and TLS 1.2 AES-CBC-HMAC ciphersuites.
/// </summary>
public static class TlsStreamDecryptor
{
    private readonly record struct TlsRawRecord(
        bool IsClient,
        byte ContentType,
        ushort Version,
        byte[] HeaderBytes,
        byte[] Payload);

    private enum TlsCipherKind
    {
        Unknown,
        Aes128Gcm,
        Aes256Gcm,
        ChaCha20Poly1305,
        Aes128CbcSha,
        Aes256CbcSha,
        Aes128CbcSha256
    }

    public static IReadOnlyList<TlsDecryptionResult> DecryptAllSessions(
        IReadOnlyList<CapturedPacket> packets,
        SslKeylogStore keylogStore)
    {
        ArgumentNullException.ThrowIfNull(packets);
        ArgumentNullException.ThrowIfNull(keylogStore);

        var flowGroups = new Dictionary<string, List<CapturedPacket>>(StringComparer.Ordinal);
        foreach (var pkt in packets)
        {
            if (pkt.Protocol is not (PacketProtocol.Tcp or PacketProtocol.Tls or PacketProtocol.Http))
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

        var results = new List<TlsDecryptionResult>();
        foreach (var flowPackets in flowGroups.Values)
        {
            var stream = TcpStreamReassembler.Reassemble(flowPackets[0], flowPackets);
            if (!LooksLikeTlsFlow(stream))
                continue;

            results.Add(DecryptStream(stream, keylogStore));
        }
        return results;
    }

    public static bool LooksLikeTlsFlow(TcpStreamReassemblyResult stream)
    {
        if (stream.ContainsEncryptedTls) return true;
        foreach (var turn in stream.Turns)
        {
            if (turn.Payload.Length >= 6 && turn.Payload[0] is 0x16 or 0x17 && turn.Payload[1] == 0x03)
                return true;
        }
        return false;
    }

    public static TlsDecryptionResult DecryptStream(TcpStreamReassemblyResult stream, SslKeylogStore keylogStore)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(keylogStore);

        var clientRecords = new List<TlsRawRecord>();
        var serverRecords = new List<TlsRawRecord>();
        var orderedRecords = new List<TlsRawRecord>();

        using (var cBuf = new MemoryStream())
        using (var sBuf = new MemoryStream())
        {
            foreach (var turn in stream.Turns)
            {
                if (turn.IsClientToServer) cBuf.Write(turn.Payload, 0, turn.Payload.Length);
                else sBuf.Write(turn.Payload, 0, turn.Payload.Length);
            }

            ExtractRecords(cBuf.ToArray(), isClient: true, clientRecords);
            ExtractRecords(sBuf.ToArray(), isClient: false, serverRecords);
        }

        // Preserve logical turn order where possible: client handshake first, then interleaved
        int cIdx = 0, sIdx = 0;
        foreach (var turn in stream.Turns)
        {
            var srcList = turn.IsClientToServer ? clientRecords : serverRecords;
            ref int ptr = ref (turn.IsClientToServer ? ref cIdx : ref sIdx);
            int bytesLeft = turn.Payload.Length;
            while (ptr < srcList.Count && bytesLeft > 0)
            {
                orderedRecords.Add(srcList[ptr]);
                bytesLeft -= 5 + srcList[ptr].Payload.Length;
                ptr++;
            }
        }
        while (cIdx < clientRecords.Count) orderedRecords.Add(clientRecords[cIdx++]);
        while (sIdx < serverRecords.Count) orderedRecords.Add(serverRecords[sIdx++]);

        // 1. Parse ClientHello & ServerHello for ClientRandom, ServerRandom, CipherSuite, and TLS version
        byte[]? clientRandom = null;
        byte[]? serverRandom = null;
        ushort cipherSuite = 0;
        bool isTls13 = false;
        string sniHost = stream.HostOrSni;

        foreach (var rec in clientRecords)
        {
            if (rec.ContentType == 0x16 && TryParseClientHello(rec.Payload, out var cr, out var parsedSni))
            {
                clientRandom = cr;
                if (!string.IsNullOrEmpty(parsedSni)) sniHost = parsedSni;
                break;
            }
        }

        foreach (var rec in serverRecords)
        {
            if (rec.ContentType == 0x16 && TryParseServerHello(rec.Payload, out var sr, out var cs, out bool srvTls13))
            {
                serverRandom = sr;
                cipherSuite = cs;
                isTls13 = srvTls13;
                break;
            }
        }

        string clientRandomHex = clientRandom != null ? Convert.ToHexString(clientRandom).ToLowerInvariant() : "";
        SslSessionSecrets? secrets = null;
        bool hasSecrets = clientRandom != null && keylogStore.TryGetSecrets(clientRandom, out secrets) && secrets != null;

        if (secrets != null && (secrets.ClientTrafficSecret0 != null || secrets.ServerTrafficSecret0 != null))
        {
            isTls13 = true;
        }

        var (cipherKind, cipherName, useSha384) = DescribeCipherSuite(cipherSuite, secrets);
        string tlsVerDisplay = cipherSuite == 0 && !isTls13
            ? "TLS (Version Unknown)"
            : isTls13 ? "TLS 1.3" : "TLS 1.2";

        if (clientRandom == null)
        {
            return BuildEmptyResult(stream, sniHost, "", tlsVerDisplay, cipherName, false,
                "ClientHello was not captured (start capture before opening the HTTPS page).", orderedRecords);
        }

        if (!hasSecrets || secrets == null)
        {
            return BuildEmptyResult(stream, sniHost, clientRandomHex, tlsVerDisplay, cipherName, false,
                $"No keylog entry matching ClientRandom {clientRandomHex[..16]}... ({keylogStore.SessionCount} sessions loaded).", orderedRecords);
        }

        if (isTls13 && cipherKind == TlsCipherKind.Unknown)
        {
            cipherKind = TlsCipherKind.Aes128Gcm;
            cipherName = "TLS_AES_128_GCM_SHA256 (inferred)";
        }

        // 2. Decrypt TLS records
        using var clientAppPlain = new MemoryStream();
        using var serverAppPlain = new MemoryStream();
        var recordInfos = new List<TlsRecordInfo>(orderedRecords.Count);
        int decryptedCount = 0;

        if (isTls13)
        {
            DecryptTls13Session(
                orderedRecords, secrets, cipherKind, useSha384,
                clientAppPlain, serverAppPlain, recordInfos, ref decryptedCount);
        }
        else if (secrets.MasterSecret != null && serverRandom != null && cipherKind != TlsCipherKind.Unknown)
        {
            DecryptTls12Session(
                orderedRecords, secrets.MasterSecret, clientRandom, serverRandom,
                cipherKind, useSha384,
                clientAppPlain, serverAppPlain, recordInfos, ref decryptedCount);
        }
        else
        {
            string msg = serverRandom == null
                ? "ServerHello missing (cannot derive TLS 1.2 key block)."
                : secrets.MasterSecret == null
                    ? "CLIENT_RANDOM Master Secret missing from keylog."
                    : $"Unsupported TLS 1.2 CipherSuite 0x{cipherSuite:X4}.";
            return BuildEmptyResult(stream, sniHost, clientRandomHex, tlsVerDisplay, cipherName, false, msg, orderedRecords);
        }

        byte[] cPlain = clientAppPlain.ToArray();
        byte[] sPlain = serverAppPlain.ToArray();

        // 3. Parse HTTP/2 or WebSocket frames from decrypted application payloads
        var h2Frames = new List<DecodedHttp2Frame>();
        var wsFrames = new List<DecodedWebSocketFrame>();

        if (Http2AndWsParser.LooksLikeHttp2(cPlain, sPlain))
        {
            h2Frames.AddRange(Http2AndWsParser.ParseHttp2Frames(cPlain, isClientToServer: true));
            h2Frames.AddRange(Http2AndWsParser.ParseHttp2Frames(sPlain, isClientToServer: false));
        }
        else
        {
            if (ContainsWebSocketHeader(cPlain, sPlain))
            {
                wsFrames.AddRange(Http2AndWsParser.TryParseWebSocketFrames(cPlain, true));
                wsFrames.AddRange(Http2AndWsParser.TryParseWebSocketFrames(sPlain, false));
            }
        }

        string status = decryptedCount > 0
            ? $"Decrypted {decryptedCount} encrypted TLS record(s) via SSLKEYLOGFILE ({cipherName})."
            : $"Secrets found for ClientRandom {clientRandomHex[..16]}..., but 0 application data records decrypted.";

        return new TlsDecryptionResult(
            stream.ClientEndpoint,
            stream.ServerEndpoint,
            sniHost,
            stream.ProcessDisplay,
            clientRandomHex,
            tlsVerDisplay,
            cipherName,
            KeysMatched: true,
            status,
            orderedRecords.Count,
            decryptedCount,
            cPlain,
            sPlain,
            h2Frames,
            wsFrames,
            recordInfos);
    }

    private static void DecryptTls13Session(
        List<TlsRawRecord> records,
        SslSessionSecrets secrets,
        TlsCipherKind cipherKind,
        bool useSha384,
        MemoryStream clientOut,
        MemoryStream serverOut,
        List<TlsRecordInfo> infos,
        ref int decryptedCount)
    {
        var hash = useSha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256;
        int keyLen = cipherKind == TlsCipherKind.Aes128Gcm ? 16 : 32;

        var cHsState = CreateTls13Phase(secrets.ClientHandshakeTrafficSecret, hash, keyLen);
        var sHsState = CreateTls13Phase(secrets.ServerHandshakeTrafficSecret, hash, keyLen);
        var cAppState = CreateTls13Phase(secrets.ClientTrafficSecret0, hash, keyLen);
        var sAppState = CreateTls13Phase(secrets.ServerTrafficSecret0, hash, keyLen);

        bool cUsingApp = cHsState == null && cAppState != null;
        bool sUsingApp = sHsState == null && sAppState != null;
        long idx = 1;

        foreach (var rec in records)
        {
            if (rec.ContentType != 0x17)
            {
                infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, FormatContentType(rec.ContentType), rec.Version, rec.Payload.Length, false, "(Cleartext handshake / CCS record)"));
                continue;
            }

            byte[]? plaintextWithType = null;
            if (rec.IsClient)
            {
                if (!cUsingApp && cHsState != null && TryDecryptTls13Record(rec, cHsState, cipherKind, out plaintextWithType))
                {
                    cHsState.Seq++;
                }
                else if (cAppState != null && TryDecryptTls13Record(rec, cAppState, cipherKind, out plaintextWithType))
                {
                    cUsingApp = true;
                    cAppState.Seq++;
                }
            }
            else
            {
                if (!sUsingApp && sHsState != null && TryDecryptTls13Record(rec, sHsState, cipherKind, out plaintextWithType))
                {
                    sHsState.Seq++;
                }
                else if (sAppState != null && TryDecryptTls13Record(rec, sAppState, cipherKind, out plaintextWithType))
                {
                    sUsingApp = true;
                    sAppState.Seq++;
                }
            }

            if (plaintextWithType == null || !StripTls13InnerType(plaintextWithType, out byte innerType, out var plainSlice))
            {
                infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, "Encrypted TLS 1.3", rec.Version, rec.Payload.Length, false, "(Decryption tag mismatch or missing secret)"));
                continue;
            }

            decryptedCount++;
            if (innerType == 0x17)
            {
                (rec.IsClient ? clientOut : serverOut).Write(plainSlice);
            }
            else if (innerType == 0x16 && ContainsTls13KeyUpdate(plainSlice))
            {
                // KeyUpdate advances active peer traffic secret
                if (rec.IsClient && cAppState != null) cAppState = AdvanceTls13KeyUpdate(cAppState, hash, keyLen);
                else if (!rec.IsClient && sAppState != null) sAppState = AdvanceTls13KeyUpdate(sAppState, hash, keyLen);
            }

            infos.Add(new TlsRecordInfo(idx++, rec.IsClient, innerType, $"TLS 1.3 Inner {FormatContentType(innerType)}", rec.Version, rec.Payload.Length, true, BuildPlaintextPreview(plainSlice)));
        }
    }

    private sealed class Tls13KeyState
    {
        public required byte[] Secret;
        public required byte[] Key;
        public required byte[] Iv;
        public ulong Seq;
    }

    private static Tls13KeyState? CreateTls13Phase(byte[]? secret, HashAlgorithmName hash, int keyLen)
    {
        if (secret == null || secret.Length == 0) return null;
        return new Tls13KeyState
        {
            Secret = secret,
            Key = Tls13HkdfExpandLabel(hash, secret, "key", Array.Empty<byte>(), keyLen),
            Iv = Tls13HkdfExpandLabel(hash, secret, "iv", Array.Empty<byte>(), 12),
            Seq = 0
        };
    }

    private static Tls13KeyState AdvanceTls13KeyUpdate(Tls13KeyState current, HashAlgorithmName hash, int keyLen)
    {
        byte[] nextSecret = Tls13HkdfExpandLabel(hash, current.Secret, "traffic upd", Array.Empty<byte>(), current.Secret.Length);
        return CreateTls13Phase(nextSecret, hash, keyLen)!;
    }

    private static bool TryDecryptTls13Record(TlsRawRecord rec, Tls13KeyState state, TlsCipherKind cipherKind, out byte[]? plaintext)
    {
        plaintext = null;
        if (rec.Payload.Length < 17) return false; // at least 1 inner type byte + 16-byte AEAD tag

        Span<byte> nonce = stackalloc byte[12];
        state.Iv.CopyTo(nonce);
        Span<byte> seqBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(seqBytes, state.Seq);
        for (int i = 0; i < 8; i++)
            nonce[4 + i] ^= seqBytes[i];

        int cipherLen = rec.Payload.Length - 16;
        var cipher = rec.Payload.AsSpan(0, cipherLen);
        var tag = rec.Payload.AsSpan(cipherLen, 16);
        var output = new byte[cipherLen];

        try
        {
            if (cipherKind == TlsCipherKind.ChaCha20Poly1305)
            {
                using var chacha = new ChaCha20Poly1305(state.Key);
                chacha.Decrypt(nonce, cipher, tag, output, rec.HeaderBytes);
            }
            else
            {
                using var aes = new AesGcm(state.Key, 16);
                aes.Decrypt(nonce, cipher, tag, output, rec.HeaderBytes);
            }
            plaintext = output;
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool StripTls13InnerType(byte[] data, out byte innerType, out ReadOnlySpan<byte> slice)
    {
        innerType = 0;
        slice = default;
        for (int i = data.Length - 1; i >= 0; i--)
        {
            if (data[i] != 0)
            {
                innerType = data[i];
                slice = data.AsSpan(0, i);
                return true;
            }
        }
        return false;
    }

    private static bool ContainsTls13KeyUpdate(ReadOnlySpan<byte> handshake) =>
        handshake.Length >= 5 && handshake[0] == 24 && handshake[3] == 1;

    internal static byte[] Tls13HkdfExpandLabel(HashAlgorithmName hash, byte[] secret, string label, byte[] context, int length)
    {
        byte[] fullLabel = Encoding.ASCII.GetBytes("tls13 " + label);
        byte[] info = new byte[2 + 1 + fullLabel.Length + 1 + context.Length];
        BinaryPrimitives.WriteUInt16BigEndian(info.AsSpan(0, 2), (ushort)length);
        info[2] = (byte)fullLabel.Length;
        Buffer.BlockCopy(fullLabel, 0, info, 3, fullLabel.Length);
        int ctxOff = 3 + fullLabel.Length;
        info[ctxOff] = (byte)context.Length;
        if (context.Length > 0)
            Buffer.BlockCopy(context, 0, info, ctxOff + 1, context.Length);

        var okm = new byte[length];
        HKDF.Expand(hash, secret, okm, info);
        return okm;
    }

    private static void DecryptTls12Session(
        List<TlsRawRecord> records,
        byte[] masterSecret,
        byte[] clientRandom,
        byte[] serverRandom,
        TlsCipherKind cipherKind,
        bool useSha384,
        MemoryStream clientOut,
        MemoryStream serverOut,
        List<TlsRecordInfo> infos,
        ref int decryptedCount)
    {
        byte[] seed = new byte[64];
        Buffer.BlockCopy(serverRandom, 0, seed, 0, 32);
        Buffer.BlockCopy(clientRandom, 0, seed, 32, 32);

        int macLen = cipherKind switch
        {
            TlsCipherKind.Aes128CbcSha or TlsCipherKind.Aes256CbcSha => 20,
            TlsCipherKind.Aes128CbcSha256 => 32,
            _ => 0
        };
        int keyLen = cipherKind switch
        {
            TlsCipherKind.Aes128Gcm or TlsCipherKind.Aes128CbcSha or TlsCipherKind.Aes128CbcSha256 => 16,
            _ => 32
        };
        int ivLen = cipherKind switch
        {
            TlsCipherKind.ChaCha20Poly1305 => 12,
            TlsCipherKind.Aes128Gcm or TlsCipherKind.Aes256Gcm => 4,
            _ => 0
        };

        int totalKeyBlock = 2 * (macLen + keyLen + ivLen);
        byte[] kb = Tls12Prf(masterSecret, "key expansion", seed, totalKeyBlock, useSha384);

        int off = 0;
        // Skip mac keys cleanly if AEAD
        off += 2 * macLen;
        byte[] clientKey = kb.AsSpan(off, keyLen).ToArray(); off += keyLen;
        byte[] serverKey = kb.AsSpan(off, keyLen).ToArray(); off += keyLen;
        byte[] clientIv = kb.AsSpan(off, ivLen).ToArray(); off += ivLen;
        byte[] serverIv = kb.AsSpan(off, ivLen).ToArray();

        bool cEncrypted = false, sEncrypted = false;
        ulong cSeq = 0, sSeq = 0;
        long idx = 1;

        foreach (var rec in records)
        {
            if (rec.ContentType == 0x14) // ChangeCipherSpec activates encryption for subsequent records on this side
            {
                if (rec.IsClient) { cEncrypted = true; cSeq = 0; }
                else { sEncrypted = true; sSeq = 0; }
                infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, "ChangeCipherSpec", rec.Version, rec.Payload.Length, false, "(Encryption activated)"));
                continue;
            }

            bool isPeerEncrypted = rec.IsClient ? cEncrypted : sEncrypted;
            if (!isPeerEncrypted)
            {
                infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, FormatContentType(rec.ContentType), rec.Version, rec.Payload.Length, false, "(Cleartext handshake)"));
                continue;
            }

            ref ulong seqRef = ref (rec.IsClient ? ref cSeq : ref sSeq);
            byte[] key = rec.IsClient ? clientKey : serverKey;
            byte[] iv = rec.IsClient ? clientIv : serverIv;

            byte[]? plain = cipherKind switch
            {
                TlsCipherKind.Aes128Gcm or TlsCipherKind.Aes256Gcm => TryDecryptTls12Gcm(rec, key, iv, seqRef),
                TlsCipherKind.ChaCha20Poly1305 => TryDecryptTls12ChaCha(rec, key, iv, seqRef),
                TlsCipherKind.Aes128CbcSha or TlsCipherKind.Aes256CbcSha or TlsCipherKind.Aes128CbcSha256 => TryDecryptTls12Cbc(rec, key, macLen),
                _ => null
            };
            seqRef++;

            if (plain == null)
            {
                infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, $"Encrypted {FormatContentType(rec.ContentType)}", rec.Version, rec.Payload.Length, false, "(TLS 1.2 decryption error)"));
                continue;
            }

            decryptedCount++;
            if (rec.ContentType == 0x17)
            {
                (rec.IsClient ? clientOut : serverOut).Write(plain);
            }
            infos.Add(new TlsRecordInfo(idx++, rec.IsClient, rec.ContentType, $"TLS 1.2 {FormatContentType(rec.ContentType)}", rec.Version, rec.Payload.Length, true, BuildPlaintextPreview(plain)));
        }
    }

    private static byte[]? TryDecryptTls12Gcm(TlsRawRecord rec, byte[] key, byte[] implicitIv4, ulong seq)
    {
        if (rec.Payload.Length < 8 + 16) return null;

        Span<byte> nonce = stackalloc byte[12];
        implicitIv4.CopyTo(nonce[..4]);
        rec.Payload.AsSpan(0, 8).CopyTo(nonce[4..]);

        int plainLen = rec.Payload.Length - 8 - 16;
        Span<byte> aad = stackalloc byte[13];
        BinaryPrimitives.WriteUInt64BigEndian(aad[..8], seq);
        aad[8] = rec.ContentType;
        aad[9] = (byte)(rec.Version >> 8);
        aad[10] = (byte)rec.Version;
        BinaryPrimitives.WriteUInt16BigEndian(aad.Slice(11, 2), (ushort)plainLen);

        var output = new byte[plainLen];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, rec.Payload.AsSpan(8, plainLen), rec.Payload.AsSpan(8 + plainLen, 16), output, aad);
            return output;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static byte[]? TryDecryptTls12ChaCha(TlsRawRecord rec, byte[] key, byte[] iv12, ulong seq)
    {
        if (rec.Payload.Length < 16) return null;

        Span<byte> nonce = stackalloc byte[12];
        iv12.CopyTo(nonce);
        Span<byte> seqBytes = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(seqBytes, seq);
        for (int i = 0; i < 8; i++)
            nonce[4 + i] ^= seqBytes[i];

        int plainLen = rec.Payload.Length - 16;
        Span<byte> aad = stackalloc byte[13];
        BinaryPrimitives.WriteUInt64BigEndian(aad[..8], seq);
        aad[8] = rec.ContentType;
        aad[9] = (byte)(rec.Version >> 8);
        aad[10] = (byte)rec.Version;
        BinaryPrimitives.WriteUInt16BigEndian(aad.Slice(11, 2), (ushort)plainLen);

        var output = new byte[plainLen];
        try
        {
            using var cc = new ChaCha20Poly1305(key);
            cc.Decrypt(nonce, rec.Payload.AsSpan(0, plainLen), rec.Payload.AsSpan(plainLen, 16), output, aad);
            return output;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static byte[]? TryDecryptTls12Cbc(TlsRawRecord rec, byte[] key, int macLen)
    {
        if (rec.Payload.Length < 32 || (rec.Payload.Length % 16) != 0) return null;
        try
        {
            var iv = rec.Payload.AsSpan(0, 16);
            var cipher = rec.Payload.AsSpan(16);
            using var aes = Aes.Create();
            aes.Key = key;
            byte[] dec = aes.DecryptCbc(cipher, iv, PaddingMode.None);
            if (dec.Length == 0) return null;
            int padLen = dec[^1];
            int contentLen = dec.Length - 1 - padLen - macLen;
            if (padLen >= dec.Length || contentLen < 0) return null;
            return dec.AsSpan(0, contentLen).ToArray();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    internal static byte[] Tls12Prf(byte[] secret, string label, byte[] seed, int outputLength, bool useSha384)
    {
        byte[] labelBytes = Encoding.ASCII.GetBytes(label);
        byte[] labelSeed = new byte[labelBytes.Length + seed.Length];
        Buffer.BlockCopy(labelBytes, 0, labelSeed, 0, labelBytes.Length);
        Buffer.BlockCopy(seed, 0, labelSeed, labelBytes.Length, seed.Length);

        var output = new byte[outputLength];
        int written = 0;

        byte[] ComputeHmac(byte[] data) => useSha384
            ? HMACSHA384.HashData(secret, data)
            : HMACSHA256.HashData(secret, data);

        byte[] a = ComputeHmac(labelSeed);
        while (written < outputLength)
        {
            byte[] aPlusSeed = new byte[a.Length + labelSeed.Length];
            Buffer.BlockCopy(a, 0, aPlusSeed, 0, a.Length);
            Buffer.BlockCopy(labelSeed, 0, aPlusSeed, a.Length, labelSeed.Length);

            byte[] block = ComputeHmac(aPlusSeed);
            int copyLen = Math.Min(block.Length, outputLength - written);
            Buffer.BlockCopy(block, 0, output, written, copyLen);
            written += copyLen;
            a = ComputeHmac(a);
        }

        return output;
    }

    private static void ExtractRecords(byte[] bytes, bool isClient, List<TlsRawRecord> output)
    {
        int p = 0;
        while (p + 5 <= bytes.Length)
        {
            byte contentType = bytes[p];
            if (contentType is < 20 or > 23) break;
            if (bytes[p + 1] != 0x03) break;
            ushort ver = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(p + 1, 2));
            int len = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(p + 3, 2));
            if (len < 0 || p + 5 + len > bytes.Length || len > 18432) break;

            byte[] hdr = bytes.AsSpan(p, 5).ToArray();
            byte[] pay = bytes.AsSpan(p + 5, len).ToArray();
            output.Add(new TlsRawRecord(isClient, contentType, ver, hdr, pay));
            p += 5 + len;
        }
    }

    private static bool TryParseClientHello(byte[] handshakePayload, out byte[]? clientRandom, out string? sni)
    {
        clientRandom = null;
        sni = null;
        if (handshakePayload.Length < 40 || handshakePayload[0] != 0x01) return false;

        int pos = 4 + 2; // handshake header(4) + legacy_version(2)
        if (pos + 32 > handshakePayload.Length) return false;
        clientRandom = handshakePayload.AsSpan(pos, 32).ToArray();
        pos += 32;

        if (pos >= handshakePayload.Length) return true;
        int sessLen = handshakePayload[pos++];
        pos += sessLen;

        if (pos + 2 > handshakePayload.Length) return true;
        int csLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
        pos += 2 + csLen;

        if (pos >= handshakePayload.Length) return true;
        int compLen = handshakePayload[pos++];
        pos += compLen;

        if (pos + 2 > handshakePayload.Length) return true;
        int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
        pos += 2;

        int extEnd = Math.Min(handshakePayload.Length, pos + extTotalLen);
        while (pos + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos + 2, 2));
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000 && extLen >= 5) // server_name
            {
                int nameLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos + 3, 2));
                if (5 + nameLen <= extLen)
                    sni = Encoding.ASCII.GetString(handshakePayload, pos + 5, nameLen);
            }
            pos += extLen;
        }
        return true;
    }

    private static bool TryParseServerHello(byte[] handshakePayload, out byte[]? serverRandom, out ushort cipherSuite, out bool isTls13)
    {
        serverRandom = null;
        cipherSuite = 0;
        isTls13 = false;
        if (handshakePayload.Length < 42 || handshakePayload[0] != 0x02) return false;

        int pos = 4;
        ushort legacyVer = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
        pos += 2;
        serverRandom = handshakePayload.AsSpan(pos, 32).ToArray();
        pos += 32;

        int sessLen = handshakePayload[pos++];
        pos += sessLen;
        if (pos + 3 > handshakePayload.Length) return false;

        cipherSuite = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
        pos += 2 + 1; // cipherSuite + compression_method

        isTls13 = legacyVer == 0x0304;
        if (pos + 2 <= handshakePayload.Length)
        {
            int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
            pos += 2;
            int extEnd = Math.Min(handshakePayload.Length, pos + extTotalLen);
            while (pos + 4 <= extEnd)
            {
                ushort extType = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
                ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos + 2, 2));
                pos += 4;
                if (pos + extLen > extEnd) break;
                if (extType == 0x002B && extLen == 2) // supported_versions
                {
                    ushort ver = BinaryPrimitives.ReadUInt16BigEndian(handshakePayload.AsSpan(pos, 2));
                    if (ver == 0x0304) isTls13 = true;
                }
                pos += extLen;
            }
        }
        return true;
    }

    private static (TlsCipherKind Kind, string Name, bool UseSha384) DescribeCipherSuite(ushort cs, SslSessionSecrets? secrets)
    {
        bool secret48 = secrets?.ClientTrafficSecret0?.Length == 48 || secrets?.ServerTrafficSecret0?.Length == 48;
        return cs switch
        {
            0x1301 => (TlsCipherKind.Aes128Gcm, "TLS_AES_128_GCM_SHA256", false),
            0x1302 => (TlsCipherKind.Aes256Gcm, "TLS_AES_256_GCM_SHA384", true),
            0x1303 => (TlsCipherKind.ChaCha20Poly1305, "TLS_CHACHA20_POLY1305_SHA256", false),
            0xC02F => (TlsCipherKind.Aes128Gcm, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", false),
            0xC02B => (TlsCipherKind.Aes128Gcm, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", false),
            0xC030 => (TlsCipherKind.Aes256Gcm, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", true),
            0xC02C => (TlsCipherKind.Aes256Gcm, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", true),
            0xCCA8 => (TlsCipherKind.ChaCha20Poly1305, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", false),
            0xCCA9 => (TlsCipherKind.ChaCha20Poly1305, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", false),
            0xC013 => (TlsCipherKind.Aes128CbcSha, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", false),
            0xC014 => (TlsCipherKind.Aes256CbcSha, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", false),
            0xC027 => (TlsCipherKind.Aes128CbcSha256, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", false),
            _ => secret48
                ? (TlsCipherKind.Aes256Gcm, $"TLS Cipher 0x{cs:X4}", true)
                : (TlsCipherKind.Unknown, cs == 0 ? "Unknown Cipher" : $"Unsupported Cipher 0x{cs:X4}", false)
        };
    }

    private static bool ContainsWebSocketHeader(byte[] c, byte[] s)
    {
        string cHead = Encoding.ASCII.GetString(c, 0, Math.Min(c.Length, 512));
        string sHead = Encoding.ASCII.GetString(s, 0, Math.Min(s.Length, 512));
        return cHead.Contains("Upgrade: websocket", StringComparison.OrdinalIgnoreCase) ||
               sHead.Contains("Upgrade: websocket", StringComparison.OrdinalIgnoreCase);
    }

    private static string FormatContentType(byte ct) => ct switch
    {
        20 => "ChangeCipherSpec",
        21 => "Alert",
        22 => "Handshake",
        23 => "ApplicationData",
        _ => $"Type-{ct}"
    };

    private static string BuildPlaintextPreview(ReadOnlySpan<byte> slice)
    {
        if (slice.Length == 0) return "";
        int take = Math.Min(slice.Length, 120);
        var sb = new StringBuilder(take);
        for (int i = 0; i < take; i++)
        {
            byte b = slice[i];
            sb.Append(b is >= 32 and <= 126 ? (char)b : '.');
        }
        return slice.Length > take ? sb + "..." : sb.ToString();
    }

    private static TlsDecryptionResult BuildEmptyResult(
        TcpStreamReassemblyResult stream, string sni, string crHex, string ver, string cipher, bool matched, string status, List<TlsRawRecord> recs)
    {
        long idx = 1;
        var recInfos = recs.Select(r => new TlsRecordInfo(idx++, r.IsClient, r.ContentType, FormatContentType(r.ContentType), r.Version, r.Payload.Length, false, "(Encrypted)")).ToList();
        return new TlsDecryptionResult(
            stream.ClientEndpoint, stream.ServerEndpoint, sni, stream.ProcessDisplay,
            crHex, ver, cipher, matched, status,
            recs.Count, 0, Array.Empty<byte>(), Array.Empty<byte>(),
            Array.Empty<DecodedHttp2Frame>(), Array.Empty<DecodedWebSocketFrame>(), recInfos);
    }
}
