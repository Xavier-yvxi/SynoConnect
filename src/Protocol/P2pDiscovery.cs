using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BtProximity.Protocol;

/// <summary>
/// 双向 HMAC-SHA256 认证的局域网 UDP P2P 自动发现协议:
///   Request  (81B): "BTP1-DISC"(9B ASCII) | pcId(16B) | nonce(16B CSPRNG) | ts(8B BE Unix ms) | pcMac(32B)
///                   pcMac = HMAC-SHA256(key, "BTP1-DISC" | pcId(16B) | nonce(16B) | ts(8B BE))
///   Response (43B): "BTP1-HERE"(9B ASCII) | port(2B BE) | mac(32B)
///                   mac   = HMAC-SHA256(key, "BTP1-HERE" | pcId(16B) | nonce(16B) | port(2B BE))
/// </summary>
public static class P2pDiscovery
{
    public const int NonceLen = 16;
    public const int TsLen = 8;
    public const int MacLen = 32;
    public const int RequestSignedLen = 9 + ChallengeProtocol.PcIdLen + NonceLen + TsLen; // 49
    public const int RequestLen = RequestSignedLen + MacLen;                              // 81
    public const int ResponseLen = 9 + 2 + MacLen;                                        // 43
    public const int PcRequestSignedLen = 11 + ChallengeProtocol.PcIdLen + NonceLen + TsLen; // 51
    public const int PcRequestLen = PcRequestSignedLen + MacLen;                             // 83
    public const int PcResponseLen = 11 + 2 + MacLen;                                        // 45

    static readonly byte[] RequestLabel = Encoding.ASCII.GetBytes("BTP1-DISC");
    static readonly byte[] ResponseLabel = Encoding.ASCII.GetBytes("BTP1-HERE");
    static readonly byte[] PcRequestLabel = Encoding.ASCII.GetBytes("BTP1-PCDISC");
    static readonly byte[] PcResponseLabel = Encoding.ASCII.GetBytes("BTP1-PCHERE");

    public static byte[] ComputeRequestMac(byte[] hmacKey, ReadOnlySpan<byte> pcId, ReadOnlySpan<byte> nonce, DateTimeOffset ts)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (nonce.Length != NonceLen)
            throw new ArgumentException($"nonce 长度必须为 {NonceLen} 字节", nameof(nonce));

        var msg = new byte[RequestSignedLen];
        RequestLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg.AsSpan(RequestLabel.Length, ChallengeProtocol.PcIdLen));
        nonce.CopyTo(msg.AsSpan(RequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen));
        Wire.WriteU64(msg.AsSpan(RequestLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, TsLen), unchecked((ulong)Wire.UnixMs(ts)));
        return HMACSHA256.HashData(hmacKey, msg);
    }

    public static byte[] BuildRequest(byte[] hmacKey, byte[] pcId, ReadOnlySpan<byte> nonce, DateTimeOffset ts)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        ArgumentNullException.ThrowIfNull(pcId);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (nonce.Length != NonceLen)
            throw new ArgumentException($"nonce 长度必须为 {NonceLen} 字节", nameof(nonce));

        var req = new byte[RequestLen];
        RequestLabel.CopyTo(req, 0);
        pcId.CopyTo(req, RequestLabel.Length);
        nonce.CopyTo(req.AsSpan(RequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen));
        Wire.WriteU64(req.AsSpan(RequestLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, TsLen), unchecked((ulong)Wire.UnixMs(ts)));
        HMACSHA256.HashData(hmacKey, req.AsSpan(0, RequestSignedLen)).CopyTo(req, RequestSignedLen);
        return req;
    }

    public static bool TryParseRequest(ReadOnlySpan<byte> packet, out byte[] pcId, out byte[] nonce, out long timestampMs)
    {
        pcId = [];
        nonce = [];
        timestampMs = 0;
        if (packet.Length != RequestLen) return false;
        if (!packet[..RequestLabel.Length].SequenceEqual(RequestLabel)) return false;
        pcId = packet.Slice(RequestLabel.Length, ChallengeProtocol.PcIdLen).ToArray();
        nonce = packet.Slice(RequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen).ToArray();
        timestampMs = unchecked((long)Wire.ReadU64(packet.Slice(RequestLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, TsLen)));
        return true;
    }

    /// <summary>校验 81B 发现请求头、pcId 与 pcMac(常量时间),验证通过才输出 nonce。</summary>
    public static bool TryParseAndVerifyRequest(
        ReadOnlySpan<byte> packet,
        byte[] expectedPcId,
        Func<byte[], byte[]> hmac,
        out byte[] nonce)
    {
        nonce = [];
        if (expectedPcId is null || expectedPcId.Length != ChallengeProtocol.PcIdLen || hmac is null)
            return false;
        if (packet.Length != RequestLen) return false;
        if (!packet[..RequestLabel.Length].SequenceEqual(RequestLabel)) return false;
        if (!CryptographicOperations.FixedTimeEquals(packet.Slice(RequestLabel.Length, ChallengeProtocol.PcIdLen), expectedPcId))
            return false;

        var expectedMac = hmac(packet[..RequestSignedLen].ToArray());
        if (expectedMac is null || expectedMac.Length != MacLen) return false;
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, packet.Slice(RequestSignedLen, MacLen)))
            return false;

        nonce = packet.Slice(RequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen).ToArray();
        return true;
    }

    public static byte[] ComputeResponseMac(byte[] hmacKey, ReadOnlySpan<byte> pcId, ReadOnlySpan<byte> nonce, ushort port)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (nonce.Length != NonceLen)
            throw new ArgumentException($"nonce 长度必须为 {NonceLen} 字节", nameof(nonce));

        var msg = new byte[ResponseLabel.Length + ChallengeProtocol.PcIdLen + NonceLen + 2];
        ResponseLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg.AsSpan(ResponseLabel.Length, ChallengeProtocol.PcIdLen));
        nonce.CopyTo(msg.AsSpan(ResponseLabel.Length + ChallengeProtocol.PcIdLen, NonceLen));
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(ResponseLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, 2), port);
        return HMACSHA256.HashData(hmacKey, msg);
    }

    public static byte[] BuildResponse(byte[] hmacKey, ReadOnlySpan<byte> pcId, ReadOnlySpan<byte> nonce, ushort port)
    {
        var resp = new byte[ResponseLen];
        ResponseLabel.CopyTo(resp, 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(ResponseLabel.Length, 2), port);
        ComputeResponseMac(hmacKey, pcId, nonce, port).CopyTo(resp, ResponseLabel.Length + 2);
        return resp;
    }

    public static byte[] BuildPcRequest(byte[] hmacKey, byte[] pcId, ReadOnlySpan<byte> nonce, DateTimeOffset ts)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        ArgumentNullException.ThrowIfNull(pcId);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (nonce.Length != NonceLen)
            throw new ArgumentException($"nonce 长度必须为 {NonceLen} 字节", nameof(nonce));

        var req = new byte[PcRequestLen];
        PcRequestLabel.CopyTo(req, 0);
        pcId.CopyTo(req, PcRequestLabel.Length);
        nonce.CopyTo(req.AsSpan(PcRequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen));
        Wire.WriteU64(req.AsSpan(PcRequestLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, TsLen), unchecked((ulong)Wire.UnixMs(ts)));
        HMACSHA256.HashData(hmacKey, req.AsSpan(0, PcRequestSignedLen)).CopyTo(req, PcRequestSignedLen);
        return req;
    }

    public static bool TryParseAndVerifyPcRequest(
        ReadOnlySpan<byte> packet,
        byte[] expectedPcId,
        byte[] hmacKey,
        out byte[] nonce)
    {
        nonce = [];
        if (expectedPcId is null || expectedPcId.Length != ChallengeProtocol.PcIdLen) return false;
        if (hmacKey is null || hmacKey.Length != ChallengeProtocol.KeyLen) return false;
        if (packet.Length != PcRequestLen) return false;
        if (!packet[..PcRequestLabel.Length].SequenceEqual(PcRequestLabel)) return false;
        if (!CryptographicOperations.FixedTimeEquals(packet.Slice(PcRequestLabel.Length, ChallengeProtocol.PcIdLen), expectedPcId))
            return false;

        var expectedMac = HMACSHA256.HashData(hmacKey, packet[..PcRequestSignedLen]);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, packet.Slice(PcRequestSignedLen, MacLen)))
            return false;

        nonce = packet.Slice(PcRequestLabel.Length + ChallengeProtocol.PcIdLen, NonceLen).ToArray();
        return true;
    }

    public static byte[] ComputePcResponseMac(byte[] hmacKey, ReadOnlySpan<byte> pcId, ReadOnlySpan<byte> nonce, ushort port)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (nonce.Length != NonceLen)
            throw new ArgumentException($"nonce 长度必须为 {NonceLen} 字节", nameof(nonce));

        var msg = new byte[PcResponseLabel.Length + ChallengeProtocol.PcIdLen + NonceLen + 2];
        PcResponseLabel.CopyTo(msg, 0);
        pcId.CopyTo(msg.AsSpan(PcResponseLabel.Length, ChallengeProtocol.PcIdLen));
        nonce.CopyTo(msg.AsSpan(PcResponseLabel.Length + ChallengeProtocol.PcIdLen, NonceLen));
        BinaryPrimitives.WriteUInt16BigEndian(msg.AsSpan(PcResponseLabel.Length + ChallengeProtocol.PcIdLen + NonceLen, 2), port);
        return HMACSHA256.HashData(hmacKey, msg);
    }

    public static byte[] BuildPcResponse(byte[] hmacKey, ReadOnlySpan<byte> pcId, ReadOnlySpan<byte> nonce, ushort port)
    {
        var resp = new byte[PcResponseLen];
        PcResponseLabel.CopyTo(resp, 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(PcResponseLabel.Length, 2), port);
        ComputePcResponseMac(hmacKey, pcId, nonce, port).CopyTo(resp, PcResponseLabel.Length + 2);
        return resp;
    }

    public static bool TryParsePcResponse(
        ReadOnlySpan<byte> packet,
        byte[] hmacKey,
        ReadOnlySpan<byte> expectedPcId,
        ReadOnlySpan<byte> expectedNonce,
        out ushort port)
    {
        port = 0;
        if (hmacKey is null || hmacKey.Length != ChallengeProtocol.KeyLen) return false;
        if (expectedPcId.Length != ChallengeProtocol.PcIdLen || expectedNonce.Length != NonceLen) return false;
        if (packet.Length != PcResponseLen) return false;
        if (!packet[..PcResponseLabel.Length].SequenceEqual(PcResponseLabel)) return false;

        port = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(PcResponseLabel.Length, 2));
        var expectedMac = ComputePcResponseMac(hmacKey, expectedPcId, expectedNonce, port);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, packet.Slice(PcResponseLabel.Length + 2, MacLen)))
        {
            port = 0;
            return false;
        }
        return true;
    }

    /// <summary>
    /// 在局域网广播(或向指定目标发送)双向认证发现请求,等待合法应答并返回手机 IP;超时返回 null。
    /// </summary>
    public static async Task<string?> DiscoverAsync(
        byte[] pcId,
        byte[] hmacKey,
        int port,
        TimeSpan timeout,
        CancellationToken ct = default,
        IPAddress? targetAddress = null)
    {
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(hmacKey);
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (port is <= 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port), $"无效端口: {port}");
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "超时时间必须大于 0");

        var pcIdCopy = (byte[])pcId.Clone();
        var keyCopy = (byte[])hmacKey.Clone();
        var nonce = RandomNumberGenerator.GetBytes(NonceLen);
        var portU16 = (ushort)port;
        var now = DateTimeOffset.UtcNow;
        byte[] request;
        byte[] expectedMac;
        try
        {
            request = BuildRequest(keyCopy, pcIdCopy, nonce, now);
            expectedMac = ComputeResponseMac(keyCopy, pcIdCopy, nonce, portU16);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyCopy);
        }

        try
        {
            var family = targetAddress?.AddressFamily ?? AddressFamily.InterNetwork;
            using var udp = new UdpClient(0, family);
            if (family == AddressFamily.InterNetwork)
                udp.EnableBroadcast = true;

            if (OperatingSystem.IsWindows())
            {
                const int SioUdpConnReset = -1744830452; // IOC_IN | IOC_VENDOR | 12
                try { udp.Client.IOControl(SioUdpConnReset, new byte[] { 0 }, null); } catch { }
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            linked.CancelAfter(timeout);

            var destinations = targetAddress is not null
                ? new[] { targetAddress }
                : GetBroadcastTargets();

            bool anySent = false;
            foreach (var dest in destinations)
            {
                try
                {
                    await udp.SendAsync(request, new IPEndPoint(dest, port), linked.Token).ConfigureAwait(false);
                    anySent = true;
                }
                catch (SocketException)
                {
                    // 单个虚拟/隔离网卡或单播目标发送失败时优雅返回/继续尝试其它接口
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return null;
                }
            }

            if (!anySent) return null;

            while (!linked.IsCancellationRequested)
            {
                UdpReceiveResult rx;
                try
                {
                    rx = await udp.ReceiveAsync(linked.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    return null;
                }
                catch (SocketException) when (!ct.IsCancellationRequested && !linked.IsCancellationRequested)
                {
                    continue;
                }
                catch (ObjectDisposedException)
                {
                    return null;
                }

                var buf = rx.Buffer;
                if (buf.Length != ResponseLen) continue;
                if (!buf.AsSpan(0, ResponseLabel.Length).SequenceEqual(ResponseLabel)) continue;
                if (BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(ResponseLabel.Length, 2)) != portU16) continue;
                if (!CryptographicOperations.FixedTimeEquals(expectedMac, buf.AsSpan(ResponseLabel.Length + 2, MacLen))) continue;

                var addr = rx.RemoteEndPoint.Address;
                if (addr.IsIPv4MappedToIPv6) addr = addr.MapToIPv4();
                return addr.ToString();
            }

            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(expectedMac);
        }
    }

    static IReadOnlyList<IPAddress> GetBroadcastTargets()
    {
        var targets = new HashSet<IPAddress> { IPAddress.Broadcast };
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }

                foreach (var uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var maskObj = uni.IPv4Mask;
                    if (maskObj is null) continue;
                    var ipBytes = uni.Address.GetAddressBytes();
                    var maskBytes = maskObj.GetAddressBytes();
                    if (ipBytes.Length != 4 || maskBytes.Length != 4) continue;
                    uint mask = BinaryPrimitives.ReadUInt32BigEndian(maskBytes);
                    if (mask == 0 || mask == 0xFFFFFFFFu) continue;
                    uint ip = BinaryPrimitives.ReadUInt32BigEndian(ipBytes);
                    uint bcast = ip | ~mask;
                    var bcastBytes = new byte[4];
                    BinaryPrimitives.WriteUInt32BigEndian(bcastBytes, bcast);
                    targets.Add(new IPAddress(bcastBytes));
                }
            }
        }
        catch
        {
            // 回退至全局广播地址 255.255.255.255
        }
        return targets.ToArray();
    }
}
