using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace BtProximity.Protocol;

public static class Wire
{
    public static void WriteU32(Span<byte> d, uint v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(d, v);
    public static void WriteU64(Span<byte> d, ulong v) => System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(d, v);
    public static uint ReadU32(ReadOnlySpan<byte> d) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(d);
    public static ulong ReadU64(ReadOnlySpan<byte> d) => System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(d);
    public static long UnixMs(DateTimeOffset t) => t.ToUnixTimeMilliseconds();
}

public enum VerifyResult { Ok, BadFormat, UnknownChallenge, Expired, BadMac, PhoneLocked }

public sealed record Challenge(byte[] Bytes, DateTimeOffset IssuedAt)
{
    public ReadOnlySpan<byte> Nonce => Bytes.AsSpan(1, 16);
}

/// <summary>PC 侧挑战应答验证器统一接口(同时支持 v1 HMAC-SHA256 与 v2 ECDSA P-256)。</summary>
public interface IChallengeVerifier : IDisposable
{
    byte ProtocolVersion { get; }
    Challenge Issue(DateTimeOffset now);
    VerifyResult Verify(Challenge challenge, byte[] response, DateTimeOffset now, bool requireUnlocked);
}

/// <summary>挑战应答,见 docs/protocol.md §3。</summary>
public static class ChallengeProtocol
{
    public const byte Version = 1;
    public const int NonceLen = 16, ChallengeLen = 25, ResponseLen = 34, KeyLen = 32, PcIdLen = 16;
    public const byte FlagUnlocked = 0x01;
    static readonly byte[] Label = Encoding.ASCII.GetBytes("BTP1-RESP");

    internal static byte[] ComputeMac(byte[] key, byte[] pcId, byte[] challenge, byte flags)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(challenge);
        if (key.Length != KeyLen) throw new ArgumentException("key 必须 32 字节", nameof(key));
        if (pcId.Length != PcIdLen) throw new ArgumentException("pcId 必须 16 字节", nameof(pcId));
        if (challenge.Length != ChallengeLen) throw new ArgumentException("challenge 必须 25 字节", nameof(challenge));
        var msg = new byte[Label.Length + PcIdLen + ChallengeLen + 1];
        Label.CopyTo(msg, 0);
        pcId.CopyTo(msg, Label.Length);
        challenge.CopyTo(msg, Label.Length + PcIdLen);
        msg[^1] = flags;
        return HMACSHA256.HashData(key, msg);
    }

    /// <summary>手机侧(参考实现,Android 端按此移植)。格式错误返回 null。</summary>
    public static byte[]? Respond(byte[] key, byte[] pcId, byte[] challenge, bool phoneUnlocked)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != KeyLen) throw new ArgumentException("key 必须 32 字节", nameof(key));
        if (pcId.Length != PcIdLen) throw new ArgumentException("pcId 必须 16 字节", nameof(pcId));
        if (challenge is null || challenge.Length != ChallengeLen || challenge[0] != Version) return null;
        byte flags = phoneUnlocked ? FlagUnlocked : (byte)0;
        var resp = new byte[ResponseLen];
        resp[0] = Version;
        resp[1] = flags;
        ComputeMac(key, pcId, challenge, flags).CopyTo(resp, 2);
        return resp;
    }
}

/// <summary>PC 侧验证器:发出挑战、一次性验证。线程安全。</summary>
public sealed class ChallengeVerifier : IChallengeVerifier
{
    const int MaxOutstanding = 1024;
    readonly byte[] _key, _pcId;
    readonly TimeSpan _validity;
    readonly Dictionary<string, Challenge> _outstanding = new();
    readonly object _gate = new();
    bool _disposed;

    public byte ProtocolVersion => ChallengeProtocol.Version;

    public ChallengeVerifier(byte[] key, byte[] pcId, TimeSpan? validity = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen) throw new ArgumentException("key 必须 32 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen) throw new ArgumentException("pcId 必须 16 字节", nameof(pcId));
        var v = validity ?? TimeSpan.FromSeconds(5);
        if (v <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(validity), "validity 必须大于 0");
        _key = (byte[])key.Clone();
        _pcId = (byte[])pcId.Clone();
        _validity = v;
    }

    public Challenge Issue(DateTimeOffset now)
    {
        var bytes = new byte[ChallengeProtocol.ChallengeLen];
        bytes[0] = ChallengeProtocol.Version;
        RandomNumberGenerator.Fill(bytes.AsSpan(1, ChallengeProtocol.NonceLen));
        Wire.WriteU64(bytes.AsSpan(17, 8), (ulong)Wire.UnixMs(now));
        var stored = new Challenge((byte[])bytes.Clone(), now);
        var keyHex = Convert.ToHexString(stored.Nonce);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            foreach (var k in _outstanding
                .Where(kv => now - kv.Value.IssuedAt > _validity || now < kv.Value.IssuedAt)
                .Select(kv => kv.Key)
                .ToList())
            {
                _outstanding.Remove(k);
            }
            if (_outstanding.Count >= MaxOutstanding)
            {
                string? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kv in _outstanding)
                {
                    if (kv.Value.IssuedAt < oldestTime)
                    {
                        oldestTime = kv.Value.IssuedAt;
                        oldestKey = kv.Key;
                    }
                }
                if (oldestKey is not null) _outstanding.Remove(oldestKey);
            }
            _outstanding[keyHex] = stored;
        }
        return new Challenge(bytes, now);
    }

    /// <summary>验证响应。无论结果如何,该挑战都会作废(一次性)。</summary>
    public VerifyResult Verify(Challenge challenge, byte[] response, DateTimeOffset now, bool requireUnlocked)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (challenge is null || challenge.Bytes is null || challenge.Bytes.Length != ChallengeProtocol.ChallengeLen)
                return VerifyResult.UnknownChallenge;
            if (!_outstanding.Remove(Convert.ToHexString(challenge.Nonce), out var stored))
                return VerifyResult.UnknownChallenge;
            if (now - stored.IssuedAt > _validity || now < stored.IssuedAt)
                return VerifyResult.Expired;
            if (response is null || response.Length != ChallengeProtocol.ResponseLen || response[0] != ChallengeProtocol.Version || (response[1] & 0xFE) != 0)
                return VerifyResult.BadFormat;
            var expected = ChallengeProtocol.ComputeMac(_key, _pcId, stored.Bytes, response[1]);
            if (!CryptographicOperations.FixedTimeEquals(expected, response.AsSpan(2)))
                return VerifyResult.BadMac;
            if (requireUnlocked && (response[1] & ChallengeProtocol.FlagUnlocked) == 0)
                return VerifyResult.PhoneLocked;
            return VerifyResult.Ok;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _outstanding.Clear();
            CryptographicOperations.ZeroMemory(_key);
        }
    }
}

/// <summary>
/// BLE GATT 双向 IP 同步协议 (Characteristic: b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c70):
///   - PC -> Phone (59B): "BTP1-IP"(7B ASCII)   | pcId(16B) | pcIpv4(4B)    | hmac(32B)
///   - Phone -> PC (61B): "BTP1-PHIP"(9B ASCII) | pcId(16B) | phoneIpv4(4B) | hmac(32B)
/// </summary>
public static class IpSyncProtocol
{
    public static readonly Guid IpSyncUuid = Guid.Parse("b7d1a0c2-5e3f-4a6b-9c8d-1f2e3a4b5c70");

    public const int Ipv4Len = 4;
    public const int MacLen = 32;
    public const int PcIpPacketLen = 7 + ChallengeProtocol.PcIdLen + Ipv4Len + MacLen;     // 59
    public const int PhoneIpPacketLen = 9 + ChallengeProtocol.PcIdLen + Ipv4Len + MacLen;  // 61
    public const int PcStatePacketLen = 9 + ChallengeProtocol.PcIdLen + 1 + MacLen;        // 58

    public const byte PcStateUnknown = 0;
    public const byte PcStateUnlocked = 1;
    public const byte PcStateLocked = 2;

    static readonly byte[] PcIpLabel = Encoding.ASCII.GetBytes("BTP1-IP");
    static readonly byte[] PhoneIpLabel = Encoding.ASCII.GetBytes("BTP1-PHIP");
    static readonly byte[] PcStateLabel = Encoding.ASCII.GetBytes("BTP1-PCST");
    static readonly byte[] UnbindLabel = Encoding.ASCII.GetBytes("BTP1-UNBD");

    static readonly string[] VirtualAdapterKeywords =
    [
        "vmware", "virtualbox", "vbox", "hyper-v", "vethernet",
        "tap-", "tun", "wireguard", "clash", "tailscale",
        "zerotier", "mihomo", "sing-box", "npcap", "wsl", "loopback"
    ];

    public static byte[] BuildPcIpPacket(byte[] hmacKey, ReadOnlySpan<byte> pcId, IPAddress ipv4) =>
        BuildPacket(PcIpLabel, hmacKey, pcId, ipv4);

    public static bool TryParsePcIpPacket(
        ReadOnlySpan<byte> packet, byte[] hmacKey, ReadOnlySpan<byte> expectedPcId, out IPAddress? ipv4) =>
        TryParsePacket(packet, PcIpLabel, hmacKey, expectedPcId, out ipv4);

    public static byte[] BuildPhoneIpPacket(byte[] hmacKey, ReadOnlySpan<byte> pcId, IPAddress ipv4) =>
        BuildPacket(PhoneIpLabel, hmacKey, pcId, ipv4);

    public static bool TryParsePhoneIpPacket(
        ReadOnlySpan<byte> packet, byte[] hmacKey, ReadOnlySpan<byte> expectedPcId, out IPAddress? ipv4) =>
        TryParsePacket(packet, PhoneIpLabel, hmacKey, expectedPcId, out ipv4);

    public static byte[] BuildPcState(byte[] key, byte[] pcId, byte state)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(pcId);
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));

        var signedLen = PcStateLabel.Length + ChallengeProtocol.PcIdLen + 1; // 26
        var pkt = new byte[signedLen + MacLen]; // 58
        PcStateLabel.CopyTo(pkt, 0);
        pcId.CopyTo(pkt.AsSpan(PcStateLabel.Length, ChallengeProtocol.PcIdLen));
        pkt[PcStateLabel.Length + ChallengeProtocol.PcIdLen] = state;
        HMACSHA256.HashData(key, pkt.AsSpan(0, signedLen)).CopyTo(pkt, signedLen);
        return pkt;
    }

    public static bool TryParseAndVerifyPcState(
        ReadOnlySpan<byte> data, byte[] key, byte[] expectedPcId, out byte state)
    {
        state = PcStateUnknown;
        if (key is null || key.Length != ChallengeProtocol.KeyLen) return false;
        if (expectedPcId is null || expectedPcId.Length != ChallengeProtocol.PcIdLen) return false;

        var signedLen = PcStateLabel.Length + ChallengeProtocol.PcIdLen + 1; // 26
        if (data.Length != signedLen + MacLen) return false;
        if (!data[..PcStateLabel.Length].SequenceEqual(PcStateLabel)) return false;
        if (!CryptographicOperations.FixedTimeEquals(data.Slice(PcStateLabel.Length, ChallengeProtocol.PcIdLen), expectedPcId))
            return false;

        var expectedMac = HMACSHA256.HashData(key, data[..signedLen]);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, data.Slice(signedLen, MacLen)))
            return false;

        state = data[PcStateLabel.Length + ChallengeProtocol.PcIdLen];
        return true;
    }

    /// <summary>构造解绑通知帧: "BTP1-UNBD"(9) | revokedPcId(16) | machineNameUtf8(&lt;=32B)。</summary>
    public static byte[] BuildUnbindNotice(ReadOnlySpan<byte> revokedPcId, string? machineName)
    {
        if (revokedPcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(revokedPcId));
        var nameBytes = string.IsNullOrWhiteSpace(machineName) ? [] : Encoding.UTF8.GetBytes(machineName.Trim());
        if (nameBytes.Length > 32)
        {
            int len = 32;
            while (len > 0 && (nameBytes[len] & 0xC0) == 0x80) len--;
            nameBytes = nameBytes[..len];
        }
        var pkt = new byte[UnbindLabel.Length + ChallengeProtocol.PcIdLen + nameBytes.Length];
        UnbindLabel.CopyTo(pkt, 0);
        revokedPcId.CopyTo(pkt.AsSpan(UnbindLabel.Length, ChallengeProtocol.PcIdLen));
        if (nameBytes.Length > 0) nameBytes.CopyTo(pkt, UnbindLabel.Length + ChallengeProtocol.PcIdLen);
        return pkt;
    }

    public static bool TryParseUnbindNotice(ReadOnlySpan<byte> data, out byte[] revokedPcId, out string machineName)
    {
        revokedPcId = [];
        machineName = "";
        var minLen = UnbindLabel.Length + ChallengeProtocol.PcIdLen;
        if (data.Length < minLen || data.Length > minLen + 32) return false;
        if (!data[..UnbindLabel.Length].SequenceEqual(UnbindLabel)) return false;
        revokedPcId = data.Slice(UnbindLabel.Length, ChallengeProtocol.PcIdLen).ToArray();
        if (data.Length > minLen)
            machineName = Encoding.UTF8.GetString(data[minLen..]).Trim();
        return true;
    }

    static byte[] BuildPacket(ReadOnlySpan<byte> label, byte[] hmacKey, ReadOnlySpan<byte> pcId, IPAddress ipv4)
    {
        ArgumentNullException.ThrowIfNull(hmacKey);
        ArgumentNullException.ThrowIfNull(ipv4);
        if (hmacKey.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"hmacKey 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(hmacKey));
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));

        var addr = ipv4.IsIPv4MappedToIPv6 ? ipv4.MapToIPv4() : ipv4;
        if (addr.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("仅支持 IPv4 地址", nameof(ipv4));

        var signedLen = label.Length + ChallengeProtocol.PcIdLen + Ipv4Len;
        var pkt = new byte[signedLen + MacLen];
        label.CopyTo(pkt);
        pcId.CopyTo(pkt.AsSpan(label.Length, ChallengeProtocol.PcIdLen));
        addr.TryWriteBytes(pkt.AsSpan(label.Length + ChallengeProtocol.PcIdLen, Ipv4Len), out _);
        HMACSHA256.HashData(hmacKey, pkt.AsSpan(0, signedLen)).CopyTo(pkt, signedLen);
        return pkt;
    }

    static bool TryParsePacket(
        ReadOnlySpan<byte> packet,
        ReadOnlySpan<byte> label,
        byte[] hmacKey,
        ReadOnlySpan<byte> expectedPcId,
        out IPAddress? ipv4)
    {
        ipv4 = null;
        if (hmacKey is null || hmacKey.Length != ChallengeProtocol.KeyLen) return false;
        if (expectedPcId.Length != ChallengeProtocol.PcIdLen) return false;

        var signedLen = label.Length + ChallengeProtocol.PcIdLen + Ipv4Len;
        if (packet.Length != signedLen + MacLen) return false;
        if (!packet[..label.Length].SequenceEqual(label)) return false;
        if (!CryptographicOperations.FixedTimeEquals(packet.Slice(label.Length, ChallengeProtocol.PcIdLen), expectedPcId))
            return false;

        var expectedMac = HMACSHA256.HashData(hmacKey, packet[..signedLen]);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, packet.Slice(signedLen, MacLen)))
            return false;

        ipv4 = new IPAddress(packet.Slice(label.Length + ChallengeProtocol.PcIdLen, Ipv4Len));
        return true;
    }

    /// <summary>选择本机最适合局域网直连的 IPv4 地址（优先有默认网关的物理网卡，跳过 198.18.* TUN、169.254.* 与虚拟网卡）。</summary>
    public static IPAddress? GetBestLanIPv4()
    {
        try
        {
            IPAddress? best = null;
            int bestScore = int.MinValue;

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                var nicText = $"{nic.Name} {nic.Description}".ToLowerInvariant();
                if (VirtualAdapterKeywords.Any(k => nicText.Contains(k, StringComparison.Ordinal)))
                    continue;

                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }

                bool hasGateway = props.GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !IPAddress.IsLoopback(g.Address) &&
                    !g.Address.Equals(IPAddress.Any));

                foreach (var uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    var b = uni.Address.GetAddressBytes();
                    if (b.Length != 4) continue;

                    // 跳过回环 127.*, 链路本地 169.254.*, TUN/基准测试 198.18-19.*, 0.0.0.0
                    if (b[0] == 0 || b[0] == 127) continue;
                    if (b[0] == 169 && b[1] == 254) continue;
                    if (b[0] == 198 && (b[1] == 18 || b[1] == 19)) continue;

                    int score = 0;
                    if (hasGateway) score += 100;
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Ethernet) score += 30;
                    else if (nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) score += 25;

                    bool isRfc1918 = b[0] == 10
                        || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                        || (b[0] == 192 && b[1] == 168);
                    if (isRfc1918) score += 20;

                    if (score > bestScore)
                    {
                        bestScore = score;
                        best = uni.Address;
                    }
                }
            }
            return best;
        }
        catch
        {
            return null;
        }
    }
}
