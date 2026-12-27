using System.Security.Cryptography;

namespace BtProximity.Protocol;

public enum IpcType : byte { DeviceNear = 1, DeviceAway = 2, Status = 3, Heartbeat = 4 }
public enum IpcError { None, BadLength, BadVersion, BadMac, TooLarge, Stale, Replay }

public sealed record IpcMessage(IpcType Type, uint Seq, DateTimeOffset Timestamp, byte[] Payload);

/// <summary>IPC 帧编解码,见 docs/protocol.md §4。</summary>
public static class IpcCodec
{
    public const byte Version = 1;
    public const int HeaderLen = 16, MacLen = 32, MaxPayload = 1024;
    static readonly long MinUnixMs = DateTimeOffset.MinValue.ToUnixTimeMilliseconds();
    static readonly long MaxUnixMs = DateTimeOffset.MaxValue.ToUnixTimeMilliseconds();

    public static byte[] Encode(byte[] key, IpcType type, uint seq, DateTimeOffset ts, ReadOnlySpan<byte> payload)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != IpcKeyStore.KeyLen) throw new ArgumentException($"IPC 密钥长度必须为 {IpcKeyStore.KeyLen} 字节", nameof(key));
        if (!Enum.IsDefined(type)) throw new ArgumentException("无效的 IPC 消息类型", nameof(type));
        if (payload.Length > MaxPayload) throw new ArgumentException("payload 过大", nameof(payload));
        var buf = new byte[HeaderLen + payload.Length + MacLen];
        buf[0] = Version;
        buf[1] = (byte)type;
        Wire.WriteU32(buf.AsSpan(2, 4), seq);
        Wire.WriteU64(buf.AsSpan(6, 8), unchecked((ulong)Wire.UnixMs(ts)));
        buf[14] = (byte)(payload.Length >> 8);
        buf[15] = (byte)payload.Length;
        payload.CopyTo(buf.AsSpan(HeaderLen));
        HMACSHA256.HashData(key, buf.AsSpan(0, HeaderLen + payload.Length)).CopyTo(buf, HeaderLen + payload.Length);
        return buf;
    }

    /// <summary>只检查格式与 MAC,不检查时效与重放(见 <see cref="IpcReplayGuard"/>)。</summary>
    public static IpcError Decode(byte[] key, ReadOnlySpan<byte> frame, out IpcMessage? msg)
    {
        msg = null;
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != IpcKeyStore.KeyLen) throw new ArgumentException($"IPC 密钥长度必须为 {IpcKeyStore.KeyLen} 字节", nameof(key));
        if (frame.Length < HeaderLen + MacLen) return IpcError.BadLength;
        if (frame[0] != Version) return IpcError.BadVersion;
        int len = (frame[14] << 8) | frame[15];
        if (len > MaxPayload) return IpcError.TooLarge;
        if (frame.Length != HeaderLen + len + MacLen) return IpcError.BadLength;
        var mac = HMACSHA256.HashData(key, frame[..(HeaderLen + len)]);
        if (!CryptographicOperations.FixedTimeEquals(mac, frame[(HeaderLen + len)..])) return IpcError.BadMac;
        var type = (IpcType)frame[1];
        if (!Enum.IsDefined(type)) return IpcError.BadVersion;
        long unixMs = unchecked((long)Wire.ReadU64(frame.Slice(6, 8)));
        if (unixMs < MinUnixMs || unixMs > MaxUnixMs) return IpcError.Stale;
        DateTimeOffset ts;
        try
        {
            ts = DateTimeOffset.FromUnixTimeMilliseconds(unixMs);
        }
        catch (ArgumentOutOfRangeException)
        {
            return IpcError.Stale;
        }
        msg = new IpcMessage(type, Wire.ReadU32(frame.Slice(2, 4)), ts, frame.Slice(HeaderLen, len).ToArray());
        return IpcError.None;
    }
}

/// <summary>接收方防重放:时间窗口 ±5 秒,seq 严格递增。每个管道连接一个实例。</summary>
public sealed class IpcReplayGuard
{
    readonly TimeSpan _window;
    long _lastSeq = -1;

    public IpcReplayGuard(TimeSpan? window = null)
    {
        var w = window ?? TimeSpan.FromSeconds(5);
        if (w < TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window), "时间窗口不能为负");
        _window = w;
    }

    public IpcError Check(IpcMessage m, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(m);
        if ((now - m.Timestamp).Duration() > _window) return IpcError.Stale;
        if (m.Seq <= _lastSeq) return IpcError.Replay;
        _lastSeq = m.Seq;
        return IpcError.None;
    }
}
