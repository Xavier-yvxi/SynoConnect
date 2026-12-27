using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

public class ChallengeTests
{
    static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    static byte[] Rand(int n) => RandomNumberGenerator.GetBytes(n);
    readonly byte[] key = Rand(32), pcId = Rand(16);
    ChallengeVerifier V() => new(key, pcId);

    [Fact]
    public void Valid_response_ok()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, true)!;
        Assert.Equal(VerifyResult.Ok, v.Verify(ch, r, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Replay_rejected()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, true)!;
        Assert.Equal(VerifyResult.Ok, v.Verify(ch, r, T0.AddSeconds(1), true));
        Assert.Equal(VerifyResult.UnknownChallenge, v.Verify(ch, r, T0.AddSeconds(2), true));
    }

    [Fact]
    public void Expired_rejected()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, true)!;
        Assert.Equal(VerifyResult.Expired, v.Verify(ch, r, T0.AddSeconds(5.1), true));
    }

    [Fact]
    public void Wrong_key_rejected()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(Rand(32), pcId, ch.Bytes, true)!;
        Assert.Equal(VerifyResult.BadMac, v.Verify(ch, r, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Wrong_pcId_rejected()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, Rand(16), ch.Bytes, true)!;
        Assert.Equal(VerifyResult.BadMac, v.Verify(ch, r, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Response_for_other_challenge_rejected()
    {
        var v = V(); var ch1 = v.Issue(T0); var ch2 = v.Issue(T0);
        var r2 = ChallengeProtocol.Respond(key, pcId, ch2.Bytes, true)!;
        Assert.Equal(VerifyResult.BadMac, v.Verify(ch1, r2, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Flag_tampering_rejected()
    {
        var v = V(); var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, false)!;
        r[1] |= ChallengeProtocol.FlagUnlocked; // 伪造"已解锁"
        Assert.Equal(VerifyResult.BadMac, v.Verify(ch, r, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Locked_phone_rejected_when_required_but_ok_otherwise()
    {
        var v = V();
        var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, false)!;
        Assert.Equal(VerifyResult.PhoneLocked, v.Verify(ch, r, T0.AddSeconds(1), true));
        var ch2 = v.Issue(T0);
        var r2 = ChallengeProtocol.Respond(key, pcId, ch2.Bytes, false)!;
        Assert.Equal(VerifyResult.Ok, v.Verify(ch2, r2, T0.AddSeconds(1), false));
    }

    [Fact]
    public void Bad_format_rejected_and_responder_ignores_garbage()
    {
        var v = V(); var ch = v.Issue(T0);
        Assert.Equal(VerifyResult.BadFormat, v.Verify(ch, new byte[5], T0.AddSeconds(1), true));
        Assert.Null(ChallengeProtocol.Respond(key, pcId, new byte[10], true));
    }

    [Fact]
    public void Known_vector_is_stable()
    {
        // 固定输入,供 Android 端对照实现
        var k = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var id = Enumerable.Range(100, 16).Select(i => (byte)i).ToArray();
        var challenge = new byte[25]; challenge[0] = 1;
        for (int i = 1; i < 25; i++) challenge[i] = (byte)(i * 3);
        var r = ChallengeProtocol.Respond(k, id, challenge, true)!;
        Assert.Equal(34, r.Length);
        Assert.Equal(1, r[0]); Assert.Equal(1, r[1]);
        // 独立计算 HMAC 对照
        var msg = System.Text.Encoding.ASCII.GetBytes("BTP1-RESP").Concat(id).Concat(challenge).Append((byte)1).ToArray();
        Assert.Equal(Convert.ToHexString(HMACSHA256.HashData(k, msg)), Convert.ToHexString(r.AsSpan(2)));
    }

    [Fact]
    public void Verifier_clones_key_and_pcId_so_caller_zeroing_does_not_corrupt()
    {
        var kOrig = Rand(32);
        var idOrig = Rand(16);
        var kArg = (byte[])kOrig.Clone();
        var idArg = (byte[])idOrig.Clone();

        using var v = new ChallengeVerifier(kArg, idArg);
        CryptographicOperations.ZeroMemory(kArg);
        CryptographicOperations.ZeroMemory(idArg);

        var ch = v.Issue(T0);
        var validResp = ChallengeProtocol.Respond(kOrig, idOrig, ch.Bytes, true)!;
        Assert.Equal(VerifyResult.Ok, v.Verify(ch, validResp, T0.AddSeconds(1), true));

        var ch2 = v.Issue(T0);
        var zeroKeyResp = ChallengeProtocol.Respond(new byte[32], new byte[16], ch2.Bytes, true)!;
        Assert.Equal(VerifyResult.BadMac, v.Verify(ch2, zeroKeyResp, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Verifier_dispose_blocks_subsequent_calls_and_is_idempotent()
    {
        var v = new ChallengeVerifier(key, pcId);
        var ch = v.Issue(T0);
        var r = ChallengeProtocol.Respond(key, pcId, ch.Bytes, true)!;
        v.Dispose();
        v.Dispose();

        Assert.Throws<ObjectDisposedException>(() => v.Issue(T0));
        Assert.Throws<ObjectDisposedException>(() => v.Verify(ch, r, T0.AddSeconds(1), true));
    }

    [Fact]
    public void Verifier_validates_nulls_and_validity()
    {
        Assert.Throws<ArgumentNullException>(() => new ChallengeVerifier(null!, pcId));
        Assert.Throws<ArgumentNullException>(() => new ChallengeVerifier(key, null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChallengeVerifier(key, pcId, TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChallengeVerifier(key, pcId, TimeSpan.FromSeconds(-1)));

        using var v = new ChallengeVerifier(key, pcId);
        var ch = v.Issue(T0);
        Assert.Equal(VerifyResult.UnknownChallenge, v.Verify(null!, Array.Empty<byte>(), T0, false));
        Assert.Equal(VerifyResult.BadFormat, v.Verify(ch, null!, T0, false));
        Assert.Equal(VerifyResult.UnknownChallenge, v.Verify(ch, new byte[34], T0, false)); // 已作废

        Assert.Throws<ArgumentNullException>(() => ChallengeProtocol.Respond(null!, pcId, ch.Bytes, true));
        Assert.Throws<ArgumentNullException>(() => ChallengeProtocol.Respond(key, null!, ch.Bytes, true));
        Assert.Null(ChallengeProtocol.Respond(key, pcId, null!, true));
    }
}

public class IpcTests
{
    static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    readonly byte[] key = RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void Roundtrip()
    {
        var f = IpcCodec.Encode(key, IpcType.DeviceNear, 7, T0, new byte[] { 1, 2, 3 });
        Assert.Equal(IpcError.None, IpcCodec.Decode(key, f, out var m));
        Assert.Equal(IpcType.DeviceNear, m!.Type);
        Assert.Equal(7u, m.Seq);
        Assert.Equal(T0, m.Timestamp);
        Assert.Equal(new byte[] { 1, 2, 3 }, m.Payload);
    }

    [Fact]
    public void Empty_payload_ok()
    {
        var f = IpcCodec.Encode(key, IpcType.Heartbeat, 1, T0, ReadOnlySpan<byte>.Empty);
        Assert.Equal(IpcError.None, IpcCodec.Decode(key, f, out _));
    }

    [Fact]
    public void Tamper_any_byte_rejected()
    {
        var f = IpcCodec.Encode(key, IpcType.DeviceNear, 1, T0, new byte[] { 9, 9 });
        for (int i = 0; i < f.Length; i++)
        {
            var g = (byte[])f.Clone(); g[i] ^= 0x01;
            Assert.NotEqual(IpcError.None, IpcCodec.Decode(key, g, out _));
        }
    }

    [Fact]
    public void Wrong_key_rejected()
    {
        var f = IpcCodec.Encode(key, IpcType.DeviceNear, 1, T0, ReadOnlySpan<byte>.Empty);
        Assert.Equal(IpcError.BadMac, IpcCodec.Decode(RandomNumberGenerator.GetBytes(32), f, out _));
    }

    [Fact]
    public void Truncated_rejected()
    {
        var f = IpcCodec.Encode(key, IpcType.DeviceNear, 1, T0, new byte[4]);
        Assert.Equal(IpcError.BadLength, IpcCodec.Decode(key, f.AsSpan(0, f.Length - 1), out _));
        Assert.Equal(IpcError.BadLength, IpcCodec.Decode(key, new byte[3], out _));
    }

    [Fact]
    public void Oversize_payload_cannot_be_encoded()
    {
        Assert.Throws<ArgumentException>(() => IpcCodec.Encode(key, IpcType.Status, 1, T0, new byte[1025]));
    }

    [Fact]
    public void Replay_guard()
    {
        var g = new IpcReplayGuard();
        IpcMessage M(uint seq, double dt) => new(IpcType.Heartbeat, seq, T0.AddSeconds(dt), Array.Empty<byte>());
        Assert.Equal(IpcError.None, g.Check(M(1, 0), T0));
        Assert.Equal(IpcError.Replay, g.Check(M(1, 0), T0));        // 重放
        Assert.Equal(IpcError.Replay, g.Check(M(0, 0), T0));        // 回退
        Assert.Equal(IpcError.None, g.Check(M(5, 1), T0.AddSeconds(1)));
        Assert.Equal(IpcError.Stale, g.Check(M(6, 0), T0.AddSeconds(10))); // 过期
        Assert.Equal(IpcError.Stale, g.Check(M(7, 20), T0));        // 未来时间过远
        Assert.Throws<ArgumentOutOfRangeException>(() => new IpcReplayGuard(TimeSpan.FromSeconds(-1)));
    }

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(long.MinValue)]
    [InlineData(253402300800000L)]   // DateTimeOffset.MaxValue + 1ms
    [InlineData(-62135596800001L)]   // DateTimeOffset.MinValue - 1ms
    public void Out_of_range_unix_ms_returns_error_without_throwing(long badUnixMs)
    {
        var buf = new byte[IpcCodec.HeaderLen + IpcCodec.MacLen];
        buf[0] = IpcCodec.Version;
        buf[1] = (byte)IpcType.Heartbeat;
        Wire.WriteU32(buf.AsSpan(2, 4), 1u);
        Wire.WriteU64(buf.AsSpan(6, 8), unchecked((ulong)badUnixMs));
        HMACSHA256.HashData(key, buf.AsSpan(0, IpcCodec.HeaderLen)).CopyTo(buf, IpcCodec.HeaderLen);

        var err = IpcCodec.Decode(key, buf, out var msg);
        Assert.Equal(IpcError.Stale, err);
        Assert.Null(msg);
    }

    [Fact]
    public void Unknown_ipc_type_returns_error()
    {
        var buf = new byte[IpcCodec.HeaderLen + IpcCodec.MacLen];
        buf[0] = IpcCodec.Version;
        buf[1] = 99;
        Wire.WriteU32(buf.AsSpan(2, 4), 1u);
        Wire.WriteU64(buf.AsSpan(6, 8), unchecked((ulong)Wire.UnixMs(T0)));
        HMACSHA256.HashData(key, buf.AsSpan(0, IpcCodec.HeaderLen)).CopyTo(buf, IpcCodec.HeaderLen);

        Assert.Equal(IpcError.BadVersion, IpcCodec.Decode(key, buf, out var msg));
        Assert.Null(msg);
    }
}
