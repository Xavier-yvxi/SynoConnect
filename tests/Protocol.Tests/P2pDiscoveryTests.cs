using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class P2pDiscoveryTests
{
    static (byte[] PcId, byte[] Key) NewPair() =>
        (RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen), RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen));

    [Fact]
    public void WireFormat_MatchesCrossPlatformSpec()
    {
        var pcId = Enumerable.Range(10, 16).Select(i => (byte)i).ToArray();
        var key = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
        var nonce = Enumerable.Range(200, 16).Select(i => (byte)i).ToArray();
        var ts = new DateTimeOffset(2026, 12, 14, 13, 30, 0, TimeSpan.Zero);
        long tsMs = ts.ToUnixTimeMilliseconds();
        const ushort port = 47821; // 0xBACD

        // Request: 81B = "BTP1-DISC"(9) | pcId(16) | nonce(16) | ts(8 BE) | pcMac(32)
        var req = P2pDiscovery.BuildRequest(key, pcId, nonce, ts);
        Assert.Equal(81, req.Length);
        Assert.Equal("BTP1-DISC", Encoding.ASCII.GetString(req, 0, 9));
        Assert.Equal(pcId, req[9..25]);
        Assert.Equal(nonce, req[25..41]);
        Assert.Equal(tsMs, unchecked((long)Wire.ReadU64(req.AsSpan(41, 8))));

        // 独立计算 pcMac 对照(与 Android 端一致)
        var tsBe = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(tsBe, tsMs);
        var reqSigned = Encoding.ASCII.GetBytes("BTP1-DISC")
            .Concat(pcId)
            .Concat(nonce)
            .Concat(tsBe)
            .ToArray();
        Assert.Equal(49, reqSigned.Length);
        Assert.Equal(HMACSHA256.HashData(key, reqSigned), req[49..81]);

        Assert.True(P2pDiscovery.TryParseRequest(req, out var parsedPcId, out var parsedNonce, out var parsedTs));
        Assert.Equal(pcId, parsedPcId);
        Assert.Equal(nonce, parsedNonce);
        Assert.Equal(tsMs, parsedTs);

        Assert.True(P2pDiscovery.TryParseAndVerifyRequest(req, pcId, data => HMACSHA256.HashData(key, data), out var verifiedNonce));
        Assert.Equal(nonce, verifiedNonce);

        // Response: 43B = "BTP1-HERE"(9) | port(2 BE) | mac(32)
        var resp = P2pDiscovery.BuildResponse(key, pcId, nonce, port);
        Assert.Equal(43, resp.Length);
        Assert.Equal("BTP1-HERE", Encoding.ASCII.GetString(resp, 0, 9));
        Assert.Equal(port, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(9, 2)));

        var macInput = Encoding.ASCII.GetBytes("BTP1-HERE")
            .Concat(pcId)
            .Concat(nonce)
            .Concat(new byte[] { (byte)(port >> 8), (byte)(port & 0xFF) })
            .ToArray();
        var expectedMac = HMACSHA256.HashData(key, macInput);
        Assert.Equal(expectedMac, resp[11..43]);
    }

    [Fact]
    public void TryParseAndVerifyRequest_RejectsTamperedPcMacTsNonceAndWrongPcIdOrLength()
    {
        var (pcId, key) = NewPair();
        var (otherPcId, otherKey) = NewPair();
        var nonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);
        var req = P2pDiscovery.BuildRequest(key, pcId, nonce, DateTimeOffset.UtcNow);
        byte[] Hmac(byte[] data) => HMACSHA256.HashData(key, data);

        // 篡改 pcMac
        var badMac = (byte[])req.Clone();
        badMac[^1] ^= 0x01;
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(badMac, pcId, Hmac, out _));

        // 篡改 ts
        var badTs = (byte[])req.Clone();
        badTs[45] ^= 0x01;
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(badTs, pcId, Hmac, out _));

        // 篡改 nonce
        var badNonce = (byte[])req.Clone();
        badNonce[30] ^= 0x01;
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(badNonce, pcId, Hmac, out _));

        // pcId 不匹配
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req, otherPcId, Hmac, out _));

        // 密钥不匹配
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req, pcId, data => HMACSHA256.HashData(otherKey, data), out _));

        // 长度不符(旧版 41B / 73B / 80B / 82B)
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req.AsSpan(0, 41), pcId, Hmac, out _));
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req.AsSpan(0, 73), pcId, Hmac, out _));
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req.AsSpan(0, 80), pcId, Hmac, out _));
        Assert.False(P2pDiscovery.TryParseAndVerifyRequest(req.Concat(new byte[] { 0 }).ToArray(), pcId, Hmac, out _));
    }

    [Fact]
    public async Task Discover_LoopbackValidResponder_ReturnsLoopbackIp()
    {
        var (pcId, key) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            Assert.True(P2pDiscovery.TryParseAndVerifyRequest(rx.Buffer, pcId, data => HMACSHA256.HashData(key, data), out var rxNonce));
            var reply = P2pDiscovery.BuildResponse(key, pcId, rxNonce, (ushort)port);
            await server.SendAsync(reply, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromSeconds(2), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Equal("127.0.0.1", ip);
    }

    [Fact]
    public async Task Discover_WrongKey_RejectedAndTimesOut()
    {
        var (pcId, key) = NewPair();
        var wrongKey = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            // 服务端用 wrongKey 验证 pcMac 也会失败;即使强行回复 wrongKey 签名的 HERE 也会被 PC 拒绝
            Assert.False(P2pDiscovery.TryParseAndVerifyRequest(rx.Buffer, pcId, data => HMACSHA256.HashData(wrongKey, data), out _));
            Assert.True(P2pDiscovery.TryParseRequest(rx.Buffer, out var rxPcId, out var rxNonce, out _));
            var reply = P2pDiscovery.BuildResponse(wrongKey, rxPcId, rxNonce, (ushort)port);
            await server.SendAsync(reply, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromMilliseconds(250), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Null(ip);
    }

    [Fact]
    public async Task Discover_WrongNonce_RejectedAndTimesOut()
    {
        var (pcId, key) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            Assert.True(P2pDiscovery.TryParseAndVerifyRequest(rx.Buffer, pcId, data => HMACSHA256.HashData(key, data), out _));
            var badNonce = RandomNumberGenerator.GetBytes(P2pDiscovery.NonceLen);
            var reply = P2pDiscovery.BuildResponse(key, pcId, badNonce, (ushort)port);
            await server.SendAsync(reply, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromMilliseconds(250), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Null(ip);
    }

    [Fact]
    public async Task Discover_WrongPcId_RejectedAndTimesOut()
    {
        var (pcId, key) = NewPair();
        var wrongPcId = RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen);
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            Assert.True(P2pDiscovery.TryParseRequest(rx.Buffer, out _, out var rxNonce, out _));
            var reply = P2pDiscovery.BuildResponse(key, wrongPcId, rxNonce, (ushort)port);
            await server.SendAsync(reply, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromMilliseconds(250), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Null(ip);
    }

    [Fact]
    public async Task Discover_WrongPortInResponse_RejectedAndTimesOut()
    {
        var (pcId, key) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
        var wrongPort = (ushort)(port == 65535 ? 65534 : port + 1);

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            Assert.True(P2pDiscovery.TryParseAndVerifyRequest(rx.Buffer, pcId, data => HMACSHA256.HashData(key, data), out var rxNonce));
            var reply = P2pDiscovery.BuildResponse(key, pcId, rxNonce, wrongPort);
            await server.SendAsync(reply, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromMilliseconds(250), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Null(ip);
    }

    [Fact]
    public async Task Discover_IgnoresSpoofedPacketsAndAcceptsValidReply()
    {
        var (pcId, key) = NewPair();
        var wrongKey = RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen);
        var ct = TestContext.Current.CancellationToken;
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;

        var responderTask = Task.Run(async () =>
        {
            var rx = await server.ReceiveAsync(ct);
            Assert.True(P2pDiscovery.TryParseAndVerifyRequest(rx.Buffer, pcId, data => HMACSHA256.HashData(key, data), out var rxNonce));

            // 先发垃圾包与伪造 MAC 包, 再发合法包
            await server.SendAsync(new byte[] { 1, 2, 3 }, rx.RemoteEndPoint, ct);
            var spoof = P2pDiscovery.BuildResponse(wrongKey, pcId, rxNonce, (ushort)port);
            await server.SendAsync(spoof, rx.RemoteEndPoint, ct);

            var valid = P2pDiscovery.BuildResponse(key, pcId, rxNonce, (ushort)port);
            await server.SendAsync(valid, rx.RemoteEndPoint, ct);
        }, ct);

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromSeconds(2), ct, IPAddress.Loopback);
        await responderTask;

        Assert.Equal("127.0.0.1", ip);
    }

    [Fact]
    public async Task Discover_NoResponder_TimeoutReturnsNull()
    {
        var (pcId, key) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        using var silent = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)silent.Client.LocalEndPoint!).Port;

        var ip = await P2pDiscovery.DiscoverAsync(pcId, key, port, TimeSpan.FromMilliseconds(150), ct, IPAddress.Loopback);
        Assert.Null(ip);
    }

    [Fact]
    public async Task Discover_ValidatesArguments()
    {
        var (pcId, key) = NewPair();
        var ct = TestContext.Current.CancellationToken;

        await Assert.ThrowsAsync<ArgumentNullException>(() => P2pDiscovery.DiscoverAsync(null!, key, 47821, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentNullException>(() => P2pDiscovery.DiscoverAsync(pcId, null!, 47821, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => P2pDiscovery.DiscoverAsync(new byte[8], key, 47821, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => P2pDiscovery.DiscoverAsync(pcId, new byte[16], 47821, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => P2pDiscovery.DiscoverAsync(pcId, key, 0, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => P2pDiscovery.DiscoverAsync(pcId, key, 65536, TimeSpan.FromSeconds(1), ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => P2pDiscovery.DiscoverAsync(pcId, key, 47821, TimeSpan.Zero, ct));
    }
}
