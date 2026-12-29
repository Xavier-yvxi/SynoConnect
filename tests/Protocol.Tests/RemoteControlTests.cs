using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class RemoteControlTests
{
    [Fact]
    public async Task BleExchange_DispatchesOnceAndRejectsStaleOrCancelledRequests()
    {
        var (key, id) = NewPair();
        var calls = 0;
        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, id, command =>
        {
            calls++;
            Assert.Equal(RemoteCommand.LockNow, command);
            return new RemoteStatusSnapshot("Present", true, "ble", null, 0, true, "ok");
        });
        byte[] request = [];
        var result = await host.ExchangeBleAsync(hello =>
        {
            request = RemoteControlProtocol.BuildCommandRequest(key, id, hello[..25], RemoteCommand.LockNow);
            return Task.FromResult(request);
        }, CancellationToken.None);
        Assert.NotNull(result);
        Assert.Null(await host.ExchangeBleAsync(_ => Task.FromResult(request), CancellationToken.None));
        await Assert.ThrowsAsync<OperationCanceledException>(() => host.ExchangeBleAsync(
            hello => Task.FromResult(RemoteControlProtocol.BuildCommandRequest(key, id, hello[..25], RemoteCommand.LockNow)),
            new CancellationToken(true)));
        Assert.Equal(1, calls);
    }

    static (byte[] Key, byte[] PcId) NewPair() =>
        (RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen), RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen));

    [Fact]
    public void WireFormat_KnownVectors_AllThreeMacsAndCamelCaseJson_MatchSpec()
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var pcId = Enumerable.Range(50, 16).Select(i => (byte)i).ToArray();
        var challenge = new byte[RemoteControlProtocol.ChallengeLen];
        challenge[0] = RemoteControlProtocol.Version;
        for (int i = 1; i < challenge.Length; i++) challenge[i] = (byte)(i * 7);

        // Step 1: 57B ServerHello = challenge(25) | HMAC(key, "BTP1-SRV" | pcId(16) | challenge(25))
        var hello = RemoteControlProtocol.BuildServerHello(key, pcId, challenge);
        Assert.Equal(57, hello.Length);
        Assert.Equal(challenge, hello[..25]);
        var srvInput = Encoding.ASCII.GetBytes("BTP1-SRV").Concat(pcId).Concat(challenge).ToArray();
        Assert.Equal(49, srvInput.Length);
        Assert.Equal(HMACSHA256.HashData(key, srvInput), hello[25..57]);

        // Step 2: 33B CommandRequest = cmd(1) | HMAC(key, "BTP1-CMD" | cmd(1) | pcId(16) | challenge(25))
        var req = RemoteControlProtocol.BuildCommandRequest(key, pcId, challenge, RemoteCommand.LockNow);
        Assert.Equal(33, req.Length);
        Assert.Equal((byte)RemoteCommand.LockNow, req[0]);
        var cmdInput = Encoding.ASCII.GetBytes("BTP1-CMD")
            .Append((byte)RemoteCommand.LockNow)
            .Concat(pcId)
            .Concat(challenge)
            .ToArray();
        Assert.Equal(50, cmdInput.Length);
        Assert.Equal(HMACSHA256.HashData(key, cmdInput), req[1..33]);

        // Step 3: 4B BE jsonLen | jsonBytes | HMAC(key, "BTP1-SRVR" | pcId(16) | challenge(25) | cmd(1) | jsonLen(4 BE) | jsonBytes)
        var snap = new RemoteStatusSnapshot("Present", false, "ble", -62, 900, true, "ok");
        var json = JsonSerializer.Serialize(snap, RemoteControlProtocol.JsonOptions);
        Assert.Contains("\"state\":\"Present\"", json);
        Assert.Contains("\"locked\":false", json);
        Assert.Contains("\"source\":\"ble\"", json);
        Assert.Contains("\"rssi\":-62", json);
        Assert.Contains("\"keepAliveSeconds\":900", json);
        Assert.Contains("\"ok\":true", json);
        Assert.Contains("\"message\":\"ok\"", json);

        var jsonBytes = Encoding.UTF8.GetBytes(json);
        var frame = RemoteControlProtocol.BuildResponseFrame(key, pcId, challenge, RemoteCommand.LockNow, jsonBytes);
        Assert.Equal(4 + jsonBytes.Length + 32, frame.Length);
        Assert.Equal((uint)jsonBytes.Length, BinaryPrimitives.ReadUInt32BigEndian(frame.AsSpan(0, 4)));
        Assert.Equal(jsonBytes, frame[4..(4 + jsonBytes.Length)]);

        var lenBe = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lenBe, (uint)jsonBytes.Length);
        var respInput = Encoding.ASCII.GetBytes("BTP1-SRVR")
            .Concat(pcId)
            .Concat(challenge)
            .Append((byte)RemoteCommand.LockNow)
            .Concat(lenBe)
            .Concat(jsonBytes)
            .ToArray();
        Assert.Equal(HMACSHA256.HashData(key, respInput), frame[(4 + jsonBytes.Length)..]);
    }

    [Theory]
    [InlineData(RemoteCommand.Status)]
    [InlineData(RemoteCommand.LockNow)]
    [InlineData(RemoteCommand.KeepAlive15m)]
    [InlineData(RemoteCommand.UnlockOnce)]
    public async Task Execute_AllCommands_SucceedAndReturnSnapshot(RemoteCommand cmd)
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        RemoteCommand? received = null;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, c =>
        {
            received = c;
            return new RemoteStatusSnapshot("Present", c == RemoteCommand.LockNow, "hybrid", -58, c == RemoteCommand.KeepAlive15m ? 900 : 0, true, $"handled:{c}");
        });
        host.Start();
        host.Start(); // 幂等

        var snap = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, pcId, cmd, TimeSpan.FromSeconds(3), ct);
        Assert.Equal(cmd, received);
        Assert.True(snap.Ok);
        Assert.Equal("Present", snap.State);
        Assert.Equal(cmd == RemoteCommand.LockNow, snap.Locked);
        Assert.Equal("hybrid", snap.Source);
        Assert.Equal(-58, snap.Rssi);
        Assert.Equal(cmd == RemoteCommand.KeepAlive15m ? 900 : 0, snap.KeepAliveSeconds);
        Assert.Equal($"handled:{cmd}", snap.Message);
    }

    [Fact]
    public async Task Execute_WrongKeyOrWrongPcId_RejectedWithoutInvokingHandler()
    {
        var (key, pcId) = NewPair();
        var (otherKey, otherPcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        int calls = 0;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ =>
        {
            Interlocked.Increment(ref calls);
            return new RemoteStatusSnapshot("Present", false, "ble", null, 0, true, null);
        });
        host.Start();

        var r1 = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, otherKey, pcId, RemoteCommand.LockNow, TimeSpan.FromSeconds(2), ct);
        var r2 = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, otherPcId, RemoteCommand.LockNow, TimeSpan.FromSeconds(2), ct);

        Assert.False(r1.Ok);
        Assert.False(r2.Ok);
        Assert.Equal(0, Volatile.Read(ref calls));
    }

    [Fact]
    public async Task Execute_TamperedServerMac_ClientAbortsBeforeSigningCommand()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        int bytesFromClient = -1;

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var rogueServer = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            using var stream = client.GetStream();
            var ch = new byte[RemoteControlProtocol.ChallengeLen];
            ch[0] = RemoteControlProtocol.Version;
            RandomNumberGenerator.Fill(ch.AsSpan(1, 16));
            var hello = RemoteControlProtocol.BuildServerHello(key, pcId, ch);
            hello[^1] ^= 0x01; // 篡改 serverMac 1 bit
            await stream.WriteAsync(hello, ct);
            await stream.FlushAsync(ct);

            var buf = new byte[64];
            bytesFromClient = await stream.ReadAsync(buf, ct);
        }, ct);

        try
        {
            var res = await RemoteControlClient.ExecuteAsync("127.0.0.1", port, key, pcId, RemoteCommand.LockNow, TimeSpan.FromSeconds(2), ct);
            await rogueServer;
            Assert.False(res.Ok);
            // 客户端必须在签名并发送指令前直接断开(服务端读到 0 字节 EOF)
            Assert.Equal(0, bytesFromClient);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task Execute_TamperedRespMacOrJson_ClientRejectsResponse()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;

        async Task<RemoteStatusSnapshot> RunWithTamper(bool tamperMac)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var serverTask = Task.Run(async () =>
            {
                using var client = await listener.AcceptTcpClientAsync(ct);
                using var stream = client.GetStream();
                var ch = new byte[RemoteControlProtocol.ChallengeLen];
                ch[0] = RemoteControlProtocol.Version;
                RandomNumberGenerator.Fill(ch.AsSpan(1, 16));
                var hello = RemoteControlProtocol.BuildServerHello(key, pcId, ch);
                await stream.WriteAsync(hello, ct);
                await stream.FlushAsync(ct);

                var req = new byte[RemoteControlProtocol.RequestLen];
                await TcpChallengeProtocol.ReadExactlyAsync(stream, req, ct);
                var cmd = (RemoteCommand)req[0];

                var snap = new RemoteStatusSnapshot("Present", false, "ble", -60, 0, true, "legit");
                var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(snap, RemoteControlProtocol.JsonOptions);
                var frame = RemoteControlProtocol.BuildResponseFrame(key, pcId, ch, cmd, jsonBytes);
                if (tamperMac)
                    frame[^1] ^= 0x01; // 篡改 respMac
                else
                    frame[4 + jsonBytes.Length - 2] ^= 0x01; // 篡改 JSON 内容

                await stream.WriteAsync(frame, ct);
                await stream.FlushAsync(ct);
            }, ct);

            try
            {
                var res = await RemoteControlClient.ExecuteAsync("127.0.0.1", port, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
                await serverTask;
                return res;
            }
            finally
            {
                listener.Stop();
            }
        }

        var rBadMac = await RunWithTamper(tamperMac: true);
        Assert.False(rBadMac.Ok);
        Assert.Contains("respMac", rBadMac.Message);

        var rBadJson = await RunWithTamper(tamperMac: false);
        Assert.False(rBadJson.Ok);
        Assert.Contains("respMac", rBadJson.Message);
    }

    [Fact]
    public async Task Execute_TamperedCmdMacOrInvalidCommandByte_RejectedWithoutInvokingHandler()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        int calls = 0;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ =>
        {
            Interlocked.Increment(ref calls);
            return new RemoteStatusSnapshot("Present", false, "ble", null, 0, true, null);
        });
        host.Start();

        // 1. 篡改 cmdMac 1 bit
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, host.Port, ct);
            using var s = tcp.GetStream();
            var hello = new byte[RemoteControlProtocol.ServerHelloLen];
            await TcpChallengeProtocol.ReadExactlyAsync(s, hello, ct);
            var ch = hello[..RemoteControlProtocol.ChallengeLen];
            Assert.True(CryptographicOperations.FixedTimeEquals(
                RemoteControlProtocol.ComputeServerHelloMac(key, pcId, ch),
                hello.AsSpan(RemoteControlProtocol.ChallengeLen)));

            var req = RemoteControlProtocol.BuildCommandRequest(key, pcId, ch, RemoteCommand.Status);
            req[5] ^= 0x01;
            await s.WriteAsync(req, ct);
            await s.FlushAsync(ct);
            var probe = new byte[1];
            Assert.Equal(0, await s.ReadAsync(probe, ct));
        }

        // 2. 非法 cmd 枚举值(99), 即使携带合法 HMAC 亦须拒绝
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, host.Port, ct);
            using var s = tcp.GetStream();
            var hello = new byte[RemoteControlProtocol.ServerHelloLen];
            await TcpChallengeProtocol.ReadExactlyAsync(s, hello, ct);
            var ch = hello[..RemoteControlProtocol.ChallengeLen];

            var macInput = Encoding.ASCII.GetBytes("BTP1-CMD").Append((byte)99).Concat(pcId).Concat(ch).ToArray();
            var req = new byte[RemoteControlProtocol.RequestLen];
            req[0] = 99;
            HMACSHA256.HashData(key, macInput).CopyTo(req, 1);
            await s.WriteAsync(req, ct);
            await s.FlushAsync(ct);
            var probe = new byte[1];
            Assert.Equal(0, await s.ReadAsync(probe, ct));
        }

        Assert.Equal(0, Volatile.Read(ref calls));
    }

    [Fact]
    public async Task Host_ExpiredChallenge_RejectedWithoutInvokingHandler()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        int calls = 0;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ =>
        {
            Interlocked.Increment(ref calls);
            return new RemoteStatusSnapshot("Present", false, "ble", null, 0, true, null);
        }, challengeValidity: TimeSpan.FromMilliseconds(150));
        host.Start();

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, host.Port, ct);
        using var s = tcp.GetStream();
        var hello = new byte[RemoteControlProtocol.ServerHelloLen];
        await TcpChallengeProtocol.ReadExactlyAsync(s, hello, ct);
        var ch = hello[..RemoteControlProtocol.ChallengeLen];

        await Task.Delay(260, ct);

        var req = RemoteControlProtocol.BuildCommandRequest(key, pcId, ch, RemoteCommand.Status);
        await s.WriteAsync(req, ct);
        await s.FlushAsync(ct);

        var probe = new byte[1];
        Assert.Equal(0, await s.ReadAsync(probe, ct));
        Assert.Equal(0, Volatile.Read(ref calls));
    }

    [Fact]
    public async Task Host_ClonesKey_CallerZeroingDoesNotCorruptOrAllowZeroKeyForge()
    {
        var (origKey, origPcId) = NewPair();
        var keyArg = (byte[])origKey.Clone();
        var pcIdArg = (byte[])origPcId.Clone();
        var ct = TestContext.Current.CancellationToken;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, keyArg, pcIdArg, _ =>
            new RemoteStatusSnapshot("Present", false, "p2p", null, 0, true, "ok"));
        CryptographicOperations.ZeroMemory(keyArg);
        CryptographicOperations.ZeroMemory(pcIdArg);
        host.Start();

        var ok = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, origKey, origPcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
        Assert.True(ok.Ok);

        var forged = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, new byte[32], new byte[16], RemoteCommand.LockNow, TimeSpan.FromSeconds(2), ct);
        Assert.False(forged.Ok);
    }

    [Fact]
    public async Task Host_OversizeMessageBounded_AndHandlerExceptionContained()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;
        int n = 0;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ =>
        {
            int call = Interlocked.Increment(ref n);
            if (call == 1) throw new InvalidOperationException("boom");
            return new RemoteStatusSnapshot("Away", true, "ble", -75, 0, true, new string('M', 8000));
        });
        host.Start();

        var r1 = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
        Assert.False(r1.Ok);

        var r2 = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
        Assert.True(r2.Ok);
        Assert.Equal("Away", r2.State);
        Assert.True(r2.Locked);
        Assert.NotNull(r2.Message);
        Assert.True(Encoding.UTF8.GetByteCount(r2.Message!) < RemoteControlProtocol.MaxResponseBytes);
    }

    [Fact]
    public async Task Host_ConcurrencyCap_DropsExcessAndRecovers()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;

        using var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ =>
            new RemoteStatusSnapshot("Present", false, "p2p", null, 0, true, "ok"));
        host.Start();

        // 占满 4 个并发连接槽位
        var holders = new List<TcpClient>();
        try
        {
            for (int i = 0; i < 4; i++)
            {
                var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, host.Port, ct);
                var hello = new byte[RemoteControlProtocol.ServerHelloLen];
                await TcpChallengeProtocol.ReadExactlyAsync(c.GetStream(), hello, ct);
                holders.Add(c);
            }

            // 第 5 个连接应被限流拒绝(不挂死)
            var overflow = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, pcId, RemoteCommand.Status, TimeSpan.FromMilliseconds(500), ct);
            Assert.False(overflow.Ok);
        }
        finally
        {
            foreach (var c in holders) c.Dispose();
        }

        // 释放槽位后立即恢复服务
        await Task.Delay(50, ct);
        var recovered = await RemoteControlClient.ExecuteAsync("127.0.0.1", host.Port, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
        Assert.True(recovered.Ok);
    }

    [Fact]
    public async Task Client_RejectsOversizeResponseHeader_AndValidatesArgs()
    {
        var (key, pcId) = NewPair();
        var ct = TestContext.Current.CancellationToken;

        // 构造恶意服务端: 发合法 57B ServerHello 后返回声明 5000B (>4096) 的响应长度头
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            using var stream = client.GetStream();
            var ch = new byte[RemoteControlProtocol.ChallengeLen];
            ch[0] = RemoteControlProtocol.Version;
            RandomNumberGenerator.Fill(ch.AsSpan(1, 16));
            var hello = RemoteControlProtocol.BuildServerHello(key, pcId, ch);
            await stream.WriteAsync(hello, ct);
            var req = new byte[RemoteControlProtocol.RequestLen];
            await TcpChallengeProtocol.ReadExactlyAsync(stream, req, ct);
            var badLen = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(badLen, 5000u);
            await stream.WriteAsync(badLen, ct);
            await stream.FlushAsync(ct);
        }, ct);

        try
        {
            var res = await RemoteControlClient.ExecuteAsync("127.0.0.1", port, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(2), ct);
            await serverTask;
            Assert.False(res.Ok);
        }
        finally
        {
            listener.Stop();
        }

        // 参数与 Dispose 校验
        Assert.Throws<ArgumentNullException>(() => new RemoteControlHost(IPAddress.Loopback, 0, null!, pcId, _ => new("Unknown", false, "", null, 0, true, null)));
        Assert.Throws<ArgumentException>(() => new RemoteControlHost(IPAddress.Loopback, 0, new byte[16], pcId, _ => new("Unknown", false, "", null, 0, true, null)));
        Assert.Throws<ArgumentException>(() => new RemoteControlHost(IPAddress.Loopback, 0, key, new byte[8], _ => new("Unknown", false, "", null, 0, true, null)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ => new("Unknown", false, "", null, 0, true, null), TimeSpan.Zero));

        var host = new RemoteControlHost(IPAddress.Loopback, 0, key, pcId, _ => new("Unknown", false, "", null, 0, true, null));
        host.Dispose();
        host.Dispose();
        Assert.Throws<ObjectDisposedException>(() => host.Start());

        await Assert.ThrowsAsync<ArgumentException>(() => RemoteControlClient.ExecuteAsync("127.0.0.1", 47822, key, pcId, (RemoteCommand)99, TimeSpan.FromSeconds(1), ct));
        var badHost = await RemoteControlClient.ExecuteAsync("", 47822, key, pcId, RemoteCommand.Status, TimeSpan.FromSeconds(1), ct);
        Assert.False(badHost.Ok);
    }
}
