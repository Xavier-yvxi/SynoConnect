using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class InterconnectNewOpsTests
{
    [Fact]
    public void DeviceNames_AreSpecificToTheIncomingMessage()
    {
        var options = InterconnectProtocol.JsonOptions;
        var first = JsonSerializer.Deserialize<PhoneNotificationItem>(
            """{"packageName":"example","deviceName":"A","title":"call"}""", options);
        var second = JsonSerializer.Deserialize<AckPcFileSavedMeta>(
            """{"fileId":"file","ok":true,"deviceName":"B"}""", options);
        var legacy = JsonSerializer.Deserialize<PhoneNotificationItem>(
            """{"packageName":"example","title":"call"}""", options);
        Assert.Equal("A", first!.DeviceName);
        Assert.Equal("B", second!.DeviceName);
        Assert.Null(legacy!.DeviceName);
    }

    static async Task<InterconnectResponse> SendRequestAsync(
        int port,
        byte[] key,
        byte[] pcId,
        InterconnectOp op,
        string? jsonMeta,
        byte[]? payload,
        CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, ct);
        using var stream = client.GetStream();

        var hello = new byte[InterconnectProtocol.ServerHelloLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, hello, ct);
        var challenge = hello[..InterconnectProtocol.ChallengeLen];
        var sessionKey = InterconnectProtocol.DeriveSessionKey(key, pcId, challenge);

        var (iv, cipher) = InterconnectProtocol.EncryptEnvelope(sessionKey, jsonMeta, payload);
        var reqMac = InterconnectProtocol.ComputeRequestMac(key, pcId, challenge, (byte)op, iv, cipher);

        var req = new byte[1 + InterconnectProtocol.IvLen + 4 + cipher.Length + InterconnectProtocol.MacLen];
        int pos = 0;
        req[pos++] = (byte)op;
        iv.CopyTo(req, pos); pos += InterconnectProtocol.IvLen;
        BinaryPrimitives.WriteInt32BigEndian(req.AsSpan(pos, 4), cipher.Length); pos += 4;
        cipher.CopyTo(req, pos); pos += cipher.Length;
        reqMac.CopyTo(req, pos);
        await stream.WriteAsync(req, ct);
        await stream.FlushAsync(ct);

        var rspHdr = new byte[1 + InterconnectProtocol.IvLen + 4];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, rspHdr, ct);
        var status = (InterconnectStatus)rspHdr[0];
        var rspIv = rspHdr.AsSpan(1, InterconnectProtocol.IvLen).ToArray();
        var rspLen = BinaryPrimitives.ReadInt32BigEndian(rspHdr.AsSpan(1 + InterconnectProtocol.IvLen, 4));
        var rspCipher = new byte[rspLen];
        if (rspLen > 0) await TcpChallengeProtocol.ReadExactlyAsync(stream, rspCipher, ct);
        var rspMac = new byte[InterconnectProtocol.MacLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, rspMac, ct);

        var expectedMac = InterconnectProtocol.ComputeResponseMac(key, pcId, challenge, (byte)status, rspIv, rspCipher);
        Assert.True(CryptographicOperations.FixedTimeEquals(expectedMac, rspMac));

        string? rspMeta = null;
        byte[]? rspPayload = null;
        if (rspLen > 0)
            (rspMeta, rspPayload) = InterconnectProtocol.DecryptEnvelope(sessionKey, rspIv, rspCipher);
        return new InterconnectResponse(status, rspMeta, rspPayload);
    }

    [Fact]
    public async Task InterconnectServer_HandlesCallState_And_FindPc_Ops13_14()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        var seenStates = new List<string>();
        int findPcTriggered = 0;

        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                switch (req.Op)
                {
                    case InterconnectOp.CallState:
                    {
                        var meta = JsonSerializer.Deserialize<CallStateMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        lock (seenStates) seenStates.Add(meta.State);
                        return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                    }
                    case InterconnectOp.FindPc:
                    {
                        Interlocked.Increment(ref findPcTriggered);
                        return new InterconnectResponse(InterconnectStatus.Ok, "{\"ringing\":true}", null);
                    }
                    default:
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
            },
            port: 0);
        server.Start();

        var rRing = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.CallState,
            JsonSerializer.Serialize(new CallStateMeta("ringing", "10086"), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Ok, rRing.Status);

        var rIdle = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.CallState,
            JsonSerializer.Serialize(new CallStateMeta("idle"), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Ok, rIdle.Status);

        var rFind = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.FindPc,
            null, null, ct);
        Assert.Equal(InterconnectStatus.Ok, rFind.Status);
        Assert.Equal("{\"ringing\":true}", rFind.JsonMeta);

        Assert.Equal(["ringing", "idle"], seenStates);
        Assert.Equal(1, findPcTriggered);
    }

    [Fact]
    public async Task InterconnectServer_HandlesDeviceStatus_Op15()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        DeviceStatusMeta? captured = null;
        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                if (req.Op != InterconnectOp.DeviceStatus)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                captured = JsonSerializer.Deserialize<DeviceStatusMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions);
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            },
            port: 0);
        server.Start();

        var sent = new DeviceStatusMeta(BatteryPct: 87, IsCharging: true, WifiSsid: "Home_5G", DeviceName: "Xiaomi 15 Pro");
        var rsp = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.DeviceStatus,
            JsonSerializer.Serialize(sent, InterconnectProtocol.JsonOptions),
            null, ct);

        Assert.Equal(InterconnectStatus.Ok, rsp.Status);
        Assert.NotNull(captured);
        Assert.Equal(87, captured!.BatteryPct);
        Assert.True(captured.IsCharging);
        Assert.Equal("Home_5G", captured.WifiSsid);
        Assert.Equal("Xiaomi 15 Pro", captured.DeviceName);
    }

    [Fact]
    public async Task InterconnectServer_HandlesLargeClipboardImage_Op16()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        ClipboardImageMeta? capturedMeta = null;
        byte[]? capturedBytes = null;

        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                if (req.Op != InterconnectOp.ClipboardImage)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                capturedMeta = JsonSerializer.Deserialize<ClipboardImageMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions);
                capturedBytes = req.BinaryPayload;
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            },
            port: 0);
        server.Start();

        // 2.2 MiB simulated screenshot payload (> LargePayloadThresholdBytes 64 KiB)
        var pngBytes = RandomNumberGenerator.GetBytes(2 * 1024 * 1024 + 200 * 1024);
        var meta = new ClipboardImageMeta("Screenshot_20261225.png", 1440, 3200);
        var rsp = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.ClipboardImage,
            JsonSerializer.Serialize(meta, InterconnectProtocol.JsonOptions),
            pngBytes, ct);

        Assert.Equal(InterconnectStatus.Ok, rsp.Status);
        Assert.NotNull(capturedMeta);
        Assert.Equal("Screenshot_20261225.png", capturedMeta!.FileName);
        Assert.Equal(1440, capturedMeta.Width);
        Assert.Equal(3200, capturedMeta.Height);
        Assert.Equal(pngBytes, capturedBytes);
    }

    [Fact]
    public async Task InterconnectServer_HandlesRemoteInput_AllKinds_Op17()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        var received = new List<RemoteInputMeta>();
        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                if (req.Op != InterconnectOp.RemoteInput)
                    return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                var ri = JsonSerializer.Deserialize<RemoteInputMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                lock (received) received.Add(ri);
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            },
            port: 0);
        server.Start();

        var commands = new[]
        {
            new RemoteInputMeta("move", Dx: 18, Dy: -12),
            new RemoteInputMeta("click", Button: "right"),
            new RemoteInputMeta("scroll", Delta: -120),
            new RemoteInputMeta("action", Action: "play_pause"),
        };

        foreach (var cmd in commands)
        {
            var rsp = await SendRequestAsync(
                server.Port, key, pcId, InterconnectOp.RemoteInput,
                JsonSerializer.Serialize(cmd, InterconnectProtocol.JsonOptions),
                null, ct);
            Assert.Equal(InterconnectStatus.Ok, rsp.Status);
        }

        Assert.Equal(4, received.Count);
        Assert.Equal((18, -12), (received[0].Dx, received[0].Dy));
        Assert.Equal("right", received[1].Button);
        Assert.Equal(-120, received[2].Delta);
        Assert.Equal("play_pause", received[3].Action);
    }

    [Fact]
    public async Task InterconnectServer_UdpRemoteMove_DecryptsAndRejectsTamperOrReplay()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);
        var wrongKey = RandomNumberGenerator.GetBytes(32);
        var received = new List<(int Dx, int Dy)>();
        var firstEvent = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                if (req.Op == InterconnectOp.RemoteInput && req.JsonMeta is not null)
                {
                    var ri = JsonSerializer.Deserialize<RemoteInputMeta>(req.JsonMeta, InterconnectProtocol.JsonOptions)!;
                    lock (received)
                    {
                        received.Add((ri.Dx, ri.Dy));
                        if (received.Count >= 2) firstEvent.TrySetResult(true);
                    }
                }
                return new InterconnectResponse(InterconnectStatus.Ok, null, null);
            },
            port: 0);
        server.Start();

        var pkt1 = InterconnectProtocol.EncryptUdpRemoteMove(key, pcId, 42u, 1L, 14, -9);
        Assert.True(InterconnectProtocol.TryDecryptUdpRemoteMove(key, pcId, pkt1, out var sid, out var seq, out var dx, out var dy));
        Assert.Equal((42u, 1L, 14, -9), (sid, seq, dx, dy));

        var tampered = (byte[])pkt1.Clone();
        tampered[^1] ^= 0xFF;
        Assert.False(InterconnectProtocol.TryDecryptUdpRemoteMove(key, pcId, tampered, out _, out _, out _, out _));
        Assert.False(InterconnectProtocol.TryDecryptUdpRemoteMove(wrongKey, pcId, pkt1, out _, out _, out _, out _));

        using var udp = new System.Net.Sockets.UdpClient();
        await udp.SendAsync(pkt1, pkt1.Length, "127.0.0.1", server.Port);
        // Replay seq=1 must be ignored; seq=2 must be accepted
        await udp.SendAsync(pkt1, pkt1.Length, "127.0.0.1", server.Port);
        var pkt2 = InterconnectProtocol.EncryptUdpRemoteMove(key, pcId, 42u, 2L, -5, 7);
        await udp.SendAsync(pkt2, pkt2.Length, "127.0.0.1", server.Port);

        await firstEvent.Task.WaitAsync(TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        lock (received)
        {
            Assert.Equal([(14, -9), (-5, 7)], received);
        }
    }

    [Fact]
    public async Task InterconnectServer_StreamCancelMidTransfer_RejectsSubsequentChunks()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        var activeIds = new HashSet<string>();
        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                switch (req.Op)
                {
                    case InterconnectOp.SendFileStart:
                    {
                        var m = JsonSerializer.Deserialize<StreamFileStartMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        lock (activeIds) activeIds.Add(m.FileId);
                        return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                    }
                    case InterconnectOp.SendFileChunk:
                    {
                        var m = JsonSerializer.Deserialize<StreamFileChunkMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        lock (activeIds)
                        {
                            if (!activeIds.Contains(m.FileId))
                                return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        }
                        return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                    }
                    case InterconnectOp.SendFileFinish:
                    {
                        var m = JsonSerializer.Deserialize<StreamFileFinishMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        lock (activeIds)
                        {
                            if (!activeIds.Remove(m.FileId))
                                return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                        }
                        return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                    }
                    default:
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
            },
            port: 0);
        server.Start();

        const string fid = "cancel_test_01";
        var rStart = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileStart,
            JsonSerializer.Serialize(new StreamFileStartMeta(fid, "video.mp4", 4 * 1024 * 1024), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Ok, rStart.Status);

        var chunk0 = RandomNumberGenerator.GetBytes(64 * 1024);
        var rChunk0 = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileChunk,
            JsonSerializer.Serialize(new StreamFileChunkMeta(fid, 0), InterconnectProtocol.JsonOptions),
            chunk0, ct);
        Assert.Equal(InterconnectStatus.Ok, rChunk0.Status);

        // Simulate user clicking "取消传输" on TransferPopupWindow
        lock (activeIds) activeIds.Remove(fid);

        var rChunk1 = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileChunk,
            JsonSerializer.Serialize(new StreamFileChunkMeta(fid, chunk0.Length), InterconnectProtocol.JsonOptions),
            chunk0, ct);
        Assert.Equal(InterconnectStatus.Rejected, rChunk1.Status);

        var rFin = await SendRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileFinish,
            JsonSerializer.Serialize(new StreamFileFinishMeta(fid, null), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Rejected, rFin.Status);
    }
}
