using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class InterconnectAndClipboardTests
{
    [Fact]
    public void DecryptEnvelope_RejectsSignedIntOverflowMetaLen()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(InterconnectProtocol.IvLen);
        var plain = new byte[16];
        // 0x7FFFFFFC -> 4 + metaLen overflows signed int32 to -2147483648
        BinaryPrimitives.WriteInt32BigEndian(plain.AsSpan(0, 4), 0x7FFFFFFC);

        var cipherAndTag = new byte[plain.Length + InterconnectProtocol.TagLen];
        using (var aes = new AesGcm(key, InterconnectProtocol.TagLen))
        {
            aes.Encrypt(iv, plain, cipherAndTag.AsSpan(0, plain.Length), cipherAndTag.AsSpan(plain.Length));
        }

        Assert.Throws<CryptographicException>(() =>
            InterconnectProtocol.DecryptEnvelope(key, iv, cipherAndTag));
    }

    [Fact]
    public async Task InterconnectServer_DoesNotPreallocate32MBOnStalledPreAuthHeader()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);
        using var server = new InterconnectServer(
            key, pcId,
            _ => new InterconnectResponse(InterconnectStatus.Ok, null, null),
            port: 0);
        server.Start();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        var before = GC.GetTotalMemory(forceFullCollection: true);

        var clients = new List<TcpClient>();
        try
        {
            for (int i = 0; i < 4; i++)
            {
                var c = new TcpClient();
                await c.ConnectAsync(IPAddress.Loopback, server.Port, ct);
                clients.Add(c);
                var s = c.GetStream();
                var hello = new byte[InterconnectProtocol.ServerHelloLen];
                await TcpChallengeProtocol.ReadExactlyAsync(s, hello, ct);

                // 发送 SendFile + 32MB cipherLen 后不发送正文
                var hdr = new byte[1 + InterconnectProtocol.IvLen + 4];
                hdr[0] = (byte)InterconnectOp.SendFile;
                BinaryPrimitives.WriteInt32BigEndian(hdr.AsSpan(1 + InterconnectProtocol.IvLen, 4), InterconnectProtocol.MaxPayloadBytes + InterconnectProtocol.TagLen);
                await s.WriteAsync(hdr, ct);
                await s.FlushAsync(ct);
            }

            await Task.Delay(200, ct);
            var after = GC.GetTotalMemory(forceFullCollection: true);
            var deltaMb = (after - before) / (1024.0 * 1024.0);
            Assert.True(deltaMb < 16.0, $"Expected < 16 MB heap growth for 4 stalled headers, got {deltaMb:F1} MB");
        }
        finally
        {
            foreach (var c in clients) c.Dispose();
        }
    }

    [Fact]
    public async Task InterconnectServer_DisposeDuringInFlightHandlerDoesNotSignWithZeroKey()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);
        var inHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseHandler = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var server = new InterconnectServer(
            key, pcId,
            _ =>
            {
                inHandler.TrySetResult();
                releaseHandler.Task.Wait(TimeSpan.FromSeconds(5), ct);
                return new InterconnectResponse(InterconnectStatus.Ok, "{\"ok\":true}", null);
            },
            port: 0);
        server.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port, ct);
        using var stream = client.GetStream();

        var hello = new byte[InterconnectProtocol.ServerHelloLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, hello, ct);
        var challenge = hello[..InterconnectProtocol.ChallengeLen];

        var iv = new byte[InterconnectProtocol.IvLen];
        byte[] cipher = [];
        var reqMac = InterconnectProtocol.ComputeRequestMac(key, pcId, challenge, (byte)InterconnectOp.PollPcInbox, iv, cipher);
        var req = new byte[1 + InterconnectProtocol.IvLen + 4 + InterconnectProtocol.MacLen];
        req[0] = (byte)InterconnectOp.PollPcInbox;
        iv.CopyTo(req, 1);
        BinaryPrimitives.WriteInt32BigEndian(req.AsSpan(1 + InterconnectProtocol.IvLen, 4), 0);
        reqMac.CopyTo(req, 1 + InterconnectProtocol.IvLen + 4);
        await stream.WriteAsync(req, ct);
        await stream.FlushAsync(ct);

        await inHandler.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
        // Dispose while handler is still running, then release handler
        server.Dispose();
        releaseHandler.TrySetResult();

        // Client should receive EOF (server aborts instead of signing with zeroed key)
        var rspBuf = new byte[64];
        var read = await stream.ReadAsync(rspBuf, ct).AsTask().WaitAsync(TimeSpan.FromSeconds(3), ct);
        Assert.Equal(0, read);
    }

    [Fact]
    public async Task ClipboardSyncServer_OversizedPcTextDoesNotDropConnection()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);
        var hugeText = new string('A', ClipboardSyncProtocol.MaxTextBytes + 100);
        using var server = new ClipboardSyncServer(
            key, pcId,
            (_, _, _) => (ClipboardSyncStatus.Ok, 42L, hugeText),
            port: 0);
        server.Start();

        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port, ct);
        using var stream = client.GetStream();

        var hello = new byte[ClipboardSyncProtocol.ServerHelloLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, hello, ct);
        var challenge = hello[..ClipboardSyncProtocol.ChallengeLen];

        var iv = new byte[ClipboardSyncProtocol.IvLen];
        var reqMac = ClipboardSyncProtocol.ComputeRequestMac(key, pcId, challenge, (byte)ClipboardSyncOp.PullOnly, 0L, iv, []);
        var req = new byte[1 + 8 + ClipboardSyncProtocol.IvLen + 4 + ClipboardSyncProtocol.MacLen];
        req[0] = (byte)ClipboardSyncOp.PullOnly;
        BinaryPrimitives.WriteInt64BigEndian(req.AsSpan(1, 8), 0L);
        iv.CopyTo(req, 9);
        BinaryPrimitives.WriteInt32BigEndian(req.AsSpan(9 + ClipboardSyncProtocol.IvLen, 4), 0);
        reqMac.CopyTo(req, 9 + ClipboardSyncProtocol.IvLen + 4);
        await stream.WriteAsync(req, ct);
        await stream.FlushAsync(ct);

        var rspHdr = new byte[1 + 8 + ClipboardSyncProtocol.IvLen + 4];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, rspHdr, ct);
        var status = (ClipboardSyncStatus)rspHdr[0];
        var pcSeq = BinaryPrimitives.ReadInt64BigEndian(rspHdr.AsSpan(1, 8));
        var rspCipherLen = BinaryPrimitives.ReadInt32BigEndian(rspHdr.AsSpan(9 + ClipboardSyncProtocol.IvLen, 4));
        var rspMac = new byte[ClipboardSyncProtocol.MacLen];
        await TcpChallengeProtocol.ReadExactlyAsync(stream, rspMac, ct);

        Assert.Equal(ClipboardSyncStatus.NoChange, status);
        Assert.Equal(42L, pcSeq);
        Assert.Equal(0, rspCipherLen);
        var expectedMac = ClipboardSyncProtocol.ComputeResponseMac(
            key, pcId, challenge, (byte)status, pcSeq, rspHdr.AsSpan(9, ClipboardSyncProtocol.IvLen), []);
        Assert.True(CryptographicOperations.FixedTimeEquals(expectedMac, rspMac));
    }
}
