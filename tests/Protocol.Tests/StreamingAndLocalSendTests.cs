using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class StreamingAndLocalSendTests
{
    static async Task<InterconnectResponse> SendInterconnectRequestAsync(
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
    public async Task InterconnectServer_StreamsLargeFileOverOps10_11_12()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = RandomNumberGenerator.GetBytes(32);
        var pcId = RandomNumberGenerator.GetBytes(16);

        var received = new MemoryStream();
        string? activeId = null;
        string? finishedSha = null;

        using var server = new InterconnectServer(
            key, pcId,
            req =>
            {
                switch (req.Op)
                {
                    case InterconnectOp.SendFileStart:
                    {
                        var meta = JsonSerializer.Deserialize<StreamFileStartMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        activeId = meta.FileId;
                        return new InterconnectResponse(InterconnectStatus.Ok, "{\"ok\":true}", null);
                    }
                    case InterconnectOp.SendFileChunk:
                    {
                        var meta = JsonSerializer.Deserialize<StreamFileChunkMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        Assert.Equal(activeId, meta.FileId);
                        Assert.Equal(received.Length, meta.Offset);
                        received.Write(req.BinaryPayload!);
                        return new InterconnectResponse(InterconnectStatus.Ok, null, null);
                    }
                    case InterconnectOp.SendFileFinish:
                    {
                        var meta = JsonSerializer.Deserialize<StreamFileFinishMeta>(req.JsonMeta!, InterconnectProtocol.JsonOptions)!;
                        Assert.Equal(activeId, meta.FileId);
                        finishedSha = meta.Sha256;
                        return new InterconnectResponse(InterconnectStatus.Ok, "{\"ok\":true}", null);
                    }
                    default:
                        return new InterconnectResponse(InterconnectStatus.Rejected, null, null);
                }
            },
            port: 0);
        server.Start();

        // 1.5 MiB payload split into 1 MiB + 0.5 MiB chunks
        var data = RandomNumberGenerator.GetBytes(InterconnectProtocol.MaxChunkBytes + 512 * 1024);
        var expectedSha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
        var fileId = "f123456789";

        var r1 = await SendInterconnectRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileStart,
            JsonSerializer.Serialize(new StreamFileStartMeta(fileId, "big.bin", data.Length), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Ok, r1.Status);

        var r2 = await SendInterconnectRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileChunk,
            JsonSerializer.Serialize(new StreamFileChunkMeta(fileId, 0), InterconnectProtocol.JsonOptions),
            data.AsSpan(0, InterconnectProtocol.MaxChunkBytes).ToArray(), ct);
        Assert.Equal(InterconnectStatus.Ok, r2.Status);

        var r3 = await SendInterconnectRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileChunk,
            JsonSerializer.Serialize(new StreamFileChunkMeta(fileId, InterconnectProtocol.MaxChunkBytes), InterconnectProtocol.JsonOptions),
            data.AsSpan(InterconnectProtocol.MaxChunkBytes).ToArray(), ct);
        Assert.Equal(InterconnectStatus.Ok, r3.Status);

        var r4 = await SendInterconnectRequestAsync(
            server.Port, key, pcId, InterconnectOp.SendFileFinish,
            JsonSerializer.Serialize(new StreamFileFinishMeta(fileId, expectedSha), InterconnectProtocol.JsonOptions),
            null, ct);
        Assert.Equal(InterconnectStatus.Ok, r4.Status);
        Assert.Equal(expectedSha, finishedSha);
        Assert.Equal(data, received.ToArray());
    }
}
