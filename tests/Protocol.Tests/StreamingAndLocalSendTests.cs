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

    [Fact]
    public async Task LocalSendReceiverServer_PrepareUpload_Upload_And_PortConflict()
    {
        var ct = TestContext.Current.CancellationToken;
        var tmpDir = Path.Combine(Path.GetTempPath(), $"btp-localsend-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);

        try
        {
            string? savedPath = null;
            long savedBytes = -1;
            using var server = new LocalSendReceiverServer(
                saveDir: tmpDir,
                port: 0,
                alias: "TestPC",
                onFileReceived: (p, sz) => { savedPath = p; savedBytes = sz; },
                enableMulticast: false);
            Assert.True(server.Start());

            // Starting a second server on the same TCP port must fail gracefully (no crash)
            using var conflict = new LocalSendReceiverServer(tmpDir, port: server.Port, enableMulticast: false);
            Assert.False(conflict.Start());
            Assert.False(string.IsNullOrWhiteSpace(conflict.LastError));

            using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.Port}") };
            var info = await http.GetFromJsonAsync<LocalSendInfoDto>("/api/localsend/v2/info", ct);
            Assert.NotNull(info);
            Assert.Equal("TestPC", info!.Alias);
            Assert.Equal(server.Port, info.Port);

            var payload = RandomNumberGenerator.GetBytes(128 * 1024 + 17);
            var prepReq = new LocalSendPrepareUploadRequest
            {
                Info = info,
                Files = new Dictionary<string, LocalSendFileMetaDto>
                {
                    ["f1"] = new LocalSendFileMetaDto
                    {
                        Id = "f1", FileName = "photo.jpg", Size = payload.Length,
                        FileType = "image/jpeg", Sha256 = Convert.ToHexString(SHA256.HashData(payload))
                    },
                    ["f2"] = new LocalSendFileMetaDto
                    {
                        Id = "f2", FileName = "invalid.jpg", Size = payload.Length,
                        FileType = "image/jpeg", Sha256 = new string('0', 64)
                    }
                }
            };
            var prepResp = await http.PostAsJsonAsync("/api/localsend/v2/prepare-upload", prepReq, ct);
            prepResp.EnsureSuccessStatusCode();
            var prepDto = await prepResp.Content.ReadFromJsonAsync<LocalSendPrepareUploadResponse>(cancellationToken: ct);
            Assert.NotNull(prepDto);
            Assert.True(prepDto!.Files.TryGetValue("f1", out var token));

            using var content = new ByteArrayContent(payload);
            var upResp = await http.PostAsync(
                $"/api/localsend/v2/upload?sessionId={Uri.EscapeDataString(prepDto.SessionId)}&fileId=f1&token={Uri.EscapeDataString(token!)}",
                content, ct);
            upResp.EnsureSuccessStatusCode();

            Assert.NotNull(savedPath);
            Assert.Equal(payload.Length, savedBytes);
            Assert.Equal(payload, await File.ReadAllBytesAsync(savedPath!, ct));

            using var retryContent = new ByteArrayContent(payload);
            using var retryResponse = await http.PostAsync(
                $"/api/localsend/v2/upload?sessionId={prepDto.SessionId}&fileId=f1&token={token}",
                retryContent, ct);
            retryResponse.EnsureSuccessStatusCode();

            using var repeatedPrepare = await http.PostAsJsonAsync("/api/localsend/v2/prepare-upload", prepReq, ct);
            repeatedPrepare.EnsureSuccessStatusCode();
            var repeatedSession = await repeatedPrepare.Content.ReadFromJsonAsync<LocalSendPrepareUploadResponse>(cancellationToken: ct);
            Assert.Equal(prepDto.SessionId, repeatedSession?.SessionId);

            using var invalidContent = new ByteArrayContent(payload);
            using var invalidResponse = await http.PostAsync(
                $"/api/localsend/v2/upload?sessionId={prepDto.SessionId}&fileId=f2&token={prepDto.Files["f2"]}",
                invalidContent, ct);
            Assert.Equal(System.Net.HttpStatusCode.UnprocessableEntity, invalidResponse.StatusCode);
            Assert.Single(Directory.GetFiles(tmpDir));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }
}
