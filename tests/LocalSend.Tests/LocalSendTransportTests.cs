using System.Buffers.Binary;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BtProximity.Protocol;
using Xunit;

namespace LocalSend.Tests;

// Separate process: Windows TLS credential acquisition conflicts with anonymous named pipe tests.
public class LocalSendTransportTests
{
    [Fact]
    public void RestoringTheSameCertificateKeepsIdentity()
    {
        using var identity = LocalSendReceiverServer.CreateSelfSignedTlsCert();
        using var first = new LocalSendReceiverServer(Path.GetTempPath(), port: 0, identity: identity, enableMulticast: false);
        using var next = new LocalSendReceiverServer(Path.GetTempPath(), port: 0, identity: identity, enableMulticast: false);
        Assert.Equal(identity.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), first.Fingerprint);
        Assert.Equal(first.Fingerprint, next.Fingerprint);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LocalSendReceiverServer_PrepareUpload_Upload_And_PortConflict(bool tls)
    {
        var ct = TestContext.Current.CancellationToken;
        var tmpDir = Path.Combine(Path.GetTempPath(), $"btp-localsend-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);

        try
        {
            string? savedPath = null;
            long savedBytes = -1;
            using var identity = LocalSendReceiverServer.CreateSelfSignedTlsCert();
            using var server = new LocalSendReceiverServer(
                identity: identity,
                saveDir: tmpDir,
                port: 0,
                alias: "TestPC",
                onFileReceived: (p, sz) => { savedPath = p; savedBytes = sz; },
                enableMulticast: false);
            identity.Dispose();
            Assert.True(server.Start());

            // Starting a second server on the same TCP port must fail gracefully (no crash)
            using var conflict = new LocalSendReceiverServer(tmpDir, port: server.Port, enableMulticast: false);
            Assert.False(conflict.Start());
            Assert.False(string.IsNullOrWhiteSpace(conflict.LastError));

            using var handler = new HttpClientHandler { UseProxy = false };
            handler.ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert?.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant() == server.Fingerprint;
            using var http = new HttpClient(handler) { BaseAddress = new Uri($"{(tls ? "https" : "http")}://127.0.0.1:{server.Port}") };
            var info = await http.GetFromJsonAsync<LocalSendInfoDto>("/api/localsend/v2/info", ct);
            Assert.NotNull(info);
            Assert.Equal("TestPC", info!.Alias);
            Assert.Equal(server.Fingerprint, info.Fingerprint);
            using var registered = await http.PostAsJsonAsync("/api/localsend/v2/register", info, ct);
            registered.EnsureSuccessStatusCode();
            Assert.Equal(server.Fingerprint, (await registered.Content.ReadFromJsonAsync<LocalSendInfoDto>(cancellationToken: ct))?.Fingerprint);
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
            server.UpdateAlias("  Renamed PC  ");
            var renamed = await http.GetFromJsonAsync<LocalSendInfoDto>("/api/localsend/v2/info", ct);
            Assert.Equal("Renamed PC", renamed?.Alias);
            Assert.Equal(info.Fingerprint, renamed?.Fingerprint);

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
