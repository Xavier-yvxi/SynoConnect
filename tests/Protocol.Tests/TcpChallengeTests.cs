using System.Net;
using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class TcpChallengeTests
{
    static (byte[] Key, byte[] PcId) NewPair() =>
        (RandomNumberGenerator.GetBytes(ChallengeProtocol.KeyLen), RandomNumberGenerator.GetBytes(ChallengeProtocol.PcIdLen));

    [Fact]
    public async Task Authenticate_ValidUnlocked_Passes()
    {
        var (key, pcId) = NewPair();
        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => ChallengeProtocol.Respond(key, pcId, ch, phoneUnlocked: true));
        server.Start();

        var verifier = new ChallengeVerifier(key, pcId);
        var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);

        Assert.True(res.Ok);
        Assert.Equal(VerifyResult.Ok, res.Verify);
        Assert.Null(res.Error);
    }

    [Fact]
    public async Task Authenticate_PhoneLocked_RespectsRequireUnlocked()
    {
        var (key, pcId) = NewPair();
        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => ChallengeProtocol.Respond(key, pcId, ch, phoneUnlocked: false));
        server.Start();

        var verifier = new ChallengeVerifier(key, pcId);
        var strict = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.False(strict.Ok);
        Assert.Equal(VerifyResult.PhoneLocked, strict.Verify);

        var relaxed = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        Assert.True(relaxed.Ok);
        Assert.Equal(VerifyResult.Ok, relaxed.Verify);
    }

    [Fact]
    public async Task Authenticate_WrongKey_ReturnsBadMac()
    {
        var (key1, pcId) = NewPair();
        var (key2, _) = NewPair();
        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => ChallengeProtocol.Respond(key2, pcId, ch, phoneUnlocked: true));
        server.Start();

        var verifier = new ChallengeVerifier(key1, pcId);
        var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);

        Assert.False(res.Ok);
        Assert.Equal(VerifyResult.BadMac, res.Verify);
    }

    [Fact]
    public async Task Authenticate_InvalidResponseLength_FailsGracefully()
    {
        var (key, pcId) = NewPair();
        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, _ => new byte[5]);
        server.Start();

        var verifier = new ChallengeVerifier(key, pcId);
        var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);

        Assert.False(res.Ok);
        Assert.NotNull(res.Error);
    }

    [Fact]
    public async Task Authenticate_Timeout_ReturnsTimeoutError()
    {
        var (key, pcId) = NewPair();
        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, _ =>
        {
            Thread.Sleep(2500);
            return new byte[ChallengeProtocol.ResponseLen];
        });
        server.Start();

        var verifier = new ChallengeVerifier(key, pcId);
        var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromMilliseconds(350), TestContext.Current.CancellationToken);

        Assert.False(res.Ok);
        Assert.Contains("超时", res.Error);
    }

    [Fact]
    public async Task Authenticate_InvalidHostOrPort_ReturnsError()
    {
        var (key, pcId) = NewPair();
        var verifier = new ChallengeVerifier(key, pcId);

        var r1 = await TcpChallengeClient.AuthenticateAsync("", 47821, verifier, false, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        Assert.False(r1.Ok);

        var r2 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", 0, verifier, false, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        Assert.False(r2.Ok);

        var r3 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", 47821, verifier, false, TimeSpan.Zero, TestContext.Current.CancellationToken);
        Assert.False(r3.Ok);

        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            TcpChallengeClient.AuthenticateAsync("127.0.0.1", 47821, null!, false, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
        verifier.Dispose();
    }

    static (ECDsa Key, byte[] Spki, byte[] PcId) NewV2Identity()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key, key.ExportSubjectPublicKeyInfo(), RandomNumberGenerator.GetBytes(AsymmetricChallengeProtocol.PcIdLen));
    }

    [Fact]
    public async Task Authenticate_V2Asymmetric_ValidUnlocked_Passes()
    {
        var (priv, spki, pcId) = NewV2Identity();
        using (priv)
        using (var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => AsymmetricChallengeProtocol.Respond(priv, pcId, ch, phoneUnlocked: true)))
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            server.Start();
            server.Start(); // 幂等

            var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
            Assert.True(res.Ok);
            Assert.Equal(VerifyResult.Ok, res.Verify);
            Assert.Null(res.Error);
        }
    }

    [Fact]
    public async Task Authenticate_V2Asymmetric_PhoneLocked_RespectsRequireUnlocked()
    {
        var (priv, spki, pcId) = NewV2Identity();
        using (priv)
        using (var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => AsymmetricChallengeProtocol.Respond(priv, pcId, ch, phoneUnlocked: false)))
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            server.Start();

            var strict = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
            Assert.False(strict.Ok);
            Assert.Equal(VerifyResult.PhoneLocked, strict.Verify);

            var relaxed = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
            Assert.True(relaxed.Ok);
            Assert.Equal(VerifyResult.Ok, relaxed.Verify);
        }
    }

    [Fact]
    public async Task Authenticate_V2Asymmetric_WrongKey_ReturnsBadMac()
    {
        var (priv1, spki1, pcId) = NewV2Identity();
        var (priv2, _, _) = NewV2Identity();
        using (priv1)
        using (priv2)
        using (var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => AsymmetricChallengeProtocol.Respond(priv2, pcId, ch, phoneUnlocked: true)))
        using (var verifier = new AsymmetricChallengeVerifier(spki1, pcId))
        {
            server.Start();

            var res = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, verifier, requireUnlocked: false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
            Assert.False(res.Ok);
            Assert.Equal(VerifyResult.BadMac, res.Verify);
        }
    }

    [Fact]
    public async Task Authenticate_V2Asymmetric_MalformedOrMismatchedResponses_ReturnBadFormat()
    {
        var (priv, spki, pcId) = NewV2Identity();
        var (v1Key, _) = NewPair();
        using (priv)
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            // 1. 服务端返回 v1 应答给 v2 验证器
            using (var v1Server = new TcpChallengeServer(IPAddress.Loopback, 0, ch =>
            {
                var fake = (byte[])ch.Clone();
                fake[0] = ChallengeProtocol.Version;
                return ChallengeProtocol.Respond(v1Key, pcId, fake, true);
            }))
            {
                v1Server.Start();
                var r1 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", v1Server.Port, verifier, false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
                Assert.False(r1.Ok);
                Assert.Equal(VerifyResult.BadFormat, r1.Verify);
            }

            // 2. 服务端返回 sigLen=0 的 3B 畸形 v2 帧
            using (var zeroSigServer = new TcpChallengeServer(IPAddress.Loopback, 0, _ => new byte[] { AsymmetricChallengeProtocol.Version, 1, 0 }))
            {
                zeroSigServer.Start();
                var r2 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", zeroSigServer.Port, verifier, false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
                Assert.False(r2.Ok);
                Assert.Equal(VerifyResult.BadFormat, r2.Verify);
            }

            // 3. 服务端声明 sigLen=200 (超过 80B 上限)
            using (var hugeSigServer = new TcpChallengeServer(IPAddress.Loopback, 0, _ => new byte[] { AsymmetricChallengeProtocol.Version, 1, 200, 0, 0 }))
            {
                hugeSigServer.Start();
                var r3 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", hugeSigServer.Port, verifier, false, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
                Assert.False(r3.Ok);
                Assert.Equal(VerifyResult.BadFormat, r3.Verify);
            }
        }
    }

    [Fact]
    public async Task Authenticate_DualVersionServer_SupportsBothV1AndV2ViaIChallengeVerifier()
    {
        var (v1Key, pcId) = NewPair();
        using var priv = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = priv.ExportSubjectPublicKeyInfo();

        using var server = new TcpChallengeServer(IPAddress.Loopback, 0, ch => ch[0] switch
        {
            ChallengeProtocol.Version => ChallengeProtocol.Respond(v1Key, pcId, ch, phoneUnlocked: true),
            AsymmetricChallengeProtocol.Version => AsymmetricChallengeProtocol.Respond(priv, pcId, ch, phoneUnlocked: true),
            _ => null
        });
        server.Start();

        using IChallengeVerifier v1 = new ChallengeVerifier(v1Key, pcId);
        using IChallengeVerifier v2 = new AsymmetricChallengeVerifier(spki, pcId);

        Assert.Equal(ChallengeProtocol.Version, v1.ProtocolVersion);
        Assert.Equal(AsymmetricChallengeProtocol.Version, v2.ProtocolVersion);

        var res1 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, v1, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);
        var res2 = await TcpChallengeClient.AuthenticateAsync("127.0.0.1", server.Port, v2, requireUnlocked: true, TimeSpan.FromSeconds(3), TestContext.Current.CancellationToken);

        Assert.True(res1.Ok);
        Assert.Equal(VerifyResult.Ok, res1.Verify);
        Assert.True(res2.Ok);
        Assert.Equal(VerifyResult.Ok, res2.Verify);
    }
}
