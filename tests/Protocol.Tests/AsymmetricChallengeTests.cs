using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class AsymmetricChallengeTests
{
    static (ECDsa Key, byte[] Spki, byte[] PcId) NewIdentity()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var spki = key.ExportSubjectPublicKeyInfo();
        var pcId = RandomNumberGenerator.GetBytes(AsymmetricChallengeProtocol.PcIdLen);
        return (key, spki, pcId);
    }

    [Fact]
    public void Verify_ValidUnlocked_Passes()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            var now = DateTimeOffset.UtcNow;
            var ch = verifier.Issue(now);
            var resp = AsymmetricChallengeProtocol.Respond(priv, pcId, ch.Bytes, phoneUnlocked: true)!;
            Assert.Equal(AsymmetricVerifyResult.Ok, verifier.Verify(ch, resp, now.AddMilliseconds(50), requireUnlocked: true));
        }
    }

    [Fact]
    public void Verify_Locked_RespectsRequireUnlocked()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            var now = DateTimeOffset.UtcNow;
            var ch1 = verifier.Issue(now);
            var resp1 = AsymmetricChallengeProtocol.Respond(priv, pcId, ch1.Bytes, phoneUnlocked: false)!;
            Assert.Equal(AsymmetricVerifyResult.PhoneLocked, verifier.Verify(ch1, resp1, now, requireUnlocked: true));

            var ch2 = verifier.Issue(now);
            var resp2 = AsymmetricChallengeProtocol.Respond(priv, pcId, ch2.Bytes, phoneUnlocked: false)!;
            Assert.Equal(AsymmetricVerifyResult.Ok, verifier.Verify(ch2, resp2, now, requireUnlocked: false));
        }
    }

    [Fact]
    public void Verify_WrongKey_ReturnsBadSignature()
    {
        var (priv1, spki1, pcId) = NewIdentity();
        var (priv2, _, _) = NewIdentity();
        using (priv1)
        using (priv2)
        using (var verifier = new AsymmetricChallengeVerifier(spki1, pcId))
        {
            var now = DateTimeOffset.UtcNow;
            var ch = verifier.Issue(now);
            var resp = AsymmetricChallengeProtocol.Respond(priv2, pcId, ch.Bytes, phoneUnlocked: true)!;
            Assert.Equal(AsymmetricVerifyResult.BadSignature, verifier.Verify(ch, resp, now, requireUnlocked: false));
        }
    }

    [Fact]
    public void Verify_ReplayAndExpired_Fail()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId, TimeSpan.FromSeconds(5)))
        {
            var now = DateTimeOffset.UtcNow;
            var ch = verifier.Issue(now);
            var resp = AsymmetricChallengeProtocol.Respond(priv, pcId, ch.Bytes, phoneUnlocked: true)!;
            Assert.Equal(AsymmetricVerifyResult.Ok, verifier.Verify(ch, resp, now, false));
            Assert.Equal(AsymmetricVerifyResult.UnknownChallenge, verifier.Verify(ch, resp, now, false));

            var chOld = verifier.Issue(now);
            var respOld = AsymmetricChallengeProtocol.Respond(priv, pcId, chOld.Bytes, phoneUnlocked: true)!;
            Assert.Equal(AsymmetricVerifyResult.Expired, verifier.Verify(chOld, respOld, now.AddSeconds(6), false));
        }
    }

    [Fact]
    public void Verify_TamperedFlags_ReturnsBadSignature()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        using (var verifier = new AsymmetricChallengeVerifier(spki, pcId))
        {
            var now = DateTimeOffset.UtcNow;
            var ch = verifier.Issue(now);
            var resp = AsymmetricChallengeProtocol.Respond(priv, pcId, ch.Bytes, phoneUnlocked: false)!;
            resp[1] = AsymmetricChallengeProtocol.FlagUnlocked; // 篡改 unlocked 标志
            Assert.Equal(AsymmetricVerifyResult.BadSignature, verifier.Verify(ch, resp, now, requireUnlocked: true));
        }
    }

    [Fact]
    public void PublicKeyCode_RoundTripAndValidation()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        {
            var code = PublicKeyCode.Encode(pcId, spki);
            Assert.StartsWith("btp2pub:", code);
            Assert.True(PublicKeyCode.TryDecode(code, out var dPcId, out var dSpki));
            Assert.Equal(pcId, dPcId);
            Assert.Equal(spki, dSpki);

            Assert.False(PublicKeyCode.TryDecode("btp1:invalid", out _, out _));
            Assert.False(PublicKeyCode.TryDecode("btp2pub:!!!", out _, out _));

            // 容忍复制粘贴时混入的换行、空格与零宽字符
            var dirty = "\uFEFF" + code.Insert(20, "\r\n  ").Replace(':', '：');
            Assert.True(PublicKeyCode.TryDecode(dirty, out var dPcId2, out var dSpki2));
            Assert.Equal(pcId, dPcId2);
            Assert.Equal(spki, dSpki2);
        }
    }

    [Fact]
    public void PublicKeyCode_TryDecode_RejectsSpkiOver512BytesAndOversizeText()
    {
        // 手动构造合法 base64url 但 spkiLen=513 (>512) 的 btp2pub: 串
        const int badSpkiLen = 513;
        var raw = new byte[1 + AsymmetricChallengeProtocol.PcIdLen + 2 + badSpkiLen];
        raw[0] = AsymmetricChallengeProtocol.Version;
        RandomNumberGenerator.Fill(raw.AsSpan(1, AsymmetricChallengeProtocol.PcIdLen));
        raw[17] = (byte)(badSpkiLen >> 8);
        raw[18] = (byte)(badSpkiLen & 0xFF);
        var b64 = Convert.ToBase64String(raw).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var oversizeSpkiCode = PublicKeyCode.Prefix + b64;

        Assert.False(PublicKeyCode.TryDecode(oversizeSpkiCode, out _, out _));

        // 超过 4096 字符的输入应直接拒绝
        var hugeInput = PublicKeyCode.Prefix + new string('A', 4100);
        Assert.False(PublicKeyCode.TryDecode(hugeInput, out _, out _));
    }

    [Fact]
    public void Verifier_NullArguments_HandledSafely()
    {
        var (priv, spki, pcId) = NewIdentity();
        using (priv)
        {
            Assert.Throws<ArgumentNullException>(() => new AsymmetricChallengeVerifier(null!, pcId));
            Assert.Throws<ArgumentNullException>(() => new AsymmetricChallengeVerifier(spki, null!));

            using var verifier = new AsymmetricChallengeVerifier(spki, pcId);
            var now = DateTimeOffset.UtcNow;
            var ch = verifier.Issue(now);
            Assert.Equal(AsymmetricVerifyResult.BadFormat, verifier.Verify(ch, null!, now, requireUnlocked: false));
            Assert.Equal(AsymmetricVerifyResult.UnknownChallenge, verifier.Verify(null!, Array.Empty<byte>(), now, requireUnlocked: false));
        }
    }

    [Fact]
    public void IChallengeVerifier_Interface_MapsResultsAndEnforcesValidityAndDispose()
    {
        var (priv, spki, pcId) = NewIdentity();
        var (otherPriv, _, _) = NewIdentity();
        using (priv)
        using (otherPriv)
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new AsymmetricChallengeVerifier(spki, pcId, TimeSpan.Zero));
            Assert.Throws<ArgumentOutOfRangeException>(() => new AsymmetricChallengeVerifier(spki, pcId, TimeSpan.FromSeconds(-1)));

            IChallengeVerifier v = new AsymmetricChallengeVerifier(spki, pcId, TimeSpan.FromSeconds(5));
            Assert.Equal(AsymmetricChallengeProtocol.Version, v.ProtocolVersion);

            var now = DateTimeOffset.UtcNow;

            // Ok
            var chOk = v.Issue(now);
            var rOk = AsymmetricChallengeProtocol.Respond(priv, pcId, chOk.Bytes, true)!;
            Assert.Equal(VerifyResult.Ok, v.Verify(chOk, rOk, now, true));

            // UnknownChallenge (replay)
            Assert.Equal(VerifyResult.UnknownChallenge, v.Verify(chOk, rOk, now, true));

            // BadSignature -> BadMac
            var chBad = v.Issue(now);
            var rBad = AsymmetricChallengeProtocol.Respond(otherPriv, pcId, chBad.Bytes, true)!;
            Assert.Equal(VerifyResult.BadMac, v.Verify(chBad, rBad, now, true));

            // PhoneLocked
            var chLocked = v.Issue(now);
            var rLocked = AsymmetricChallengeProtocol.Respond(priv, pcId, chLocked.Bytes, false)!;
            Assert.Equal(VerifyResult.PhoneLocked, v.Verify(chLocked, rLocked, now, true));

            // Expired
            var chExp = v.Issue(now);
            var rExp = AsymmetricChallengeProtocol.Respond(priv, pcId, chExp.Bytes, true)!;
            Assert.Equal(VerifyResult.Expired, v.Verify(chExp, rExp, now.AddSeconds(6), false));

            // BadFormat
            var chFmt = v.Issue(now);
            Assert.Equal(VerifyResult.BadFormat, v.Verify(chFmt, new byte[] { 2, 1, 0 }, now, false));

            // Dispose idempotency + post-dispose guard
            var chAfter = v.Issue(now);
            v.Dispose();
            v.Dispose();
            Assert.Throws<ObjectDisposedException>(() => v.Issue(now));
            Assert.Throws<ObjectDisposedException>(() => v.Verify(chAfter, rOk, now, false));
        }
    }
}
