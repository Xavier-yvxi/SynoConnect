using System.Security.Cryptography;
using System.Text;

namespace BtProximity.Protocol;

public enum AsymmetricVerifyResult { Ok, BadFormat, UnknownChallenge, Expired, BadSignature, PhoneLocked }

/// <summary>
/// 协议 v2 (BTP2): 手机端 TEE/StrongBox 持有 ECDSA P-256 私钥, PC 端仅保存公钥。
/// 即使 PC 端文件全部泄露, 攻击者也无法伪造手机应答。
/// </summary>
public static class AsymmetricChallengeProtocol
{
    public const byte Version = 2;
    public const int NonceLen = 16;
    public const int ChallengeLen = 25;
    public const int PcIdLen = 16;
    public const int MinResponseLen = 3 + 8; // ver(1) + flags(1) + sigLen(1) + min DER
    public const int MaxResponseLen = 3 + 80; // P-256 DER sig <= 72B
    public const byte FlagUnlocked = 0x01;
    static readonly byte[] Label = Encoding.ASCII.GetBytes("BTP2-RESP");

    public static byte[] BuildSignedPayload(byte[] pcId, byte[] challenge, byte flags)
    {
        var msg = new byte[Label.Length + PcIdLen + ChallengeLen + 1];
        Label.CopyTo(msg, 0);
        pcId.CopyTo(msg, Label.Length);
        challenge.CopyTo(msg, Label.Length + PcIdLen);
        msg[^1] = flags;
        return msg;
    }

    /// <summary>测试/参考签名实现(生产环境私钥在 Android Keystore TEE/StrongBox 内, 不离开手机)。</summary>
    public static byte[]? Respond(ECDsa privateKey, byte[] pcId, byte[] challenge, bool phoneUnlocked)
    {
        if (challenge.Length != ChallengeLen || challenge[0] != Version || pcId.Length != PcIdLen) return null;
        byte flags = phoneUnlocked ? FlagUnlocked : (byte)0;
        var payload = BuildSignedPayload(pcId, challenge, flags);
        var derSig = privateKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        if (derSig.Length is 0 or > 255) return null;
        var resp = new byte[3 + derSig.Length];
        resp[0] = Version;
        resp[1] = flags;
        resp[2] = (byte)derSig.Length;
        derSig.CopyTo(resp, 3);
        return resp;
    }
}

/// <summary>PC 侧 v2 非对称挑战验证器: 仅持有手机公钥(SPKI DER), 一次性验证。</summary>
public sealed class AsymmetricChallengeVerifier : IChallengeVerifier
{
    const int MaxOutstanding = 1024;
    readonly ECDsa _publicKey;
    readonly byte[] _pcId;
    readonly TimeSpan _validity;
    readonly Dictionary<string, Challenge> _outstanding = new();
    readonly object _gate = new();
    bool _disposed;

    public byte ProtocolVersion => AsymmetricChallengeProtocol.Version;

    public AsymmetricChallengeVerifier(byte[] subjectPublicKeyInfoDer, byte[] pcId, TimeSpan? validity = null)
    {
        ArgumentNullException.ThrowIfNull(subjectPublicKeyInfoDer);
        ArgumentNullException.ThrowIfNull(pcId);
        if (pcId.Length != AsymmetricChallengeProtocol.PcIdLen)
            throw new ArgumentException("pcId 必须 16 字节", nameof(pcId));
        var v = validity ?? TimeSpan.FromSeconds(5);
        if (v <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(validity), "validity 必须大于 0");

        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(subjectPublicKeyInfoDer, out var read);
            if (read != subjectPublicKeyInfoDer.Length)
                throw new ArgumentException("SPKI 公钥包含多余字节");
            var parms = ecdsa.ExportParameters(includePrivateParameters: false);
            if (!parms.Curve.IsNamed || parms.Curve.Oid?.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
                throw new ArgumentException("仅支持 ECDSA P-256 (secp256r1) 公钥");
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }

        _publicKey = ecdsa;
        _pcId = (byte[])pcId.Clone();
        _validity = v;
    }

    public Challenge Issue(DateTimeOffset now)
    {
        var bytes = new byte[AsymmetricChallengeProtocol.ChallengeLen];
        bytes[0] = AsymmetricChallengeProtocol.Version;
        RandomNumberGenerator.Fill(bytes.AsSpan(1, AsymmetricChallengeProtocol.NonceLen));
        Wire.WriteU64(bytes.AsSpan(17, 8), (ulong)Wire.UnixMs(now));
        var stored = new Challenge((byte[])bytes.Clone(), now);
        var keyHex = Convert.ToHexString(stored.Nonce);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            foreach (var k in _outstanding
                .Where(kv => now - kv.Value.IssuedAt > _validity || now < kv.Value.IssuedAt)
                .Select(kv => kv.Key)
                .ToList())
            {
                _outstanding.Remove(k);
            }
            if (_outstanding.Count >= MaxOutstanding)
            {
                string? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kv in _outstanding)
                {
                    if (kv.Value.IssuedAt < oldestTime)
                    {
                        oldestTime = kv.Value.IssuedAt;
                        oldestKey = kv.Key;
                    }
                }
                if (oldestKey is not null) _outstanding.Remove(oldestKey);
            }
            _outstanding[keyHex] = stored;
        }
        return new Challenge(bytes, now);
    }

    public AsymmetricVerifyResult Verify(Challenge challenge, byte[] response, DateTimeOffset now, bool requireUnlocked)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (challenge is null || challenge.Bytes is null || challenge.Bytes.Length != AsymmetricChallengeProtocol.ChallengeLen)
                return AsymmetricVerifyResult.UnknownChallenge;
            if (!_outstanding.Remove(Convert.ToHexString(challenge.Nonce), out var stored))
                return AsymmetricVerifyResult.UnknownChallenge;
            if (now - stored.IssuedAt > _validity || now < stored.IssuedAt)
                return AsymmetricVerifyResult.Expired;
            if (response is null ||
                response.Length < AsymmetricChallengeProtocol.MinResponseLen ||
                response.Length > AsymmetricChallengeProtocol.MaxResponseLen ||
                response[0] != AsymmetricChallengeProtocol.Version ||
                (response[1] & 0xFE) != 0)
                return AsymmetricVerifyResult.BadFormat;

            int sigLen = response[2];
            if (3 + sigLen != response.Length)
                return AsymmetricVerifyResult.BadFormat;

            var payload = AsymmetricChallengeProtocol.BuildSignedPayload(_pcId, stored.Bytes, response[1]);
            var sig = response.AsSpan(3, sigLen);
            bool ok;
            try
            {
                ok = _publicKey.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }
            catch (CryptographicException)
            {
                return AsymmetricVerifyResult.BadSignature;
            }
            if (!ok) return AsymmetricVerifyResult.BadSignature;
            if (requireUnlocked && (response[1] & AsymmetricChallengeProtocol.FlagUnlocked) == 0)
                return AsymmetricVerifyResult.PhoneLocked;
            return AsymmetricVerifyResult.Ok;
        }
    }

    VerifyResult IChallengeVerifier.Verify(Challenge challenge, byte[] response, DateTimeOffset now, bool requireUnlocked) =>
        Verify(challenge, response, now, requireUnlocked) switch
        {
            AsymmetricVerifyResult.Ok => VerifyResult.Ok,
            AsymmetricVerifyResult.BadFormat => VerifyResult.BadFormat,
            AsymmetricVerifyResult.UnknownChallenge => VerifyResult.UnknownChallenge,
            AsymmetricVerifyResult.Expired => VerifyResult.Expired,
            AsymmetricVerifyResult.BadSignature => VerifyResult.BadMac,
            AsymmetricVerifyResult.PhoneLocked => VerifyResult.PhoneLocked,
            _ => VerifyResult.BadMac
        };

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _outstanding.Clear();
            _publicKey.Dispose();
        }
    }
}

/// <summary>手机导出公钥给 PC 的编码格式: "btp2pub:" + Base64Url(ver(1)=2 | pcId(16) | spkiLen(2 BE) | spki)。</summary>
public static class PublicKeyCode
{
    public const string Prefix = "btp2pub:";

    public static string Encode(byte[] pcId, byte[] spkiDer)
    {
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(spkiDer);
        if (pcId.Length != AsymmetricChallengeProtocol.PcIdLen) throw new ArgumentException("pcId 必须 16 字节");
        if (spkiDer.Length is 0 or > 512) throw new ArgumentException("无效 SPKI 公钥长度");
        var buf = new byte[1 + AsymmetricChallengeProtocol.PcIdLen + 2 + spkiDer.Length];
        buf[0] = AsymmetricChallengeProtocol.Version;
        pcId.CopyTo(buf, 1);
        buf[17] = (byte)(spkiDer.Length >> 8);
        buf[18] = (byte)(spkiDer.Length & 0xFF);
        spkiDer.CopyTo(buf, 19);
        var b64 = Convert.ToBase64String(buf).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        return Prefix + b64;
    }

    public static bool TryDecode(string? text, out byte[] pcId, out byte[] spkiDer)
    {
        pcId = Array.Empty<byte>();
        spkiDer = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(text) || text.Length > 4096) return false;
        var sb = new StringBuilder(text.Length);
        foreach (var ch in text)
        {
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch is '\uFEFF' or '\u2060' || (ch >= '\u200B' && ch <= '\u200F'))
                continue;
            sb.Append(ch == '：' ? ':' : ch);
        }
        var clean = sb.ToString();
        if (!clean.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase)) return false;
        var body = clean[Prefix.Length..].Replace('-', '+').Replace('_', '/');
        body = body.PadRight(body.Length + (4 - body.Length % 4) % 4, '=');
        byte[] raw;
        try { raw = Convert.FromBase64String(body); }
        catch { return false; }
        if (raw.Length < 19 || raw[0] != AsymmetricChallengeProtocol.Version) return false;
        int len = (raw[17] << 8) | raw[18];
        if (len is <= 0 or > 512 || 19 + len != raw.Length) return false;
        pcId = raw[1..17];
        spkiDer = raw[19..];
        return true;
    }
}
