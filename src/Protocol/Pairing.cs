using System.Security.Cryptography;

namespace BtProximity.Protocol;

/// <summary>配对串 "btp1:" + Base64Url(ver(1) | pcId(16) | K(32)),见 docs/protocol.md §1。</summary>
public static class PairingCode
{
    public const string Prefix = "btp1:";
    const int MaxCodeChars = 512;

    public static string Encode(byte[] pcId, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(key);
        if (pcId.Length != ChallengeProtocol.PcIdLen || key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException("长度错误");
        var raw = new byte[1 + ChallengeProtocol.PcIdLen + ChallengeProtocol.KeyLen];
        try
        {
            raw[0] = ChallengeProtocol.Version;
            pcId.CopyTo(raw, 1);
            key.CopyTo(raw, 1 + ChallengeProtocol.PcIdLen);
            return Prefix + Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }

    public static bool TryDecode(string? text, out byte[] pcId, out byte[] key)
    {
        pcId = []; key = [];
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaxCodeChars) return false;
        var s = text.Trim();
        if (!s.StartsWith(Prefix, StringComparison.Ordinal)) return false;
        var b64 = s[Prefix.Length..].Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        byte[] raw;
        try { raw = Convert.FromBase64String(b64); } catch (FormatException) { return false; }
        try
        {
            if (raw.Length != 49 || raw[0] != ChallengeProtocol.Version) return false;
            pcId = raw[1..17];
            key = raw[17..49];
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(raw);
        }
    }
}

/// <summary>配对数据存储:DPAPI(机器范围)加密,文件 ACL 仅 SYSTEM 与 Administrators。</summary>
public sealed class PairingStore
{
    static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes("BtProximity.pairing.v1");
    public string Path { get; }
    readonly bool _restrictAcl;
    readonly Action<string>? _restrictOverride;

    /// <param name="restrictAcl">生产环境必须为 true;仅测试时可关闭。</param>
    public PairingStore(string? path = null, bool restrictAcl = true)
        : this(path, restrictAcl, restrictOverride: null) { }

    internal PairingStore(string? path, bool restrictAcl, Action<string>? restrictOverride)
    {
        _restrictAcl = restrictAcl;
        _restrictOverride = restrictOverride;
        Path = path ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity", "pairing.bin");
    }

    public bool Exists => File.Exists(Path);

    public void Save(byte[] pcId, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(pcId);
        ArgumentNullException.ThrowIfNull(key);
        if (pcId.Length != ChallengeProtocol.PcIdLen)
            throw new ArgumentException($"pcId 长度必须为 {ChallengeProtocol.PcIdLen} 字节", nameof(pcId));
        if (key.Length != ChallengeProtocol.KeyLen)
            throw new ArgumentException($"key 长度必须为 {ChallengeProtocol.KeyLen} 字节", nameof(key));

        var plain = new byte[ChallengeProtocol.PcIdLen + ChallengeProtocol.KeyLen];
        try
        {
            pcId.CopyTo(plain, 0);
            key.CopyTo(plain, ChallengeProtocol.PcIdLen);
            var cipher = ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);
            ProtectedFileStorage.WriteAllBytes(Path, cipher, _restrictAcl, _restrictOverride);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>读取失败(不存在/无权限/损坏)返回 false。</summary>
    public bool TryLoad(out byte[] pcId, out byte[] key)
    {
        pcId = []; key = [];
        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(File.ReadAllBytes(Path), Entropy, DataProtectionScope.LocalMachine);
            if (plain.Length != 48) return false;
            pcId = plain[..16];
            key = plain[16..];
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return false;
        }
        finally
        {
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Delete() { if (File.Exists(Path)) File.Delete(Path); }
}
