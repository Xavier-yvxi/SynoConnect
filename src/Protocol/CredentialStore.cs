using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace BtProximity.Protocol;

/// <summary>
/// 自动解锁凭据存储:DPAPI(机器范围)加密,文件 ACL 仅 SYSTEM 与 Administrators。
/// 格式(与 C++ Credential Provider 对应):
///   ver(1)=1 | domainLen(2, BE) | userLen(2, BE) | passLen(2, BE) | domainUtf16LE | userUtf16LE | passUtf16LE
/// 所有长度单位均为字节。
/// </summary>
public sealed class CredentialStore
{
    public const byte Version = 1;
    public const int MaxFieldBytes = 1024;
    static readonly byte[] Entropy = Encoding.UTF8.GetBytes("BtProximity.cred.v1");

    public string Path { get; }
    readonly bool _restrictAcl;
    readonly Action<string>? _restrictOverride;

    /// <param name="restrictAcl">生产环境必须为 true;仅测试时可关闭。</param>
    public CredentialStore(string? path = null, bool restrictAcl = true)
        : this(path, restrictAcl, restrictOverride: null) { }

    internal CredentialStore(string? path, bool restrictAcl, Action<string>? restrictOverride)
    {
        _restrictAcl = restrictAcl;
        _restrictOverride = restrictOverride;
        Path = path ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity", "credentials.bin");
    }

    public bool Exists => File.Exists(Path);

    public static byte[] EncodePlain(string domain, string username, string password)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(username);
        ArgumentNullException.ThrowIfNull(password);
        if (domain.Contains('\0') || username.Contains('\0') || password.Contains('\0'))
            throw new ArgumentException("凭据字段不能包含空字符");

        byte[]? dBytes = null, uBytes = null, pBytes = null;
        try
        {
            dBytes = Encoding.Unicode.GetBytes(domain);
            uBytes = Encoding.Unicode.GetBytes(username);
            pBytes = Encoding.Unicode.GetBytes(password);
            if (dBytes.Length > MaxFieldBytes || uBytes.Length > MaxFieldBytes || pBytes.Length > MaxFieldBytes)
                throw new ArgumentException("凭据字段过长");
            var buf = new byte[7 + dBytes.Length + uBytes.Length + pBytes.Length];
            buf[0] = Version;
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), (ushort)dBytes.Length);
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(3, 2), (ushort)uBytes.Length);
            BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(5, 2), (ushort)pBytes.Length);
            var off = 7;
            dBytes.CopyTo(buf, off); off += dBytes.Length;
            uBytes.CopyTo(buf, off); off += uBytes.Length;
            pBytes.CopyTo(buf, off);
            return buf;
        }
        finally
        {
            if (dBytes is not null) CryptographicOperations.ZeroMemory(dBytes);
            if (uBytes is not null) CryptographicOperations.ZeroMemory(uBytes);
            if (pBytes is not null) CryptographicOperations.ZeroMemory(pBytes);
        }
    }

    public static bool TryDecodePlain(ReadOnlySpan<byte> plain, out string domain, out string username, out string password)
    {
        domain = ""; username = ""; password = "";
        if (plain.Length < 7 || plain[0] != Version) return false;
        int dLen = BinaryPrimitives.ReadUInt16BigEndian(plain.Slice(1, 2));
        int uLen = BinaryPrimitives.ReadUInt16BigEndian(plain.Slice(3, 2));
        int pLen = BinaryPrimitives.ReadUInt16BigEndian(plain.Slice(5, 2));
        if (dLen > MaxFieldBytes || uLen > MaxFieldBytes || pLen > MaxFieldBytes) return false;
        if ((dLen & 1) != 0 || (uLen & 1) != 0 || (pLen & 1) != 0) return false;
        if (plain.Length != 7 + dLen + uLen + pLen) return false;
        int off = 7;
        var d = Encoding.Unicode.GetString(plain.Slice(off, dLen)); off += dLen;
        var u = Encoding.Unicode.GetString(plain.Slice(off, uLen)); off += uLen;
        var p = Encoding.Unicode.GetString(plain.Slice(off, pLen));
        if (string.IsNullOrWhiteSpace(u) || d.Contains('\0') || u.Contains('\0') || p.Contains('\0'))
            return false;
        domain = d;
        username = u;
        password = p;
        return true;
    }

    public void Save(string domain, string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username)) throw new ArgumentException("用户名不能为空", nameof(username));
        var plain = EncodePlain(domain ?? "", username, password ?? "");
        try
        {
            var cipher = ProtectedData.Protect(plain, Entropy, DataProtectionScope.LocalMachine);
            ProtectedFileStorage.WriteAllBytes(Path, cipher, _restrictAcl, _restrictOverride);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public bool TryLoad(out string domain, out string username, out string password)
    {
        domain = ""; username = ""; password = "";
        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(File.ReadAllBytes(Path), Entropy, DataProtectionScope.LocalMachine);
            return TryDecodePlain(plain, out domain, out username, out password);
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
