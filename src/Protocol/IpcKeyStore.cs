using System.Security.Cryptography;

namespace BtProximity.Protocol;

/// <summary>IPC 共享密钥存储:DPAPI(机器范围)加密,文件 ACL 仅 SYSTEM 与 Administrators。</summary>
public sealed class IpcKeyStore
{
    public const int KeyLen = 32;
    static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes("BtProximity.ipc.v1");
    public string Path { get; }
    readonly bool _restrictAcl;
    readonly Action<string>? _restrictOverride;

    /// <param name="restrictAcl">生产环境必须为 true;仅测试时可关闭。</param>
    public IpcKeyStore(string? path = null, bool restrictAcl = true)
        : this(path, restrictAcl, restrictOverride: null) { }

    internal IpcKeyStore(string? path, bool restrictAcl, Action<string>? restrictOverride)
    {
        _restrictAcl = restrictAcl;
        _restrictOverride = restrictOverride;
        Path = path ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity", "ipc.bin");
    }

    public bool Exists => File.Exists(Path);

    public void Save(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length != KeyLen) throw new ArgumentException($"IPC 密钥长度必须为 {KeyLen} 字节", nameof(key));
        var cipher = ProtectedData.Protect(key, Entropy, DataProtectionScope.LocalMachine);
        ProtectedFileStorage.WriteAllBytes(Path, cipher, _restrictAcl, _restrictOverride);
    }

    /// <summary>读取失败(不存在/无权限/损坏)返回 false。</summary>
    public bool TryLoad(out byte[] key)
    {
        key = [];
        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(File.ReadAllBytes(Path), Entropy, DataProtectionScope.LocalMachine);
            if (plain.Length != KeyLen) return false;
            key = plain;
            plain = null;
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

    /// <summary>加载现有密钥;仅在文件不存在或密文损坏时生成新密钥并保存,不会因临时 IO/权限错误覆盖现有密钥。</summary>
    public byte[] LoadOrCreate()
    {
        byte[]? plain = null;
        try
        {
            plain = ProtectedData.Unprotect(File.ReadAllBytes(Path), Entropy, DataProtectionScope.LocalMachine);
            if (plain.Length == KeyLen)
            {
                var loaded = plain;
                plain = null;
                return loaded;
            }
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        catch (CryptographicException) { }
        finally
        {
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }

        var key = RandomNumberGenerator.GetBytes(KeyLen);
        try
        {
            Save(key);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    public void Delete() { if (File.Exists(Path)) File.Delete(Path); }
}
