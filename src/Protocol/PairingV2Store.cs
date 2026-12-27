using System.Text;

namespace BtProximity.Protocol;

/// <summary>
/// 协议 v2 (BTP2) 手机端硬件公钥存储（仅保存 pcId 与 ECDSA P-256 SPKI 公钥，无任何私钥或对称密钥）。
/// 文件通过 ProtectedFileStorage 原子写入并限制 ACL 为 SYSTEM 与 Administrators，防止未授权替换公钥或符号链接劫持。
/// </summary>
public sealed class PairingV2Store
{
    public string Path { get; }
    readonly bool _restrictAcl;

    public PairingV2Store(string? path = null, bool restrictAcl = true)
    {
        _restrictAcl = restrictAcl;
        Path = path ?? System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity", "pairing_v2.pub");
    }

    public bool Exists => File.Exists(Path);

    public void Save(byte[] pcId, byte[] spkiDer)
    {
        // 先用 AsymmetricChallengeVerifier 强校验曲线为 P-256 且格式合法
        using var check = new AsymmetricChallengeVerifier(spkiDer, pcId);
        var code = PublicKeyCode.Encode(pcId, spkiDer);
        ProtectedFileStorage.WriteAllBytes(Path, Encoding.UTF8.GetBytes(code), _restrictAcl);
    }

    public bool TryLoad(out byte[] pcId, out byte[] spkiDer)
    {
        pcId = Array.Empty<byte>();
        spkiDer = Array.Empty<byte>();
        try
        {
            if (!File.Exists(Path)) return false;
            if ((File.GetAttributes(Path) & FileAttributes.ReparsePoint) != 0) return false;
            var code = File.ReadAllText(Path);
            if (!PublicKeyCode.TryDecode(code, out pcId, out spkiDer)) return false;
            using var check = new AsymmetricChallengeVerifier(spkiDer, pcId);
            return true;
        }
        catch
        {
            pcId = Array.Empty<byte>();
            spkiDer = Array.Empty<byte>();
            return false;
        }
    }

    public void Delete()
    {
        if (File.Exists(Path)) File.Delete(Path);
    }
}
