using System.Security.Cryptography;
using System.Text;
using BtProximity.BleClient;
using BtProximity.Protocol;
using QRCoder;

// btp 命令行配置工具。写入/读取配对数据与解锁凭据需要管理员权限。
//   btp pair            生成新密钥并显示二维码 + 配对串(旧配对被覆盖)
//   btp show            重新显示当前配对二维码 + 配对串
//   btp unpair          删除配对(吊销)
//   btp status          是否已配对、是否已配置自动解锁凭据
//   btp probe           与手机做一次 BLE 挑战应答,打印结果与 RSSI
//   btp cred set        加密保存自动解锁账户密码(DPAPI + SYSTEM/Admin ACL)
//   btp cred status     检查是否已保存自动解锁凭据
//   btp cred clear      删除已保存的自动解锁凭据
var store = new PairingStore();
var credStore = new CredentialStore();

switch (args.FirstOrDefault())
{
    case "pair":
    {
        if (store.Exists && !Confirm("已有配对,覆盖后旧手机将失效。继续?")) return 1;
        var id = RandomNumberGenerator.GetBytes(16);
        var key = RandomNumberGenerator.GetBytes(32);
        string code;
        try
        {
            store.Save(id, key);
            new PairingV2Store().Delete();
            code = PairingCode.Encode(id, key);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException or UnauthorizedAccessException or IOException)
        {
            Console.WriteLine($"保存配对失败: {ex.Message}");
            return 1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        PrintPairing(code, args.Contains("--no-qr"));
        return 0;
    }
    case "show":
    case "qr":
    {
        if (!store.TryLoad(out var id, out var key)) { Console.WriteLine("未配对,或无权读取(请以管理员运行)"); return 1; }
        string code;
        try
        {
            code = PairingCode.Encode(id, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
        PrintPairing(code, args.Contains("--no-qr"));
        return 0;
    }
    case "unpair":
        try
        {
            store.Delete();
            new PairingV2Store().Delete();
            Console.WriteLine("已删除配对（v1 与 v2 公钥）。手机端也请点\"取消配对\"。");
            return 0;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            Console.WriteLine($"删除配对失败: {ex.Message}");
            return 1;
        }
    case "status":
    {
        var v2Store = new PairingV2Store();
        Console.WriteLine(store.Exists ? $"已配对 v1 ({store.Path})" : "未配对 v1");
        Console.WriteLine(v2Store.Exists ? $"已导入 v2 硬件公钥 ({v2Store.Path})" : "未导入 v2 硬件公钥");
        Console.WriteLine(credStore.Exists ? $"解锁凭据(DPAPI): 已保存 ({credStore.Path})" : "解锁凭据(DPAPI): 未保存");
        if (LsaCredentialStore.TryExists(out var lsaExists, out _))
            Console.WriteLine(lsaExists ? $"解锁凭据(LSA): 已保存 ({LsaCredentialStore.DefaultKeyName})" : "解锁凭据(LSA): 未保存");
        else
            Console.WriteLine("解锁凭据(LSA): 无权读取(请以管理员运行)");
        return 0;
    }
    case "probe":
    {
        var v2Store = new PairingV2Store();
        bool requireUnlocked = !args.Contains("--allow-locked");
        if (v2Store.TryLoad(out var v2PcId, out var pubKey))
        {
            using var v2 = new AsymmetricChallengeVerifier(pubKey, v2PcId);
            Console.WriteLine($"扫描并认证 v2(requireUnlocked={requireUnlocked})...");
            var r = await BleChallengeClient.AuthenticateAsync(v2, requireUnlocked, TimeSpan.FromSeconds(15), CancellationToken.None);
            Console.WriteLine($"结果: {(r.Authenticated ? "通过" : "失败")}  verify={r.Verify}  RSSI={r.Rssi}  耗时={r.ElapsedMs}ms  {r.Error}");
            return r.Authenticated ? 0 : 2;
        }
        if (!store.TryLoad(out var id, out var key)) { Console.WriteLine("未配对,或无权读取(请以管理员运行)"); return 1; }
        try
        {
            using var v = new ChallengeVerifier(key, id);
            Console.WriteLine($"扫描并认证(requireUnlocked={requireUnlocked})...");
            var r = await BleChallengeClient.AuthenticateAsync(v, requireUnlocked, TimeSpan.FromSeconds(15), CancellationToken.None);
            Console.WriteLine($"结果: {(r.Authenticated ? "通过" : "失败")}  verify={r.Verify}  RSSI={r.Rssi}  耗时={r.ElapsedMs}ms  {r.Error}");
            return r.Authenticated ? 0 : 2;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
    case "cred":
        return HandleCred(credStore, args.Skip(1).FirstOrDefault(a => a != "--lsa"), args.Contains("--lsa"));
    case "v2":
        return HandleV2(args.ElementAtOrDefault(1), args.ElementAtOrDefault(2));
    default:
        Console.WriteLine("用法: btp pair | show | qr | unpair | status | probe [--allow-locked] | v2 <import <code>|status|clear> | cred <set|status|clear> [--lsa]");
        return 1;
}

static void PrintPairing(string code, bool noQr)
{
    Console.WriteLine("请用手机 App 扫描下方二维码配对(它等同于密钥,不要泄露、不要截图外传):\n");
    if (!noQr)
    {
        try
        {
            using var gen = new QRCodeGenerator();
            using var data = gen.CreateQrCode(code, QRCodeGenerator.ECCLevel.M);
            var ascii = new AsciiQRCode(data);
            var oldBg = Console.BackgroundColor;
            var oldFg = Console.ForegroundColor;
            try
            {
                // 黑底终端下反转色块,确保呈现标准“白底黑码”,并加宽静默区提高扫码识别率。
                Console.BackgroundColor = ConsoleColor.Black;
                Console.ForegroundColor = ConsoleColor.White;
                Console.WriteLine(ascii.GetGraphic(1, drawQuietZones: true, whiteSpaceString: "██", darkColorString: "  "));
            }
            finally
            {
                Console.BackgroundColor = oldBg;
                Console.ForegroundColor = oldFg;
            }
            Console.WriteLine();
        }
        catch
        {
            // 回退到仅文本输出
        }
    }
    Console.WriteLine("备用配对串(无法扫码时粘贴):");
    Console.WriteLine(code);
}

static int HandleV2(string? sub, string? arg)
{
    var v2Store = new PairingV2Store();
    switch (sub)
    {
        case "status":
            Console.WriteLine(v2Store.Exists ? $"已导入 v2 硬件公钥 ({v2Store.Path})" : "未导入 v2 硬件公钥");
            return 0;
        case "clear":
            try
            {
                v2Store.Delete();
                Console.WriteLine("已删除 v2 硬件公钥。");
                return 0;
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or UnauthorizedAccessException or IOException)
            {
                Console.WriteLine($"删除失败: {ex.Message}");
                return 1;
            }
        case "import":
        {
            var code = arg;
            if (string.IsNullOrWhiteSpace(code))
            {
                Console.Write("请粘贴手机导出的 btp2pub: 公钥串: ");
                code = Console.ReadLine();
            }
            if (!PublicKeyCode.TryDecode(code, out var pcId, out var spki))
            {
                Console.WriteLine("无效的 btp2pub: 公钥串。");
                return 1;
            }
            try
            {
                v2Store.Save(pcId, spki);
                Console.WriteLine($"已导入 ECDSA P-256 硬件公钥 ({v2Store.Path})");
                return 0;
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or UnauthorizedAccessException or IOException)
            {
                Console.WriteLine($"导入失败: {ex.Message}");
                return 1;
            }
        }
        default:
            Console.WriteLine("用法: btp v2 <import <code>|status|clear>");
            return 1;
    }
}

static int HandleCred(CredentialStore credStore, string? sub, bool useLsa)
{
    if (useLsa)
    {
        switch (sub)
        {
            case "status":
                if (!LsaCredentialStore.TryExists(out var lsaExists, out _))
                {
                    Console.WriteLine("LSA Secrets: 无权读取(请以管理员运行)");
                    return 1;
                }
                Console.WriteLine(lsaExists
                    ? $"LSA Secrets 已保存 ({LsaCredentialStore.DefaultKeyName})"
                    : "LSA Secrets 未保存");
                return 0;
            case "clear":
            {
                var (ok, msg) = LsaCredentialStore.Delete();
                Console.WriteLine(msg);
                return ok ? 0 : 1;
            }
            case "set":
            {
                Console.WriteLine("注意: 微软账户请填写账户密码(不是 PIN), 将写入本机 LSA Secrets。");
                Console.Write("域/计算机名(本地账户留空或填 .): ");
                var domain = Console.ReadLine()?.Trim() ?? "";
                if (domain.Length == 0) domain = ".";
                Console.Write("用户名: ");
                var user = Console.ReadLine()?.Trim() ?? "";
                if (user.Length == 0) { Console.WriteLine("用户名不能为空。"); return 1; }
                Console.Write("密码(输入不会显示): ");
                var pass = ReadPasswordMasked();
                Console.WriteLine();
                var (ok, msg) = LsaCredentialStore.Save(domain, user, pass);
                Console.WriteLine(msg);
                return ok ? 0 : 1;
            }
            default:
                Console.WriteLine("用法: btp cred <set|status|clear> [--lsa]");
                return 1;
        }
    }
    switch (sub)
    {
        case "status":
            Console.WriteLine(credStore.Exists ? $"已保存 ({credStore.Path})" : "未保存");
            return 0;
        case "clear":
            try
            {
                credStore.Delete();
                Console.WriteLine("已删除自动解锁凭据。");
                return 0;
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or UnauthorizedAccessException or IOException)
            {
                Console.WriteLine($"删除失败: {ex.Message}");
                return 1;
            }
        case "set":
        {
            Console.WriteLine("注意: 微软账户请填写账户密码(不是 PIN),并关闭“仅允许 Windows Hello 登录”。");
            Console.Write("域/计算机名(本地账户留空或填 .): ");
            var domain = Console.ReadLine()?.Trim() ?? "";
            if (domain.Length == 0) domain = ".";
            Console.Write("用户名: ");
            var user = Console.ReadLine()?.Trim() ?? "";
            if (user.Length == 0) { Console.WriteLine("用户名不能为空。"); return 1; }
            Console.Write("密码(输入不会显示): ");
            var pass = ReadPasswordMasked();
            Console.WriteLine();
            try
            {
                credStore.Save(domain, user, pass);
                Console.WriteLine($"已加密保存到 {credStore.Path} (ACL 仅 SYSTEM 与 Administrators)。");
                return 0;
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException or UnauthorizedAccessException or IOException)
            {
                Console.WriteLine($"保存失败: {ex.Message}");
                return 1;
            }
        }
        default:
            Console.WriteLine("用法: btp cred <set|status|clear>");
            return 1;
    }
}

static string ReadPasswordMasked()
{
    var sb = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter) break;
        if (key.Key == ConsoleKey.Backspace)
        {
            if (sb.Length > 0) sb.Length--;
        }
        else if (!char.IsControl(key.KeyChar))
        {
            sb.Append(key.KeyChar);
        }
    }
    return sb.ToString();
}

static bool Confirm(string q)
{
    Console.Write(q + " (y/N) ");
    return string.Equals(Console.ReadLine()?.Trim(), "y", StringComparison.OrdinalIgnoreCase);
}
