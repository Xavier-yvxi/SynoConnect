using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace BtProximity.Protocol;

/// <summary>
/// 基于 Windows LSA Secrets (LsaStorePrivateData / LsaRetrievePrivateData) 的自动解锁凭据存储。
/// 使用 "L$" 前缀确保仅本机 SYSTEM 与 Administrators 可读且不通过网络导出。
/// 内部载荷完全复用 CredentialStore.EncodePlain / TryDecodePlain。
/// </summary>
public static class LsaCredentialStore
{
    public const string DefaultKeyName = "L$BtProximity.Cred.v1";

    const uint PolicyCreateSecret = 0x00000020;
    const uint PolicyGetPrivateInformation = 0x00000004;
    const uint StatusObjectNameNotFound = 0xC0000034;
    const int MaxKeyNameBytes = 512;
    const int MaxPayloadBytes = 16384;

    [StructLayout(LayoutKind.Sequential)]
    struct LsaUnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct LsaObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [DllImport("advapi32.dll")]
    static extern uint LsaOpenPolicy(
        IntPtr systemName,
        ref LsaObjectAttributes objectAttributes,
        uint desiredAccess,
        out IntPtr policyHandle);

    [DllImport("advapi32.dll")]
    static extern uint LsaStorePrivateData(
        IntPtr policyHandle,
        ref LsaUnicodeString keyName,
        IntPtr privateData);

    [DllImport("advapi32.dll")]
    static extern uint LsaRetrievePrivateData(
        IntPtr policyHandle,
        ref LsaUnicodeString keyName,
        out IntPtr privateData);

    [DllImport("advapi32.dll")]
    static extern uint LsaFreeMemory(IntPtr buffer);

    [DllImport("advapi32.dll")]
    static extern uint LsaClose(IntPtr objectHandle);

    [DllImport("advapi32.dll")]
    static extern uint LsaNtStatusToWinError(uint status);

    static bool TryValidateKeyName(string? keyName, out string error)
    {
        if (string.IsNullOrEmpty(keyName) ||
            !keyName.StartsWith("L$", StringComparison.Ordinal) ||
            keyName.Length <= 2 ||
            string.IsNullOrWhiteSpace(keyName[2..]) ||
            keyName.Contains('\0'))
        {
            error = "LSA Secret 键名无效（必须以 \"L$\" 开头且非空）";
            return false;
        }
        var byteCount = System.Text.Encoding.Unicode.GetByteCount(keyName);
        if (byteCount > MaxKeyNameBytes)
        {
            error = $"LSA Secret 键名过长（UTF-16 字节数 {byteCount} 超过上限 {MaxKeyNameBytes}）";
            return false;
        }
        error = "";
        return true;
    }

    static LsaUnicodeString AllocUnicodeString(string s)
    {
        var bytes = System.Text.Encoding.Unicode.GetBytes(s);
        try
        {
            if (bytes.Length > ushort.MaxValue - 2)
                throw new ArgumentException("LSA UNICODE_STRING 长度超过上限", nameof(s));
            var ptr = Marshal.AllocHGlobal(bytes.Length + 2);
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            Marshal.WriteInt16(ptr, bytes.Length, 0);
            return new LsaUnicodeString
            {
                Length = (ushort)bytes.Length,
                MaximumLength = (ushort)(bytes.Length + 2),
                Buffer = ptr
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    static void FreeUnicodeString(ref LsaUnicodeString s, int zeroBytes)
    {
        if (s.Buffer != IntPtr.Zero)
        {
            for (var i = 0; i < zeroBytes; i++) Marshal.WriteByte(s.Buffer, i, 0);
            Marshal.FreeHGlobal(s.Buffer);
            s.Buffer = IntPtr.Zero;
        }
        s.Length = 0;
        s.MaximumLength = 0;
    }

    static void FreeLsaMemoryZeroed(IntPtr ptr)
    {
        if (ptr == IntPtr.Zero) return;
        try
        {
            var data = Marshal.PtrToStructure<LsaUnicodeString>(ptr);
            if (data.Buffer != IntPtr.Zero && data.Length > 0)
            {
                for (var i = 0; i < data.Length; i++)
                    Marshal.WriteByte(data.Buffer, i, 0);
            }
        }
        catch
        {
            // 确保始终释放 LSA 内存
        }
        finally
        {
            LsaFreeMemory(ptr);
        }
    }

    static (bool Ok, string Message) OpenPolicy(uint access, out IntPtr handle)
    {
        handle = IntPtr.Zero;
        if (!OperatingSystem.IsWindows())
            return (false, "LSA Secrets 仅支持 Windows");
        var oa = new LsaObjectAttributes { Length = Marshal.SizeOf<LsaObjectAttributes>() };
        var status = LsaOpenPolicy(IntPtr.Zero, ref oa, access, out handle);
        if (status != 0)
            return (false, $"LsaOpenPolicy 失败 (Win32={LsaNtStatusToWinError(status)}, NTSTATUS=0x{status:X8})");
        return (true, "");
    }

    public static (bool Ok, string Message) Save(string domain, string username, string password, string keyName = DefaultKeyName)
    {
        if (string.IsNullOrWhiteSpace(username))
            return (false, "用户名不能为空");
        if (!TryValidateKeyName(keyName, out var keyErr))
            return (false, keyErr);

        byte[]? plain = null;
        try
        {
            plain = CredentialStore.EncodePlain(domain ?? "", username, password ?? "");
        }
        catch (ArgumentException ex)
        {
            return (false, ex.Message);
        }

        var policy = IntPtr.Zero;
        var key = default(LsaUnicodeString);
        var dataPtr = IntPtr.Zero;
        var dataBuf = IntPtr.Zero;
        try
        {
            // 将二进制字节按 base64 编码后存入 LSA_UNICODE_STRING，避免奇数长度/空字符截断问题
            var b64 = Convert.ToBase64String(plain);
            var b64Bytes = System.Text.Encoding.Unicode.GetBytes(b64);
            var dataBufSize = b64Bytes.Length + 2;
            try
            {
                if (b64Bytes.Length > ushort.MaxValue - 2)
                    return (false, "凭据数据超过 LSA 长度上限");

                var (opened, msg) = OpenPolicy(PolicyCreateSecret, out policy);
                if (!opened) return (false, msg);

                key = AllocUnicodeString(keyName);
                dataBuf = Marshal.AllocHGlobal(dataBufSize);
                Marshal.Copy(b64Bytes, 0, dataBuf, b64Bytes.Length);
                Marshal.WriteInt16(dataBuf, b64Bytes.Length, 0);

                var data = new LsaUnicodeString
                {
                    Length = (ushort)b64Bytes.Length,
                    MaximumLength = (ushort)dataBufSize,
                    Buffer = dataBuf
                };
                dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<LsaUnicodeString>());
                Marshal.StructureToPtr(data, dataPtr, false);

                var status = LsaStorePrivateData(policy, ref key, dataPtr);
                if (status != 0)
                    return (false, $"LsaStorePrivateData 失败 (Win32={LsaNtStatusToWinError(status)}, NTSTATUS=0x{status:X8})");
                return (true, $"已加密写入 LSA Secrets ({keyName})");
            }
            finally
            {
                if (dataBuf != IntPtr.Zero)
                {
                    for (var i = 0; i < dataBufSize; i++) Marshal.WriteByte(dataBuf, i, 0);
                    Marshal.FreeHGlobal(dataBuf);
                }
                CryptographicOperations.ZeroMemory(b64Bytes);
            }
        }
        catch (ArgumentException ex)
        {
            return (false, ex.Message);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
            FreeUnicodeString(ref key, key.MaximumLength);
            if (policy != IntPtr.Zero) LsaClose(policy);
        }
    }

    public static bool TryExists(out bool exists, out string error, string keyName = DefaultKeyName)
    {
        exists = false;
        if (!TryValidateKeyName(keyName, out error))
            return false;

        var (opened, msg) = OpenPolicy(PolicyGetPrivateInformation, out var policy);
        if (!opened)
        {
            error = msg;
            return false;
        }
        var key = default(LsaUnicodeString);
        var ptr = IntPtr.Zero;
        try
        {
            key = AllocUnicodeString(keyName);
            var status = LsaRetrievePrivateData(policy, ref key, out ptr);
            if (status == 0)
            {
                exists = ptr != IntPtr.Zero;
                error = "";
                return true;
            }
            if (status == StatusObjectNameNotFound)
            {
                exists = false;
                error = "";
                return true;
            }
            error = $"LsaRetrievePrivateData 失败 (Win32={LsaNtStatusToWinError(status)}, NTSTATUS=0x{status:X8})";
            return false;
        }
        finally
        {
            FreeLsaMemoryZeroed(ptr);
            FreeUnicodeString(ref key, key.MaximumLength);
            LsaClose(policy);
        }
    }

    public static bool Exists(string keyName = DefaultKeyName)
        => TryExists(out var exists, out _, keyName) && exists;

    public static bool TryLoad(out string domain, out string username, out string password, string keyName = DefaultKeyName)
    {
        domain = ""; username = ""; password = "";
        if (!TryValidateKeyName(keyName, out _))
            return false;

        var (opened, _) = OpenPolicy(PolicyGetPrivateInformation, out var policy);
        if (!opened) return false;

        var key = default(LsaUnicodeString);
        var ptr = IntPtr.Zero;
        byte[]? plain = null;
        try
        {
            key = AllocUnicodeString(keyName);
            var status = LsaRetrievePrivateData(policy, ref key, out ptr);
            if (status != 0 || ptr == IntPtr.Zero) return false;

            var data = Marshal.PtrToStructure<LsaUnicodeString>(ptr);
            if (data.Buffer == IntPtr.Zero ||
                data.Length == 0 ||
                (data.Length & 1) != 0 ||
                data.Length > MaxPayloadBytes ||
                data.MaximumLength < data.Length)
                return false;

            var raw = new byte[data.Length];
            Marshal.Copy(data.Buffer, raw, 0, data.Length);
            try
            {
                var b64 = System.Text.Encoding.Unicode.GetString(raw);
                plain = Convert.FromBase64String(b64);
                return CredentialStore.TryDecodePlain(plain, out domain, out username, out password);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(raw);
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
            FreeLsaMemoryZeroed(ptr);
            FreeUnicodeString(ref key, key.MaximumLength);
            LsaClose(policy);
        }
    }

    public static (bool Ok, string Message) Delete(string keyName = DefaultKeyName)
    {
        if (!TryValidateKeyName(keyName, out var keyErr))
            return (false, keyErr);

        var (opened, msg) = OpenPolicy(PolicyCreateSecret, out var policy);
        if (!opened) return (false, msg);
        var key = default(LsaUnicodeString);
        try
        {
            key = AllocUnicodeString(keyName);
            var status = LsaStorePrivateData(policy, ref key, IntPtr.Zero);
            if (status == 0 || status == StatusObjectNameNotFound)
                return (true, "已从 LSA Secrets 删除");
            return (false, $"删除失败 (Win32={LsaNtStatusToWinError(status)}, NTSTATUS=0x{status:X8})");
        }
        finally
        {
            FreeUnicodeString(ref key, key.MaximumLength);
            LsaClose(policy);
        }
    }
}
