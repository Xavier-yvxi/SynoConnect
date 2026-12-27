using System.Security.AccessControl;
using System.Security.Principal;

namespace BtProximity.Service;

/// <summary>简单文件日志。不得记录密码、密钥等敏感信息。超过 1MB 自动轮转。</summary>
public static class FileLog
{
    public static readonly string Dir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BtProximity");
    static readonly string Path_ = Path.Combine(Dir, "service.log");
    static readonly object Gate = new();
    static bool _dirHardened;
    static bool _logHardened;

    static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    /// <summary>检查路径(文件或目录，含悬空符号链接)是否为重解析点。</summary>
    public static bool IsReparsePoint(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    static bool IsTrustedOwner(IdentityReference? owner)
    {
        if (owner is null) return false;
        try
        {
            var sid = owner as SecurityIdentifier ?? (SecurityIdentifier)owner.Translate(typeof(SecurityIdentifier));
            return sid == SystemSid || sid == AdminsSid;
        }
        catch { return false; }
    }

    static DirectorySecurity BuildDirectorySecurity(bool setOwner)
    {
        var sec = new DirectorySecurity();
        if (setOwner) sec.SetOwner(AdminsSid);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        return sec;
    }

    static FileSecurity BuildFileSecurity(bool setOwner)
    {
        var sec = new FileSecurity();
        if (setOwner) sec.SetOwner(AdminsSid);
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        sec.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
        return sec;
    }

    /// <summary>
    /// 创建或加固数据目录(仅 SYSTEM 与 Administrators 拥有完全控制权)，拒绝重解析点(符号链接/联接)。
    /// </summary>
    public static void EnsureSecureDirectory(string? dir = null)
    {
        var target = dir ?? Dir;
        if (IsReparsePoint(target))
            throw new IOException($"检测到目录为符号链接/重解析点，已拒绝访问: {target}");

        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(target);
            return;
        }

        if (!Directory.Exists(target))
        {
            var createSec = BuildDirectorySecurity(setOwner: false);
            FileSystemAclExtensions.CreateDirectory(createSec, target);
        }

        if (IsReparsePoint(target))
            throw new IOException($"检测到目录为符号链接/重解析点，已拒绝访问: {target}");

        var di = new DirectoryInfo(target);
        var currentOwner = di.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        var needOwnerFix = !IsTrustedOwner(currentOwner);
        try
        {
            di.SetAccessControl(BuildDirectorySecurity(setOwner: needOwnerFix));
        }
        catch (Exception e) when (needOwnerFix && (e is InvalidOperationException or UnauthorizedAccessException))
        {
            // 若当前令牌无权变更所有者，至少收紧 DACL 剥离非管理员权限
            di.SetAccessControl(BuildDirectorySecurity(setOwner: false));
        }
    }

    /// <summary>
    /// 拒绝重解析点并加固文件 ACL(仅 SYSTEM 与 Administrators 拥有完全控制权)。
    /// 返回文件原所有者是否可信(SYSTEM 或 Administrators)。
    /// </summary>
    public static bool HardenFile(string path)
    {
        if (IsReparsePoint(path))
            throw new IOException($"检测到文件为符号链接/重解析点，已拒绝访问: {path}");

        if (!OperatingSystem.IsWindows() || !File.Exists(path)) return true;

        var fi = new FileInfo(path);
        var currentOwner = fi.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier));
        var trustedOwner = IsTrustedOwner(currentOwner);
        try
        {
            fi.SetAccessControl(BuildFileSecurity(setOwner: !trustedOwner));
        }
        catch (Exception e) when (!trustedOwner && (e is InvalidOperationException or UnauthorizedAccessException))
        {
            fi.SetAccessControl(BuildFileSecurity(setOwner: false));
        }
        return trustedOwner;
    }

    public static void Write(string msg)
    {
        try
        {
            lock (Gate)
            {
                if (IsReparsePoint(Dir)) return;
                if (!_dirHardened || !Directory.Exists(Dir))
                {
                    EnsureSecureDirectory(Dir);
                    _dirHardened = true;
                }

                var backupPath = Path_ + ".1";
                if (IsReparsePoint(Path_) || IsReparsePoint(backupPath)) return;

                if (!_logHardened && File.Exists(Path_))
                {
                    HardenFile(Path_);
                    _logHardened = true;
                }

                var fi = new FileInfo(Path_);
                if (fi.Exists && fi.Length > 1_000_000)
                {
                    File.Move(Path_, backupPath, true);
                    HardenFile(backupPath);
                    _logHardened = false;
                }

                File.AppendAllText(Path_, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {msg}{Environment.NewLine}");
                if (!_logHardened)
                {
                    HardenFile(Path_);
                    _logHardened = true;
                }
            }
        }
        catch { /* 日志失败不能影响服务 */ }
    }
}
