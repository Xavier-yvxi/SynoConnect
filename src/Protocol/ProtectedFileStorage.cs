using System.Security.AccessControl;
using System.Security.Principal;

namespace BtProximity.Protocol;

/// <summary>受保护文件写入辅助:安全处理裸文件名、拒绝重解析点、创建时即附带 SYSTEM/Administrators ACL 并在失败时回滚删除。</summary>
public static class ProtectedFileStorage
{
    public static void WriteAllBytes(string path, byte[] data, bool restrictAcl, Action<string>? restrictOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(data);

        var fullPath = System.IO.Path.GetFullPath(path);
        var dir = System.IO.Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            if (!Directory.Exists(dir))
            {
                if (restrictAcl && OperatingSystem.IsWindows() && restrictOverride is null)
                {
                    FileSystemAclExtensions.CreateDirectory(CreateAdminOnlyDirectorySecurity(), dir);
                }
                else
                {
                    Directory.CreateDirectory(dir);
                }
            }
            else if (restrictAcl && (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"拒绝写入重解析点目录: {dir}");
            }
        }

        if (File.Exists(fullPath) && (File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException($"拒绝写入符号链接或重解析点: {fullPath}");

        var tmpDir = string.IsNullOrEmpty(dir) ? Environment.CurrentDirectory : dir;
        var tmpPath = System.IO.Path.Combine(tmpDir, $".{System.IO.Path.GetFileName(fullPath)}.{Guid.NewGuid():N}.tmp");
        bool moved = false;
        try
        {
            if (restrictAcl && OperatingSystem.IsWindows() && restrictOverride is null)
            {
                var sec = CreateAdminOnlyFileSecurity();
                using var fs = new FileInfo(tmpPath).Create(
                    FileMode.CreateNew,
                    FileSystemRights.Write,
                    FileShare.None,
                    4096,
                    FileOptions.None,
                    sec);
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }
            else
            {
                using var fs = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.None);
                fs.Write(data, 0, data.Length);
                fs.Flush(flushToDisk: true);
            }

            if (restrictAcl)
                (restrictOverride ?? Restrict)(tmpPath);

            File.Move(tmpPath, fullPath, overwrite: true);
            moved = true;

            if (restrictAcl)
                (restrictOverride ?? Restrict)(fullPath);
        }
        catch
        {
            try { if (File.Exists(tmpPath)) File.Delete(tmpPath); } catch { }
            if (moved)
            {
                try { if (File.Exists(fullPath)) File.Delete(fullPath); } catch { }
            }
            throw;
        }
    }

    public static void Restrict(string path)
    {
        if (!OperatingSystem.IsWindows()) return;
        var fi = new FileInfo(path);
        fi.SetAccessControl(CreateAdminOnlyFileSecurity());
    }

    static FileSecurity CreateAdminOnlyFileSecurity()
    {
        var sec = new FileSecurity();
        sec.SetAccessRuleProtection(true, false); // 断开继承,清除继承来的权限
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(sid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
        }
        return sec;
    }

    static DirectorySecurity CreateAdminOnlyDirectorySecurity()
    {
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(true, false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(sid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
        }
        return sec;
    }
}
