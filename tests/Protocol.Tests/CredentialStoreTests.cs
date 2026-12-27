using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

public class CredentialStoreTests
{
    [Fact]
    public void Plain_encode_decode_roundtrip()
    {
        var raw = CredentialStore.EncodePlain("DOMAIN", "alice", "P@ssw0rd!中文");
        try
        {
            Assert.Equal(CredentialStore.Version, raw[0]);
            Assert.True(CredentialStore.TryDecodePlain(raw, out var d, out var u, out var p));
            Assert.Equal("DOMAIN", d);
            Assert.Equal("alice", u);
            Assert.Equal("P@ssw0rd!中文", p);
        }
        finally { CryptographicOperations.ZeroMemory(raw); }
    }

    [Fact]
    public void Plain_rejects_bad_version_and_odd_length()
    {
        var raw = CredentialStore.EncodePlain("", "bob", "secret");
        var badVer = (byte[])raw.Clone(); badVer[0] = 2;
        Assert.False(CredentialStore.TryDecodePlain(badVer, out _, out _, out _));

        Assert.False(CredentialStore.TryDecodePlain(raw.AsSpan(0, raw.Length - 1), out _, out _, out _));
        Assert.False(CredentialStore.TryDecodePlain(new byte[3], out _, out _, out _));

        var oddLen = (byte[])raw.Clone();
        oddLen[5] = 0; oddLen[6] = 3; // 奇数 UTF-16 字节长度
        Assert.False(CredentialStore.TryDecodePlain(oddLen, out _, out _, out _));
    }

    [Fact]
    public void Store_dpapi_roundtrip_and_delete()
    {
        var path = Path.Combine(Path.GetTempPath(), "btp-cred-" + Guid.NewGuid().ToString("N") + ".bin");
        var store = new CredentialStore(path, restrictAcl: false);
        try
        {
            Assert.False(store.Exists);
            store.Save(".", "testuser", "Test#1234");
            Assert.True(store.Exists);
            var disk = File.ReadAllBytes(path);
            // 确保磁盘上不是明文 UTF-16 密码
            var plainBytes = System.Text.Encoding.Unicode.GetBytes("Test#1234");
            Assert.True(disk.Length > 0);
            Assert.Equal(-1, disk.AsSpan().IndexOf(plainBytes));

            Assert.True(store.TryLoad(out var d, out var u, out var p));
            Assert.Equal(".", d);
            Assert.Equal("testuser", u);
            Assert.Equal("Test#1234", p);

            store.Delete();
            Assert.False(store.Exists);
            Assert.False(store.TryLoad(out _, out _, out _));
        }
        finally { try { File.Delete(path); } catch { } }
    }

    [Fact]
    public void Plain_rejects_embedded_null_and_empty_username()
    {
        Assert.Throws<ArgumentException>(() => CredentialStore.EncodePlain("", "al\0ice", "pass"));
        Assert.Throws<ArgumentException>(() => CredentialStore.EncodePlain("D\0", "alice", "pass"));
        Assert.Throws<ArgumentException>(() => CredentialStore.EncodePlain("", "alice", "pa\0ss"));

        var emptyUser = CredentialStore.EncodePlain(".", "", "secret");
        Assert.False(CredentialStore.TryDecodePlain(emptyUser, out _, out _, out _));
    }

    [Fact]
    public void Store_Save_rolls_back_on_Restrict_failure_and_supports_bare_filename()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"btp-cred-test-{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "credentials.bin");
        var bareName = $"btp-bare-cred-{Guid.NewGuid():N}.bin";
        try
        {
            var failStore = new CredentialStore(path, restrictAcl: true, restrictOverride: _ => throw new UnauthorizedAccessException("mock fail"));
            Assert.Throws<UnauthorizedAccessException>(() => failStore.Save(".", "alice", "Pass#123"));
            Assert.False(File.Exists(path));
            Assert.Empty(Directory.GetFiles(dir));

            var bareStore = new CredentialStore(bareName, restrictAcl: false);
            bareStore.Save(".", "alice", "Pass#123");
            Assert.True(bareStore.TryLoad(out var d, out var u, out var p));
            Assert.Equal(".", d);
            Assert.Equal("alice", u);
            Assert.Equal("Pass#123", p);
            bareStore.Delete();
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
            try { if (File.Exists(bareName)) File.Delete(bareName); } catch { }
        }
    }
}
