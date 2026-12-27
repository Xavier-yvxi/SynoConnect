using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

public class PairingTests
{
    [Fact]
    public void Code_roundtrip()
    {
        var id = RandomNumberGenerator.GetBytes(16); var k = RandomNumberGenerator.GetBytes(32);
        var s = PairingCode.Encode(id, k);
        Assert.StartsWith("btp1:", s);
        Assert.DoesNotContain('=', s);
        Assert.True(PairingCode.TryDecode(s, out var id2, out var k2));
        Assert.Equal(id, id2); Assert.Equal(k, k2);
    }

    [Fact]
    public void Code_matches_android_format()
    {
        // Android 端测试使用同样的编码:ver(1)|pcId|key, Base64Url 无填充
        var id = Enumerable.Range(100, 16).Select(i => (byte)i).ToArray();
        var k = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var expected = "btp1:" + Convert.ToBase64String(new byte[] { 1 }.Concat(id).Concat(k).ToArray()).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.Equal(expected, PairingCode.Encode(id, k));
    }

    [Theory]
    [InlineData("")] [InlineData("hello")] [InlineData("btp1:")] [InlineData("btp1:@@@@")] [InlineData("btp1:AAAA")]
    public void Bad_codes_rejected(string s) => Assert.False(PairingCode.TryDecode(s, out _, out _));

    [Fact]
    public void Store_roundtrip_and_delete()
    {
        var path = Path.Combine(Path.GetTempPath(), "btp-test-" + Guid.NewGuid().ToString("N") + ".bin");
        var store = new PairingStore(path, restrictAcl: false);
        var id = RandomNumberGenerator.GetBytes(16); var k = RandomNumberGenerator.GetBytes(32);
        try
        {
            store.Save(id, k);
            Assert.True(store.Exists);
            Assert.NotEqual(k, File.ReadAllBytes(path).Take(32).ToArray()); // 不是明文
            Assert.True(store.TryLoad(out var id2, out var k2));
            Assert.Equal(id, id2); Assert.Equal(k, k2);
        }
        finally { try { new FileInfo(path).Delete(); } catch { } }
    }

    [Fact]
    public void Store_missing_file_returns_false() =>
        Assert.False(new PairingStore(Path.Combine(Path.GetTempPath(), "nope-" + Guid.NewGuid() + ".bin")).TryLoad(out _, out _));

    [Fact]
    public void Code_TryDecode_handles_null_and_oversize()
    {
        Assert.False(PairingCode.TryDecode(null, out _, out _));
        Assert.False(PairingCode.TryDecode("btp1:" + new string('A', 600), out _, out _));
    }

    [Fact]
    public void Store_Save_validates_lengths_and_rolls_back_on_Restrict_error()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"btp-pair-test-{Guid.NewGuid():N}");
        var path = Path.Combine(dir, "pairing.bin");
        var bareName = $"btp-bare-pair-{Guid.NewGuid():N}.bin";
        var id = RandomNumberGenerator.GetBytes(16);
        var key = RandomNumberGenerator.GetBytes(32);
        try
        {
            var store = new PairingStore(path, restrictAcl: false);
            Assert.Throws<ArgumentNullException>(() => store.Save(null!, key));
            Assert.Throws<ArgumentNullException>(() => store.Save(id, null!));
            Assert.Throws<ArgumentException>(() => store.Save(new byte[15], key));
            Assert.Throws<ArgumentException>(() => store.Save(new byte[17], key));
            Assert.Throws<ArgumentException>(() => store.Save(id, new byte[31]));
            Assert.Throws<ArgumentException>(() => store.Save(id, new byte[33]));
            Assert.False(File.Exists(path));

            // Restrict 在移动前或移动后抛出均不能残留未受保护文件
            var fail1 = new PairingStore(path, restrictAcl: true, restrictOverride: _ => throw new UnauthorizedAccessException("fail-pre"));
            Assert.Throws<UnauthorizedAccessException>(() => fail1.Save(id, key));
            Assert.False(File.Exists(path));
            Assert.Empty(Directory.GetFiles(dir));

            int calls = 0;
            var fail2 = new PairingStore(path, restrictAcl: true, restrictOverride: _ => { if (++calls >= 2) throw new UnauthorizedAccessException("fail-post"); });
            Assert.Throws<UnauthorizedAccessException>(() => fail2.Save(id, key));
            Assert.False(File.Exists(path));
            Assert.Empty(Directory.GetFiles(dir));

            // 裸文件名不崩溃
            var bareStore = new PairingStore(bareName, restrictAcl: false);
            bareStore.Save(id, key);
            Assert.True(bareStore.TryLoad(out var id2, out var k2));
            Assert.Equal(id, id2);
            Assert.Equal(key, k2);
            bareStore.Delete();
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
            try { if (File.Exists(bareName)) File.Delete(bareName); } catch { }
        }
    }
}

