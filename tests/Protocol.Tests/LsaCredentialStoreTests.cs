using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class LsaCredentialStoreTests
{
    public static TheoryData<string?> InvalidKeyNames => new()
    {
        (string?)null,
        "",
        "   ",
        "L$",
        "L$   ",
        "BtProximity.Cred.v1",
        "l$BtProximity.Cred.v1",
        "G$BtProximity.Cred.v1",
        "L$Bad\0Key",
        "L$" + new string('a', 255), // 257 chars -> 514 UTF-16 bytes > 512
    };

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Save_RejectsBlankUsername(string username)
    {
        var (ok, msg) = LsaCredentialStore.Save(".", username, "secret");
        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(msg));
    }

    [Theory]
    [MemberData(nameof(InvalidKeyNames))]
    public void Save_RejectsInvalidKeyName(string? keyName)
    {
        var (ok, msg) = LsaCredentialStore.Save(".", "alice", "secret", keyName!);
        Assert.False(ok);
        Assert.Contains("LSA Secret", msg);
    }

    [Theory]
    [MemberData(nameof(InvalidKeyNames))]
    public void Delete_RejectsInvalidKeyName(string? keyName)
    {
        var (ok, msg) = LsaCredentialStore.Delete(keyName!);
        Assert.False(ok);
        Assert.Contains("LSA Secret", msg);
    }

    [Theory]
    [MemberData(nameof(InvalidKeyNames))]
    public void Exists_TryExists_TryLoad_RejectInvalidKeyName(string? keyName)
    {
        Assert.False(LsaCredentialStore.Exists(keyName!));

        var queried = LsaCredentialStore.TryExists(out var exists, out var error, keyName!);
        Assert.False(queried);
        Assert.False(exists);
        Assert.Contains("LSA Secret", error);

        Assert.False(LsaCredentialStore.TryLoad(out var domain, out var user, out var pass, keyName!));
        Assert.Equal("", domain);
        Assert.Equal("", user);
        Assert.Equal("", pass);
    }

    [Fact]
    public void Save_RejectsOverlongCredentialField_WithoutThrowing()
    {
        var longPassword = new string('p', 600); // 1200 UTF-16 bytes > CredentialStore.MaxFieldBytes (1024)
        var (ok, msg) = LsaCredentialStore.Save(".", "alice", longPassword);
        Assert.False(ok);
        Assert.False(string.IsNullOrWhiteSpace(msg));
    }
}
