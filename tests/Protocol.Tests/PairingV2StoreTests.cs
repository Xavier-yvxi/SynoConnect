using System.Security.Cryptography;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class PairingV2StoreTests
{
    [Fact]
    public void SaveAndLoad_ValidP256PublicKey_RoundTrips()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"btp-v2-{Guid.NewGuid():N}.pub");
        try
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var spki = ec.ExportSubjectPublicKeyInfo();
            var pcId = RandomNumberGenerator.GetBytes(AsymmetricChallengeProtocol.PcIdLen);

            var store = new PairingV2Store(tmp, restrictAcl: false);
            Assert.False(store.Exists);

            store.Save(pcId, spki);
            Assert.True(store.Exists);

            Assert.True(store.TryLoad(out var loadedId, out var loadedSpki));
            Assert.Equal(pcId, loadedId);
            Assert.Equal(spki, loadedSpki);

            store.Delete();
            Assert.False(store.Exists);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    [Fact]
    public void Save_RejectsNonP256Curve()
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"btp-v2-bad-{Guid.NewGuid():N}.pub");
        try
        {
            using var ec384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            var spki = ec384.ExportSubjectPublicKeyInfo();
            var pcId = RandomNumberGenerator.GetBytes(AsymmetricChallengeProtocol.PcIdLen);

            var store = new PairingV2Store(tmp, restrictAcl: false);
            Assert.Throws<ArgumentException>(() => store.Save(pcId, spki));
            Assert.False(store.Exists);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }
}
