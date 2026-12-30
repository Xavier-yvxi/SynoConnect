using System.Text;
using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class SynoShareProtocolTests
{
    [Fact]
    public void VisibilityDefaultsToSelfOnly_AndEveryoneExpiresAfterTenMinutes()
    {
        using var host = new SynoShareHost(
            "dev-1",
            () => "TestPC",
            () => Path.GetTempPath(),
            _ => Task.FromResult(true));

        Assert.Equal((ShareVisibility.SelfOnly, 0), host.GetVisibility(1000));

        host.SetVisibility(ShareVisibility.Everyone10Min, nowUtcMs: 10_000);
        var (modeBefore, remBefore) = host.GetVisibility(10_000 + 60_000);
        Assert.Equal(ShareVisibility.Everyone10Min, modeBefore);
        Assert.Equal(540, remBefore);

        var (modeAfter, remAfter) = host.GetVisibility(10_000 + SynoShareHost.EveryoneDurationMs);
        Assert.Equal(ShareVisibility.SelfOnly, modeAfter);
        Assert.Equal(0, remAfter);
    }

    [Fact]
    public async Task SendFileAsync_RespectsVisibilityAndSavesVerifiedFile()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "synoshare_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        var srcFile = Path.Combine(tempDir, "hello.txt");
        await File.WriteAllTextAsync(srcFile, "SynoShare payload 123", Encoding.UTF8, TestContext.Current.CancellationToken);
        var recvDir = Path.Combine(tempDir, "recv");

        try
        {
            using var host = new SynoShareHost(
                "dev-recv",
                () => "RecvPC",
                () => recvDir,
                _ => Task.FromResult(true));
            host.Start(port: 0);

            // Default SelfOnly must reject incoming public file
            var rejected = await SynoShareHost.SendFileAsync("127.0.0.1", host.Port, "dev-send", "Sender", srcFile, TestContext.Current.CancellationToken);
            Assert.False(rejected.Ok);

            // Everyone10Min must accept, verify SHA-256, and save
            host.SetVisibility(ShareVisibility.Everyone10Min);
            var accepted = await SynoShareHost.SendFileAsync("127.0.0.1", host.Port, "dev-send", "Sender", srcFile, TestContext.Current.CancellationToken);
            Assert.True(accepted.Ok);
            var savedPath = Path.Combine(recvDir, "hello.txt");
            Assert.True(File.Exists(savedPath));
            Assert.Equal("SynoShare payload 123", await File.ReadAllTextAsync(savedPath, Encoding.UTF8, TestContext.Current.CancellationToken));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
