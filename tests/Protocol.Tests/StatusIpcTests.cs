using BtProximity.Protocol;
using Xunit;

namespace Protocol.Tests;

public class StatusIpcTests
{
    [Fact]
    public async Task StatusPipeServer_And_Client_RoundTrip()
    {
        var ct = TestContext.Current.CancellationToken;
        var pipeName = $"BtProximity.Status.Test.{Guid.NewGuid():N}";
        using var server = new StatusPipeServer(pipeName, restrictAcl: false);
        var expected = new ServiceStatusSnapshot(
            State: "Present",
            LinkStatus: "Connected",
            Source: "hybrid",
            Rssi: -52,
            LatencyMs: 18,
            LastAuthText: "P2P 通过",
            BleDiagnostic: "备用", P2pDiagnostic: "新地址认证通过", UnlockDiagnostic: "等待重新靠近",
            UpdatedAtUtcMs: DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        server.Update(expected);
        server.Start();

        var actual = await StatusPipeClient.TryReadAsync(TimeSpan.FromSeconds(2), ct, pipeName);
        Assert.NotNull(actual);
        Assert.Equal(expected, actual);

        // Update snapshot and read again
        var updated = expected with { State = "Away", LinkStatus = "Disconnected", Rssi = null, LastAuthText = "未通过" };
        server.Update(updated);
        var actual2 = await StatusPipeClient.TryReadAsync(TimeSpan.FromSeconds(2), ct, pipeName);
        Assert.NotNull(actual2);
        Assert.Equal(updated, actual2);
    }

    [Fact]
    public async Task StatusPipeClient_ReturnsNullFastWhenServerNotRunning()
    {
        var ct = TestContext.Current.CancellationToken;
        var missingPipe = $"BtProximity.Status.Missing.{Guid.NewGuid():N}";
        var res = await StatusPipeClient.TryReadAsync(TimeSpan.FromMilliseconds(150), ct, missingPipe);
        Assert.Null(res);
    }
}
