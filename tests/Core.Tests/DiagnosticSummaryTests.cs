using BtProximity.Core;
using Xunit;

public class DiagnosticSummaryTests
{
    [Fact]
    public void OnlyEmitsFixedCategoriesAndCounts()
    {
        var text = DiagnosticSummary.RecentEvents(Enumerable.Repeat(
            @"认证失败 192.168.0.1 C:\Example\private Alice 123456 家庭WiFi", 31));
        Assert.Equal("最近 30 条日志（仅统计）\n状态变化=0，认证=30，超时=0，失败=30，异常=0", text);
        Assert.Equal("unknown", DiagnosticSummary.Source("private"));
        Assert.Equal("hybrid", DiagnosticSummary.Source("Hybrid"));
    }
}
