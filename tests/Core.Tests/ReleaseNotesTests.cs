using BtProximity.Core;
using Xunit;

public class ReleaseNotesTests
{
    [Fact]
    public void SelectsOnlyMatchingRelease()
    {
        const string log = "## SynoConnect v0.7.01 / Android v3.38\r\n### 修复\r\n- A\r\n## [v0.7.00] / Android v3.37\n旧版";
        Assert.Equal("### 修复\r\n- A", ReleaseNotes.FromChangelog(log, "0.7.01"));
        Assert.Equal("旧版", ReleaseNotes.FromChangelog(log, "0.7.00"));
        Assert.Null(ReleaseNotes.FromChangelog(log, "0.7.0"));
    }

    [Fact]
    public void FormatsReleaseTemplate()
    {
        var blocks = ReleaseNotes.Blocks("### 改进\n- **锁屏** `Win+L` [说明](https://example.org)\n---\n|设置|值|\n|:---|---:|\n|离开|15 秒|").ToArray();
        Assert.Equal(4, blocks.Length);
        Assert.Equal((true, "改进"), blocks[0]);
        Assert.Equal((false, "• 锁屏 Win+L 说明"), blocks[1]);
        Assert.Equal("离开  ·  15 秒", blocks[3].Text);
        Assert.Empty(ReleaseNotes.Blocks(null));
    }

    [Theory]
    [InlineData("0.7.02", false, "0.7.02", true, true)]   // Same-version Beta -> Stable allowed
    [InlineData("0.7.02", true, "0.7.02", true, false)]   // Same-version Beta -> Beta skipped
    [InlineData("0.7.02", true, "0.7.02", false, false)]  // Same-version Stable -> Beta blocked
    [InlineData("0.7.02", true, "0.7.01", false, true)]   // Newer Beta from older Stable allowed
    [InlineData("0.7.02", false, "0.7.01", false, true)]  // Newer Stable from older Stable allowed
    [InlineData("0.7.01", false, "0.7.02", true, false)]  // Older Stable from newer Beta blocked
    [InlineData("0.7.02-beta.2", true, "0.7.02-beta.3", true, false)]
    [InlineData("0.7.02-beta.10", true, "0.7.02.2", true, true)]
    [InlineData("0.7.02", false, "0.7.02.2", true, true)]
    [InlineData("0.7.02.2", true, "0.7.02", false, false)]
    [InlineData("invalid", false, "0.7.02", true, false)]
    [InlineData("v0.7.02.2", true, "0.7.02-beta.2", true, false)]
    public void EvaluatesBetaAndStableUpgradeRules(
        string candidate, bool candidatePre, string current, bool currentPre, bool expected)
    {
        Assert.Equal(expected, ReleaseNotes.ShouldOfferUpdate(candidate, candidatePre, current, currentPre));
    }
}
