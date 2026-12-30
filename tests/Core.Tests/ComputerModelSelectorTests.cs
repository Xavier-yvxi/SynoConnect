using BtProximity.Core;
using Xunit;

namespace Core.Tests;

public class ComputerModelSelectorTests
{
    [Fact]
    public void Lenovo_PrefersMarketingNameOverInternalMtmCode()
    {
        var name = ComputerModelSelector.SelectMarketingName(
            manufacturer: "LENOVO",
            productName: "83LV",
            family: "Legion R9000P ADR10",
            version: "Legion R9000P ADR10");
        Assert.Equal("Legion R9000P ADR10", name);
    }

    [Fact]
    public void ShortInternalCode_PrefersDescriptiveFamily()
    {
        var name = ComputerModelSelector.SelectMarketingName(
            manufacturer: "ASUSTeK COMPUTER INC.",
            productName: "G614JV",
            family: "ROG Strix G16",
            version: "1.0");
        Assert.Equal("ROG Strix G16", name);
    }

    [Fact]
    public void StandardDescriptiveProductName_IsPreserved()
    {
        var name = ComputerModelSelector.SelectMarketingName(
            manufacturer: "Dell Inc.",
            productName: "XPS 15 9530",
            family: "XPS",
            version: "Not Applicable");
        Assert.Equal("XPS 15 9530", name);
    }
}
