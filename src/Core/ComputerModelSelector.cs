using System.Text.RegularExpressions;

namespace BtProximity.Core;

public static partial class ComputerModelSelector
{
    [GeneratedRegex(@"^(?:v|rev\.?)?\d+(?:\.\d+)*$", RegexOptions.IgnoreCase)]
    private static partial Regex PureVersionRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{2,8}$")]
    private static partial Regex ShortCodeRegex();

    public static string? SanitizeCandidate(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();
        if (s.Length is 0 or > 80 || s.Any(char.IsControl)) return null;
        if (s.Equals("System Product Name", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("System Version", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("System Family", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("Default string", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("To Be Filled By O.E.M.", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("Type1ProductConfigId", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("None", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("Not Applicable", StringComparison.OrdinalIgnoreCase) ||
            s.Equals("O.E.M.", StringComparison.OrdinalIgnoreCase) ||
            PureVersionRegex().IsMatch(s))
        {
            return null;
        }
        return s;
    }

    public static string? SelectMarketingName(
        string? manufacturer,
        string? productName,
        string? family,
        string? version)
    {
        var prod = SanitizeCandidate(productName);
        var fam = SanitizeCandidate(family);
        var ver = SanitizeCandidate(version);

        bool isLenovo = manufacturer?.Contains("LENOVO", StringComparison.OrdinalIgnoreCase) == true;
        if (isLenovo)
        {
            // Lenovo stores the retail marketing name (e.g. "Legion R9000P ADR10") in SystemVersion / SystemFamily
            // while SystemProductName holds the internal MTM code (e.g. "83LV").
            return ver ?? fam ?? prod;
        }

        if (prod is null)
            return fam ?? ver;

        // If SystemProductName looks like an internal short model code (e.g. "G614JV"),
        // prefer a richer descriptive marketing name from SystemFamily or SystemVersion.
        if (ShortCodeRegex().IsMatch(prod))
        {
            if (fam is not null && (fam.Contains(' ') || fam.Length > prod.Length + 2))
                return fam;
            if (ver is not null && (ver.Contains(' ') || ver.Length > prod.Length + 2))
                return ver;
        }

        return prod;
    }
}
