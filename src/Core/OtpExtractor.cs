using System.Text.RegularExpressions;

namespace BtProximity.Core;

/// <summary>从手机通知中安全提取一次性验证码（严格排除快递取件码等干扰词）。</summary>
public static partial class OtpExtractor
{
    static readonly string[] OtpKeywords =
    [
        "验证码", "校验码", "动态码", "授权码", "登录码",
        "verification code", "one-time", "passcode", "otp"
    ];

    static readonly string[] ExcludedKeywords =
    [
        "取件码", "驿站", "快递柜"
    ];

    [GeneratedRegex(@"(?:[:：]|\bis\b|为)\s*([A-Za-z0-9]{4,8})(?![A-Za-z0-9])", RegexOptions.IgnoreCase)]
    private static partial Regex DelimitedCodeRegex();

    [GeneratedRegex(@"(?<!\d)(\d{4,8})(?!\d)")]
    private static partial Regex DigitCodeRegex();

    public static string? TryExtractCode(string? title, string? text)
    {
        var combined = $"{title ?? ""} {text ?? ""}".Trim();
        if (combined.Length == 0) return null;

        foreach (var ex in ExcludedKeywords)
        {
            if (combined.Contains(ex, StringComparison.OrdinalIgnoreCase))
                return null;
        }

        int kwIndex = -1;
        int kwLen = 0;
        foreach (var kw in OtpKeywords)
        {
            int idx = combined.IndexOf(kw, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                kwIndex = idx;
                kwLen = kw.Length;
                break;
            }
        }
        if (kwIndex < 0) return null;

        // 优先匹配紧跟在分隔符/“is”/“为”后的 4-8 位字母数字验证码（必须含至少一位数字）
        string? best = null;
        int bestDist = int.MaxValue;

        foreach (Match m in DelimitedCodeRegex().Matches(combined))
        {
            var g = m.Groups[1];
            if (!g.Success) continue;
            var val = g.Value;
            if (!val.Any(char.IsAsciiDigit)) continue;

            int dist = DistanceToKeyword(g.Index, g.Length, kwIndex, kwLen);
            if (dist <= 48 && dist < bestDist)
            {
                bestDist = dist;
                best = val;
            }
        }
        if (best is not null) return best;

        // 其次匹配关键词附近的 4-8 位纯数字验证码
        foreach (Match m in DigitCodeRegex().Matches(combined))
        {
            var g = m.Groups[1];
            if (!g.Success) continue;
            int dist = DistanceToKeyword(g.Index, g.Length, kwIndex, kwLen);
            if (dist <= 48 && dist < bestDist)
            {
                bestDist = dist;
                best = g.Value;
            }
        }

        return best;
    }

    static int DistanceToKeyword(int codeIndex, int codeLen, int kwIndex, int kwLen)
    {
        int codeEnd = codeIndex + codeLen;
        int kwEnd = kwIndex + kwLen;
        if (codeIndex >= kwEnd) return codeIndex - kwEnd;
        if (kwIndex >= codeEnd) return kwIndex - codeEnd;
        return 0;
    }
}
