using System.Text.RegularExpressions;

namespace BtProximity.Core;

public static class ReleaseNotes
{
    static readonly Regex VersionHeading = new(
        @"^##\s+(?:SynoConnect\s+)?\[?v?(\d+(?:\.\d+)+)(?=\]|\s|$)", RegexOptions.IgnoreCase);

    public static string? FromChangelog(string markdown, string version)
    {
        var lines = new List<string>();
        bool found = false;
        foreach (var line in markdown.Split('\n'))
        {
            var match = VersionHeading.Match(line.Trim());
            if (match.Success)
            {
                if (found) break;
                found = match.Groups[1].Value == version;
            }
            else if (found) lines.Add(line);
        }
        return found ? string.Join("\n", lines).Trim() : null;
    }

    // Render the release template as text only. Never load embedded images or execute HTML.
    public static IEnumerable<(bool Heading, string Text)> Blocks(string? markdown)
    {
        if (string.IsNullOrWhiteSpace(markdown)) yield break;
        bool code = false;
        foreach (var raw in markdown.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith("```")) { code = !code; continue; }
            if (line.Length == 0) continue;
            if (code) { yield return (false, raw.TrimEnd()); continue; }
            if (Regex.IsMatch(line, @"^(?:-{3,}|\*{3,}|_{3,})$")) continue;
            if (line.StartsWith('|') && line.EndsWith('|'))
            {
                var cells = line.Trim('|').Split('|', StringSplitOptions.TrimEntries);
                if (cells.All(c => Regex.IsMatch(c, @"^:?-+:?$"))) continue;
                line = string.Join("  ·  ", cells);
            }
            var heading = Regex.IsMatch(line, @"^#{1,6}\s+");
            line = Regex.Replace(line, @"^(?:#{1,6}|>)\s+", "");
            line = Regex.Replace(line, @"^[-*+]\s+", "• ");
            line = Regex.Replace(line, @"!?\[([^\]\n]+)\]\([^)]+\)", "$1", RegexOptions.NonBacktracking);
            line = line.Replace("**", "").Replace("__", "").Replace("`", "");
            if (line.Length > 0) yield return (heading, line);
        }
    }

    public static bool ShouldOfferUpdate(
        string candidateVersion,
        bool candidateIsPreRelease,
        string currentVersion,
        bool currentIsPreRelease)
    {
        if (string.IsNullOrWhiteSpace(candidateVersion)) return false;
        if (Version.TryParse(candidateVersion, out var vCand) && Version.TryParse(currentVersion, out var vCur))
        {
            if (vCand > vCur) return true;
            if (vCand == vCur) return currentIsPreRelease && !candidateIsPreRelease;
            return false;
        }
        return !string.Equals(candidateVersion, currentVersion, StringComparison.OrdinalIgnoreCase);
    }
}
