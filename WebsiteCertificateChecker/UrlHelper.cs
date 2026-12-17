using System.Diagnostics.CodeAnalysis;

namespace WebsiteCertificateChecker;

internal static class UrlHelper
{
    internal static List<Uri> GetUrlsFromFile(string path)
    {
        var urls = new List<Uri>();
        var lineNumber = 0;
        foreach (var line in File.ReadLines(path))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (!TryParse(line, out var url))
            {
                throw new FormatException($"Invalid URL in '{path}' at line {lineNumber}.");
            }

            urls.Add(url);
        }

        return urls;
    }

    internal static bool TryParse(string input, [NotNullWhen(true)] out Uri? url)
    {
        url = null;
        var text = input.Trim();
        if (text.Length == 0 || text.Contains('\\') || text.Any(char.IsControl)) return false;

        if (text.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            text = "https://" + text[7..];
        }
        else if (!text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            // A bare hostname can include a port and a path.
            text = "https://" + text;
        }

        var authority = text.AsSpan(8);
        var end = authority.IndexOfAny('/', '?', '#');
        if (end >= 0) authority = authority[..end];

        if (authority.IsEmpty || authority.Contains('@') || authority[^1] == ':' ||
            !Uri.TryCreate(text, UriKind.Absolute, out var candidate) ||
            candidate.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            candidate.Port is < 1 or > 65535)
        {
            return false;
        }

        url = candidate;
        return true;
    }
}
