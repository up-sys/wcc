using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace Wcc.Cli;

internal static class UrlHelper
{
    // The DNS limit for a name in text form, not counting an optional trailing dot.
    private const int MaxHostNameLength = 253;

    internal static IEnumerable<Uri> GetUrlsFromFile(string path)
    {
        var lineNumber = 0;
        foreach (var line in File.ReadLines(path))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line)) continue;
            if (!TryParse(line, out var url))
            {
                throw new FormatException($"Invalid URL in '{path}' at line {lineNumber}.");
            }

            yield return url;
        }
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
            candidate.Port is < 1 or > 65535 || !IsUsableHost(candidate.IdnHost))
        {
            return false;
        }

        url = candidate;
        return true;
    }

    /// <summary>
    /// Rejects hosts that the resolver refuses outright: overlong names and the unspecified
    /// addresses 0.0.0.0 and ::, which cannot be connected to.
    /// </summary>
    private static bool IsUsableHost(string host) => IPAddress.TryParse(host, out var address)
        ? !address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any)
        : host.TrimEnd('.').Length <= MaxHostNameLength;
}
