using System.Net;
using System.Text.RegularExpressions;

namespace Wcc.Checks;

internal enum HstsStatus
{
    Unknown,
    Off,
    On,
    Preload
}

internal static partial class HstsChecker
{
    private const string HeaderName = "Strict-Transport-Security";
    private const string Token = """[!#$%&'*+\-.^`_|~0-9A-Za-z]+""";
    private const string QuotedString = """["](?:[^"\\\x00-\x08\x0A-\x1F\x7F]|\\[\x00-\x7F])*["]""";
    private static readonly Regex Directive = new(
        $$"""\G[ \t]*(?:(?<name>{{Token}})(?:[ \t]*=[ \t]*(?<value>{{QuotedString}}|{{Token}}))?)?[ \t]*(?:;|\z)""",
        RegexOptions.None,
        TimeSpan.FromSeconds(1));

    [GeneratedRegex(@"\\(.)")]
    private static partial Regex EscapedCharacter();

    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false
    })
    {
        Timeout = NetworkDefaults.Timeout,
        DefaultRequestVersion = HttpVersion.Version20,
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
    };

    internal static async Task<HstsStatus> GetStatusAsync(Uri url, CancellationToken cancellationToken,
        HttpClient? client = null)
    {
        try
        {
            using var response = await (client ?? Client)
                .GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            return response.Headers.NonValidated.TryGetValues(HeaderName, out var values)
                ? CombineHeaders(values)
                : HstsStatus.Off;
        }
        catch (HttpRequestException)
        {
            return HstsStatus.Unknown;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return HstsStatus.Unknown;
        }
        catch (RegexMatchTimeoutException)
        {
            return HstsStatus.Unknown;
        }
    }

    /// <summary>
    /// Combines multiple Strict-Transport-Security header values. How clients combine duplicate
    /// headers is not standardized, so the result is only considered enabled when every header is
    /// valid and enables HSTS; preload applies when any header requests it.
    /// </summary>
    internal static HstsStatus CombineHeaders(IEnumerable<string?> values)
    {
        var statuses = values.Select(ParseHeader).ToArray();
        if (statuses.Contains(HstsStatus.Off)) return HstsStatus.Off;
        return statuses.Contains(HstsStatus.Preload) ? HstsStatus.Preload : HstsStatus.On;
    }

    private static HstsStatus ParseHeader(string? header)
    {
        if (string.IsNullOrEmpty(header)) return HstsStatus.Off;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var parsedLength = 0;
        var enabled = false;
        var preload = false;

        foreach (Match match in Directive.Matches(header))
        {
            parsedLength += match.Length;
            var name = match.Groups["name"].Value;
            if (name.Length == 0) continue;
            if (!seen.Add(name)) return HstsStatus.Off;

            var value = match.Groups["value"].Value;
            switch (name.ToUpperInvariant())
            {
                case "MAX-AGE":
                    if (!TryParseMaxAge(value, out enabled)) return HstsStatus.Off;
                    break;
                case "INCLUDESUBDOMAINS" when value.Length != 0:
                    return HstsStatus.Off;
                case "PRELOAD":
                    preload = value.Length == 0;
                    break;
            }
        }

        if (parsedLength != header.Length || !enabled) return HstsStatus.Off;

        return preload ? HstsStatus.Preload : HstsStatus.On;
    }

    private static bool TryParseMaxAge(string value, out bool enabled)
    {
        if (value.StartsWith('"')) value = EscapedCharacter().Replace(value[1..^1], "$1");

        enabled = false;
        if (value.Length == 0 || !value.All(char.IsAsciiDigit)) return false;

        enabled = value.Any(digit => digit != '0');
        return true;
    }
}
