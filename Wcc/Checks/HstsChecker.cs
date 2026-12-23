using System.Net;
using System.Net.Security;
using System.Text;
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
        // The per-request linked token source applies the effective timeout.
        Timeout = Timeout.InfiniteTimeSpan,
        DefaultRequestVersion = HttpVersion.Version20,
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower
    };

    internal static async Task<HstsStatus> GetStatusAsync(Uri url, CancellationToken cancellationToken,
        HttpClient? client = null, TimeSpan timeout = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout == default ? NetworkDefaults.Timeout : timeout);
        try
        {
            using var response = await (client ?? Client)
                .GetAsync(url, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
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
    /// Sends a minimal HTTP/1.1 request over an already authenticated TLS connection and reads the
    /// HSTS header from the response. Returns null when no definitive answer could be obtained, so
    /// that the caller can fall back to a separate HTTPS request.
    /// </summary>
    internal static async Task<HstsStatus?> TryGetStatusFromStreamAsync(SslStream sslStream, Uri url,
        CancellationToken cancellationToken)
    {
        try
        {
            // Uri.Host keeps the brackets an IPv6 literal needs in the Host header; IdnHost drops them.
            var host = url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost;
            var hostHeader = url.Port == 443 ? host : $"{host}:{url.Port}";
            var request = $"GET {url.PathAndQuery} HTTP/1.1\r\n" +
                          $"Host: {hostHeader}\r\n" +
                          "User-Agent: wcc\r\n" +
                          "Accept: */*\r\n" +
                          "Connection: close\r\n\r\n";
            await sslStream.WriteAsync(Encoding.ASCII.GetBytes(request), cancellationToken).ConfigureAwait(false);
            await sslStream.FlushAsync(cancellationToken).ConfigureAwait(false);

            using var reader = new StreamReader(sslStream, Encoding.ASCII, false, 1024, leaveOpen: true);
            string? statusLine;
            List<string>? hstsValues;
            do
            {
                statusLine = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                if (statusLine is null || !statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                {
                    return null;
                }

                hstsValues = await ReadHstsValuesAsync(reader, cancellationToken).ConfigureAwait(false);
                if (hstsValues is null) return null;
            } while (IsInterimResponse(statusLine));

            return CombineHeaders(hstsValues);
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException
                                          or ObjectDisposedException or ArgumentException
                                          or RegexMatchTimeoutException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads one header block and returns its HSTS values, or null when the connection ends before
    /// the blank line that completes the block, because the missing part could contain the header.
    /// </summary>
    private static async Task<List<string>?> ReadHstsValuesAsync(StreamReader reader,
        CancellationToken cancellationToken)
    {
        var values = new List<string>();
        while (await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false) is { } line)
        {
            if (line.Length == 0) return values;

            var separator = line.IndexOf(':');
            if (separator > 0 &&
                string.Equals(line[..separator].Trim(), HeaderName, StringComparison.OrdinalIgnoreCase))
            {
                values.Add(line[(separator + 1)..].Trim());
            }
        }

        return null;
    }

    /// <summary>
    /// Responses such as 103 Early Hints precede the final one. 101 is final because it ends HTTP.
    /// </summary>
    private static bool IsInterimResponse(string statusLine)
    {
        var parts = statusLine.Split(' ', 3);
        return parts.Length > 1 && parts[1] is ['1', _, _] and not "101";
    }

    /// <summary>
    /// Combines multiple Strict-Transport-Security header values. How clients combine duplicate
    /// headers is not standardized, so the result is only considered enabled when every header is
    /// valid and enables HSTS; preload applies when any header requests it.
    /// </summary>
    internal static HstsStatus CombineHeaders(IEnumerable<string?> values)
    {
        var statuses = values.Select(ParseHeader).ToArray();
        if (statuses.Length == 0 || statuses.Contains(HstsStatus.Off)) return HstsStatus.Off;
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
