using System.Net;
using System.Text.Json;

namespace Wcc.Checks;

internal enum DnssecStatus
{
    Unknown,
    Valid,
    Unsigned,
    Invalid
}

internal static class DnssecChecker
{
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(1);

    private static readonly HttpClient Client = new()
    {
        // The per-request linked token source applies the effective timeout.
        Timeout = Timeout.InfiniteTimeSpan,
        MaxResponseContentBufferSize = 1024 * 1024
    };

    internal static async Task<DnssecStatus> GetStatusAsync(string host, CancellationToken cancellationToken,
        TimeSpan timeout = default)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout == default ? NetworkDefaults.Timeout : timeout);
        var status = await GetStatusAsync(host, Client, timeoutSource.Token).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return status;
    }

    internal static async Task<DnssecStatus> GetStatusAsync(
        string host, HttpClient client, CancellationToken cancellationToken)
    {
        // IP literals have no forward DNS zone to validate.
        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return DnssecStatus.Unknown;
        }

        var results = await Task.WhenAll(
            QueryAsync(host, "A", client, cancellationToken),
            QueryAsync(host, "AAAA", client, cancellationToken)).ConfigureAwait(false);

        if (results.Contains(DnssecStatus.Invalid)) return DnssecStatus.Invalid;
        if (results.Contains(DnssecStatus.Unknown)) return DnssecStatus.Unknown;
        return results.Contains(DnssecStatus.Unsigned) ? DnssecStatus.Unsigned : DnssecStatus.Valid;
    }

    private static async Task<DnssecStatus> QueryAsync(
        string host, string type, HttpClient client, CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt <= 1; attempt++)
        {
            try
            {
                var url = $"https://dns.google/resolve?name={Uri.EscapeDataString(host)}&type={type}" +
                          "&cd=0&do=1&edns_client_subnet=0.0.0.0%2F0";
                // Keep HTTPS certificate validation enabled: we trust this resolver's validation result.
                using var response = await client.GetAsync(url, cancellationToken).ConfigureAwait(false);
                if (response.StatusCode == HttpStatusCode.TooManyRequests && attempt == 0)
                {
                    // The resolver rate-limits bursts of checks; back off once and retry.
                    await Task.Delay(RetryDelay, cancellationToken).ConfigureAwait(false);
                    continue;
                }

                response.EnsureSuccessStatusCode();
                await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                return ParseResponse(document.RootElement);
            }
            catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException
                                             or JsonException or NotSupportedException or IOException)
            {
                return DnssecStatus.Unknown;
            }
        }

        return DnssecStatus.Unknown;
    }

    private static DnssecStatus ParseResponse(JsonElement response)
    {
        if (response.ValueKind != JsonValueKind.Object ||
            !response.TryGetProperty("Status", out var status) || status.ValueKind != JsonValueKind.Number ||
            !status.TryGetInt32(out var code) ||
            !response.TryGetProperty("CD", out var checkingDisabled) ||
            checkingDisabled.ValueKind != JsonValueKind.False ||
            !response.TryGetProperty("TC", out var truncated) || truncated.ValueKind != JsonValueKind.False)
        {
            return DnssecStatus.Unknown;
        }

        // SERVFAIL alone has many possible causes. Only explicit DNSSEC errors prove invalidity.
        if (HasErrorCode(response, 6, 7, 8, 9, 10, 11, 12))
        {
            return DnssecStatus.Invalid;
        }

        if (HasErrorCode(response, 1, 2, 5) || code != 0 || !response.TryGetProperty("AD", out var authenticated))
        {
            return DnssecStatus.Unknown;
        }

        return authenticated.ValueKind switch
        {
            JsonValueKind.True => DnssecStatus.Valid,
            JsonValueKind.False => DnssecStatus.Unsigned,
            _ => DnssecStatus.Unknown
        };
    }

    private static bool HasErrorCode(JsonElement response, params int[] codes)
    {
        if (!response.TryGetProperty("extended_dns_errors", out var errors) ||
            errors.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        return errors.EnumerateArray().Any(error =>
            error.ValueKind == JsonValueKind.Object &&
            error.TryGetProperty("info_code", out var infoCode) &&
            infoCode.ValueKind == JsonValueKind.Number &&
            infoCode.TryGetInt32(out var value) &&
            codes.Contains(value));
    }
}
