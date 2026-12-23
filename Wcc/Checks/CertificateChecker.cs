using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Wcc.Checks;

internal static class CertificateChecker
{
    private static readonly Lazy<bool> CheckIPv6 = new(HasUsableIPv6Address);

    internal static async Task<CertificateInfo> GetCertificateInfoAsync(Uri url, CancellationToken cancellationToken,
        TimeSpan timeout = default)
    {
        try
        {
            return await CheckTargetAsync(url, timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            // An unexpected error in one target must not discard the results of the others.
            return new CertificateInfo(url, new TlsCheck(Failure: $"Check failed ({exception.GetType().Name})"),
                null, DnssecStatus.Unknown);
        }
    }

    private static async Task<CertificateInfo> CheckTargetAsync(Uri url, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        if (timeout == default) timeout = NetworkDefaults.Timeout;
        var checkProtocols = CheckIPv6.Value;
        var dnssecTask = DnssecChecker.GetStatusAsync(url.IdnHost, cancellationToken, timeout);
        // Read the HSTS header from the established TLS connection when possible; a separate
        // HTTPS request runs only when the TLS check cannot provide an answer.
        var primaryTask = CheckTlsAsync(url, checkProtocols ? AddressFamily.InterNetwork : null, cancellationToken,
            timeout: timeout, requestHsts: true);
        var ipv6Task = checkProtocols
            ? CheckTlsAsync(url, AddressFamily.InterNetworkV6, cancellationToken, timeout: timeout)
            : null;

        var (primary, hstsFromStream) = await primaryTask.ConfigureAwait(false);
        var hsts = hstsFromStream ?? await HstsChecker.GetStatusAsync(url, cancellationToken, timeout: timeout)
            .ConfigureAwait(false);
        var ipv6 = ipv6Task == null ? null : (await ipv6Task.ConfigureAwait(false)).Check;
        var dnssec = await dnssecTask.ConfigureAwait(false);
        return new CertificateInfo(url, primary, ipv6, dnssec, hsts);
    }

    internal static async Task<(TlsCheck Check, HstsStatus? Hsts)> CheckTlsAsync(Uri url,
        AddressFamily? addressFamily, CancellationToken cancellationToken,
        X509ChainPolicy? certificateChainPolicy = null, bool requestHsts = false, TimeSpan timeout = default)
    {
        if (timeout == default) timeout = NetworkDefaults.Timeout;
        var stopwatch = Stopwatch.StartNew();
        var (check, hsts, retryWithLegacy) = await ProbeTlsAsync(url, addressFamily,
            certificateChainPolicy, requestHsts, timeout, legacyProtocols: false, cancellationToken);
        // The legacy probe shares the time the first one did not use, so a slow second attempt
        // cannot double the worst-case duration of a single check.
        var remaining = timeout - stopwatch.Elapsed;
        if (retryWithLegacy && remaining > TimeSpan.Zero)
        {
            // The server may require a deprecated protocol the OS defaults do not offer.
            (check, hsts, _) = await ProbeTlsAsync(url, addressFamily,
                certificateChainPolicy, requestHsts, remaining, legacyProtocols: true, cancellationToken);
        }

        return (check, hsts);
    }

    private static async Task<(TlsCheck Check, HstsStatus? Hsts, bool RetryWithLegacy)> ProbeTlsAsync(Uri url,
        AddressFamily? addressFamily, X509ChainPolicy? certificateChainPolicy, bool requestHsts, TimeSpan timeout,
        bool legacyProtocols, CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);
        var capture = new ValidationCapture();
        var connected = false;

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(url.IdnHost,
                addressFamily ?? AddressFamily.Unspecified, timeoutSource.Token).ConfigureAwait(false);
            if (addresses.Length == 0) return (new TlsCheck(Failure: "No address", AddressUnavailable: true), null, false);

            using var client = addressFamily.HasValue ? new TcpClient(addressFamily.Value) : new TcpClient();
            await client.ConnectAsync(addresses, url.Port, timeoutSource.Token).ConfigureAwait(false);
            connected = true;

            await using var sslStream = new SslStream(client.GetStream(), false,
                (_, remoteCertificate, chain, errors) =>
                    CaptureValidationResult(remoteCertificate, chain, errors, capture));

            await sslStream.AuthenticateAsClientAsync(CreateClientOptions(url, certificateChainPolicy,
                legacyProtocols), timeoutSource.Token).ConfigureAwait(false);

            var check = capture.Certificate is { } certificate
                ? new TlsCheck(certificate, sslStream.SslProtocol)
                : new TlsCheck(Failure: "No server certificate");
            HstsStatus? hsts = null;
            if (requestHsts && check.Failure is null)
            {
                hsts = await ReadHstsFromStreamAsync(sslStream, url, timeout, cancellationToken)
                    .ConfigureAwait(false);
            }

            return (check, hsts, false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutSource.IsCancellationRequested)
        {
            return (new TlsCheck(capture.Certificate, Failure: capture.ValidationFailure ??
                (connected ? "TLS timed out" : "Connection timed out")), null, false);
        }
        catch (SocketException exception)
        {
            return (DescribeSocketFailure(exception.SocketErrorCode, connected, capture.Certificate,
                capture.ValidationFailure), null,
                ShouldRetryWithLegacyProtocols(exception, legacyProtocols, capture));
        }
        catch (Exception exception) when (exception is AuthenticationException or IOException
                                          or CryptographicException or PlatformNotSupportedException)
        {
            return (new TlsCheck(capture.Certificate, Failure: capture.ValidationFailure ?? "TLS failed"),
                null, ShouldRetryWithLegacyProtocols(exception, legacyProtocols, capture));
        }
    }

    private static SslClientAuthenticationOptions CreateClientOptions(Uri url,
        X509ChainPolicy? certificateChainPolicy, bool legacyProtocols)
    {
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = url.IdnHost,
            CertificateChainPolicy = certificateChainPolicy
        };
        if (legacyProtocols)
        {
#pragma warning disable CA5397, SYSLIB0039 // Deprecated protocols must be offered to report their use.
            options.EnabledSslProtocols = SslProtocols.Tls | SslProtocols.Tls11 |
                                          SslProtocols.Tls12 | SslProtocols.Tls13;
#pragma warning restore CA5397, SYSLIB0039
        }

        return options;
    }

    /// <summary>
    /// A handshake that failed before any server certificate arrived can mean the server only
    /// speaks a deprecated protocol, which deserves one more probe with them explicitly enabled.
    /// A TCP reset after the connection was established counts as such a failure too, because
    /// some stacks reject incompatible handshakes with a reset instead of a TLS alert.
    /// </summary>
    private static bool ShouldRetryWithLegacyProtocols(Exception exception, bool legacyProtocols,
        ValidationCapture capture) =>
        !legacyProtocols && capture.ValidationFailure is null &&
        (exception is AuthenticationException or IOException ||
         exception is SocketException { SocketErrorCode: SocketError.ConnectionReset or SocketError.ConnectionAborted });

    /// <summary>
    /// Captures the server certificate and any validation failure and accepts the connection
    /// only when the system validation reports no errors.
    /// </summary>
    private static bool CaptureValidationResult(X509Certificate? remoteCertificate, X509Chain? chain,
        SslPolicyErrors errors, ValidationCapture capture)
    {
        if (remoteCertificate != null)
        {
            using var cert = new X509Certificate2(remoteCertificate);
            var chainErrors = chain?.ChainStatus.Aggregate(X509ChainStatusFlags.NoError,
                (flags, status) => flags | status.Status) ?? X509ChainStatusFlags.NoError;
            var untrustedIssuer = (chainErrors &
                (X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0;
            capture.Capture(new CertificateDetails(GetIssuer(cert.IssuerName), cert.NotAfter.ToUniversalTime(),
                cert.GetCertHashString(HashAlgorithmName.SHA256), untrustedIssuer),
                DescribeValidationFailure(cert, errors, chainErrors, untrustedIssuer));
        }
        else
        {
            capture.Capture(null, "No server certificate");
        }

        return errors == SslPolicyErrors.None;
    }

    /// <summary>
    /// Reads the HSTS header over the already authenticated TLS connection with its own deadline.
    /// </summary>
    private static async Task<HstsStatus?> ReadHstsFromStreamAsync(SslStream sslStream, Uri url,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var requestTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        requestTimeout.CancelAfter(timeout);
        return await HstsChecker.TryGetStatusFromStreamAsync(sslStream, url, requestTimeout.Token)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Carries validation results between the TLS callback and the catch blocks. The callback can
    /// run concurrently with timeout handling, so writes are published with release semantics and
    /// a reader that observes the certificate also observes the failure written before it.
    /// </summary>
    private sealed class ValidationCapture
    {
        private CertificateDetails? _certificate;
        private string? _validationFailure;

        internal CertificateDetails? Certificate => Volatile.Read(ref _certificate);
        internal string? ValidationFailure => Volatile.Read(ref _validationFailure);

        internal void Capture(CertificateDetails? certificate, string? validationFailure)
        {
            Volatile.Write(ref _validationFailure, validationFailure);
            Volatile.Write(ref _certificate, certificate);
        }
    }

    private static TlsCheck DescribeSocketFailure(SocketError error, bool connected,
        CertificateDetails? certificate, string? validationFailure)
    {
        if (error is SocketError.HostNotFound or SocketError.NoData)
        {
            return new TlsCheck(Failure: "No address", AddressUnavailable: true);
        }

        var reason = error switch
        {
            SocketError.TryAgain or SocketError.NoRecovery => "DNS failed",
            SocketError.ConnectionRefused => "Connection refused",
            SocketError.TimedOut => connected ? "TLS timed out" : "Connection timed out",
            _ => $"{(connected ? "TLS failed" : "Connection failed")} ({error})"
        };
        return new TlsCheck(certificate, Failure: validationFailure ?? reason);
    }

    private static string? DescribeValidationFailure(X509Certificate2 certificate, SslPolicyErrors errors,
        X509ChainStatusFlags chainErrors, bool untrustedIssuer)
    {
        if (errors == SslPolicyErrors.None) return null;

        var reasons = new List<string>();
        if (errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch)) reasons.Add("Hostname mismatch");
        if (untrustedIssuer) reasons.Add("Untrusted issuer");
        if (chainErrors.HasFlag(X509ChainStatusFlags.NotTimeValid))
        {
            var now = DateTime.Now;
            var timeReason = now < certificate.NotBefore ? "Certificate not yet valid" : "Certificate chain not time-valid";
            reasons.Add(now > certificate.NotAfter ? "Expired certificate" : timeReason);
        }

        if (reasons.Count == 0 || (chainErrors & ~(X509ChainStatusFlags.NotTimeValid |
            X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0)
        {
            reasons.Add(chainErrors == X509ChainStatusFlags.NoError
                ? "Certificate validation failed"
                : $"Certificate chain: {chainErrors}");
        }

        return string.Join(", ", reasons);
    }

    private static string GetIssuer(X500DistinguishedName issuer)
    {
        foreach (var name in issuer.EnumerateRelativeDistinguishedNames())
        {
            if (!name.HasMultipleElements && name.GetSingleElementType().Value == "2.5.4.10" &&
                name.GetSingleElementValue() is { Length: > 0 } organization)
            {
                return ReplaceUnprintable(organization);
            }
        }

        return $"[{ReplaceUnprintable(issuer.Name)}]";
    }

    /// <summary>
    /// The server controls the issuer text, so escape sequences, line breaks and invisible
    /// formatting characters must not reach the terminal.
    /// </summary>
    private static string ReplaceUnprintable(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (var rune in value.EnumerateRunes())
        {
            var unprintable = Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
            builder.Append(unprintable ? Rune.ReplacementChar : rune);
        }

        return builder.ToString();
    }

    private static bool HasUsableIPv6Address()
    {
        if (!Socket.OSSupportsIPv6)
        {
            return false;
        }

        try
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(network =>
                network.OperationalStatus == OperationalStatus.Up &&
                network.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                network.GetIPProperties().UnicastAddresses.Any(unicast =>
                {
                    var address = unicast.Address;
                    return address.AddressFamily == AddressFamily.InterNetworkV6 &&
                           !IPAddress.IsLoopback(address) &&
                           address is { IsIPv6LinkLocal: false, IsIPv6SiteLocal: false, IsIPv6Multicast: false, IsIPv4MappedToIPv6: false } &&
                           !address.Equals(IPAddress.IPv6Any);
                }));
        }
        catch (NetworkInformationException)
        {
            return false;
        }
    }

}
