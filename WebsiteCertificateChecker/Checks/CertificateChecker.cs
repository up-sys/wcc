using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace WebsiteCertificateChecker;

internal static class CertificateChecker
{
    private static readonly Lazy<bool> CheckIPv6 = new(HasUsableIPv6Address);

    internal static async Task<CertificateInfo> GetCertificateInfoAsync(Uri url, CancellationToken cancellationToken)
    {
        var checkProtocols = CheckIPv6.Value;
        var dnssecTask = DnssecChecker.GetStatusAsync(url.IdnHost, cancellationToken);
        var hstsTask = HstsChecker.GetStatusAsync(url, cancellationToken);
        var primaryTask = CheckTlsAsync(url, checkProtocols ? AddressFamily.InterNetwork : null, cancellationToken);
        var ipv6Task = checkProtocols ? CheckTlsAsync(url, AddressFamily.InterNetworkV6, cancellationToken) : null;

        await Task.WhenAll(dnssecTask, hstsTask, primaryTask, ipv6Task ?? Task.CompletedTask).ConfigureAwait(false);
        var primary = await primaryTask.ConfigureAwait(false);
        var ipv6 = ipv6Task == null ? null : await ipv6Task.ConfigureAwait(false);
        var dnssec = await dnssecTask.ConfigureAwait(false);
        var hsts = await hstsTask.ConfigureAwait(false);
        return new CertificateInfo(url, primary, ipv6, dnssec, hsts);
    }

    internal static async Task<TlsCheck> CheckTlsAsync(Uri url, AddressFamily? addressFamily,
        CancellationToken cancellationToken, X509ChainPolicy? certificateChainPolicy = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(NetworkDefaults.Timeout);
        CertificateDetails? certificate = null;
        string? validationFailure = null;
        var connected = false;

        try
        {
            var addresses = await Dns.GetHostAddressesAsync(url.IdnHost,
                addressFamily ?? AddressFamily.Unspecified, timeout.Token).ConfigureAwait(false);
            if (addresses.Length == 0) return new TlsCheck(Failure: "No address", AddressUnavailable: true);

            using var client = addressFamily.HasValue ? new TcpClient(addressFamily.Value) : new TcpClient();
            await client.ConnectAsync(addresses, url.Port, timeout.Token).ConfigureAwait(false);
            connected = true;

            await using var sslStream = new SslStream(client.GetStream(), false, (_, remoteCertificate, chain, errors) =>
            {
                if (remoteCertificate != null)
                {
                    using var cert = new X509Certificate2(remoteCertificate);
                    var chainErrors = chain?.ChainStatus.Aggregate(X509ChainStatusFlags.NoError,
                        (flags, status) => flags | status.Status) ?? X509ChainStatusFlags.NoError;
                    var untrustedIssuer = (chainErrors &
                        (X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0;
                    certificate = new CertificateDetails(GetIssuer(cert.IssuerName), cert.NotAfter.ToUniversalTime(),
                        cert.GetCertHashString(HashAlgorithmName.SHA256), untrustedIssuer);
                    validationFailure = DescribeValidationFailure(cert, errors, chainErrors, untrustedIssuer);
                }
                else
                {
                    validationFailure = "No server certificate";
                }

                return errors == SslPolicyErrors.None;
            });

            await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = url.IdnHost,
                CertificateChainPolicy = certificateChainPolicy
            }, timeout.Token).ConfigureAwait(false);

            return certificate != null
                ? new TlsCheck(certificate, sslStream.SslProtocol)
                : new TlsCheck(Failure: "No server certificate");
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeout.IsCancellationRequested)
        {
            return new TlsCheck(certificate, Failure: validationFailure ??
                (connected ? "TLS timed out" : "Connection timed out"));
        }
        catch (SocketException exception)
        {
            return DescribeSocketFailure(exception.SocketErrorCode, connected, certificate, validationFailure);
        }
        catch (Exception exception) when (exception is AuthenticationException or IOException or CryptographicException)
        {
            return new TlsCheck(certificate, Failure: validationFailure ?? "TLS failed");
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
                return organization;
            }
        }

        return $"[{issuer.Name}]";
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
