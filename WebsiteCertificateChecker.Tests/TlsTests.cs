using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace WebsiteCertificateChecker.Tests;

public class TlsTests
{
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public async Task RetainsCertificateDetailsWhenValidationRejectsServer(bool expired, bool wrongName, bool useIp)
    {
        if (OperatingSystem.IsMacOS())
        {
            AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);
        }

        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Local TLS, O=wcc tests", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var serverNames = new SubjectAlternativeNameBuilder();
        if (useIp)
        {
            serverNames.AddIpAddress(IPAddress.Loopback);
        }
        else
        {
            serverNames.AddDnsName(wrongName ? "wrong.example" : "localhost");
        }
        request.CertificateExtensions.Add(serverNames.Build());
        using var generatedCertificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2),
            DateTimeOffset.UtcNow.AddDays(expired ? -1 : 1));
        // Schannel needs a key container for certificates used by the local TLS server.
        using var windowsCertificate = OperatingSystem.IsWindows()
            ? X509CertificateLoader.LoadPkcs12(generatedCertificate.Export(X509ContentType.Pkcs12), null)
            : null;
        var certificate = windowsCertificate ?? generatedCertificate;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = ServeCertificateAsync(listener, certificate, timeout.Token);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var host = useIp ? "127.0.0.1" : "localhost";
        var check = await CertificateChecker.CheckTlsAsync(new Uri($"https://{host}:{port}"),
            AddressFamily.InterNetwork);
        var serverFailure = await server;

        Assert.True(check.Certificate != null,
            $"Client: {check.Failure ?? "no failure reported"}; server: {serverFailure?.Message ?? "no failure reported"}");
        Assert.Equal("wcc tests", check.Certificate.Issuer);
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256), check.Certificate.Fingerprint);
        var failure = Assert.IsType<string>(check.Failure);
        Assert.Contains("Untrusted issuer", failure);
        Assert.Equal(expired, failure.Contains("Expired certificate", StringComparison.Ordinal));
        Assert.Equal(wrongName, failure.Contains("Hostname mismatch", StringComparison.Ordinal));
        Assert.Null(check.Protocol);
    }

    private static async Task<Exception?> ServeCertificateAsync(TcpListener listener, X509Certificate2 certificate,
        CancellationToken token)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        await using var stream = new SslStream(client.GetStream());
        try
        {
            await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                EnabledSslProtocols = SslProtocols.Tls12
            }, token);
            await stream.CopyToAsync(Stream.Null, token);
            return null;
        }
        catch (Exception exception) when (exception is AuthenticationException or IOException)
        {
            // The client is expected to reject the test certificate.
            return exception;
        }
    }
}
