using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Wcc.Checks;
using Xunit;

namespace Wcc.Tests;

public class TlsTests
{
    static TlsTests()
    {
        if (OperatingSystem.IsMacOS())
        {
            AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);
        }
    }

    [Fact]
    public async Task RecordsCertificateAndNegotiatedProtocolForTrustedServer()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=wcc test CA, O=wcc tests", rootKey, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var root = rootRequest.CreateSelfSigned(now.AddDays(-2), now.AddDays(2));

        using var serverKey = RSA.Create(2048);
        var request = CreateServerRequest(serverKey, "localhost");
        using var issued = request.Create(root, now.AddDays(-1), now.AddDays(1), RandomNumberGenerator.GetBytes(16));
        using var certificate = issued.CopyWithPrivateKey(serverKey);
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            CustomTrustStore = { root },
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true
        };

        var check = await CheckServerAsync(certificate, "localhost", policy);

        Assert.Null(check.Failure);
        Assert.Equal(SslProtocols.Tls12, check.Protocol);
        Assert.NotNull(check.Certificate);
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256), check.Certificate.Fingerprint);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), check.Certificate.ExpirationUtc);
        Assert.Equal("wcc tests", check.Certificate.Issuer);
        Assert.False(check.Certificate.UntrustedIssuer);
    }

    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, false, true)]
    public async Task RetainsCertificateDetailsWhenValidationRejectsServer(bool expired, bool wrongName, bool useIp)
    {
        using var key = RSA.Create(2048);
        var host = useIp ? "127.0.0.1" : "localhost";
        var request = CreateServerRequest(key, wrongName ? "wrong.example" : host);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2),
            DateTimeOffset.UtcNow.AddDays(expired ? -1 : 1));

        var check = await CheckServerAsync(certificate, host);

        Assert.Equal("wcc tests", check.Certificate!.Issuer);
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256), check.Certificate.Fingerprint);
        var failure = Assert.IsType<string>(check.Failure);
        Assert.Contains("Untrusted issuer", failure);
        Assert.Equal(expired, failure.Contains("Expired certificate", StringComparison.Ordinal));
        Assert.Equal(wrongName, failure.Contains("Hostname mismatch", StringComparison.Ordinal));
        Assert.Null(check.Protocol);
    }

    [Theory]
    [InlineData(null, 0)]
    [InlineData("--fail-on-error", 1)]
    // The certificate has about 30 days left; the margin tolerates time zone changes.
    [InlineData("--fail-on-expiring=28", 0)]
    [InlineData("--fail-on-expiring=32", 1)]
    public async Task CliShowsResultsThatFailTheRunDespiteTheExpirationFilter(
        string? failOption, int expectedExitCode)
    {
        using var key = RSA.Create(2048);
        var host = IPAddress.Loopback.ToString();
        var request = CreateServerRequest(key, host);
        var now = DateTimeOffset.UtcNow;
        using var certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        using var windowsCertificate = LoadWindowsServerCertificate(certificate);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var url = $"https://{host}:{port}";

        var failsRun = expectedExitCode != 0;
        string[] options = failOption is null ? [] : [failOption];
        using var process = StartCli([url, "--remaining-days", "0", .. options,
            .. failsRun ? ["--elapsed-time"] : Array.Empty<string>()]);
        var server = ServeCertificatesAsync(listener, windowsCertificate ?? certificate, timeout.Token);
        try
        {
            var outputTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
            await process.WaitForExitAsync(timeout.Token);
            var output = await outputTask;
            Assert.Empty(await errorTask);
            Assert.Equal(expectedExitCode, process.ExitCode);
            if (failsRun)
            {
                Assert.Contains(url, output);
                Assert.Contains("Untrusted issuer", output);
                Assert.Contains("Expiration date:", output);
                Assert.Matches(@"Time elapsed: \d+s \d+ms", output);
            }
            else
            {
                Assert.Empty(output);
            }
        }
        finally
        {
            await timeout.CancelAsync();
            await StopCliAsync(process);
            await server;
        }
    }

    public static bool IsWindows => OperatingSystem.IsWindows();

    [Fact(Skip = "Sending SIGINT to a child process requires Unix.", SkipWhen = nameof(IsWindows))]
    public async Task CliCancelsAnInProgressCheckOnInterrupt()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var process = StartCli($"https://127.0.0.1:{port}");
        try
        {
            var outputTask = process.StandardOutput.ReadToEndAsync(timeout.Token);
            var errorTask = process.StandardError.ReadToEndAsync(timeout.Token);
            // Hold the connection open without answering the TLS handshake.
            using var connection = await listener.AcceptTcpClientAsync(timeout.Token);
            Assert.True(process.Signal(PosixSignal.SIGINT));

            await process.WaitForExitAsync(timeout.Token).WaitAsync(TimeSpan.FromSeconds(5), timeout.Token);
            Assert.Equal(130, process.ExitCode);
            Assert.Empty(await outputTask);
            Assert.Equal("Checks canceled.", (await errorTask).TrimEnd());
        }
        finally
        {
            await StopCliAsync(process);
        }
    }

    [Fact]
    public async Task ReadsHstsHeaderFromTheEstablishedTlsStream()
    {
        using var key = RSA.Create(2048);
        var request = CreateServerRequest(key, "localhost");
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var windowsCertificate = LoadWindowsServerCertificate(certificate);
        var server = ServeHttpsWithHstsAsync(listener, windowsCertificate ?? certificate, timeout.Token);
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using var sslStream = new SslStream(client.GetStream());
        await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { certificate },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            }
        }, timeout.Token);

        var status = await HstsChecker.TryGetStatusFromStreamAsync(sslStream,
            new Uri($"https://localhost:{port}/path"), timeout.Token);
        // The server waits for the client to close before finishing, so close explicitly.
        await sslStream.DisposeAsync();

        Assert.Equal(HstsStatus.Preload, status);
        await server;
    }

    [Fact]
    public async Task ReportsOffWhenTheTlsStreamResponseHasNoHstsHeader()
    {
        using var key = RSA.Create(2048);
        var request = CreateServerRequest(key, "localhost");
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var windowsCertificate = LoadWindowsServerCertificate(certificate);
        var server = ServeHttpsWithHstsAsync(listener, windowsCertificate ?? certificate, timeout.Token,
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
        await using var sslStream = new SslStream(client.GetStream());
        await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { certificate },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            }
        }, timeout.Token);

        var status = await HstsChecker.TryGetStatusFromStreamAsync(sslStream,
            new Uri($"https://localhost:{port}/"), timeout.Token);
        await sslStream.DisposeAsync();

        Assert.Equal(HstsStatus.Off, status);
        await server;
    }

    [Theory]
    // A connection lost inside the headers proves nothing about the missing ones.
    [InlineData("HTTP/1.1 200 OK\r\nServer: test\r\n", null)]
    [InlineData("HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=1", null)]
    [InlineData("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", null)]
    [InlineData("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" +
                "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=100\r\n\r\n", "On")]
    [InlineData("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "Off")]
    public async Task ReadsHstsOnlyFromACompleteFinalResponse(string response, string? expected)
    {
        var (status, _) = await RequestHstsAsync(new Uri("https://localhost/"), response);

        Assert.Equal(expected, status?.ToString());
    }

    [Theory]
    [InlineData("https://[::1]:8443/", "[::1]:8443")]
    [InlineData("https://[::1]/", "[::1]")]
    [InlineData("https://münich.example:8443/", "xn--mnich-kva.example:8443")]
    public async Task SendsAValidHostHeader(string url, string expected)
    {
        var (_, request) = await RequestHstsAsync(new Uri(url), "HTTP/1.1 200 OK\r\n\r\n");

        Assert.Contains($"\r\nHost: {expected}\r\n", request);
    }

    [Fact]
    public async Task ReplacesUnprintableCharactersInTheIssuer()
    {
        using var key = RSA.Create(2048);
        var request = CreateServerRequest(key, "localhost", "Evil\u001b[2J\r\n\u202eCA é");
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        var check = await CheckServerAsync(certificate, "localhost");

        Assert.Equal("Evil\ufffd[2J\ufffd\ufffd\ufffdCA é", check.Certificate!.Issuer);
    }

    [Fact]
    public async Task ReportsAnUnexpectedErrorAsAFailureOfThatTarget()
    {
        // The resolver throws for the unspecified address; the command line rejects it earlier.
        var info = await CertificateChecker.GetCertificateInfoAsync(new Uri("https://0.0.0.0"),
            TestContext.Current.CancellationToken);

        Assert.True(info.HasFailure);
        Assert.Equal("Check failed (ArgumentException)", info.Primary.Failure);
    }

    /// <summary>
    /// Requests the HSTS status over a local TLS connection from a server that ends the
    /// connection after the response. The URL only shapes the request.
    /// </summary>
    private static async Task<(HstsStatus? Status, string Request)> RequestHstsAsync(Uri url, string response)
    {
        using var key = RSA.Create(2048);
        using var certificate = CreateServerRequest(key, "localhost").CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        using var windowsCertificate = LoadWindowsServerCertificate(certificate);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = ServeHttpsWithHstsAsync(listener, windowsCertificate ?? certificate, timeout.Token, response,
            endAfterResponse: true);
        using var client = new TcpClient();
        await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
        await using var sslStream = new SslStream(client.GetStream());
        await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            CertificateChainPolicy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { certificate },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            }
        }, timeout.Token);

        var status = await HstsChecker.TryGetStatusFromStreamAsync(sslStream, url, timeout.Token);
        Assert.False(timeout.IsCancellationRequested);
        await sslStream.DisposeAsync();
        return (status, await server);
    }

    private static async Task<string> ServeHttpsWithHstsAsync(TcpListener listener, X509Certificate2 certificate,
        CancellationToken token, string? response = null, bool endAfterResponse = false)
    {
        using var connection = await listener.AcceptTcpClientAsync(token);
        await using var stream = new SslStream(connection.GetStream());
        await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate,
            EnabledSslProtocols = SslProtocols.Tls12
        }, token);
        // Read the full request before answering; disposing while the client is still sending
        // would reset the connection and lose the response.
        var buffer = new byte[512];
        var total = 0;
        while (total < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), token);
            if (read == 0) break;
            total += read;
            if (System.Text.Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                break;
            }
        }

        var responseBody = response ??
                           "HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000; preload\r\n" +
                           "Connection: close\r\n\r\n";
        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(responseBody), token);
        await stream.FlushAsync(token);
        if (endAfterResponse) await stream.ShutdownAsync();
        // Keep the connection open until the client closes it; tearing down right after the
        // write races with the client's read and can discard the response.
        var request = System.Text.Encoding.ASCII.GetString(buffer, 0, total);
        while (await stream.ReadAsync(buffer, token) > 0)
        {
        }

        return request;
    }

    [Fact]
    public async Task ReportsTlsVersionOlderThan12()
    {
        using var key = RSA.Create(2048);
        var request = CreateServerRequest(key, IPAddress.Loopback.ToString());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var url = $"https://127.0.0.1:{port}";

        using var windowsCertificate = LoadWindowsServerCertificate(certificate);
#pragma warning disable CA5397, SYSLIB0039 // The test server must offer only a deprecated protocol.
        // The check may probe twice: once with the OS defaults and once with legacy protocols.
        var server = Task.Run(async () =>
        {
            try
            {
                await ServeCertificateAsync(listener, windowsCertificate ?? certificate, timeout.Token,
                    SslProtocols.Tls11);
                await ServeCertificateAsync(listener, windowsCertificate ?? certificate, timeout.Token,
                    SslProtocols.Tls11);
            }
            catch (Exception exception) when (exception is OperationCanceledException
                                              or ObjectDisposedException or SocketException)
            {
                // The test finished before the check needed another probe.
            }
        }, CancellationToken.None);
#pragma warning restore CA5397, SYSLIB0039
        var (check, _) = await CertificateChecker.CheckTlsAsync(new Uri(url),
            AddressFamily.InterNetwork, timeout.Token, new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                CustomTrustStore = { certificate },
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true
            });
        // When the defaults already negotiated, the server never sees the expected number of
        // connections; stop waiting instead of blocking until the cancellation token fires.
        await Task.WhenAny(server, Task.Delay(TimeSpan.FromSeconds(2), timeout.Token));

#pragma warning disable CA5397, SYSLIB0039 // Comparing against the deprecated protocol is the point.
        if (check.Protocol != SslProtocols.Tls11)
        {
            // Some platforms refuse to offer deprecated protocols; the check then degrades
            // gracefully to a failure instead of crashing.
            Assert.Skip($"The platform did not negotiate TLS 1.1: {check.Failure}");
        }
#pragma warning restore CA5397, SYSLIB0039

        Assert.Null(check.Failure);
    }

    private static Process StartCli(params string[] args)
    {
        var startInfo = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,
            OperatingSystem.IsWindows() ? "wcc.exe" : "wcc"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in args)
        {
            startInfo.ArgumentList.Add(argument);
        }

        return Process.Start(startInfo)!;
    }

    private static async Task StopCliAsync(Process process)
    {
        if (!process.HasExited)
        {
            process.Kill();
            await process.WaitForExitAsync(CancellationToken.None);
        }
    }

    private static CertificateRequest CreateServerRequest(RSA key, string name,
        string organization = "wcc tests")
    {
        var subject = new X500DistinguishedNameBuilder();
        subject.AddOrganizationName(organization);
        subject.AddCommonName("Local TLS");
        var request = new CertificateRequest(subject.Build(), key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var serverNames = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(name, out var address))
        {
            serverNames.AddIpAddress(address);
        }
        else
        {
            serverNames.AddDnsName(name);
        }

        request.CertificateExtensions.Add(serverNames.Build());
        return request;
    }

    private static async Task<TlsCheck> CheckServerAsync(X509Certificate2 certificate, string host,
        X509ChainPolicy? policy = null)
    {
        using var windowsCertificate = LoadWindowsServerCertificate(certificate);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = ServeCertificateAsync(listener, windowsCertificate ?? certificate, timeout.Token);
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var (check, _) = await CertificateChecker.CheckTlsAsync(new Uri($"https://{host}:{port}"),
            AddressFamily.InterNetwork, timeout.Token, policy);
        var serverFailure = await server;

        Assert.True(check.Certificate != null,
            $"Client reported '{check.Failure}' and server reported '{serverFailure?.Message}'.");
        return check;
    }

    private static X509Certificate2? LoadWindowsServerCertificate(X509Certificate2 certificate)
    {
        // Schannel needs a key container for certificates used by the local TLS server.
        return OperatingSystem.IsWindows()
            ? X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pkcs12), null)
            : null;
    }

    private static async Task ServeCertificatesAsync(TcpListener listener, X509Certificate2 certificate,
        CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await ServeCertificateAsync(listener, certificate, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
    }

    private static async Task<Exception?> ServeCertificateAsync(TcpListener listener, X509Certificate2 certificate,
        CancellationToken token, SslProtocols protocol = SslProtocols.Tls12)
    {
        using var client = await listener.AcceptTcpClientAsync(token);
        await using var stream = new SslStream(client.GetStream());
        try
        {
#pragma warning disable CA5397, SYSLIB0039 // Tests must be able to serve deprecated protocols.
            await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate,
                EnabledSslProtocols = protocol
            }, token);
#pragma warning restore CA5397, SYSLIB0039
            await stream.CopyToAsync(Stream.Null, token);
            return null;
        }
        catch (Exception exception) when (exception is AuthenticationException or IOException)
        {
            // Return handshake errors for diagnostics when the client could not inspect the certificate.
            return exception;
        }
    }
}
