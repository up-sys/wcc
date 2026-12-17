using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using WebsiteCertificateChecker;

CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");

if (OperatingSystem.IsMacOS())
{
    // Opt in before SslStream or HttpClient initializes its TLS backend.
    AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);
}

Console.Title = "Website Certificate Checker";

var exitCode = AppConfig.Parse(args, Console.Error, out var config);
if (config == null) return exitCode;

var today = DateOnly.FromDateTime(DateTime.Today);
var certificateInfos = new ConcurrentBag<CertificateInfo>();

var stopwatch = Stopwatch.StartNew();
Parallel.ForEach(config.Urls, new ParallelOptions { MaxDegreeOfParallelism = 20 }, url =>
{
    certificateInfos.Add(CertificateChecker.GetCertificateInfo(url));
});
stopwatch.Stop();

var results = certificateInfos
    .Where(info => info.MatchesExpirationFilter(today, config.ShowRemainingDays))
    .OrderByDescending(info => info.ExpirationDate)
    .ThenBy(info => info.Url.OriginalString, StringComparer.Ordinal);

var table = new Table();
foreach (var info in results)
{
    table.AddRow(info.ToRow(today));
}

table.Write();

if (config.ShowElapsedTime)
{
    Console.WriteLine($"Time elapsed: {stopwatch.Elapsed.TotalSeconds:0}s {stopwatch.Elapsed.Milliseconds}ms");
}

return 0;
