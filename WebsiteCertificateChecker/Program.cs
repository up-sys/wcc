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
await Parallel.ForEachAsync(config.Urls, new ParallelOptions { MaxDegreeOfParallelism = 20 }, async (url, token) =>
{
    certificateInfos.Add(await CertificateChecker.GetCertificateInfoAsync(url, token));
});
stopwatch.Stop();

var results = certificateInfos
    .Where(info => (config.FailOnError && info.HasFailure) || info.MatchesExpirationFilter(today, config.ShowRemainingDays))
    .OrderByDescending(info => info.ExpirationDate)
    .ThenBy(info => info.Url.OriginalString, StringComparer.Ordinal);

var table = new Table();
foreach (var info in results)
{
    table.AddRow(CertificateConsoleFormatter.ToRow(info, today));
}

table.Write();

if (config.ShowElapsedTime)
{
    var elapsed = stopwatch.Elapsed;
    var seconds = elapsed.Ticks / TimeSpan.TicksPerSecond;
    Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"Time elapsed: {seconds}s {elapsed.Milliseconds}ms"));
}

return config.FailOnError && certificateInfos.Any(info => info.HasFailure) ? 1 : 0;
