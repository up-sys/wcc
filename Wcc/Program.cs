using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Wcc.Checks;
using Wcc.Cli;
using Wcc.Output;

namespace Wcc;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("en-US");

        if (OperatingSystem.IsMacOS())
        {
            // Opt in before SslStream or HttpClient initializes its TLS backend.
            AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);
        }

        Console.Title = "Web Check CLI (wcc)";

        var exitCode = AppConfig.Parse(args, Console.Error, out var config);
        if (config == null) return exitCode;

        var today = DateOnly.FromDateTime(DateTime.Today);
        var certificateInfos = new ConcurrentBag<CertificateInfo>();

        using var cancellation = new CancellationTokenSource();
        var checkingUrls = true;
        ConsoleCancelEventHandler cancelChecks = (_, signal) =>
        {
            lock (cancellation)
            {
                if (!checkingUrls) return;

                signal.Cancel = true;
                cancellation.Cancel();
            }
        };

        var stopwatch = Stopwatch.StartNew();
        Console.CancelKeyPress += cancelChecks;
        try
        {
            var parallelOptions = new ParallelOptions
            {
                MaxDegreeOfParallelism = 20,
                CancellationToken = cancellation.Token
            };
            await Parallel.ForEachAsync(config.Urls, parallelOptions, async (url, token) =>
            {
                certificateInfos.Add(await CertificateChecker.GetCertificateInfoAsync(url, token));
            });
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            // Report the interruption after detaching the handler.
        }
        finally
        {
            Console.CancelKeyPress -= cancelChecks;
            lock (cancellation)
            {
                // A handler already dispatched by the runtime may still be waiting for this lock.
                checkingUrls = false;
            }
        }

        stopwatch.Stop();

        if (cancellation.IsCancellationRequested)
        {
            await Console.Error.WriteLineAsync("Checks canceled.");
            return 130;
        }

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
    }
}
