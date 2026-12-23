using System.CommandLine;
using System.Globalization;
using Wcc.Checks;

namespace Wcc.Cli;

internal sealed record AppConfig(IReadOnlyList<Uri> Urls, int? ShowRemainingDays, bool ShowElapsedTime,
    bool FailOnError, int? FailOnExpiringDays, int TimeoutSeconds, int Parallelism)
{
    internal static int Parse(string[] args, TextWriter error, out AppConfig? config)
    {
        config = null;
        if (args.Length == 0)
        {
            error.WriteLine("Nothing to do. Try to use -h or --help for help.");
            return 1;
        }

        var urlsArgument = new Argument<string[]>("urls")
        {
            DefaultValueFactory = _ => []
        };
        var fileOption = new Option<FileInfo>("--file", "-f")
        {
            Description = "Get URLs from file"
        };
        var elapsedTimeOption = new Option<bool>("--elapsed-time", "-t")
        {
            Description = "Show elapsed time"
        };
        var remainingDaysOption = new Option<int?>("--remaining-days", "-d")
        {
            Description = "Show certificates expiring within this many calendar days"
        };
        var failOnErrorOption = new Option<bool>("--fail-on-error")
        {
            Description = "Exit with a nonzero code on TLS failures or invalid DNSSEC"
        };
        var failOnExpiringOption = new Option<int?>("--fail-on-expiring")
        {
            Description = "Exit with a nonzero code when a certificate expires within this many calendar days",
            HelpName = "days"
        };
        var timeoutOption = new Option<int>("--timeout")
        {
            Description = "Seconds to wait for each DNS, TLS and HTTPS check",
            DefaultValueFactory = _ => (int)NetworkDefaults.Timeout.TotalSeconds
        };
        var parallelismOption = new Option<int>("--parallelism")
        {
            Description = "Maximum number of targets checked at the same time",
            DefaultValueFactory = _ => 20
        };

        var rootCommand = new RootCommand("Web Check CLI (wcc)")
        {
            urlsArgument,
            fileOption,
            elapsedTimeOption,
            remainingDaysOption,
            failOnErrorOption,
            failOnExpiringOption,
            timeoutOption,
            parallelismOption
        };

        AppConfig? parsedConfig = null;
        rootCommand.SetAction(parseResult =>
        {
            var file = parseResult.GetValue(fileOption);
            var remainingDays = parseResult.GetValue(remainingDaysOption);
            var failOnExpiringDays = parseResult.GetValue(failOnExpiringOption);
            var timeoutSeconds = parseResult.GetValue(timeoutOption);
            var parallelism = parseResult.GetValue(parallelismOption);
            var arguments = parseResult.GetRequiredValue(urlsArgument);

            if (!IsValidRanges(remainingDays, failOnExpiringDays, timeoutSeconds, parallelism, error)) return 1;

            List<Uri> urls;
            if (!TryParseTargets(arguments, error, out urls)) return 1;

            if (file != null && !TryAddFileUrls(file.FullName, urls, error)) return 1;

            urls = Deduplicate(urls);
            if (urls.Count == 0)
            {
                error.WriteLine("No valid URL found.");
                return 1;
            }

            parsedConfig = new AppConfig(urls, remainingDays,
                parseResult.GetValue(elapsedTimeOption), parseResult.GetValue(failOnErrorOption),
                failOnExpiringDays, timeoutSeconds, parallelism);
            return 0;
        });

        var exitCode = rootCommand.Parse(EscapeLeadingIPv6Targets(args)).Invoke(new InvocationConfiguration { Error = error });
        config = parsedConfig;
        return exitCode;
    }

    /// <summary>
    /// System.CommandLine reads leading arguments in brackets as directives, which would reject
    /// a target such as [2001:db8::1]. Adding the scheme makes it an ordinary argument.
    /// </summary>
    private static string[] EscapeLeadingIPv6Targets(string[] args)
    {
        var escaped = args.ToArray();
        for (var index = 0; index < escaped.Length && escaped[index].StartsWith('['); index++)
        {
            if (UrlHelper.TryParse(escaped[index], out var url)) escaped[index] = url.OriginalString;
        }

        return escaped;
    }

    private static bool IsValidRanges(int? remainingDays, int? failOnExpiringDays, int timeoutSeconds, int parallelism,
        TextWriter error)
    {
        if (remainingDays < 0)
        {
            error.WriteLine("Remaining days must be zero or more.");
            return false;
        }

        if (failOnExpiringDays < 0)
        {
            error.WriteLine("Days for --fail-on-expiring must be zero or more.");
            return false;
        }

        if (timeoutSeconds is < 1 or > 3600)
        {
            error.WriteLine("Timeout must be between 1 and 3600 seconds.");
            return false;
        }

        if (parallelism is < 1 or > 1024)
        {
            error.WriteLine("Parallelism must be between 1 and 1024.");
            return false;
        }

        return true;
    }

    private static bool TryParseTargets(string[] arguments, TextWriter error, out List<Uri> urls)
    {
        urls = [];
        for (var index = 0; index < arguments.Length; index++)
        {
            if (!UrlHelper.TryParse(arguments[index], out var url))
            {
                error.WriteLine($"Invalid URL in argument {index + 1}.");
                return false;
            }

            urls.Add(url);
        }

        return true;
    }

    private static List<Uri> Deduplicate(List<Uri> urls)
    {
        // Host comparison is case-insensitive and the default port is normalized by Uri,
        // so "EXAMPLE.com", "example.com:443" and "example.com" are the same target.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var distinct = new List<Uri>(urls.Count);
        foreach (var url in urls)
        {
            var key = string.Create(CultureInfo.InvariantCulture,
                $"{url.IdnHost}:{url.Port}{url.AbsolutePath}{url.Query}");
            if (seen.Add(key))
            {
                distinct.Add(url);
            }
        }

        return distinct;
    }

    private static bool TryAddFileUrls(string path, List<Uri> urls, TextWriter error)
    {
        try
        {
            urls.AddRange(UrlHelper.GetUrlsFromFile(path));
            return true;
        }
        catch (FormatException exception)
        {
            error.WriteLine(exception.Message);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            var message = exception switch
            {
                FileNotFoundException or DirectoryNotFoundException => "URL file not found",
                UnauthorizedAccessException => "Access denied to URL file",
                _ => "Could not read URL file"
            };
            error.WriteLine($"{message}: '{path}'.");
        }

        return false;
    }
}
