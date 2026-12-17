using System.CommandLine;

namespace WebsiteCertificateChecker;

internal sealed record AppConfig(IReadOnlyList<Uri> Urls, int? ShowRemainingDays, bool ShowElapsedTime, bool FailOnError)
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

        var rootCommand = new RootCommand("Website Certificate Checker")
        {
            urlsArgument,
            fileOption,
            elapsedTimeOption,
            remainingDaysOption,
            failOnErrorOption
        };

        AppConfig? parsedConfig = null;
        rootCommand.SetAction(parseResult =>
        {
            var file = parseResult.GetValue(fileOption);
            var arguments = parseResult.GetRequiredValue(urlsArgument);
            List<Uri> urls = [];

            for (var index = 0; index < arguments.Length; index++)
            {
                if (!UrlHelper.TryParse(arguments[index], out var url))
                {
                    error.WriteLine($"Invalid URL in argument {index + 1}.");
                    return 1;
                }

                urls.Add(url);
            }

            if (file != null)
            {
                try
                {
                    urls.AddRange(UrlHelper.GetUrlsFromFile(file.FullName));
                }
                catch (FormatException exception)
                {
                    error.WriteLine(exception.Message);
                    return 1;
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    var message = exception switch
                    {
                        FileNotFoundException or DirectoryNotFoundException => "URL file not found",
                        UnauthorizedAccessException => "Access denied to URL file",
                        _ => "Could not read URL file"
                    };
                    error.WriteLine($"{message}: '{file.FullName}'.");
                    return 1;
                }
            }

            if (urls.Count == 0)
            {
                error.WriteLine("No valid URL found.");
                return 1;
            }

            parsedConfig = new AppConfig(urls, parseResult.GetValue(remainingDaysOption),
                parseResult.GetValue(elapsedTimeOption), parseResult.GetValue(failOnErrorOption));
            return 0;
        });

        var exitCode = rootCommand.Parse(args).Invoke(new InvocationConfiguration { Error = error });
        config = parsedConfig;
        return exitCode;
    }
}
