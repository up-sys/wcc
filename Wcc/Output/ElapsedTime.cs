using System.Globalization;

namespace Wcc.Output;

internal static class ElapsedTime
{
    internal static string Format(TimeSpan elapsed) => elapsed.TotalHours >= 1
        ? string.Create(CultureInfo.InvariantCulture,
            $"{(int)elapsed.TotalHours}h {elapsed.Minutes}m {elapsed.Seconds}s")
        : string.Create(CultureInfo.InvariantCulture,
            $"{(long)elapsed.TotalSeconds}s {elapsed.Milliseconds}ms");
}
