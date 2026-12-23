using System.Globalization;
using System.Text;

namespace Wcc.Output;

/// <summary>
/// Measures how many console columns a string occupies. East Asian wide
/// and fullwidth characters and emoji take two columns, combining marks
/// take none, and everything else takes one.
/// </summary>
internal static class DisplayWidth
{
    internal static int Of(string value)
    {
        var width = 0;
        foreach (var rune in value.EnumerateRunes())
        {
            if (IsZeroWidth(rune)) continue;
            width += IsWide(rune) ? 2 : 1;
        }

        return width;
    }

    private static bool IsZeroWidth(Rune rune) => rune.Value <= 0xFFFF &&
        CharUnicodeInfo.GetUnicodeCategory((char)rune.Value)
            is UnicodeCategory.NonSpacingMark or UnicodeCategory.EnclosingMark;

    private static readonly (int Start, int End)[] WideRanges =
    [
        // Hangul Jamo initial consonants and CJK radicals through Kana supplement.
        (0x1100, 0x115F),
        (0x2E80, 0x303E),
        (0x3041, 0x33FF),
        // CJK unified ideographs and extensions, Yi, Hangul syllables.
        (0x3400, 0x4DBF),
        (0x4E00, 0x9FFF),
        (0xA000, 0xA4CF),
        (0xA960, 0xA97F),
        (0xAC00, 0xD7A3),
        // CJK compatibility ideographs and vertical forms.
        (0xF900, 0xFAFF),
        (0xFE10, 0xFE19),
        // Fullwidth and halfwidth forms.
        (0xFF00, 0xFF60),
        (0xFFE0, 0xFFE6),
        // Emoji and CJK extension blocks beyond the basic multilingual plane.
        (0x1F300, 0x1F64F),
        (0x1F680, 0x1F6FF),
        (0x1F900, 0x1F9FF),
        (0x20000, 0x3FFFD)
    ];

    private static bool IsWide(Rune rune) =>
        WideRanges.Any(range => range.Start <= rune.Value && rune.Value <= range.End);
}
